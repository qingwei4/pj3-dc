package gnb

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	loggergoUtil "github.com/Alonza0314/logger-go/v2/util"
	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
)

// buildTestGtpPacket returns a G-PDU carrying payload, with a plain 8-byte
// GTP-U header and no optional fields.
func buildTestGtpPacket(teid []byte, payload []byte) []byte {
	header := []byte{0x30, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	binary.BigEndian.PutUint16(header[2:], uint16(len(payload)))
	copy(header[4:], teid)
	return append(header, payload...)
}

// listenTestRanDataPlaneServers starts one RAN data plane server per PDU
// session on the loopback address.
func listenTestRanDataPlaneServers(t *testing.T) []*ranDataPlaneServer {
	t.Helper()

	servers := make([]*ranDataPlaneServer, 0, constant.PDU_SESSION_NUM)
	for range constant.PDU_SESSION_NUM {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("unexpected error starting RAN data plane server: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		servers = append(servers, &ranDataPlaneServer{port: conn.LocalAddr().(*net.UDPAddr).Port, conn: conn})
	}
	return servers
}

// dialTestUeDataPlane returns a UDP socket connected to the server, like the
// one the UE opens for each PDU session.
func dialTestUeDataPlane(t *testing.T, server *ranDataPlaneServer) *net.UDPConn {
	t.Helper()

	conn, err := net.DialUDP("udp", nil, server.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("unexpected error dialing RAN data plane server: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// TestForwardPacketToUe checks that a downlink packet leaves through the RAN
// data plane server of its PDU session. Each UE socket is connected to one
// server, so a packet sent from the wrong server never reaches it.
func TestForwardPacketToUe(t *testing.T) {
	gnbLogger := logger.NewGnbLogger(loggergoUtil.LogLevelString("error"), "", true)
	servers := listenTestRanDataPlaneServers(t)
	teidGenerator := NewTeidGenerator()
	dlTeidToUe := sync.Map{}

	type testCase struct {
		name   string
		dlTeid []byte
		ueConn *net.UDPConn
	}
	testCases := make([]testCase, 0, len(pduSessionIds)+1)

	// a RAN UE with one connected socket per PDU session, each to the
	// session's own server
	ranUe := NewRanUe(nil, NewRanUeNgapIdGenerator())
	for serverIndex, pduSessionId := range pduSessionIds {
		ueConn := dialTestUeDataPlane(t, servers[serverIndex])
		dlTeid := teidGenerator.AllocateTeid()

		ranUe.AddPduSession(pduSessionId, dlTeid)
		if err := ranUe.SetDataPlaneAddress(pduSessionId, ueConn.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatalf("unexpected error setting data plane address: %v", err)
		}
		dlTeidToUe.Store(hex.EncodeToString(dlTeid), ranUePduSessionRef{ranUe: ranUe, pduSessionId: pduSessionId})

		testCases = append(testCases, testCase{name: fmt.Sprintf("ran-ue-pdu-session-%d", serverIndex), dlTeid: dlTeid, ueConn: ueConn})
	}

	// an Xn UE, whose DC data plane connection is to server 0
	xnUeConn := dialTestUeDataPlane(t, servers[0])
	xnDlTeid := teidGenerator.AllocateTeid()
	dlTeidToUe.Store(hex.EncodeToString(xnDlTeid), NewXnUe("imsi-208930000000001", xnDlTeid, xnUeConn.LocalAddr().(*net.UDPAddr)))
	testCases = append(testCases, testCase{name: "xn-ue", dlTeid: xnDlTeid, ueConn: xnUeConn})

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			payload := []byte("downlink to " + tc.name)
			forwardPacketToUe(buildTestGtpPacket(tc.dlTeid, payload), servers, &dlTeidToUe, &gnbLogger)

			if err := tc.ueConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatalf("unexpected error setting read deadline: %v", err)
			}
			buffer := make([]byte, 1024)
			n, err := tc.ueConn.Read(buffer)
			if err != nil {
				t.Fatalf("UE did not receive the downlink packet: %v", err)
			}
			if !bytes.Equal(buffer[:n], payload) {
				t.Fatalf("unexpected payload: got %q, want %q", buffer[:n], payload)
			}
		})
	}
}
