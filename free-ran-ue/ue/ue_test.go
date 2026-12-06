package ue

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	loggergoUtil "github.com/Alonza0314/logger-go/v2/util"
	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
)

type expectedUeSession struct {
	pduSessionId       uint8
	ranDataPlaneIp     string
	ranDataPlanePort   int
	localDataPlaneIp   string
	ueTunnelDeviceName string
}

var testNewUeSessions = []struct {
	name     string
	config   model.UeIE
	expected []expectedUeSession
}{
	{
		name: "single RAN",
		config: model.UeIE{
			RanDataPlaneIp:    "10.0.2.3",
			LocalDataPlaneIp:  "10.0.2.2",
			RanDataPlanePort:  31414,
			RanDataPlanePort2: 31416,
			UeTunnelDevice:    "ueTun",
		},
		expected: []expectedUeSession{
			{
				pduSessionId:       constant.PDU_SESSION_ID_0,
				ranDataPlaneIp:     "10.0.2.3",
				ranDataPlanePort:   31414,
				localDataPlaneIp:   "10.0.2.2",
				ueTunnelDeviceName: "ueTun0",
			},
			{
				pduSessionId:       constant.PDU_SESSION_ID_1,
				ranDataPlaneIp:     "10.0.2.3",
				ranDataPlanePort:   31416,
				localDataPlaneIp:   "10.0.2.2",
				ueTunnelDeviceName: "ueTun1",
			},
		},
	},
	{
		name: "static NR-DC puts PDU session 1 on the DC RAN",
		config: model.UeIE{
			RanDataPlaneIp:    "10.0.2.3",
			LocalDataPlaneIp:  "10.0.2.2",
			RanDataPlanePort:  31414,
			RanDataPlanePort2: 31416,
			UeTunnelDevice:    "ueTun",
			Nrdc: model.NrdcIE{
				Enable: true,
				DcRanDataPlane: model.DcDataPlaneIE{
					Ip:   "10.0.2.4",
					Port: 31414,
				},
				DcLocalDataPlaneIp: "",
			},
		},
		expected: []expectedUeSession{
			{
				pduSessionId:       constant.PDU_SESSION_ID_0,
				ranDataPlaneIp:     "10.0.2.3",
				ranDataPlanePort:   31414,
				localDataPlaneIp:   "10.0.2.2",
				ueTunnelDeviceName: "ueTun0",
			},
			{
				pduSessionId:       constant.PDU_SESSION_ID_1,
				ranDataPlaneIp:     "10.0.2.4",
				ranDataPlanePort:   31414,
				localDataPlaneIp:   "",
				ueTunnelDeviceName: "ueTun1",
			},
		},
	},
}

func TestNewUeSessions(t *testing.T) {
	for _, testCase := range testNewUeSessions {
		t.Run(testCase.name, func(t *testing.T) {
			sessions := newUeSessions(&model.UeConfig{Ue: testCase.config})
			if len(sessions) != len(testCase.expected) {
				t.Fatalf("got %d PDU sessions, expected %d", len(sessions), len(testCase.expected))
			}

			for i, expected := range testCase.expected {
				got := expectedUeSession{
					pduSessionId:       sessions[i].pduSessionId,
					ranDataPlaneIp:     sessions[i].ranDataPlaneIp,
					ranDataPlanePort:   sessions[i].ranDataPlanePort,
					localDataPlaneIp:   sessions[i].localDataPlaneIp,
					ueTunnelDeviceName: sessions[i].ueTunnelDeviceName,
				}
				if got != expected {
					t.Errorf("PDU session %d: got %+v, expected %+v", i, got, expected)
				}
			}
		})
	}
}

// In dual RAN mode nrdc.enable is on, but there is no DC RAN data plane
// connection: PDU session 0's uplink has to stay on its own RAN even when it
// matches a specified flow, instead of being written to the missing connection.
func TestHandleDataPlaneDualRanKeepsPduSession0OnItsRan(t *testing.T) {
	ueLogger := logger.NewUeLogger(loggergoUtil.LogLevelString("error"), "", true)
	u := NewUe(&model.UeConfig{
		Ue: model.UeIE{
			PduSession: model.PduSessionIE{Snssai: model.SnssaiIE{Sst: "1"}},
			Nrdc:       model.NrdcIE{Enable: true},
		},
	}, &ueLogger)
	u.nrdc.specifiedFlow = []string{"1.1.1.1/32"}

	ran, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("Error listening as the RAN: %v", err)
	}
	defer func() {
		if err := ran.Close(); err != nil {
			t.Errorf("Error closing the RAN: %v", err)
		}
	}()

	session := u.pduSessions[0]
	session.ranDataPlaneConn, err = net.DialUDP("udp", nil, ran.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("Error dialing the RAN: %v", err)
	}
	defer func() {
		if err := session.ranDataPlaneConn.Close(); err != nil {
			t.Errorf("Error closing the RAN data plane connection: %v", err)
		}
	}()
	session.readFromTun = make(chan []byte)
	session.readFromRan = make(chan []byte)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	go u.handleDataPlane(ctx, &wg, session)

	// an IPv4 header to 1.1.1.1, which is in the specified flow
	packet := make([]byte, 20)
	packet[0] = 0x45
	copy(packet[16:], []byte{1, 1, 1, 1})
	session.readFromTun <- packet

	if err := ran.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("Error setting read deadline: %v", err)
	}
	buffer := make([]byte, 64)
	n, _, err := ran.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("PDU session 0's packet did not reach its RAN: %v", err)
	}
	if !bytes.Equal(buffer[:n], packet) {
		t.Errorf("RAN got %v, expected %v", buffer[:n], packet)
	}

	cancel()
	wg.Wait()
}
