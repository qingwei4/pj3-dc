package gnb

import (
	"bytes"
	"encoding/hex"
	"net"
	"slices"
	"testing"
	"time"

	loggergoUtil "github.com/Alonza0314/logger-go/v2/util"
	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free5gc/nas/ie"
)

// newTestRanUeWithPduSessions returns a RAN UE with IMSI
// imsi-208930000000001 and every PDU session of pduSessionIds, each with its
// own DL TEID, UL TEID and UE data plane address.
func newTestRanUeWithPduSessions(t *testing.T) (*RanUe, []*net.UDPAddr) {
	t.Helper()

	mobileIdentity5GS := new(ie.MobileId5GS)
	if err := mobileIdentity5GS.UnmarshalBinary([]byte{0x01, 0x02, 0xf8, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10}); err != nil {
		t.Fatalf("unexpected error unmarshaling mobile identity: %v", err)
	}

	ranUe := NewRanUe(nil, NewRanUeNgapIdGenerator())
	ranUe.SetMobileIdentity5GS(mobileIdentity5GS)

	teidGenerator := NewTeidGenerator()
	ueAddresses := make([]*net.UDPAddr, 0, len(pduSessionIds))
	for serverIndex, pduSessionId := range pduSessionIds {
		ranUe.AddPduSession(pduSessionId, teidGenerator.AllocateTeid())
		if err := ranUe.SetUlTeid(pduSessionId, []byte{0x00, 0x00, 0x01, byte(serverIndex)}); err != nil {
			t.Fatalf("unexpected error setting UL TEID: %v", err)
		}
		ueAddresses = append(ueAddresses, &net.UDPAddr{IP: net.ParseIP("10.0.2.2"), Port: 40000 + serverIndex})
	}
	return ranUe, ueAddresses
}

// TestRanUePduSessionDataPlane follows a RAN UE's PDU sessions through the
// gNB's data plane tables: each session's initial packet arrives on its own
// server and must set that session's address, uplink from that address must
// carry that session's UL TEID, and removing the UE must clear its entries.
func TestRanUePduSessionDataPlane(t *testing.T) {
	gnbLogger := logger.NewGnbLogger(loggergoUtil.LogLevelString("error"), "", true)
	g := &Gnb{GnbLogger: &gnbLogger, gtpChannel: make(chan []byte)}
	ranUe, ueAddresses := newTestRanUeWithPduSessions(t)
	imsi := ranUe.GetMobileIdentityIMSI()

	for _, pduSessionId := range pduSessionIds {
		if err := g.addRanUePduSessionToDataPlane(ranUe, pduSessionId); err != nil {
			t.Fatalf("unexpected error adding PDU session %d to data plane: %v", pduSessionId, err)
		}
	}

	// the last session's initial packet comes first, so it must not take an
	// earlier session's entry
	for serverIndex := len(pduSessionIds) - 1; serverIndex >= 0; serverIndex-- {
		g.handleUeDataPlaneInitialPacket(serverIndex, ueAddresses[serverIndex], imsi)
	}

	for serverIndex, pduSessionId := range pduSessionIds {
		if got := ranUe.GetDataPlaneAddress(pduSessionId); got.String() != ueAddresses[serverIndex].String() {
			t.Fatalf("unexpected data plane address of PDU session %d: got %v, want %v", pduSessionId, got, ueAddresses[serverIndex])
		}
	}

	// uplink from each session's address must go out with that session's UL TEID
	for serverIndex, pduSessionId := range pduSessionIds {
		payload := []byte("uplink")
		g.handleUeDataPlanePacket(ueAddresses[serverIndex], payload)

		select {
		case gtpPacket := <-g.gtpChannel:
			if got, want := gtpPacket[4:8], ranUe.GetUlTeid(pduSessionId); !bytes.Equal(got, want) {
				t.Fatalf("unexpected UL TEID for PDU session %d: got %x, want %x", pduSessionId, got, want)
			}
			if got := gtpPacket[12:]; !bytes.Equal(got, payload) {
				t.Fatalf("unexpected uplink payload: got %q, want %q", got, payload)
			}
		case <-time.After(time.Second):
			t.Fatalf("no uplink GTP packet for PDU session %d", pduSessionId)
		}
	}

	g.removeRanUeFromDataPlane(ranUe)

	for serverIndex, pduSessionId := range pduSessionIds {
		if _, exists := g.dlTeidToUe.Load(hex.EncodeToString(ranUe.GetDlTeid(pduSessionId))); exists {
			t.Fatalf("PDU session %d still in dlTeidToUe after removal", pduSessionId)
		}
		if _, exists := g.addressToUe.Load(ueAddresses[serverIndex].String()); exists {
			t.Fatalf("PDU session %d still in addressToUe after removal", pduSessionId)
		}
	}
}

// TestRanUePduSessionDataPlaneDualRan checks that in dual RAN mode only PDU
// session 0 joins this RAN's data plane: PDU session 1 runs on the secondary
// RAN, so this RAN must not wait for its initial packet or map a DL TEID to it.
func TestRanUePduSessionDataPlaneDualRan(t *testing.T) {
	gnbLogger := logger.NewGnbLogger(loggergoUtil.LogLevelString("error"), "", true)
	g := &Gnb{GnbLogger: &gnbLogger}

	mobileIdentity5GS := new(ie.MobileId5GS)
	if err := mobileIdentity5GS.UnmarshalBinary([]byte{0x01, 0x02, 0xf8, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10}); err != nil {
		t.Fatalf("unexpected error unmarshaling mobile identity: %v", err)
	}
	ranUe := NewRanUe(nil, NewRanUeNgapIdGenerator())
	ranUe.SetMobileIdentity5GS(mobileIdentity5GS)
	ranUe.ActivateNrdc()
	imsi := ranUe.GetMobileIdentityIMSI()

	// as the NGAP dispatcher records them in dual RAN mode
	dlTeid := NewTeidGenerator().AllocateTeid()
	ranUe.AddPduSession(constant.PDU_SESSION_ID_0, dlTeid)
	ranUe.AddPduSession(constant.PDU_SESSION_ID_1, nil)

	for _, pduSessionId := range pduSessionIds {
		if err := g.addRanUePduSessionToDataPlane(ranUe, pduSessionId); err != nil {
			t.Fatalf("unexpected error adding PDU session %d to data plane: %v", pduSessionId, err)
		}
	}

	var dlTeidKeys []string
	g.dlTeidToUe.Range(func(key, value any) bool {
		dlTeidKeys = append(dlTeidKeys, key.(string))
		return true
	})
	if want := []string{hex.EncodeToString(dlTeid)}; !slices.Equal(dlTeidKeys, want) {
		t.Fatalf("unexpected dlTeidToUe keys: got %q, want %q", dlTeidKeys, want)
	}

	if _, exists := g.imsiTodlTeidAndUeType.Load(imsiAndServerIndex{imsi: imsi, serverIndex: 0}); !exists {
		t.Fatalf("PDU session 0 is not waiting for its initial packet on server 0")
	}
	if _, exists := g.imsiTodlTeidAndUeType.Load(imsiAndServerIndex{imsi: imsi, serverIndex: 1}); exists {
		t.Fatalf("PDU session 1 is waiting for an initial packet on this RAN's server 1")
	}
}
