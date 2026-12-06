package gnb

import (
	"bytes"
	"net"
	"slices"
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/nas/ie"
)

var testGetMobileIdentityIMSICases = []struct {
	name     string
	buffer   []byte
	expected string
}{
	{
		name:     "3-digit-mnc-939",
		buffer:   []byte{0x01, 0x02, 0x98, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf1},
		expected: "imsi-208939000000001",
	},
	{
		name:     "2-digit-mnc-93",
		buffer:   []byte{0x01, 0x02, 0xf8, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10},
		expected: "imsi-208930000000001",
	},
}

func TestGetMobileIdentityIMSI(t *testing.T) {
	for _, tc := range testGetMobileIdentityIMSICases {
		t.Run(tc.name, func(t *testing.T) {
			mobileIdentity5GS := new(ie.MobileId5GS)
			if err := mobileIdentity5GS.UnmarshalBinary(tc.buffer); err != nil {
				t.Fatalf("unexpected error unmarshaling mobile identity: %v", err)
			}

			r := &RanUe{mobileIdentity5GS: mobileIdentity5GS}

			if got := r.GetMobileIdentityIMSI(); got != tc.expected {
				t.Fatalf("unexpected IMSI: got %s, want %s", got, tc.expected)
			}
		})
	}
}

var testRanUePduSessionsCases = []struct {
	name             string
	pduSessionId     int64
	ulTeid           []byte
	dataPlaneAddress *net.UDPAddr
}{
	{
		name:             "pdu-session-0",
		pduSessionId:     constant.PDU_SESSION_ID_0,
		ulTeid:           []byte{0x00, 0x00, 0x00, 0x0a},
		dataPlaneAddress: &net.UDPAddr{IP: net.ParseIP("10.0.2.2"), Port: 40000},
	},
	{
		name:             "pdu-session-1",
		pduSessionId:     constant.PDU_SESSION_ID_1,
		ulTeid:           []byte{0x00, 0x00, 0x00, 0x0b},
		dataPlaneAddress: &net.UDPAddr{IP: net.ParseIP("10.0.2.2"), Port: 40001},
	},
}

// newRanUeWithPduSessions returns a RanUe holding every PDU session of
// testRanUePduSessionsCases, in order, with DL TEIDs allocated from teidGenerator.
func newRanUeWithPduSessions(t *testing.T, teidGenerator *TeidGenerator) (*RanUe, [][]byte) {
	t.Helper()

	ranUe := NewRanUe(nil, NewRanUeNgapIdGenerator())
	dlTeids := make([][]byte, 0, len(testRanUePduSessionsCases))
	for _, tc := range testRanUePduSessionsCases {
		dlTeid := teidGenerator.AllocateTeid()
		ranUe.AddPduSession(tc.pduSessionId, dlTeid)
		dlTeids = append(dlTeids, dlTeid)
	}
	return ranUe, dlTeids
}

func TestRanUePduSessions(t *testing.T) {
	ranUe, dlTeids := newRanUeWithPduSessions(t, NewTeidGenerator())

	for _, tc := range testRanUePduSessionsCases {
		if err := ranUe.SetUlTeid(tc.pduSessionId, tc.ulTeid); err != nil {
			t.Fatalf("unexpected error setting UL TEID of PDU session %d: %v", tc.pduSessionId, err)
		}
		if err := ranUe.SetDataPlaneAddress(tc.pduSessionId, tc.dataPlaneAddress); err != nil {
			t.Fatalf("unexpected error setting data plane address of PDU session %d: %v", tc.pduSessionId, err)
		}
	}

	// each PDU session must keep its own values, not the last one set
	for i, tc := range testRanUePduSessionsCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ranUe.GetDlTeid(tc.pduSessionId); !bytes.Equal(got, dlTeids[i]) {
				t.Fatalf("unexpected DL TEID: got %x, want %x", got, dlTeids[i])
			}
			if got := ranUe.GetUlTeid(tc.pduSessionId); !bytes.Equal(got, tc.ulTeid) {
				t.Fatalf("unexpected UL TEID: got %x, want %x", got, tc.ulTeid)
			}
			if got := ranUe.GetDataPlaneAddress(tc.pduSessionId); got.String() != tc.dataPlaneAddress.String() {
				t.Fatalf("unexpected data plane address: got %v, want %v", got, tc.dataPlaneAddress)
			}
		})
	}

	want := []int64{constant.PDU_SESSION_ID_0, constant.PDU_SESSION_ID_1}
	if got := ranUe.GetPduSessionIds(); !slices.Equal(got, want) {
		t.Fatalf("unexpected PDU session ids: got %v, want %v", got, want)
	}
}

func TestRanUeUnknownPduSession(t *testing.T) {
	ranUe, _ := newRanUeWithPduSessions(t, NewTeidGenerator())
	const unknownPduSessionId = 15

	if err := ranUe.SetUlTeid(unknownPduSessionId, []byte{0x00, 0x00, 0x00, 0x01}); err == nil {
		t.Fatalf("expected an error setting UL TEID of unknown PDU session")
	}
	if err := ranUe.SetDataPlaneAddress(unknownPduSessionId, &net.UDPAddr{}); err == nil {
		t.Fatalf("expected an error setting data plane address of unknown PDU session")
	}
	if got := ranUe.GetDlTeid(unknownPduSessionId); got != nil {
		t.Fatalf("unexpected DL TEID for unknown PDU session: %x", got)
	}
	if got := ranUe.GetUlTeid(unknownPduSessionId); got != nil {
		t.Fatalf("unexpected UL TEID for unknown PDU session: %x", got)
	}
	if got := ranUe.GetDataPlaneAddress(unknownPduSessionId); got != nil {
		t.Fatalf("unexpected data plane address for unknown PDU session: %v", got)
	}
}

func TestRanUeReleaseReleasesEveryDlTeid(t *testing.T) {
	teidGenerator := NewTeidGenerator()
	ranUe, dlTeids := newRanUeWithPduSessions(t, teidGenerator)

	ranUe.Release(NewRanUeNgapIdGenerator(), teidGenerator)

	// the generator hands out the lowest free TEID, so once every DL TEID is
	// released the same TEIDs come back in the same order
	for i := range dlTeids {
		if got := teidGenerator.AllocateTeid(); !bytes.Equal(got, dlTeids[i]) {
			t.Fatalf("DL TEID %x was not released: allocated %x instead", dlTeids[i], got)
		}
	}
}

var testIsPduSessionOnSecondaryRanCases = []struct {
	name         string
	dualRan      bool
	pduSessionId int64
	expected     bool
}{
	{name: "single-ran-pdu-session-0", dualRan: false, pduSessionId: constant.PDU_SESSION_ID_0, expected: false},
	{name: "single-ran-pdu-session-1", dualRan: false, pduSessionId: constant.PDU_SESSION_ID_1, expected: false},
	{name: "dual-ran-pdu-session-0", dualRan: true, pduSessionId: constant.PDU_SESSION_ID_0, expected: false},
	{name: "dual-ran-pdu-session-1", dualRan: true, pduSessionId: constant.PDU_SESSION_ID_1, expected: true},
}

func TestIsPduSessionOnSecondaryRan(t *testing.T) {
	for _, tc := range testIsPduSessionOnSecondaryRanCases {
		t.Run(tc.name, func(t *testing.T) {
			ranUe := NewRanUe(nil, NewRanUeNgapIdGenerator())
			if tc.dualRan {
				ranUe.ActivateNrdc()
			}

			if got := ranUe.IsPduSessionOnSecondaryRan(tc.pduSessionId); got != tc.expected {
				t.Fatalf("unexpected result: got %t, want %t", got, tc.expected)
			}
		})
	}
}

// In dual RAN mode PDU session 1 is recorded with no DL TEID, since its DL
// tunnel is on the secondary RAN; Release must still free PDU session 0's.
func TestRanUeReleaseWithPduSessionOnSecondaryRan(t *testing.T) {
	teidGenerator := NewTeidGenerator()
	ranUe := NewRanUe(nil, NewRanUeNgapIdGenerator())
	ranUe.ActivateNrdc()
	dlTeid := teidGenerator.AllocateTeid()
	ranUe.AddPduSession(constant.PDU_SESSION_ID_0, dlTeid)
	ranUe.AddPduSession(constant.PDU_SESSION_ID_1, nil)

	want := []int64{constant.PDU_SESSION_ID_0, constant.PDU_SESSION_ID_1}
	if got := ranUe.GetPduSessionIds(); !slices.Equal(got, want) {
		t.Fatalf("unexpected PDU session ids: got %v, want %v", got, want)
	}

	ranUe.Release(NewRanUeNgapIdGenerator(), teidGenerator)

	if got := teidGenerator.AllocateTeid(); !bytes.Equal(got, dlTeid) {
		t.Fatalf("DL TEID %x was not released: allocated %x instead", dlTeid, got)
	}
}
