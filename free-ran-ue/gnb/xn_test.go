package gnb

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
	"time"

	loggergoUtil "github.com/Alonza0314/logger-go/v2/util"
	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

var (
	testUpfN3Ip           = "10.0.1.5"
	testSecondaryRanN3Ip  = "10.0.1.4"
	testUlTeid            = []byte{0x00, 0x00, 0x01, 0x01}
	testAdditionalUlTeid  = []byte{0x00, 0x00, 0x02, 0x02}
	testXnImsi            = "imsi-208930000000001"
	testFirstAllocateTeid = []byte{0x00, 0x00, 0x00, 0x01}
)

func newTestUpTransportLayerInformation(teid []byte) *ie.UPTransportLayerInformation {
	return &ie.UPTransportLayerInformation{
		Choice: &ie.GTPTunnel{
			TransportLayerAddress: &ie.TransportLayerAddress{Value: ngapConvertIPAddressToNgap(testUpfN3Ip)},
			GTPTEID:               &ie.GTPTEID{Value: aper.OctetString(teid)},
		},
	}
}

// newTestPduSessionResourceSetupRequestTransfer returns a transfer with the
// PDU session's UL tunnel (if ulTeid is not nil) and an additional UL tunnel
// (if additionalUlTeid is not nil).
func newTestPduSessionResourceSetupRequestTransfer(ulTeid, additionalUlTeid []byte) ie.PDUSessionResourceSetupRequestTransfer {
	var ies []ie.PDUSessionResourceSetupRequestTransferIEs
	if ulTeid != nil {
		ies = append(ies, ie.PDUSessionResourceSetupRequestTransferIEs{
			ULNGUUPTNLInformation: newTestUpTransportLayerInformation(ulTeid),
		})
	}
	if additionalUlTeid != nil {
		ies = append(ies, ie.PDUSessionResourceSetupRequestTransferIEs{
			AdditionalULNGUUPTNLInformation: &ie.UPTransportLayerInformationList{
				List: []ie.UPTransportLayerInformationItem{
					{NGUUPTNLInformation: newTestUpTransportLayerInformation(additionalUlTeid)},
				},
			},
		})
	}
	return ie.PDUSessionResourceSetupRequestTransfer{
		ProtocolIEs: &ie.ProtocolIEContainerPDUSessionResourceSetupRequestTransferIEs{List: ies},
	}
}

var testGetUlTeidFromPduSessionResourceSetupRequestTransfer = []struct {
	name     string
	transfer ie.PDUSessionResourceSetupRequestTransfer
	expected []byte
}{
	{
		name:     "UL tunnel",
		transfer: newTestPduSessionResourceSetupRequestTransfer(testUlTeid, nil),
		expected: testUlTeid,
	},
	{
		name:     "UL tunnel and additional UL tunnel",
		transfer: newTestPduSessionResourceSetupRequestTransfer(testUlTeid, testAdditionalUlTeid),
		expected: testUlTeid,
	},
	{
		name:     "only additional UL tunnel",
		transfer: newTestPduSessionResourceSetupRequestTransfer(nil, testAdditionalUlTeid),
		expected: nil,
	},
	{
		name:     "no protocol IEs",
		transfer: ie.PDUSessionResourceSetupRequestTransfer{},
		expected: nil,
	},
}

func TestGetUlTeidFromPduSessionResourceSetupRequestTransfer(t *testing.T) {
	for _, testCase := range testGetUlTeidFromPduSessionResourceSetupRequestTransfer {
		t.Run(testCase.name, func(t *testing.T) {
			ulTeid := getUlTeidFromPduSessionResourceSetupRequestTransfer(&testCase.transfer)
			if !bytes.Equal(ulTeid, testCase.expected) {
				t.Errorf("got UL TEID %x, expected %x", ulTeid, testCase.expected)
			}
		})
	}
}

// newTestXnPduSessionResourceSetupRequest returns the PDU session resource
// setup request of PDU session 1 that the master RAN forwards over Xn.
func newTestXnPduSessionResourceSetupRequest(t *testing.T, transfer ie.PDUSessionResourceSetupRequestTransfer) *message.PDUSessionResourceSetupRequest {
	t.Helper()

	transferBytes, err := ie.MarshalBinary(&transfer)
	if err != nil {
		t.Fatalf("unexpected error marshaling transfer: %v", err)
	}
	transferOctetString := aper.OctetString(transferBytes)

	return &message.PDUSessionResourceSetupRequest{
		PDUSessionResourceSetupListSUReq: &ie.PDUSessionResourceSetupListSUReq{
			List: []ie.PDUSessionResourceSetupItemSUReq{
				{
					PDUSessionID:                           &ie.PDUSessionID{Value: constant.PDU_SESSION_ID_1},
					PDUSessionResourceSetupRequestTransfer: &transferOctetString,
				},
			},
		},
	}
}

func newTestXnGnb() *Gnb {
	gnbLogger := logger.NewGnbLogger(loggergoUtil.LogLevelString("error"), "", true)
	return &Gnb{GnbLogger: &gnbLogger, ranN3Ip: testSecondaryRanN3Ip, teidGenerator: NewTeidGenerator()}
}

// runXnPduSessionResourceSetupProcessor runs the processor on one end of a
// pipe and returns the other end, and a channel closed when the processor
// returns.
func runXnPduSessionResourceSetupProcessor(g *Gnb, msg *message.PDUSessionResourceSetupRequest) (net.Conn, chan struct{}) {
	secondaryConn, masterConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		xnPduSessionResourceSetupProcessor(g, secondaryConn, testXnImsi, msg)
		close(done)
	}()
	return masterConn, done
}

// In dual RAN mode the whole PDU session runs on the secondary RAN: it has to
// send uplink with the PDU session's own UL TEID, not the additional one, and
// answer with its own DL tunnel.
func TestXnPduSessionResourceSetupProcessorUsesPduSessionUlTunnel(t *testing.T) {
	g := newTestXnGnb()
	msg := newTestXnPduSessionResourceSetupRequest(t, newTestPduSessionResourceSetupRequestTransfer(testUlTeid, testAdditionalUlTeid))

	masterConn, done := runXnPduSessionResourceSetupProcessor(g, msg)
	if err := masterConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("unexpected error setting read deadline: %v", err)
	}
	buffer := make([]byte, 4096)
	n, err := masterConn.Read(buffer)
	if err != nil {
		t.Fatalf("no Xn reply from the secondary RAN: %v", err)
	}
	<-done

	xnPdu := XnPdu{}
	if err := xnPdu.Unmarshal(buffer[:n]); err != nil {
		t.Fatalf("unexpected error unmarshaling Xn PDU: %v", err)
	}
	var qosFlowPerTNLInformationItem ie.QosFlowPerTNLInformationItem
	if err := ie.UnmarshalBinary(xnPdu.Data, &qosFlowPerTNLInformationItem); err != nil {
		t.Fatalf("unexpected error unmarshaling QoS flow per TNL information item: %v", err)
	}
	gtpTunnel, ok := qosFlowPerTNLInformationItem.QosFlowPerTNLInformation.UPTransportLayerInformation.Choice.(*ie.GTPTunnel)
	if !ok {
		t.Fatalf("Xn reply has no GTP tunnel")
	}
	if !bytes.Equal(gtpTunnel.GTPTEID.Value, testFirstAllocateTeid) {
		t.Errorf("Xn reply has DL TEID %x, expected %x", gtpTunnel.GTPTEID.Value, testFirstAllocateTeid)
	}
	if !bytes.Equal(gtpTunnel.TransportLayerAddress.Value.Bytes, ngapConvertIPAddressToNgap(testSecondaryRanN3Ip).Bytes) {
		t.Errorf("Xn reply has DL address %v, expected %s", gtpTunnel.TransportLayerAddress.Value.Bytes, testSecondaryRanN3Ip)
	}

	value, exists := g.dlTeidToUe.Load(hex.EncodeToString(testFirstAllocateTeid))
	if !exists {
		t.Fatalf("no Xn UE stored for DL TEID %x", testFirstAllocateTeid)
	}
	if ulTeid := value.(*XnUe).GetUlTeid(); !bytes.Equal(ulTeid, testUlTeid) {
		t.Errorf("Xn UE has UL TEID %x, expected the PDU session's UL TEID %x", ulTeid, testUlTeid)
	}

	value, exists = g.imsiTodlTeidAndUeType.Load(imsiAndServerIndex{imsi: testXnImsi, serverIndex: xnUeRanDataPlaneServerIndex})
	if !exists {
		t.Fatalf("no imsiTodlTeidAndUeType entry for the Xn UE")
	}
	if entry := value.(dlTeidAndUeType); entry.ueType != constant.UE_TYPE_XN || !bytes.Equal(entry.dlTeid, testFirstAllocateTeid) {
		t.Errorf("imsiTodlTeidAndUeType entry is %+v, expected an Xn UE with DL TEID %x", entry, testFirstAllocateTeid)
	}
}

// Without the PDU session's UL tunnel the secondary RAN must not answer, and
// must not keep an Xn UE or a DL TEID for it.
func TestXnPduSessionResourceSetupProcessorWithoutUlTunnel(t *testing.T) {
	g := newTestXnGnb()
	msg := newTestXnPduSessionResourceSetupRequest(t, newTestPduSessionResourceSetupRequestTransfer(nil, testAdditionalUlTeid))

	// the pipe is unbuffered, so a reply would block the processor
	_, done := runXnPduSessionResourceSetupProcessor(g, msg)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("the secondary RAN answered an Xn setup without a UL TEID")
	}

	g.xnUeConns.Range(func(key, value any) bool {
		t.Errorf("Xn UE %s stored without a UL TEID", key.(*XnUe).GetIMSI())
		return true
	})
	if teid := g.teidGenerator.AllocateTeid(); !bytes.Equal(teid, testFirstAllocateTeid) {
		t.Errorf("a DL TEID was taken: next allocated TEID is %x, expected %x", teid, testFirstAllocateTeid)
	}
}
