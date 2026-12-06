package ue

import (
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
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
