package ue

import (
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
)

func newTestUeIe(nrdcEnable bool) *model.UeIE {
	return &model.UeIE{
		RanDataPlaneIp:    "10.0.2.3",
		LocalDataPlaneIp:  "10.0.2.2",
		RanDataPlanePort:  31414,
		RanDataPlanePort2: 31416,
		UeTunnelDevice:    "ueTun0",
		UeTunnelDevice2:   "ueTun1",
		Nrdc: model.NrdcIE{
			Enable: nrdcEnable,
			DcRanDataPlane: model.DcDataPlaneIE{
				Ip:   "10.0.2.4",
				Port: 31414,
			},
		},
	}
}

func TestNewUeDataPlanes(t *testing.T) {
	testCases := []struct {
		name       string
		nrdcEnable bool
		secondIp   string
		secondPort int
	}{
		{name: "single RAN: second PDU session on master, other port", nrdcEnable: false, secondIp: "10.0.2.3", secondPort: 31416},
		{name: "NR-DC: second PDU session on secondary, same port", nrdcEnable: true, secondIp: "10.0.2.4", secondPort: 31414},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			dataPlanes := newUeDataPlanes(newTestUeIe(tc.nrdcEnable))
			if len(dataPlanes) != 2 {
				t.Fatalf("expected 2 data planes, got %d", len(dataPlanes))
			}

			first, second := dataPlanes[0], dataPlanes[1]
			if first.pduSessionId != constant.PDU_SESSION_ID || second.pduSessionId != constant.PDU_SESSION_ID_2 {
				t.Fatalf("unexpected pdu session ids: %d, %d", first.pduSessionId, second.pduSessionId)
			}
			if first.ranDataPlaneIp != "10.0.2.3" || first.ranDataPlanePort != 31414 || first.tunnelDeviceName != "ueTun0" {
				t.Fatalf("unexpected first data plane: %+v", first)
			}
			if second.ranDataPlaneIp != tc.secondIp || second.ranDataPlanePort != tc.secondPort || second.tunnelDeviceName != "ueTun1" {
				t.Fatalf("unexpected second data plane: %+v", second)
			}
		})
	}
}

func TestNewUeDataPlanesDefaultSecondTunnelName(t *testing.T) {
	ueIe := newTestUeIe(false)
	ueIe.UeTunnelDevice2 = ""

	if got := newUeDataPlanes(ueIe)[1].tunnelDeviceName; got != "ueTun0-2" {
		t.Fatalf("unexpected second tunnel device name: %s", got)
	}
}
