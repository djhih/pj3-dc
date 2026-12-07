package gnb

import (
	"testing"

	"github.com/free5gc/ngap/ie"
)

func TestGetUlTeidFromPduSessionResourceSetupRequestTransfer(t *testing.T) {
	ulTeid := []byte{0x00, 0x00, 0x00, 0x02}

	transfer := ie.PDUSessionResourceSetupRequestTransfer{
		ProtocolIEs: &ie.ProtocolIEContainerPDUSessionResourceSetupRequestTransferIEs{
			List: []ie.PDUSessionResourceSetupRequestTransferIEs{
				{
					ULNGUUPTNLInformation: &ie.UPTransportLayerInformation{
						Choice: &ie.GTPTunnel{
							GTPTEID:               &ie.GTPTEID{Value: ulTeid},
							TransportLayerAddress: &ie.TransportLayerAddress{Value: ngapConvertIPAddressToNgap("10.0.1.5")},
						},
					},
				},
			},
		},
	}

	if got := getUlTeidFromPduSessionResourceSetupRequestTransfer(&transfer); string(got) != string(ulTeid) {
		t.Fatalf("unexpected UL TEID: %x", got)
	}

	if got := getUlTeidFromPduSessionResourceSetupRequestTransfer(&ie.PDUSessionResourceSetupRequestTransfer{}); got != nil {
		t.Fatalf("expected nil UL TEID, got %x", got)
	}
}

func TestBuildPduSessionResourceSetupResponseTransferWithDlTunnel(t *testing.T) {
	dlTeid := []byte{0x00, 0x00, 0x00, 0x01}
	item := buildDCQosFlowPerTNLInformationItem(dlTeid, "10.0.1.4")

	transfer := buildPduSessionResourceSetupResponseTransferWithDlTunnel(item)
	if transfer.AdditionalDLQosFlowPerTNLInformation != nil {
		t.Fatalf("whole-session offload must not use the additional DL tunnel")
	}

	gtpTunnel, ok := transfer.DLQosFlowPerTNLInformation.UPTransportLayerInformation.Choice.(*ie.GTPTunnel)
	if !ok {
		t.Fatalf("unexpected DL tunnel choice")
	}
	if string(gtpTunnel.GTPTEID.Value) != string(dlTeid) {
		t.Fatalf("unexpected DL TEID: %x", gtpTunnel.GTPTEID.Value)
	}
	if string(gtpTunnel.TransportLayerAddress.Value.Bytes) != string([]byte{10, 0, 1, 4}) {
		t.Fatalf("unexpected DL tunnel address: %v", gtpTunnel.TransportLayerAddress.Value.Bytes)
	}

	if _, err := getPduSessionResourceSetupResponseTransferWithDlTunnel(item); err != nil {
		t.Fatalf("unexpected marshal error: %v", err)
	}
	if _, err := getPduSessionResourceSetupResponseTransferWithDlTunnel(ie.QosFlowPerTNLInformationItem{}); err == nil {
		t.Fatalf("expected error for empty qos flow per tnl information")
	}
}
