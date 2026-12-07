package gnb

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

type ngapDispatcher struct{}

func (d *ngapDispatcher) start(g *Gnb) {
	g.NgapLog.Infoln("NGAP dispatcher started")
	ngapBuffer := make([]byte, 1024)
	for {
		n, err := g.n2Conn.Read(ngapBuffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || strings.Contains(err.Error(), "bad file descriptor") {
				g.NgapLog.Debugln("NGAP connection closed")
				return
			}
			g.NgapLog.Errorf("Error reading NGAP buffer: %v", err)
			continue
		}
		g.NgapLog.Tracef("Received %d bytes of NGAP packet: %+v", n, ngapBuffer[:n])
		g.NgapLog.Debugln("Receive NGAP packet")

		tmp := make([]byte, n)
		copy(tmp, ngapBuffer[:n])
		go d.dispatch(g, tmp)
	}
}

func (d *ngapDispatcher) dispatch(g *Gnb, ngapRaw []byte) {
	ngapMsg, err := message.Parse(ngapRaw)
	if err != nil {
		g.NgapLog.Errorf("Error decoding NGAP PDU: %v", err)
		return
	}

	switch msg := ngapMsg.(type) {
	case *message.DownlinkNASTransport:
		g.NgapLog.Debugln("Processing NGAP Downlink NAS Transport")
		d.downLinkNASTransportProcessor(g, msg)
	case *message.InitialContextSetupRequest:
		g.NgapLog.Debugln("Processing NGAP Initial Context Setup")
		d.initialContextSetupProcessor(g, msg)
	case *message.PDUSessionResourceSetupRequest:
		g.NgapLog.Debugln("Processing NGAP PDU Session Resource Setup")
		d.pduSessionResourceSetupProcessor(g, msg, ngapRaw)
	case *message.UEContextReleaseCommand:
		g.NgapLog.Debugln("Processing NGAP UE Context Release")
		d.ueContextReleaseProcessor(g, msg)
	case *message.PDUSessionResourceModifyConfirm:
		g.NgapLog.Debugln("Processing NGAP PDU Session Resource Modify Indication")
		d.pduSessionResourceModifyIndicationProcessor(g, msg, ngapRaw)
	default:
		g.NgapLog.Warnf("Unknown NGAP PDU message: %T", ngapMsg)
	}
}

func (d *ngapDispatcher) downLinkNASTransportProcessor(g *Gnb, msg *message.DownlinkNASTransport) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.NASPDU == nil {
		g.NgapLog.Errorf("Error downlink NAS transport: missing mandatory IE")
		return
	}

	amfUeNgapId := msg.AMFUENGAPID.Value
	ranUeNgapId := msg.RANUENGAPID.Value

	downLinkNASTransportMessage := make([]byte, len(msg.NASPDU.Value))
	copy(downLinkNASTransportMessage, msg.NASPDU.Value)
	g.NgapLog.Tracef("Get downlink NAS transport message: %+v", downLinkNASTransportMessage)

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error downlink NAS transport: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() == -1 {
		ranUe.SetAmfUeId(amfUeNgapId)
	}

	n, err := ranUe.GetN1Conn().Write(downLinkNASTransportMessage)
	if err != nil {
		g.NgapLog.Errorf("Error send downlink NAS transport message to UE: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of downlink NAS transport message to UE", n)
	g.NgapLog.Debugf("Send downlink NAS transport message to UE %s", ranUe.GetMobileIdentityIMSI())
}

func (d *ngapDispatcher) initialContextSetupProcessor(g *Gnb, msg *message.InitialContextSetupRequest) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.NASPDU == nil {
		g.NgapLog.Errorf("Error initial context setup: missing mandatory IE")
		return
	}

	amfUeNgapId := msg.AMFUENGAPID.Value
	ranUeNgapId := msg.RANUENGAPID.Value

	nasPdu := make([]byte, len(msg.NASPDU.Value))
	copy(nasPdu, msg.NASPDU.Value)
	g.NgapLog.Tracef("Get initial context setup NASPDU: %+v", nasPdu)

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error initial context setup: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() != amfUeNgapId {
		g.NgapLog.Errorf("Error initial context setup: Ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
		return
	}

	initialContextSetupResponse, err := getNgapInitialContextSetupResponse(amfUeNgapId, ranUeNgapId)
	if err != nil {
		g.NgapLog.Errorf("Error get initial context setup response: %v", err)
		return
	}
	g.NgapLog.Tracef("Get initial context setup response: %+v", initialContextSetupResponse)

	n, err := g.n2Conn.Write(initialContextSetupResponse)
	if err != nil {
		g.NgapLog.Errorf("Error send initial context setup response to AMF: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of initial context setup response to AMF", n)
	g.NgapLog.Debugln("Send initial context setup response to AMF")

	n, err = ranUe.GetN1Conn().Write(nasPdu)
	if err != nil {
		g.NgapLog.Errorf("Error send initial context setup NASPDU to UE: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of initial context setup NASPDU to UE", n)
	g.NgapLog.Debugln("Send initial context setup NASPDU to UE %s", ranUe.GetMobileIdentityIMSI())
}

func (d *ngapDispatcher) pduSessionResourceSetupProcessor(g *Gnb, msg *message.PDUSessionResourceSetupRequest, ngapRaw []byte) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.PDUSessionResourceSetupListSUReq == nil {
		g.NgapLog.Errorf("Error pdu session resource setup: missing mandatory IE")
		return
	}

	amfUeNgapId := msg.AMFUENGAPID.Value
	ranUeNgapId := msg.RANUENGAPID.Value

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error pdu session resource setup: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() != amfUeNgapId {
		g.NgapLog.Errorf("Error pdu session resource setup: Ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
		return
	}

	for _, pduSessionResourceSetupItem := range msg.PDUSessionResourceSetupListSUReq.List {
		if pduSessionResourceSetupItem.PDUSessionID == nil || pduSessionResourceSetupItem.PDUSessionResourceSetupRequestTransfer == nil {
			g.NgapLog.Errorf("Error pdu session resource setup: missing PDU session ID or setup request transfer")
			continue
		}
		pduSessionId := pduSessionResourceSetupItem.PDUSessionID.Value

		var nasPdu []byte
		if pduSessionResourceSetupItem.PDUSessionNASPDU != nil {
			nasPdu = make([]byte, len(pduSessionResourceSetupItem.PDUSessionNASPDU.Value))
			copy(nasPdu, pduSessionResourceSetupItem.PDUSessionNASPDU.Value)
			g.NgapLog.Tracef("Get PDU Session Resource Setup NASPDU: %+v", nasPdu)
		}

		var pduSessionResourceSetupRequestTransfer ie.PDUSessionResourceSetupRequestTransfer
		if err := ie.UnmarshalBinary(*pduSessionResourceSetupItem.PDUSessionResourceSetupRequestTransfer, &pduSessionResourceSetupRequestTransfer); err != nil {
			g.NgapLog.Errorf("Error unmarshal pdu session resource setup request transfer: %v", err)
			return
		}
		g.NgapLog.Tracef("Get PDU Session Resource Setup Request Transfer: %+v", pduSessionResourceSetupRequestTransfer)

		ulTeid := getUlTeidFromPduSessionResourceSetupRequestTransfer(&pduSessionResourceSetupRequestTransfer)

		var (
			ngapPduSessionResourceSetupResponseTransfer []byte
			err                                         error
		)
		switch pduSessionId {
		case constant.PDU_SESSION_ID:
			ngapPduSessionResourceSetupResponseTransfer, err = d.setupFirstPduSession(g, ranUe, ulTeid)
		case constant.PDU_SESSION_ID_2:
			ngapPduSessionResourceSetupResponseTransfer, err = d.setupSecondPduSession(g, ranUe, ulTeid, ngapRaw)
		default:
			err = fmt.Errorf("unsupported pdu session id %d", pduSessionId)
		}
		if err != nil {
			g.NgapLog.Errorf("Error pdu session %d resource setup: %v", pduSessionId, err)
			return
		}
		g.NgapLog.Tracef("Get pdu session resource setup response transfer: %+v", ngapPduSessionResourceSetupResponseTransfer)

		n, err := ranUe.GetN1Conn().Write(nasPdu)
		if err != nil {
			g.NgapLog.Errorf("Error send pdu session resource setup NASPDU to UE: %v", err)
			return
		}
		g.NgapLog.Tracef("Sent %d bytes of pdu session resource setup NASPDU to UE", n)
		g.NgapLog.Debugf("Send pdu session %d resource setup NASPDU to UE", pduSessionId)

		ngapPduSessionResourceSetupResponse, err := getPduSessionResourceSetupResponse(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), pduSessionId, ngapPduSessionResourceSetupResponseTransfer)
		if err != nil {
			g.NgapLog.Errorf("Error get pdu session resource setup response: %v", err)
			return
		}
		g.NgapLog.Tracef("Get pdu session resource setup response: %+v", ngapPduSessionResourceSetupResponse)

		n, err = g.n2Conn.Write(ngapPduSessionResourceSetupResponse)
		if err != nil {
			g.NgapLog.Errorf("Error send pdu session resource setup response to AMF: %v", err)
			return
		}
		g.NgapLog.Tracef("Sent %d bytes of pdu session resource setup response to AMF", n)
		g.NgapLog.Debugf("Send pdu session %d resource setup response to AMF", pduSessionId)

		ranUe.GetPduSessionEstablishmentCompleteChan() <- struct{}{}
	}
}

// getUlTeidFromPduSessionResourceSetupRequestTransfer returns the UPF's UL
// TEID (UL NG-U UP TNL Information) of a PDU session, or nil if absent.
func getUlTeidFromPduSessionResourceSetupRequestTransfer(transfer *ie.PDUSessionResourceSetupRequestTransfer) []byte {
	if transfer.ProtocolIEs == nil {
		return nil
	}
	for _, item := range transfer.ProtocolIEs.List {
		if item.ULNGUUPTNLInformation == nil {
			continue
		}
		if gtpTunnel, ok := item.ULNGUUPTNLInformation.Choice.(*ie.GTPTunnel); ok && gtpTunnel.GTPTEID != nil {
			return gtpTunnel.GTPTEID.Value
		}
	}
	return nil
}

// setupFirstPduSession anchors PDU session 1 on this (master) gNB.
func (d *ngapDispatcher) setupFirstPduSession(g *Gnb, ranUe *RanUe, ulTeid []byte) ([]byte, error) {
	ranUe.SetUlTeid(ulTeid)
	g.NgapLog.Infof("UE %s PDU session %d anchored on %s (%s), DL TEID %s, UL TEID %s", ranUe.GetMobileIdentityIMSI(), constant.PDU_SESSION_ID, g.gnbName, g.ranN3Ip, hex.EncodeToString(ranUe.GetDlTeid()), hex.EncodeToString(ulTeid))

	return getPduSessionResourceSetupResponseTransfer(ranUe.GetDlTeid(), g.ranN3Ip, 1, false, ie.QosFlowPerTNLInformationItem{})
}

// setupSecondPduSession anchors PDU session 2 on this gNB (served on the
// second data plane port), or with staticNrdc hands it over the Xn interface
// to the secondary gNB, which then terminates both its N3 tunnel and its
// UE data plane.
func (d *ngapDispatcher) setupSecondPduSession(g *Gnb, ranUe *RanUe, ulTeid []byte, ngapRaw []byte) ([]byte, error) {
	imsi := ranUe.GetMobileIdentityIMSI()

	if g.staticNrdc {
		if !g.xnInterface.enable {
			return nil, fmt.Errorf("staticNrdc requires the xn interface to be enabled")
		}

		qosFlowPerTNLInformationItem, err := g.xnPduSessionResourceSetupRequestTransfer(imsi, ngapRaw)
		if err != nil {
			return nil, fmt.Errorf("error xn pdu session resource setup request transfer: %v", err)
		}

		if info := qosFlowPerTNLInformationItem.QosFlowPerTNLInformation; info == nil || info.UPTransportLayerInformation == nil {
			return nil, fmt.Errorf("secondary gNB returned no DL tunnel information")
		}
		if tunnel, ok := qosFlowPerTNLInformationItem.QosFlowPerTNLInformation.UPTransportLayerInformation.Choice.(*ie.GTPTunnel); ok && tunnel.GTPTEID != nil {
			g.XnLog.Infof("UE %s PDU session %d anchored on secondary gNB, DL TEID %s, UL TEID %s", imsi, constant.PDU_SESSION_ID_2, hex.EncodeToString(tunnel.GTPTEID.Value), hex.EncodeToString(ulTeid))
		}

		return getPduSessionResourceSetupResponseTransferWithDlTunnel(qosFlowPerTNLInformationItem)
	}

	if g.ranDataPlaneServer2 == nil {
		return nil, fmt.Errorf("ranDataPlanePort2 is not configured")
	}

	pduSession2 := NewRanUePduSession2(ranUe, ulTeid, g.teidGenerator.AllocateTeid())
	ranUe.SetPduSession2(pduSession2)

	// register before the accept reaches the UE, so the initial packet of
	// the UE's second data plane can always be matched
	g.dlTeidToUe.Store(hex.EncodeToString(pduSession2.GetDlTeid()), pduSession2)
	g.imsiToPduSession2.Store(imsi, pduSession2)
	g.NgapLog.Infof("UE %s PDU session %d anchored on %s (%s), DL TEID %s, UL TEID %s", imsi, constant.PDU_SESSION_ID_2, g.gnbName, g.ranN3Ip, hex.EncodeToString(pduSession2.GetDlTeid()), hex.EncodeToString(ulTeid))

	return getPduSessionResourceSetupResponseTransfer(pduSession2.GetDlTeid(), g.ranN3Ip, 1, false, ie.QosFlowPerTNLInformationItem{})
}

func (d *ngapDispatcher) ueContextReleaseProcessor(g *Gnb, msg *message.UEContextReleaseCommand) {
	if msg.UENGAPIDs == nil {
		g.NgapLog.Errorf("Error ue context release: missing mandatory IE")
		return
	}

	uePair, ok := msg.UENGAPIDs.Choice.(*ie.UENGAPIDPair)
	if !ok || uePair.AMFUENGAPID == nil || uePair.RANUENGAPID == nil {
		g.NgapLog.Errorf("Error ue context release: unexpected UENGAPIDs choice")
		return
	}
	amfUeNgapId, ranUeNgapId := uePair.AMFUENGAPID.Value, uePair.RANUENGAPID.Value

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error ue context release: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() != amfUeNgapId {
		g.NgapLog.Errorf("Error ue context release: Ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
		return
	}

	ngapUeContextReleaseCompleteMessage, err := getNgapUeContextReleaseCompleteMessage(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), []int64{constant.PDU_SESSION_ID, constant.PDU_SESSION_ID_2}, g.plmnId, g.tai, g.gnbId)
	if err != nil {
		g.NgapLog.Errorf("Error get ngap ue context release complete message: %v", err)
		return
	}
	g.NgapLog.Tracef("Get ngap ue context release complete message: %+v", ngapUeContextReleaseCompleteMessage)

	n, err := g.n2Conn.Write(ngapUeContextReleaseCompleteMessage)
	if err != nil {
		g.NgapLog.Errorf("Error send ngap ue context release complete message to AMF: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of ngap ue context release complete message to AMF", n)
	g.NgapLog.Debugln("Send ngap ue context release complete message to AMF")

	ranUe.GetUeContextReleaseCompleteChan() <- struct{}{}
}

func (d *ngapDispatcher) pduSessionResourceModifyIndicationProcessor(g *Gnb, msg *message.PDUSessionResourceModifyConfirm, ngapRaw []byte) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil {
		g.NgapLog.Errorf("Error pdu session resource modify indication: missing mandatory IE")
		return
	}

	amfUeNgapId := msg.AMFUENGAPID.Value
	ranUeNgapId := msg.RANUENGAPID.Value

	if msg.PDUSessionResourceFailedToModifyListModCfm != nil {
		g.NgapLog.Errorf("ran ue with ranUeNgapId %d pdu session resource modify indication failed", ranUeNgapId)
		return
	}
	if msg.PDUSessionResourceModifyListModCfm != nil {
		g.NgapLog.Infof("ran ue with ranUeNgapId %d pdu session resource modify indication successful", ranUeNgapId)
	}

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error pdu session resource modify indication: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() != amfUeNgapId {
		g.NgapLog.Errorf("Error pdu session resource modify indication: Ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
		return
	}

	// send confirm to Xm for update xnUE ULTEID
	if !ranUe.IsNrdcActivated() {
		if _, err := g.xnPduSessionResourceModifyConfirm(ranUe.GetMobileIdentityIMSI(), ngapRaw); err != nil {
			g.XnLog.Errorf("Error xn pdu session resource modify confirm: %v", err)
			return
		}
		g.XnLog.Debugln("XN PDU Session Resource Modify Confirm sent")
	}

	// send modify message to UE
	modifyMessage := []byte(constant.UE_TUNNEL_UPDATE)

	n, err := ranUe.GetN1Conn().Write(modifyMessage)
	if err != nil {
		g.NgapLog.Errorf("Error send modify message to UE: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of modify message to UE", n)
	g.NgapLog.Debugln("Send Modify Message to UE")

	// update ranUe NRDC status
	if ranUe.IsNrdcActivated() {
		ranUe.DeactivateNrdc()
		g.NgapLog.Infof("UE %s NRDC deactivated", ranUe.GetMobileIdentityIMSI())
	} else {
		ranUe.ActivateNrdc()
		g.NgapLog.Infof("UE %s NRDC activated", ranUe.GetMobileIdentityIMSI())
	}

	ranUe.GetPduSessionModifyIndicationCompleteChan() <- struct{}{}
}
