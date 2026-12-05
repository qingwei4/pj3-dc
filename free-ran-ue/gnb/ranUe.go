package gnb

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/nas/ie"
)

type RanUeNgapIdGenerator struct {
	usedRanUeIds sync.Map
	mtx          sync.Mutex
}

func NewRanUeNgapIdGenerator() *RanUeNgapIdGenerator {
	return &RanUeNgapIdGenerator{
		usedRanUeIds: sync.Map{},
		mtx:          sync.Mutex{},
	}
}

func (g *RanUeNgapIdGenerator) AllocateRanUeId() int64 {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	for i := 1; i <= 65535; i++ {
		if _, exists := g.usedRanUeIds.Load(int64(i)); !exists {
			g.usedRanUeIds.Store(int64(i), true)
			return int64(i)
		}
	}

	return -1
}

func (g *RanUeNgapIdGenerator) ReleaseRanUeId(ranUeId int64) {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	g.usedRanUeIds.Delete(ranUeId)
}

type ranUePduSession struct {
	ulTeid []byte
	dlTeid []byte
}

type RanUe struct {
	amfUeNgapId int64
	ranUeNgapId int64

	mobileIdentity5GS *ie.MobileId5GS

	pduSessions    map[int64]*ranUePduSession // pduSessionId -> PDU session
	pduSessionsMtx sync.RWMutex

	n1Conn           net.Conn
	dataPlaneAddress *net.UDPAddr

	pduSessionEstablishmentCompleteChan    chan int64 // carries the established pduSessionId
	ueContextReleaseCompleteChan           chan struct{}
	pduSessionModifyIndicationCompleteChan chan struct{}

	nrdcIndicator    bool
	nrdcIndicatorMtx sync.Mutex
}

func NewRanUe(n1Conn net.Conn, ranUeNgapIdGenerator *RanUeNgapIdGenerator) *RanUe {
	ranUeId := ranUeNgapIdGenerator.AllocateRanUeId()
	if ranUeId == -1 {
		panic("Failed to allocate ranUeId")
	}

	return &RanUe{
		amfUeNgapId: -1,
		ranUeNgapId: ranUeId,

		mobileIdentity5GS: &ie.MobileId5GS{},

		pduSessions: make(map[int64]*ranUePduSession),

		n1Conn: n1Conn,

		pduSessionEstablishmentCompleteChan:    make(chan int64),
		ueContextReleaseCompleteChan:           make(chan struct{}),
		pduSessionModifyIndicationCompleteChan: make(chan struct{}),

		nrdcIndicator:    false,
		nrdcIndicatorMtx: sync.Mutex{},
	}
}

func (r *RanUe) Release(ranUeNgapIdGenerator *RanUeNgapIdGenerator, teidGenerator *TeidGenerator) {
	ranUeNgapIdGenerator.ReleaseRanUeId(r.ranUeNgapId)
	r.pduSessionsMtx.Lock()
	for _, pduSession := range r.pduSessions {
		teidGenerator.ReleaseTeid(pduSession.dlTeid)
	}
	r.pduSessionsMtx.Unlock()
	close(r.pduSessionEstablishmentCompleteChan)
	close(r.ueContextReleaseCompleteChan)
	close(r.pduSessionModifyIndicationCompleteChan)
}

func (r *RanUe) GetAmfUeId() int64 {
	return r.amfUeNgapId
}

func (r *RanUe) GetRanUeId() int64 {
	return r.ranUeNgapId
}

func (r *RanUe) GetMobileIdentityIMSI() string {
	suci := r.mobileIdentity5GS.IdStr()
	parts := strings.Split(suci, "-")
	if len(parts) < 8 {
		return constant.UE_IMSI_PREFIX
	}

	// suci-0-mcc-mnc-routingInd-protectionScheme-homeNetworkPKI-schemeOutput
	return fmt.Sprintf("%s%s%s%s", constant.UE_IMSI_PREFIX, parts[2], parts[3], parts[7])
}

// AddPduSession records a PDU session with its allocated DL TEID.
func (r *RanUe) AddPduSession(pduSessionId int64, dlTeid []byte) {
	r.pduSessionsMtx.Lock()
	defer r.pduSessionsMtx.Unlock()
	r.pduSessions[pduSessionId] = &ranUePduSession{dlTeid: dlTeid}
}

// GetPduSessionIds returns the ids of all recorded PDU sessions, in ascending order.
func (r *RanUe) GetPduSessionIds() []int64 {
	r.pduSessionsMtx.RLock()
	defer r.pduSessionsMtx.RUnlock()

	ids := make([]int64, 0, len(r.pduSessions))
	for id := range r.pduSessions {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// GetUlTeid returns the UL TEID of the PDU session, or nil if it is unknown.
func (r *RanUe) GetUlTeid(pduSessionId int64) []byte {
	r.pduSessionsMtx.RLock()
	defer r.pduSessionsMtx.RUnlock()
	if pduSession, ok := r.pduSessions[pduSessionId]; ok {
		return pduSession.ulTeid
	}
	return nil
}

// GetDlTeid returns the DL TEID of the PDU session, or nil if it is unknown.
func (r *RanUe) GetDlTeid(pduSessionId int64) []byte {
	r.pduSessionsMtx.RLock()
	defer r.pduSessionsMtx.RUnlock()
	if pduSession, ok := r.pduSessions[pduSessionId]; ok {
		return pduSession.dlTeid
	}
	return nil
}

func (r *RanUe) GetN1Conn() net.Conn {
	return r.n1Conn
}

func (r *RanUe) GetDataPlaneAddress() *net.UDPAddr {
	return r.dataPlaneAddress
}

func (r *RanUe) SetAmfUeId(amfUeId int64) {
	r.amfUeNgapId = amfUeId
}

func (r *RanUe) SetRanUeId(ranUeId int64) {
	r.ranUeNgapId = ranUeId
}

func (r *RanUe) SetMobileIdentity5GS(mobileIdentity5GS *ie.MobileId5GS) {
	r.mobileIdentity5GS = mobileIdentity5GS
}

// SetUlTeid sets the UL TEID of a PDU session already added with AddPduSession.
func (r *RanUe) SetUlTeid(pduSessionId int64, ulTeid []byte) error {
	r.pduSessionsMtx.Lock()
	defer r.pduSessionsMtx.Unlock()
	pduSession, ok := r.pduSessions[pduSessionId]
	if !ok {
		return fmt.Errorf("pdu session %d not found", pduSessionId)
	}
	pduSession.ulTeid = ulTeid
	return nil
}

func (r *RanUe) SetDataPlaneAddress(dataPlaneAddress *net.UDPAddr) {
	r.dataPlaneAddress = dataPlaneAddress
}

func (r *RanUe) GetPduSessionEstablishmentCompleteChan() chan int64 {
	return r.pduSessionEstablishmentCompleteChan
}

func (r *RanUe) GetUeContextReleaseCompleteChan() chan struct{} {
	return r.ueContextReleaseCompleteChan
}

func (r *RanUe) GetPduSessionModifyIndicationCompleteChan() chan struct{} {
	return r.pduSessionModifyIndicationCompleteChan
}

func (r *RanUe) IsNrdcActivated() bool {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	return r.nrdcIndicator
}

func (r *RanUe) ActivateNrdc() {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	r.nrdcIndicator = true
}

func (r *RanUe) DeactivateNrdc() {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	r.nrdcIndicator = false
}
