package voip

import (
	"crypto/sha256"
	"crypto/subtle"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/teamgram/proto/mtproto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type phase uint8

const (
	ringing phase = iota
	accepted
	confirmed
	discarded
)

type call struct {
	mu sync.Mutex

	id         int64
	accessHash int64
	request    requestKey
	expires    atomic.Int64
	callerID   int64
	calleeID   int64
	callerUser *mtproto.User // the calling peer as visible to the callee
	calleeUser *mtproto.User // the called peer as visible to the caller

	caller, callee        device
	state                 phase
	video, allowP2P       bool
	date, received, start int32
	initialProtocol       *mtproto.PhoneCallProtocol
	protocol              *mtproto.PhoneCallProtocol
	gaHash, ga, gb        []byte
	fingerprint           int64
	discardReason         *mtproto.PhoneCallDiscardReason
	duration              int32
	signalTimes           [2][]time.Time
}

func (c *call) authorize(actor device) error {
	if c.expires.Load() <= time.Now().Unix() {
		return mtproto.ErrCallPeerInvalid
	}
	if actor.userID == c.callerID && actor.keyID != c.caller.keyID ||
		actor.userID == c.calleeID && c.callee.keyID != 0 && actor.keyID != c.callee.keyID {
		return mtproto.ErrCallPeerInvalid
	}
	return nil
}

func (c *call) updateDevice(actor device) {
	if actor.userID == c.callerID {
		c.caller = actor
	} else if c.callee.keyID == actor.keyID {
		c.callee = actor
	}
}

func (c *call) counterpart(userID int64) device {
	if userID == c.callerID {
		if c.callee.keyID != 0 {
			return c.callee
		}
		return device{userID: c.calleeID}
	}
	return c.caller
}

func (c *call) peersFor(userID int64) []*mtproto.User {
	if userID == c.callerID {
		return []*mtproto.User{c.calleeUser}
	}
	return []*mtproto.User{c.callerUser}
}

func (c *call) phoneCall(userID int64, relay *mtproto.PhoneConnection) *mtproto.PhoneCall {
	data := &mtproto.PhoneCall{
		Id: c.id, AccessHash: c.accessHash, Video: c.video, Date: c.date,
		AdminId: c.callerID, ParticipantId: c.calleeID, Protocol: c.protocol,
	}
	switch c.state {
	case discarded:
		data.Reason = c.discardReason
		if c.duration > 0 {
			data.Duration = wrapperspb.Int32(c.duration)
		}
		return mtproto.MakeTLPhoneCallDiscarded(data).To_PhoneCall()
	case confirmed:
		data.StartDate, data.KeyFingerprint = c.start, c.fingerprint
		data.P2PAllowed = c.allowP2P && c.protocol.UdpP2P
		if userID == c.callerID {
			data.GAOrB = c.gb
		} else {
			data.GAOrB = c.ga
		}
		if relay != nil {
			data.Connections = []*mtproto.PhoneConnection{relay}
		}
		return mtproto.MakeTLPhoneCall(data).To_PhoneCall()
	case accepted:
		if userID == c.callerID {
			data.GB = c.gb
			return mtproto.MakeTLPhoneCallAccepted(data).To_PhoneCall()
		}
	case ringing:
		if userID == c.calleeID {
			data.GAHash = c.gaHash
			return mtproto.MakeTLPhoneCallRequested(data).To_PhoneCall()
		}
	}
	if c.received != 0 {
		data.ReceiveDate = wrapperspb.Int32(c.received)
	}
	return mtproto.MakeTLPhoneCallWaiting(data).To_PhoneCall()
}

func (c *call) response(userID int64, relay *mtproto.PhoneConnection) *mtproto.Phone_PhoneCall {
	return mtproto.MakeTLPhonePhoneCall(&mtproto.Phone_PhoneCall{
		PhoneCall: c.phoneCall(userID, relay), Users: c.peersFor(userID),
	}).To_Phone_PhoneCall()
}

func (c *call) update(userID int64, relay *mtproto.PhoneConnection) *mtproto.Updates {
	update := mtproto.MakeTLUpdatePhoneCall(&mtproto.Update{PhoneCall: c.phoneCall(userID, relay)}).To_Update()
	return mtproto.MakeTLUpdates(&mtproto.Updates{
		Updates: []*mtproto.Update{update}, Users: c.peersFor(userID), Date: int32(time.Now().Unix()),
	}).To_Updates()
}

func (c *call) hasCommitment(ga []byte) bool {
	hash := sha256.Sum256(ga)
	return subtle.ConstantTimeCompare(hash[:], c.gaHash) == 1
}

func checkedProtocol(p *mtproto.PhoneCallProtocol) (*mtproto.PhoneCallProtocol, error) {
	if p.GetMinLayer() < 1 || p.GetMaxLayer() < p.GetMinLayer() ||
		len(p.GetLibraryVersions()) == 0 || len(p.GetLibraryVersions()) > 32 {
		return nil, mtproto.ErrCallProtocolCompatLayerInvalid
	}
	for _, version := range p.GetLibraryVersions() {
		if len(version) == 0 || len(version) > 64 {
			return nil, mtproto.ErrCallProtocolCompatLayerInvalid
		}
	}
	return mtproto.MakeTLPhoneCallProtocol(&mtproto.PhoneCallProtocol{
		MinLayer: p.MinLayer, MaxLayer: p.MaxLayer, UdpP2P: p.UdpP2P, UdpReflector: p.UdpReflector,
		LibraryVersions: slices.Clone(p.LibraryVersions),
	}).To_PhoneCallProtocol(), nil
}

func negotiate(a, b *mtproto.PhoneCallProtocol) (*mtproto.PhoneCallProtocol, error) {
	versions := make([]string, 0, len(a.LibraryVersions))
	for _, value := range a.LibraryVersions {
		if slices.Contains(b.LibraryVersions, value) && !slices.Contains(versions, value) {
			versions = append(versions, value)
		}
	}
	return checkedProtocol(&mtproto.PhoneCallProtocol{
		MinLayer: max(a.MinLayer, b.MinLayer), MaxLayer: min(a.MaxLayer, b.MaxLayer),
		UdpP2P: a.UdpP2P && b.UdpP2P, UdpReflector: a.UdpReflector && b.UdpReflector,
		LibraryVersions: versions,
	})
}
