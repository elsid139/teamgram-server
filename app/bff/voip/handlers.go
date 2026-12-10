package voip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/teamgram/proto/mtproto"
	"github.com/teamgram/teamgram-server/app/messenger/sync/sync"
	userpb "github.com/teamgram/teamgram-server/app/service/biz/user/user"
	"github.com/zeromicro/go-zero/core/logx"
)

func (s *Server) PhoneGetCallConfig(ctx context.Context, _ *mtproto.TLPhoneGetCallConfig) (*mtproto.DataJSON, error) {
	if _, err := authenticatedDevice(ctx); err != nil {
		return nil, err
	}
	return mtproto.MakeTLDataJSON(&mtproto.DataJSON{Data: "{}"}).To_DataJSON(), nil
}

func (s *Server) permits(ctx context.Context, owner *mtproto.ImmutableUser, peerID int64, key int32) (bool, error) {
	rules, err := s.users.UserGetPrivacy(ctx, &userpb.TLUserGetPrivacy{UserId: owner.Id(), KeyType: key})
	if err != nil {
		return false, mtproto.ErrInternalServerError
	}
	for _, rule := range rules.GetDatas() {
		// The community server cannot check membership for every peer type.
		// An unknown denying exception must not disclose the peer's network address or ring the user.
		if rule.GetPredicateName() == mtproto.Predicate_privacyValueDisallowChatParticipants && len(rule.GetChats()) > 0 {
			return false, nil
		}
	}
	return mtproto.CheckPrivacyIsAllow(owner.Id(), rules.GetDatas(), peerID,
		func(_, id int64) bool { contact, _ := owner.CheckContact(id); return contact },
		func(int64, []int64) bool { return false }), nil
}

func (s *Server) participants(ctx context.Context, callerID int64, input *mtproto.InputUser) (*mtproto.ImmutableUser, *mtproto.ImmutableUser, error) {
	calleeID := input.GetUserId()
	if calleeID <= 0 || calleeID == callerID || input.GetPredicateName() != mtproto.Predicate_inputUser {
		return nil, nil, mtproto.ErrUserIdInvalid
	}
	users, err := s.users.UserGetMutableUsersV2(ctx, &userpb.TLUserGetMutableUsersV2{
		Id: []int64{callerID, calleeID}, Privacy: true, HasTo: true, To: []int64{callerID, calleeID},
	})
	if err != nil {
		return nil, nil, mtproto.ErrInternalServerError
	}
	caller, _ := users.GetImmutableUser(callerID)
	callee, _ := users.GetImmutableUser(calleeID)
	if caller == nil || callee == nil || caller.Deleted() || callee.Deleted() || callee.IsBot() ||
		!sameInt64(callee.AccessHash(), input.GetAccessHash()) {
		return nil, nil, mtproto.ErrUserIdInvalid
	}
	for _, pair := range [][2]int64{{calleeID, callerID}, {callerID, calleeID}} {
		blocked, err := s.users.UserBlockedByUser(ctx, &userpb.TLUserBlockedByUser{UserId: pair[0], PeerUserId: pair[1]})
		if err != nil {
			return nil, nil, mtproto.ErrInternalServerError
		}
		if mtproto.FromBool(blocked) {
			return nil, nil, mtproto.ErrUserPrivacyRestricted
		}
	}
	return caller, callee, nil
}

func (s *Server) PhoneRequestCall(ctx context.Context, in *mtproto.TLPhoneRequestCall) (*mtproto.Phone_PhoneCall, error) {
	actor, err := authenticatedDevice(ctx)
	if err != nil {
		return nil, err
	}
	if in.GetConferenceCall() != nil || (in.GetVideo() && !s.config.AllowVideo) || len(in.GetGAHash()) != sha256.Size {
		return nil, mtproto.ErrInputRequestInvalid
	}
	protocol, err := checkedProtocol(in.GetProtocol())
	if err != nil {
		return nil, err
	}
	caller, callee, err := s.participants(ctx, actor.userID, in.GetUserId())
	if err != nil {
		return nil, err
	}
	if allowed, err := s.permits(ctx, callee, caller.Id(), mtproto.PHONE_CALL); err != nil {
		return nil, err
	} else if !allowed {
		return nil, mtproto.ErrUserPrivacyRestricted
	}
	p2pCaller, err := s.permits(ctx, caller, callee.Id(), mtproto.PHONE_P2P)
	if err != nil {
		return nil, err
	}
	p2pCallee, err := s.permits(ctx, callee, caller.Id(), mtproto.PHONE_P2P)
	if err != nil {
		return nil, err
	}
	accessHash, err := randomInt64()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	c := &call{
		accessHash: accessHash, request: requestKey{actor.userID, actor.keyID, in.GetRandomId()},
		caller: actor, callerID: actor.userID, calleeID: callee.Id(), date: int32(now.Unix()),
		callerUser: caller.ToUnsafeUser(callee), calleeUser: callee.ToUnsafeUser(caller),
		video: in.GetVideo(), allowP2P: p2pCaller && p2pCallee, gaHash: bytes.Clone(in.GetGAHash()),
		initialProtocol: protocol, protocol: protocol,
	}
	c.expires.Store(now.Add(90 * time.Second).Unix())
	c, created, err := s.reserve(c)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.calleeID != callee.Id() || c.video != in.GetVideo() || !bytes.Equal(c.gaHash, in.GetGAHash()) && c.state != discarded {
		return nil, mtproto.ErrInputRequestInvalid
	}
	if c.state == ringing {
		if err := s.publish(ctx, device{userID: c.calleeID}, c.update(c.calleeID, nil)); err != nil {
			return nil, err
		}
	}
	if created {
		logx.WithContext(ctx).Infof("one-to-one call requested id=%d video=%t", c.id, c.video)
	}
	return c.response(c.callerID, s.relay), nil
}

func (s *Server) withCall(ctx context.Context, peer *mtproto.InputPhoneCall) (*call, device, error) {
	actor, err := authenticatedDevice(ctx)
	if err != nil {
		return nil, device{}, err
	}
	c, err := s.find(peer, actor)
	if err != nil {
		return nil, device{}, err
	}
	c.mu.Lock()
	if err := c.authorize(actor); err != nil {
		c.mu.Unlock()
		return nil, device{}, err
	}
	c.updateDevice(actor)
	return c, actor, nil
}

func (s *Server) PhoneReceivedCall(ctx context.Context, in *mtproto.TLPhoneReceivedCall) (*mtproto.Bool, error) {
	c, actor, err := s.withCall(ctx, in.GetPeer())
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	if actor.userID != c.calleeID {
		return nil, mtproto.ErrCallPeerInvalid
	}
	if c.state == ringing && c.received == 0 {
		c.received = int32(time.Now().Unix())
		if err := s.publish(ctx, c.caller, c.update(c.callerID, nil)); err != nil {
			c.received = 0
			return nil, err
		}
	}
	return mtproto.BoolTrue, nil
}

func (s *Server) PhoneAcceptCall(ctx context.Context, in *mtproto.TLPhoneAcceptCall) (*mtproto.Phone_PhoneCall, error) {
	c, actor, err := s.withCall(ctx, in.GetPeer())
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	if actor.userID != c.calleeID {
		return nil, mtproto.ErrCallPeerInvalid
	}
	if c.state == discarded {
		return nil, mtproto.ErrCallAlreadyDeclined
	}
	if c.state == confirmed {
		return c.response(c.calleeID, s.relay), nil
	}
	if c.state == ringing {
		if !validPublic(in.GetGB()) {
			return nil, mtproto.ErrDhGAInvalid
		}
		protocol, err := negotiate(c.initialProtocol, in.GetProtocol())
		if err != nil {
			return nil, err
		}
		if !(c.allowP2P && protocol.UdpP2P) && s.relay == nil {
			return nil, mtproto.ErrCallProtocolFlagsInvalid
		}
		c.callee, c.state, c.gb, c.protocol = actor, accepted, bytes.Clone(in.GetGB()), protocol
		c.expires.Store(time.Now().Add(60 * time.Second).Unix())
		logx.WithContext(ctx).Infof("one-to-one call accepted id=%d video=%t", c.id, c.video)
	} else if !bytes.Equal(c.gb, in.GetGB()) {
		return nil, mtproto.ErrCallAlreadyAccepted
	}
	if err := s.publish(ctx, c.caller, c.update(c.callerID, nil)); err != nil {
		return nil, err
	}
	otherDevices := mtproto.MakeTLUpdatePhoneCall(&mtproto.Update{
		PhoneCall: mtproto.MakeTLPhoneCallDiscarded(&mtproto.PhoneCall{Id: c.id, Video: c.video}).To_PhoneCall(),
	}).To_Update()
	if _, err := s.updates.SyncPushUpdatesIfNot(ctx, &sync.TLSyncPushUpdatesIfNot{
		UserId: c.calleeID, Excludes: []int64{actor.keyID},
		Updates: mtproto.MakeTLUpdateShort(&mtproto.Updates{Update: otherDevices, Date: int32(time.Now().Unix())}).To_Updates(),
	}); err != nil {
		return nil, mtproto.ErrInternalServerError
	}
	return c.response(c.calleeID, nil), nil
}

func (s *Server) PhoneConfirmCall(ctx context.Context, in *mtproto.TLPhoneConfirmCall) (*mtproto.Phone_PhoneCall, error) {
	c, actor, err := s.withCall(ctx, in.GetPeer())
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	if actor.userID != c.callerID || c.state == ringing {
		return nil, mtproto.ErrCallPeerInvalid
	}
	if c.state == discarded {
		return nil, mtproto.ErrCallAlreadyDeclined
	}
	if !validPublic(in.GetGA()) || !c.hasCommitment(in.GetGA()) {
		return nil, mtproto.ErrDhGAInvalid
	}
	if c.state == accepted {
		protocol, err := negotiate(c.protocol, in.GetProtocol())
		if err != nil {
			return nil, err
		}
		if !(c.allowP2P && protocol.UdpP2P) && s.relay == nil {
			return nil, mtproto.ErrCallProtocolFlagsInvalid
		}
		now := time.Now()
		c.state, c.ga, c.fingerprint, c.start, c.protocol = confirmed, bytes.Clone(in.GetGA()), in.GetKeyFingerprint(), int32(now.Unix()), protocol
		c.expires.Store(now.Add(4 * time.Hour).Unix())
		logx.WithContext(ctx).Infof("one-to-one call confirmed id=%d video=%t", c.id, c.video)
	} else if !sameInt64(c.fingerprint, in.GetKeyFingerprint()) {
		return nil, mtproto.ErrInputRequestInvalid
	}
	if err := s.publish(ctx, c.callee, c.update(c.calleeID, s.relay)); err != nil {
		return nil, err
	}
	return c.response(c.callerID, s.relay), nil
}

func (s *Server) PhoneSendSignalingData(ctx context.Context, in *mtproto.TLPhoneSendSignalingData) (*mtproto.Bool, error) {
	if len(in.GetData()) == 0 || len(in.GetData()) > 64*1024 {
		return nil, mtproto.ErrDataInvalid
	}
	c, actor, err := s.withCall(ctx, in.GetPeer())
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	if c.state != confirmed {
		return nil, mtproto.ErrCallPeerInvalid
	}
	side := 0
	if actor.userID == c.calleeID {
		side = 1
	}
	now := time.Now()
	history := slices.DeleteFunc(c.signalTimes[side], func(t time.Time) bool { return now.Sub(t) >= time.Second })
	if len(history) >= 64 {
		return nil, mtproto.NewErrFloodWaitX(1)
	}
	c.signalTimes[side] = append(history, now)
	payload := mtproto.MakeTLUpdatePhoneCallSignalingData(&mtproto.Update{
		PhoneCallId: c.id, Data_FLAGBYTES: in.GetData(),
	}).To_Update()
	if err := s.publish(ctx, c.counterpart(actor.userID), mtproto.MakeTLUpdateShort(&mtproto.Updates{
		Update: payload, Date: int32(now.Unix()),
	}).To_Updates()); err != nil {
		return nil, err
	}
	return mtproto.BoolTrue, nil
}

func discardReason(input *mtproto.PhoneCallDiscardReason) *mtproto.PhoneCallDiscardReason {
	switch input.GetPredicateName() {
	case mtproto.Predicate_phoneCallDiscardReasonMissed:
		return mtproto.MakeTLPhoneCallDiscardReasonMissed(nil).To_PhoneCallDiscardReason()
	case mtproto.Predicate_phoneCallDiscardReasonDisconnect:
		return mtproto.MakeTLPhoneCallDiscardReasonDisconnect(nil).To_PhoneCallDiscardReason()
	case mtproto.Predicate_phoneCallDiscardReasonBusy:
		return mtproto.MakeTLPhoneCallDiscardReasonBusy(nil).To_PhoneCallDiscardReason()
	default:
		return mtproto.MakeTLPhoneCallDiscardReasonHangup(nil).To_PhoneCallDiscardReason()
	}
}

func (s *Server) PhoneDiscardCall(ctx context.Context, in *mtproto.TLPhoneDiscardCall) (*mtproto.Updates, error) {
	c, actor, err := s.withCall(ctx, in.GetPeer())
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	if c.state != discarded {
		now := time.Now()
		if c.start != 0 {
			c.duration = max(0, int32(now.Unix())-c.start)
		}
		c.state, c.discardReason = discarded, discardReason(in.GetReason())
		c.ga, c.gb = nil, nil
		c.expires.Store(now.Add(90 * time.Second).Unix())
		s.release(c)
		logx.WithContext(ctx).Infof("one-to-one call discarded id=%d video=%t", c.id, c.video)
	}
	other := c.counterpart(actor.userID)
	if err := s.publish(ctx, other, c.update(other.userID, nil)); err != nil {
		return nil, err
	}
	return c.update(actor.userID, nil), nil
}
