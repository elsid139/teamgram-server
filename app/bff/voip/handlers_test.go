package voip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/teamgram/proto/mtproto"
	"github.com/teamgram/proto/mtproto/rpc/metadata"
	syncpb "github.com/teamgram/teamgram-server/app/messenger/sync/sync"
	userpb "github.com/teamgram/teamgram-server/app/service/biz/user/user"
	grpcmd "google.golang.org/grpc/metadata"
)

type testUsers struct{ blocked bool }

func (u testUsers) UserGetMutableUsersV2(context.Context, *userpb.TLUserGetMutableUsersV2) (*mtproto.MutableUsers, error) {
	return &mtproto.MutableUsers{Users: []*mtproto.ImmutableUser{
		{User: &mtproto.UserData{Id: 101, AccessHash: 202, FirstName: "Caller"}},
		{User: &mtproto.UserData{Id: 102, AccessHash: 303, FirstName: "Callee"}},
	}}, nil
}
func (u testUsers) UserGetPrivacy(context.Context, *userpb.TLUserGetPrivacy) (*userpb.Vector_PrivacyRule, error) {
	return &userpb.Vector_PrivacyRule{Datas: []*mtproto.PrivacyRule{
		mtproto.MakeTLPrivacyValueAllowAll(nil).To_PrivacyRule(),
	}}, nil
}
func (u testUsers) UserBlockedByUser(context.Context, *userpb.TLUserBlockedByUser) (*mtproto.Bool, error) {
	return mtproto.ToBool(u.blocked), nil
}

type capturedUpdate struct {
	user, key, exclude int64
	update             *mtproto.Updates
}

type testUpdates struct{ sent []capturedUpdate }

func (s *testUpdates) SyncPushUpdates(_ context.Context, in *syncpb.TLSyncPushUpdates) (*mtproto.Void, error) {
	s.sent = append(s.sent, capturedUpdate{user: in.UserId, update: in.Updates})
	return mtproto.EmptyVoid, nil
}
func (s *testUpdates) SyncUpdatesMe(_ context.Context, in *syncpb.TLSyncUpdatesMe) (*mtproto.Void, error) {
	s.sent = append(s.sent, capturedUpdate{user: in.UserId, key: in.PermAuthKeyId, update: in.Updates})
	return mtproto.EmptyVoid, nil
}
func (s *testUpdates) SyncPushUpdatesIfNot(_ context.Context, in *syncpb.TLSyncPushUpdatesIfNot) (*mtproto.Void, error) {
	s.sent = append(s.sent, capturedUpdate{user: in.UserId, exclude: in.Excludes[0], update: in.Updates})
	return mtproto.EmptyVoid, nil
}

func actorContext(t *testing.T, user, key int64) context.Context {
	t.Helper()
	ctx, err := metadata.RpcMetadataToOutgoing(context.Background(), &metadata.RpcMetadata{
		UserId: user, PermAuthKeyId: key, ServerId: "session",
	})
	if err != nil {
		t.Fatal(err)
	}
	md, _ := grpcmd.FromOutgoingContext(ctx)
	return grpcmd.NewIncomingContext(context.Background(), md)
}

func newTestServer(t *testing.T, video bool, updates *testUpdates) *Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "turn")
	if err := os.WriteFile(path, []byte("test-user:fixture-password"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		AllowVideo: video, TURNIP: "192.0.2.1", TURNPort: 3478, TURNCredentialsFile: path,
	}, testUsers{}, updates)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDHConfig(t *testing.T) {
	if len(dhPrime) != 256 || !new(big.Int).SetBytes(dhPrime).ProbablyPrime(32) ||
		!new(big.Int).Rsh(new(big.Int).SetBytes(dhPrime), 1).ProbablyPrime(32) {
		t.Fatal("expected the 2048-bit MTProto safe prime")
	}
	s := newTestServer(t, false, &testUpdates{})
	ctx := actorContext(t, 101, 11)
	cfg, err := s.MessagesGetDhConfig(ctx, &mtproto.TLMessagesGetDhConfig{RandomLength: 256})
	if err != nil || cfg.GetG() != 3 || len(cfg.GetRandom()) != 256 || !bytes.Equal(cfg.GetP(), dhPrime) {
		t.Fatalf("invalid full DH config: %v", err)
	}
	next, err := s.MessagesGetDhConfig(ctx, &mtproto.TLMessagesGetDhConfig{Version: cfg.Version, RandomLength: 256})
	if err != nil || next.PredicateName != mtproto.Predicate_messages_dhConfigNotModified || bytes.Equal(next.Random, cfg.Random) {
		t.Fatalf("invalid cached DH config: %v", err)
	}
	if _, err := s.MessagesGetDhConfig(context.Background(), &mtproto.TLMessagesGetDhConfig{}); err == nil {
		t.Fatal("unauthenticated DH request was accepted")
	}
}

func TestCallLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name  string
		video bool
	}{{"audio", false}, {"video", true}} {
		t.Run(tc.name, func(t *testing.T) {
			updates := &testUpdates{}
			s := newTestServer(t, tc.video, updates)
			caller, callee := actorContext(t, 101, 11), actorContext(t, 102, 12)
			stranger, otherCallee := actorContext(t, 103, 13), actorContext(t, 102, 14)
			protocol := &mtproto.PhoneCallProtocol{MinLayer: 65, MaxLayer: 92, UdpP2P: true, LibraryVersions: []string{"2.4.4"}}
			ga := new(big.Int).Exp(big.NewInt(3), big.NewInt(1901), new(big.Int).SetBytes(dhPrime)).Bytes()
			gb := new(big.Int).Exp(big.NewInt(3), big.NewInt(1902), new(big.Int).SetBytes(dhPrime)).Bytes()
			commit := sha256.Sum256(ga)
			req := &mtproto.TLPhoneRequestCall{Video: tc.video, RandomId: 123, GAHash: commit[:], Protocol: protocol,
				UserId: mtproto.MakeTLInputUser(&mtproto.InputUser{UserId: 102, AccessHash: 303}).To_InputUser()}
			waiting, err := s.PhoneRequestCall(caller, req)
			if err != nil || waiting.GetPhoneCall().GetPredicateName() != mtproto.Predicate_phoneCallWaiting {
				t.Fatalf("request failed: %v", err)
			}
			id := waiting.PhoneCall.Id
			peer := &mtproto.InputPhoneCall{Id: id, AccessHash: waiting.PhoneCall.AccessHash}
			retry, err := s.PhoneRequestCall(caller, req)
			if err != nil || retry.GetPhoneCall().GetId() != id {
				t.Fatalf("request retry created a different call: %v", err)
			}
			ring := updates.sent[0]
			if ring.user != 102 || ring.key != 0 || ring.update.GetUpdates()[0].GetPhoneCall().GetVideo() != tc.video ||
				ring.update.GetUpdates()[0].GetPhoneCall().GetPredicateName() != mtproto.Predicate_phoneCallRequested {
				t.Fatal("incoming call was not routed to the requested peer")
			}
			if _, err := s.PhoneReceivedCall(callee, &mtproto.TLPhoneReceivedCall{Peer: peer}); err != nil {
				t.Fatal(err)
			}
			accept := &mtproto.TLPhoneAcceptCall{Peer: peer, GB: gb, Protocol: protocol}
			if _, err := s.PhoneAcceptCall(stranger, accept); err != mtproto.ErrCallPeerInvalid {
				t.Fatalf("third party accepted the call: %v", err)
			}
			if _, err := s.PhoneAcceptCall(callee, accept); err != nil {
				t.Fatal(err)
			}
			if _, err := s.PhoneAcceptCall(otherCallee, accept); err != mtproto.ErrCallPeerInvalid {
				t.Fatalf("second callee device accepted an already owned call: %v", err)
			}
			confirmed, err := s.PhoneConfirmCall(caller, &mtproto.TLPhoneConfirmCall{Peer: peer, GA: ga, KeyFingerprint: 99, Protocol: protocol})
			if err != nil || !confirmed.GetPhoneCall().GetP2PAllowed() || !bytes.Equal(confirmed.GetPhoneCall().GetGAOrB(), gb) ||
				len(confirmed.GetPhoneCall().GetConnections()) != 1 || !confirmed.GetPhoneCall().Connections[0].GetTurn() {
				t.Fatalf("confirmation failed: %v", err)
			}
			last := updates.sent[len(updates.sent)-1]
			if last.key != 12 || !bytes.Equal(last.update.GetUpdates()[0].GetPhoneCall().GetGAOrB(), ga) {
				t.Fatal("caller’s public key was not limited to the accepting peer device")
			}
			signal := []byte("opaque peer signaling")
			if _, err := s.PhoneSendSignalingData(callee, &mtproto.TLPhoneSendSignalingData{Peer: peer, Data: signal}); err != nil {
				t.Fatal(err)
			}
			last = updates.sent[len(updates.sent)-1]
			if last.key != 11 || !bytes.Equal(last.update.GetUpdate().GetData_FLAGBYTES(), signal) {
				t.Fatal("signaling did not reach only the other participating device")
			}
			ended, err := s.PhoneDiscardCall(callee, &mtproto.TLPhoneDiscardCall{Peer: peer})
			if err != nil || ended.GetUpdates()[0].GetPhoneCall().PredicateName != mtproto.Predicate_phoneCallDiscarded {
				t.Fatalf("hangup failed: %v", err)
			}
			req.RandomId++
			if _, err := s.PhoneRequestCall(caller, req); err != nil {
				t.Fatalf("the finished call left a participant busy: %v", err)
			}
		})
	}
}
