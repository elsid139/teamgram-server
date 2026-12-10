package voip

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/teamgram/proto/mtproto"
	"github.com/teamgram/proto/mtproto/rpc/metadata"
	syncpb "github.com/teamgram/teamgram-server/app/messenger/sync/sync"
	userpb "github.com/teamgram/teamgram-server/app/service/biz/user/user"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Config enables one-to-one calls on a single BFF instance.
type Config struct {
	AllowVideo          bool `json:",optional"`
	TURNIP              string
	TURNPort            int32
	TURNCredentialsFile string
}

type usersClient interface {
	UserGetMutableUsersV2(context.Context, *userpb.TLUserGetMutableUsersV2) (*mtproto.MutableUsers, error)
	UserGetPrivacy(context.Context, *userpb.TLUserGetPrivacy) (*userpb.Vector_PrivacyRule, error)
	UserBlockedByUser(context.Context, *userpb.TLUserBlockedByUser) (*mtproto.Bool, error)
}

type updatesClient interface {
	SyncPushUpdates(context.Context, *syncpb.TLSyncPushUpdates) (*mtproto.Void, error)
	SyncPushUpdatesIfNot(context.Context, *syncpb.TLSyncPushUpdatesIfNot) (*mtproto.Void, error)
	SyncUpdatesMe(context.Context, *syncpb.TLSyncUpdatesMe) (*mtproto.Void, error)
}

type Server struct {
	mtproto.UnimplementedRPCVoipCallsServer
	mtproto.UnimplementedRPCSecretChatsServer
	config  Config
	users   usersClient
	updates updatesClient
	relay   *mtproto.PhoneConnection

	registryMu sync.Mutex
	calls      map[int64]*call
	active     map[int64]*call
	requests   map[requestKey]*call
}

type device struct {
	userID int64
	keyID  int64
	server string
}

type requestKey struct {
	userID   int64
	keyID    int64
	randomID int32
}

func New(c Config, users usersClient, updates updatesClient) (*Server, error) {
	s := &Server{
		config: c, users: users, updates: updates,
		calls: make(map[int64]*call), active: make(map[int64]*call), requests: make(map[requestKey]*call),
	}
	ip, err := netip.ParseAddr(c.TURNIP)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || c.TURNPort < 1 || c.TURNPort > 65535 {
		return nil, fmt.Errorf("invalid one-to-one call TURN endpoint")
	}
	credentials, err := os.ReadFile(c.TURNCredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("cannot read the one-to-one call TURN credential file")
	}
	username, password, ok := strings.Cut(strings.TrimSpace(string(credentials)), ":")
	if !ok || username == "" || password == "" || strings.ContainsAny(username+password, "\r\n") {
		return nil, fmt.Errorf("invalid one-to-one call TURN credentials")
	}
	s.relay = mtproto.MakeTLPhoneConnectionWebrtc(&mtproto.PhoneConnection{
		Id: 1, Ip: ip.String(), Port: c.TURNPort, Stun: true, Turn: true, Username: username, Password: password,
	}).To_PhoneConnection()
	return s, nil
}

func authenticatedDevice(ctx context.Context) (device, error) {
	md := metadata.RpcMetadataFromIncoming(ctx)
	if md.GetUserId() <= 0 || md.GetPermAuthKeyId() == 0 || md.GetServerId() == "" {
		return device{}, mtproto.ErrAuthKeyUnregistered
	}
	return device{userID: md.GetUserId(), keyID: md.GetPermAuthKeyId(), server: md.GetServerId()}, nil
}

func randomInt64() (int64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, mtproto.ErrInternalServerError
	}
	return int64(binary.LittleEndian.Uint64(b[:])), nil
}

func sameInt64(a, b int64) bool {
	var left, right [8]byte
	binary.LittleEndian.PutUint64(left[:], uint64(a))
	binary.LittleEndian.PutUint64(right[:], uint64(b))
	return subtle.ConstantTimeCompare(left[:], right[:]) == 1
}

func (s *Server) reserve(candidate *call) (*call, bool, error) {
	now := time.Now().Unix()
	s.registryMu.Lock()
	defer s.registryMu.Unlock()
	for id, current := range s.calls {
		if current.expires.Load() <= now {
			s.releaseLocked(current)
			delete(s.calls, id)
			delete(s.requests, current.request)
		}
	}
	if previous := s.requests[candidate.request]; previous != nil {
		return previous, false, nil
	}
	if len(s.calls) >= 2048 || s.active[candidate.caller.userID] != nil || s.active[candidate.calleeID] != nil {
		return nil, false, mtproto.ErrCallOccupyFailed
	}
	for candidate.id == 0 || s.calls[candidate.id] != nil {
		id, err := randomInt64()
		if err != nil {
			return nil, false, err
		}
		candidate.id = id & 0x7fffffffffffffff
	}
	s.calls[candidate.id] = candidate
	s.active[candidate.caller.userID] = candidate
	s.active[candidate.calleeID] = candidate
	s.requests[candidate.request] = candidate
	return candidate, true, nil
}

func (s *Server) releaseLocked(c *call) {
	for _, userID := range []int64{c.callerID, c.calleeID} {
		if s.active[userID] == c {
			delete(s.active, userID)
		}
	}
}

func (s *Server) release(c *call) {
	s.registryMu.Lock()
	s.releaseLocked(c)
	s.registryMu.Unlock()
}

func (s *Server) find(peer *mtproto.InputPhoneCall, actor device) (*call, error) {
	s.registryMu.Lock()
	c := s.calls[peer.GetId()]
	s.registryMu.Unlock()
	if c == nil || c.expires.Load() <= time.Now().Unix() ||
		(actor.userID != c.callerID && actor.userID != c.calleeID) ||
		!sameInt64(c.accessHash, peer.GetAccessHash()) {
		return nil, mtproto.ErrCallPeerInvalid
	}
	return c, nil
}

func (s *Server) publish(ctx context.Context, target device, update *mtproto.Updates) error {
	var err error
	if target.keyID == 0 {
		_, err = s.updates.SyncPushUpdates(ctx, &syncpb.TLSyncPushUpdates{UserId: target.userID, Updates: update})
	} else {
		_, err = s.updates.SyncUpdatesMe(ctx, &syncpb.TLSyncUpdatesMe{
			UserId: target.userID, PermAuthKeyId: target.keyID,
			ServerId: wrapperspb.String(target.server), Updates: update,
		})
	}
	if err != nil {
		return mtproto.ErrInternalServerError
	}
	return nil
}
