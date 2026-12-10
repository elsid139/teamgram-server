/*
 * Created from 'scheme.tl' by 'mtprotoc'
 *
 * Copyright (c) 2021-present,  Teamgram Studio (https://teamgram.io).
 *  All rights reserved.
 *
 * Author: teamgramio (teamgram.io@gmail.com)
 */

package core

import (
	"slices"

	"github.com/teamgram/proto/mtproto"
	"github.com/teamgram/teamgram-server/app/interface/session/session"
	"github.com/teamgram/teamgram-server/app/messenger/sync/sync"
	"github.com/teamgram/teamgram-server/app/service/status/status"
)

// SyncPushUpdatesIfNot
// sync.pushUpdatesIfNot user_id:long excludes:Vector<int64> updates:Updates = Void;
func (c *SyncCore) SyncPushUpdatesIfNot(in *sync.TLSyncPushUpdatesIfNot) (*mtproto.Void, error) {
	sessions, err := c.svcCtx.Dao.StatusClient.StatusGetUserOnlineSessions(c.ctx, &status.TLStatusGetUserOnlineSessions{
		UserId: in.GetUserId(),
	})
	if err != nil {
		return nil, err
	}
	for _, online := range sessions.GetUserSessions() {
		if slices.Contains(in.GetExcludes(), online.GetPermAuthKeyId()) ||
			slices.Contains(in.GetExcludes(), online.GetAuthKeyId()) {
			continue
		}
		if err := c.svcCtx.Dao.PushUpdatesToSession(c.ctx, online.GetGateway(), &session.TLSessionPushUpdatesData{
			PermAuthKeyId: online.GetAuthKeyId(),
			Updates:       in.GetUpdates(),
		}); err != nil {
			return nil, err
		}
	}
	return mtproto.EmptyVoid, nil
}
