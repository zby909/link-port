package control

import (
	"context"
	"strings"

	"linkport/internal/contract"
)

func (s *Server) handleClaimLocked(sid, name string, me contract.User, sess session, service contract.Service, found bool, l lease, hasLease bool, in contract.Input, now int64, res *actionResult) {
	if !found {
		res.statusCode, res.errCode, res.errMsg = 404, contract.CodeServiceDeleted, "服务不存在或已被删除"
		return
	}
	if service.Owner != name {
		res.statusCode, res.errMsg = 403, "服务未授权"
		return
	}
	if in.Port != 0 && in.Port != service.Port {
		res.statusCode, res.errCode, res.errMsg = 409, contract.CodeConfigChanged, "服务端口已变更，请重新确认后再启动"
		return
	}
	if in.ControlRevision == 0 || in.ControlRevision != service.ControlRevision {
		res.statusCode, res.errCode, res.errMsg = 409, contract.CodeConfigChanged, "服务配置或策略已更新，请重新确认"
		return
	}
	if service.StopReason != "" {
		if service.StopReason == contract.StopReasonAdmin {
			res.statusCode, res.errCode, res.errMsg = 403, contract.CodeAdminStopped, "服务已被管理员强制停止，请在控制台手动恢复后再启动"
		} else {
			res.statusCode, res.errCode, res.errMsg = 403, contract.CodeUserStopped, "服务已被手动停止，请在控制台手动恢复后再启动"
		}
		return
	}
	if hasLease {
		// Idempotent retry for the same device + requestId when a prior claim response was lost.
		if sess.DeviceID != "" && l.DeviceID == sess.DeviceID && l.AuthEpoch == sess.AuthEpoch && in.RequestID != "" && l.RequestID == in.RequestID {
			res.payload = contract.Grant{
				Service:         s.serviceViewForLocked(service, now, name, false),
				LeaseID:         l.ID,
				Lease:           l.Token,
				FRPUser:         l.FRPUser,
				FRPToken:        l.FRPToken,
				ProxyName:       l.ProxyName,
				Domain:          l.Domain,
				SecretKey:       l.SecretKey,
				AllowUsers:      l.AllowUsers,
				ControlRevision: service.ControlRevision,
			}
			return
		}
		res.statusCode, res.errCode, res.errMsg = 409, contract.CodeLeaseConflict, "该服务已在另一设备发布，请先停止原发布"
		return
	}
	proto := service.EffectiveProtocol()
	domain := ""
	secretKey := ""
	var allowUsers []string
	if proto == contract.ProtocolHTTP {
		domain = s.domainFor(me.Handle, service.Alias)
		if domain == "" {
			res.statusCode, res.errMsg = 500, "无法为该服务生成独立域名"
			return
		}
	} else {
		secretKey = random(24)
		if service.Shared {
			allowUsers = []string{"vis-" + service.ID}
		} else {
			allowUsers = []string{"vis-" + service.ID + "-" + me.Handle}
		}
	}
	// Proxy error markers are untrusted until the HTTP publisher registers
	// its capability on this lease. Never inherit it from the previous lease.
	newLease := lease{
		ID:         random(8),
		Owner:      name,
		Token:      random(24),
		Session:    sid,
		DeviceID:   sess.DeviceID,
		AuthEpoch:  sess.AuthEpoch,
		RequestID:  strings.TrimSpace(in.RequestID),
		FRPUser:    "pub-" + me.Handle,
		FRPToken:   random(24),
		ProxyName:  "svc-" + service.ID,
		Domain:     domain,
		SecretKey:  secretKey,
		AllowUsers: allowUsers,
		Until:      now + contract.LeaseLifetime,
		Updated:    now,
	}
	claimSvcID := service.ID
	res.txCandidate = withLogEvent(s.next(), "启动隧道  "+name+" / "+service.Alias+" ("+proto+")")
	res.txBaseVer = s.stateVer
	res.hasTxCandidate = true
	res.txCommitHook = func(commitNow int64) ([]string, []context.CancelFunc) {
		newLease.Until = commitNow + contract.LeaseLifetime
		newLease.Updated = commitNow
		s.leases[claimSvcID] = newLease
		return nil, nil
	}
	svcView := s.serviceViewLocked(service, now)
	svcView.Active = true
	// The new owner's lease is installed by the commit hook after building the response.
	if newLease.DeviceID != "" {
		svcView.PublisherDeviceID = newLease.DeviceID
		svcView.PublisherDeviceName = s.db.Devices[newLease.DeviceID].Name
	}
	svcView.Updated = now
	res.payload = contract.Grant{
		Service:         svcView,
		LeaseID:         newLease.ID,
		Lease:           newLease.Token,
		FRPUser:         newLease.FRPUser,
		FRPToken:        newLease.FRPToken,
		ProxyName:       newLease.ProxyName,
		Domain:          newLease.Domain,
		SecretKey:       newLease.SecretKey,
		AllowUsers:      newLease.AllowUsers,
		ControlRevision: service.ControlRevision,
	}
}

func (s *Server) handleHeartbeatLocked(sid string, sess session, service contract.Service, found bool, l lease, hasLease bool, in contract.Input, now int64, res *actionResult) {
	if !found {
		res.statusCode, res.errCode, res.errMsg = 404, contract.CodeServiceDeleted, "服务已删除"
		return
	}
	if service.StopReason == contract.StopReasonAdmin {
		res.statusCode, res.errCode, res.errMsg = 410, contract.CodeAdminStopped, "服务已被管理员强制停止"
		return
	}
	if service.StopReason == contract.StopReasonUser {
		res.statusCode, res.errCode, res.errMsg = 410, contract.CodeUserStopped, "服务已被停止"
		return
	}
	if !hasLease || !s.ownsLeaseLocked(sess, sid, l) || !equal(l.Token, in.Lease) {
		res.statusCode, res.errCode, res.errMsg = 410, contract.CodeLeaseExpired, "隧道租约已失效"
		return
	}
	l.Until = now + contract.LeaseLifetime
	s.leases[in.ID] = l
	res.payload = map[string]any{"ok": true, "online": l.Online}
}

func (s *Server) handleReleaseLocked(sid string, sess session, found bool, l lease, hasLease bool, in contract.Input, res *actionResult) {
	if !found || !hasLease || !s.ownsLeaseLocked(sess, sid, l) || !equal(l.Token, in.Lease) {
		res.statusCode, res.errCode, res.errMsg = 403, contract.CodeLeaseExpired, "连接已关闭"
		return
	}
	k, cn := s.disconnectLeaseLocked(in.ID)
	res.disconnect = append(res.disconnect, k...)
	res.cancels = append(res.cancels, cn...)
	res.payload = map[string]bool{"ok": true}
}

func (s *Server) handleConnectLocked(sid, name string, admin bool, sess session, service contract.Service, found bool, l lease, hasLease bool, now int64, res *actionResult) {
	if admin {
		res.statusCode, res.errMsg = 403, "请使用成员账号接入远程 TCP 服务"
		return
	}
	if !found || service.EffectiveProtocol() != contract.ProtocolTCP {
		res.statusCode, res.errCode, res.errMsg = 404, contract.CodeServiceDeleted, "未找到该 TCP 服务"
		return
	}
	if !s.canAccessServiceLocked(name, service) {
		res.statusCode, res.errMsg = 403, "无权访问该服务"
		return
	}
	if !hasLease || !l.Online || service.StopReason != "" {
		res.statusCode, res.errCode, res.errMsg = 410, contract.CodeTargetOffline, "目标 TCP 服务当前离线"
		return
	}
	if len(s.visitors) >= 256 {
		res.statusCode, res.errCode, res.errMsg = 429, contract.CodeRateLimited, "远程 TCP 接入连接数已满"
		return
	}
	ownerAcct := s.db.Accounts[service.Owner]
	visitorFRPUser := "vis-" + service.ID + "-" + ownerAcct.Profile.Handle
	if service.Shared {
		visitorFRPUser = "vis-" + service.ID
	}
	vg := visitorGrant{
		GrantID:   random(12),
		ServiceID: service.ID,
		LeaseID:   l.ID,
		User:      name,
		Session:   sid,
		DeviceID:  sess.DeviceID,
		AuthEpoch: sess.AuthEpoch,
		FRPUser:   visitorFRPUser,
		FRPToken:  random(24),
		Until:     now + contract.LeaseLifetime,
	}
	s.visitors[vg.GrantID] = vg
	res.payload = contract.VisitorGrant{
		Service:    s.serviceViewForLocked(service, now, name, admin),
		GrantID:    vg.GrantID,
		FRPUser:    vg.FRPUser,
		FRPToken:   vg.FRPToken,
		ServerUser: l.FRPUser,
		ServerName: l.ProxyName,
		SecretKey:  l.SecretKey,
	}
}

func (s *Server) handleVisitorHeartbeatLocked(sid string, sess session, in contract.Input, now int64, res *actionResult) {
	vg, exists := s.visitors[in.ID]
	if !exists || !s.ownsVisitorLocked(sess, sid, vg) || !equal(vg.FRPToken, in.Lease) || !s.visitorAliveLocked(vg, now) {
		res.statusCode, res.errCode, res.errMsg = 410, contract.CodeLeaseExpired, "远程 TCP 接入已失效"
		return
	}
	targetLease, active := s.leases[vg.ServiceID]
	targetSvc := s.db.Services[vg.ServiceID]
	if !active || !targetLease.Online || !s.leaseAliveLocked(targetLease, now) || targetLease.ID != vg.LeaseID || targetSvc.StopReason != "" {
		delete(s.visitors, in.ID)
		res.disconnect = append(res.disconnect, "visitor:"+in.ID)
		res.statusCode, res.errCode, res.errMsg = 410, contract.CodeTargetOffline, "目标 TCP 服务已下线"
		return
	}
	vg.Until = now + contract.LeaseLifetime
	s.visitors[in.ID] = vg
	res.payload = map[string]bool{"ok": true}
}

func (s *Server) handleDisconnectLocked(sid string, sess session, in contract.Input, res *actionResult) {
	vg, exists := s.visitors[in.ID]
	if !exists || !s.ownsVisitorLocked(sess, sid, vg) {
		res.statusCode, res.errMsg = 404, "未找到该接入会话"
		return
	}
	delete(s.visitors, in.ID)
	res.disconnect = append(res.disconnect, "visitor:"+in.ID)
	res.payload = map[string]bool{"ok": true}
}
