package control

import (
	"context"
	"maps"
	"slices"

	"linkport/internal/contract"
)

func (s *Server) handleLogoutLocked(sid string, res *actionResult) {
	k, cn := s.invalidateSessionLocked(sid, true)
	res.disconnect = append(res.disconnect, k...)
	res.cancels = append(res.cancels, cn...)
	res.clearCookie = true
	res.payload = map[string]bool{"ok": true}
}

func (s *Server) handleStateLocked(name string, admin bool, me contract.User, sess session, now int64, res *actionResult) {
	st := contract.Status{
		InstanceID:          s.db.InstanceID,
		AllowLegacyInstance: s.db.AllowLegacyInstance,
		Me:                  me,
		Services:            []contract.Service{},
		Members:             []contract.User{},
		Devices:             []contract.Device{},
		SessionKind:         sess.Kind,
		DeviceID:            sess.DeviceID,
		ElevatedUntil:       sess.ElevatedUntil,
		Domain: contract.DomainPolicy{
			Base:   s.domainBase,
			Prefix: s.domainPrefix,
			Suffix: s.domainSuffix,
		},
	}
	if admin {
		if (s.persistDirty || s.durableVer < s.stateVer) && s.persistErr != "" {
			st.PersistWarning = "最近一次状态持久化尚未确认（" + s.persistErr + "），后台正在自动重试，请检查存储空间与日志。"
		}
		st.History = slices.Clone(s.db.Log)
		for _, id := range slices.Sorted(maps.Keys(s.db.Accounts)) {
			st.Members = append(st.Members, s.db.Accounts[id].Profile)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(s.db.Services)) {
		v := s.db.Services[id]
		if !admin && v.Owner != name && !v.Shared {
			continue
		}
		st.Services = append(st.Services, s.serviceViewForLocked(v, now, name, admin))
	}
	for _, id := range slices.Sorted(maps.Keys(s.db.Devices)) {
		dev := s.db.Devices[id]
		if !admin && dev.User != name {
			continue
		}
		if now >= dev.IdleExpiresAt {
			continue
		}
		st.Devices = append(st.Devices, contract.Device{
			ID:          dev.ID,
			Owner:       dev.User,
			Name:        dev.Name,
			Created:     dev.CreatedAt,
			LastUsed:    dev.LastUsedAt,
			IdleExpires: dev.IdleExpiresAt,
			Current:     sess.DeviceID != "" && sess.DeviceID == dev.ID,
		})
	}
	res.payload = st
}

func (s *Server) handleInviteLocked(in contract.Input, now int64, res *actionResult) {
	if !contract.ValidEmail(in.Name) {
		res.statusCode, res.errMsg = 400, "请填写有效的成员邮箱"
		return
	}
	old, exists := s.db.Accounts[in.Name]
	if exists && (old.Profile.Expires == 0 || old.Profile.Expires > now) {
		res.statusCode, res.errMsg = 409, "邮箱已激活或有未到期的邀请"
		return
	}
	if !exists && len(s.db.Accounts) >= 300 {
		res.statusCode, res.errMsg = 409, "成员名额已满，请先清理过期邀请"
		return
	}
	usedHandles := map[string]bool{}
	for acctName, acct := range s.db.Accounts {
		if acctName != in.Name && acct.Profile.Handle != "" {
			usedHandles[acct.Profile.Handle] = true
		}
	}
	handle := in.Handle
	if handle != "" {
		if !contract.ValidHandle(handle) {
			res.statusCode, res.errMsg = 400, "用户名标识需为 2 至 16 位小写字母和数字，且以字母开头"
			return
		}
		if usedHandles[handle] {
			res.statusCode, res.errMsg = 409, "该用户名标识已被其他成员使用"
			return
		}
	} else {
		if exists && contract.ValidHandle(old.Profile.Handle) && !usedHandles[old.Profile.Handle] {
			handle = old.Profile.Handle
		} else {
			handle = uniqueHandle(contract.SanitizeHandle(in.Name), usedHandles)
		}
	}
	code := random(24)
	d := s.next()
	d.Accounts[in.Name] = account{
		Profile: contract.User{
			Name:          in.Name,
			Handle:        handle,
			AllowAllPorts: true,
			Expires:       now + 86400,
		},
		Invitation:       digest(code),
		PasswordRevision: old.PasswordRevision + 1,
	}
	res.txCandidate = withLogEvent(d, "邀请成员  "+in.Name+" (@"+handle+")")
	res.txBaseVer = s.stateVer
	res.hasTxCandidate = true
	res.payload = map[string]string{"code": code, "handle": handle}
}

func (s *Server) handleResetPasswordLocked(in contract.Input, now int64, res *actionResult) {
	targetAcct, exists := s.db.Accounts[in.Name]
	if !exists {
		res.statusCode, res.errMsg = 404, "成员不存在"
		return
	}
	wasActive := targetAcct.Profile.Expires == 0
	code := random(24)
	expires := now + 86400
	d := s.next()
	targetAcct.Profile.AllowAllPorts = true
	targetAcct.Profile.Ports = nil
	targetAcct.Profile.Expires = expires
	targetAcct.Salt = ""
	targetAcct.Hash = ""
	targetAcct.Invitation = digest(code)
	targetAcct.PasswordRevision++
	d.Accounts[in.Name] = targetAcct
	for devID, dev := range d.Devices {
		if dev.User == in.Name {
			delete(d.Devices, devID)
		}
	}
	// Immediately sever all active sessions, devices, leases, visitors, and Web connections
	// while preserving all configured services and subdomains.
	k, cn := s.severUserLocked(in.Name)
	res.disconnect = append(res.disconnect, k...)
	res.cancels = append(res.cancels, cn...)
	label := "重置密码  " + in.Name
	if !wasActive {
		label = "重发邀请  " + in.Name
	}
	res.emergSnap, res.emergVer = s.stageStateLocked(d, label)
	res.hasEmergSnap = true
	res.emergSaveErrCode = contract.CodeStoppedNotPersisted
	res.emergSaveErrMsg = "原会话已立即断开，但重置码持久化写入失败，请重试"
	res.payload = map[string]any{
		"code":    code,
		"handle":  targetAcct.Profile.Handle,
		"expires": expires,
		"reset":   wasActive,
	}
}

func (s *Server) handleRevokeLocked(in contract.Input, res *actionResult) {
	if _, exists := s.db.Accounts[in.Name]; !exists {
		res.statusCode, res.errMsg = 404, "成员不存在"
		return
	}
	d := s.next()
	delete(d.Accounts, in.Name)
	for k, v := range d.Services {
		if v.Owner == in.Name {
			delete(d.Services, k)
		}
	}
	for devID, dev := range d.Devices {
		if dev.User == in.Name {
			delete(d.Devices, devID)
		}
	}
	// Immediately sever all active sessions, devices, leases, visitors, and Web connections.
	k, cn := s.severUserLocked(in.Name)
	res.disconnect = append(res.disconnect, k...)
	res.cancels = append(res.cancels, cn...)
	res.emergSnap, res.emergVer = s.stageStateLocked(d, "撤销成员  "+in.Name)
	res.hasEmergSnap = true
	res.emergSaveErrCode = contract.CodeStoppedNotPersisted
	res.emergSaveErrMsg = "成员已在内存立即撤销并断线，但持久化写入失败"
	res.payload = map[string]bool{"ok": true}
}

func (s *Server) handleCreateLocked(name string, admin bool, me contract.User, sess session, in contract.Input, now int64, res *actionResult) {
	if admin {
		res.statusCode, res.errMsg = 403, "请使用成员账号创建隧道服务"
		return
	}
	if !canMutateConfig(sess, now) {
		res.statusCode, res.errCode, res.errMsg = 403, contract.CodeReauthRequired, "后台设备会话修改配置需要重新验证密码"
		return
	}
	if in.Port < 1 || in.Port > 65535 {
		res.statusCode, res.errMsg = 400, "端口应为 1 至 65535"
		return
	}
	proto := in.Protocol
	if proto == "" {
		proto = contract.ProtocolHTTP
	}
	if proto != contract.ProtocolHTTP && proto != contract.ProtocolTCP {
		res.statusCode, res.errMsg = 400, "协议仅支持 http 或 tcp"
		return
	}
	rewrite := true
	if in.RewriteLocal != nil {
		rewrite = *in.RewriteLocal
	}
	if proto == contract.ProtocolTCP {
		rewrite = false
	}
	v := contract.Service{
		ID:              random(8),
		Owner:           name,
		Alias:           in.Alias,
		Protocol:        proto,
		Port:            in.Port,
		RewriteLocal:    rewrite,
		Shared:          in.Shared,
		ControlRevision: 1,
	}
	if !v.Valid() {
		res.statusCode, res.errMsg = 400, "自定义名称用 2 至 24 位小写字母、数字和连字符，以字母开头，结尾不能为连字符"
		return
	}
	if proto == contract.ProtocolHTTP {
		newDomain := s.domainFor(me.Handle, v.Alias)
		if newDomain == "" || newDomain == s.publicHost {
			res.statusCode, res.errMsg = 400, "生成的域名无效或与控制台冲突，请换一个自定义名称"
			return
		}
		if _, taken := s.domainIndex[newDomain]; taken {
			res.statusCode, res.errMsg = 409, "该域名已被占用，请更换自定义名称"
			return
		}
	}
	count := 0
	for _, other := range s.db.Services {
		if other.Owner == name {
			count++
			if other.Alias == v.Alias {
				res.statusCode, res.errMsg = 409, "该自定义名称已使用"
				return
			}
		}
	}
	if count >= 24 {
		res.statusCode, res.errMsg = 409, "服务数量已达上限（24）"
		return
	}
	d := s.next()
	d.Services[v.ID] = v
	res.txCandidate = withLogEvent(d, "添加服务  "+name+" / "+v.Alias+" ("+proto+")")
	res.txBaseVer = s.stateVer
	res.hasTxCandidate = true
	res.txNeedsElevation = true
	res.payload = s.serviceViewForLocked(v, now, name, admin)
}

func (s *Server) handleUpdateLocked(name string, sess session, service contract.Service, found, hasLease bool, in contract.Input, now int64, res *actionResult) {
	if !found || service.Owner != name {
		res.statusCode, res.errCode, res.errMsg = 404, contract.CodeServiceDeleted, "服务不存在"
		return
	}
	if !canMutateConfig(sess, now) {
		res.statusCode, res.errCode, res.errMsg = 403, contract.CodeReauthRequired, "后台设备会话修改配置需要重新验证密码"
		return
	}
	if hasLease {
		res.statusCode, res.errMsg = 409, "请先停止发布再修改配置"
		return
	}
	if in.ControlRevision == 0 || in.ControlRevision != service.ControlRevision {
		res.statusCode, res.errCode, res.errMsg = 409, contract.CodeConfigChanged, "服务配置或状态已被更新，请刷新后重试"
		return
	}
	if in.Port != 0 {
		if in.Port < 1 || in.Port > 65535 {
			res.statusCode, res.errMsg = 400, "端口应为 1 至 65535"
			return
		}
		service.Port = in.Port
	}
	if in.RewriteLocal != nil && service.EffectiveProtocol() == contract.ProtocolHTTP {
		service.RewriteLocal = *in.RewriteLocal
	}
	prevShared := service.Shared
	service.Shared = in.Shared
	service.ControlRevision++
	if !service.Valid() {
		res.statusCode, res.errMsg = 400, "参数无效"
		return
	}
	d := s.next()
	d.Services[service.ID] = service
	res.txCandidate = withLogEvent(d, "更新服务  "+name+" / "+service.Alias)
	res.txBaseVer = s.stateVer
	res.hasTxCandidate = true
	res.txNeedsElevation = true
	if prevShared && !service.Shared {
		owner := service.Owner
		svcID := service.ID
		res.txCommitHook = func(int64) ([]string, []context.CancelFunc) {
			var cancels []context.CancelFunc
			for k, as := range s.appSessions {
				if as.ServiceID == svcID && as.User != owner {
					cancels = append(cancels, s.invalidateAppSessionLocked(k)...)
				}
			}
			cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
				return ar.ServiceID == svcID && ar.User != owner
			})...)
			return nil, cancels
		}
	}
	res.payload = s.serviceViewForLocked(service, now, name, false)
}

func (s *Server) handleResumeLocked(name string, admin bool, sess session, service contract.Service, found bool, in contract.Input, now int64, res *actionResult) {
	if !found || (!admin && service.Owner != name) {
		res.statusCode, res.errCode, res.errMsg = 404, contract.CodeServiceDeleted, "服务不存在"
		return
	}
	if !canMutateConfig(sess, now) {
		res.statusCode, res.errCode, res.errMsg = 403, contract.CodeReauthRequired, "恢复已暂停的服务需要重新验证密码"
		return
	}
	if in.ControlRevision == 0 || in.ControlRevision != service.ControlRevision {
		res.statusCode, res.errCode, res.errMsg = 409, contract.CodeConfigChanged, "服务状态已变更，请刷新后重新确认"
		return
	}
	service.StopReason = ""
	service.ControlRevision++
	d := s.next()
	d.Services[service.ID] = service
	res.txCandidate = withLogEvent(d, "恢复服务  "+name+" / "+service.Alias)
	res.txBaseVer = s.stateVer
	res.hasTxCandidate = true
	res.txNeedsElevation = !admin
	res.payload = s.serviceViewForLocked(service, now, name, admin)
}

func (s *Server) handleStopOrDeleteLocked(action, name string, admin bool, sess session, service contract.Service, found bool, in contract.Input, now int64, res *actionResult) {
	if !found || (!admin && service.Owner != name) {
		res.statusCode, res.errCode, res.errMsg = 404, contract.CodeServiceDeleted, "服务不存在"
		return
	}
	if action == "delete" && !admin && !canMutateConfig(sess, now) {
		res.statusCode, res.errCode, res.errMsg = 403, contract.CodeReauthRequired, "删除服务需要重新验证密码"
		return
	}
	d := s.next()
	message := "断开服务  "
	if action == "delete" {
		delete(d.Services, in.ID)
		message = "删除服务  "
	} else {
		if admin {
			service.StopReason = contract.StopReasonAdmin
		} else {
			service.StopReason = contract.StopReasonUser
		}
		service.ControlRevision++
		d.Services[service.ID] = service
	}
	// Immediately sever live lease, visitors, and active WebSocket/SSE streams
	// right after unlocking s.mu — BEFORE disk persistence runs!
	k, cn := s.disconnectLeaseLocked(in.ID)
	res.disconnect = append(res.disconnect, k...)
	res.cancels = append(res.cancels, cn...)
	if action == "delete" {
		for ak, as := range s.appSessions {
			if as.ServiceID == in.ID {
				res.cancels = append(res.cancels, s.invalidateAppSessionLocked(ak)...)
			}
		}
	}
	res.emergSnap, res.emergVer = s.stageStateLocked(d, message+name+" / "+service.Alias)
	res.hasEmergSnap = true
	res.emergSaveErrCode = contract.CodeStoppedNotPersisted
	res.emergSaveErrMsg = "服务已在内存立即断开，但持久化写入失败"
	res.payload = map[string]bool{"ok": true}
}
