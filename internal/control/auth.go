package control

import (
	"context"
	"net/http"
	"strings"
	"time"

	"linkport/internal/contract"
)

func (s *Server) login(w http.ResponseWriter, in contract.Input, now int64) {
	select {
	case s.auth <- struct{}{}:
		defer func() { <-s.auth }()
	default:
		failCode(w, 429, contract.CodeRateLimited, "请稍后登录")
		return
	}
	denied := func() { fail(w, 401, "账号、密码或邀请码无效") }
	if len(in.Password) < 12 || len(in.Password) > 256 {
		denied()
		return
	}
	s.mu.Lock()
	a, exists := s.db.Accounts[in.Name]
	if exists || in.Name == "admin" {
		if !s.checkThrottleLocked(in.Name, now) {
			s.mu.Unlock()
			failCode(w, 429, contract.CodeRateLimited, "尝试次数过多，请稍后重试")
			return
		}
	}
	s.mu.Unlock()

	activate := in.Code != ""
	var salt, hash string
	if in.Name == "admin" {
		if activate || !equal(s.adminHash, digest(in.Password)) {
			denied()
			return
		}
	} else if activate {
		if !exists || a.Profile.Expires <= now || !equal(a.Invitation, digest(in.Code)) {
			denied()
			return
		}
		salt = random(16)
		hash = password(in.Password, salt)
	} else {
		computed := password(in.Password, a.Salt)
		if !exists || a.Profile.Expires != 0 || a.Hash == "" || !equal(a.Hash, computed) {
			denied()
			return
		}
	}

	if activate {
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
	}

	var txCandidate state
	var txBaseVer uint64
	hasTxCandidate := false

	checkNow := time.Now().Unix()
	s.mu.Lock()
	if in.Name != "admin" {
		check, ok := s.db.Accounts[in.Name]
		if !ok || check.Hash != a.Hash || check.Salt != a.Salt || check.Invitation != a.Invitation || check.PasswordRevision != a.PasswordRevision {
			s.mu.Unlock()
			denied()
			return
		}
		if s.countInteractiveSessionsLocked(checkNow) >= maxInteractiveSess {
			s.mu.Unlock()
			fail(w, 429, "在线会话已满")
			return
		}
		if activate {
			if check.Profile.Expires <= checkNow {
				s.mu.Unlock()
				denied()
				return
			}
			nextAcct := check
			nextAcct.Invitation = ""
			nextAcct.Profile.Expires = 0
			nextAcct.Salt = salt
			nextAcct.Hash = hash
			nextAcct.PasswordRevision++
			d := s.next()
			d.Accounts[in.Name] = nextAcct
			txCandidate = withLogEvent(d, "激活成员  "+in.Name)
			txBaseVer = s.stateVer
			hasTxCandidate = true
		}
	}
	if !hasTxCandidate {
		delete(s.throttle, in.Name)
		key := random(32)
		s.sessions[digest(key)] = session{
			User:  in.Name,
			Kind:  contract.SessionInteractive,
			Until: checkNow + duration,
		}
		instID := s.db.InstanceID
		allowLegacy := s.db.AllowLegacyInstance
		s.mu.Unlock()
		s.setSessionCookie(w, key, duration)
		send(w, map[string]any{"ok": true, "instanceId": instID, "allowLegacyInstance": allowLegacy})
		return
	}
	s.mu.Unlock()

	var issuedKey, instID string
	var allowLegacy bool
	st, code, msg, committed := s.commitPreparedTx(
		"activate",
		txCandidate,
		txBaseVer,
		func(commitNow int64) (int, string, string) {
			check, ok := s.db.Accounts[in.Name]
			if !ok || check.Invitation != a.Invitation || check.Profile.Expires <= commitNow || check.PasswordRevision != a.PasswordRevision {
				return 401, "", "账号、密码或邀请码无效"
			}
			if s.countInteractiveSessionsLocked(commitNow) >= maxInteractiveSess {
				return 429, "", "在线会话已满"
			}
			return 0, "", ""
		},
		func(commitNow int64) ([]string, []context.CancelFunc) {
			delete(s.throttle, in.Name)
			issuedKey = random(32)
			instID = s.db.InstanceID
			allowLegacy = s.db.AllowLegacyInstance
			s.sessions[digest(issuedKey)] = session{
				User:  in.Name,
				Kind:  contract.SessionInteractive,
				Until: commitNow + duration,
			}
			return nil, nil
		},
	)
	if !committed {
		if code == "TX_CONFLICT" {
			code = contract.CodeTxConflict
			msg = "账号状态已变更，请重试"
		}
		failCode(w, st, code, msg)
		return
	}

	s.setSessionCookie(w, issuedKey, duration)
	send(w, map[string]any{"ok": true, "instanceId": instID, "allowLegacyInstance": allowLegacy})
}

func (s *Server) deviceAuth(w http.ResponseWriter, in contract.Input, now int64) {
	devID := strings.TrimSpace(in.DeviceID)
	devToken := strings.TrimSpace(in.DeviceToken)
	if len(devID) < 8 || len(devID) > 64 || len(devToken) < 32 || len(devToken) > 256 {
		failCode(w, 401, contract.CodeDeviceRevoked, "设备凭证无效")
		return
	}
	tokHash := digest(devToken)

	s.mu.Lock()
	dev, exists := s.db.Devices[devID]
	throttleKey := "dev:" + devID
	if !exists {
		// Use a shared bucket for unknown device IDs so random IDs cannot bloat
		// or evict legitimate throttle entries.
		throttleKey = "dev:unknown"
	}
	if !s.checkThrottleLocked(throttleKey, now) {
		s.mu.Unlock()
		failCode(w, 429, contract.CodeRateLimited, "设备认证过于频繁，请稍后重试")
		return
	}
	if !exists || !equal(dev.TokenHash, tokHash) {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeDeviceRevoked, "设备授权已被撤销或无效，请重新登录")
		return
	}
	if now >= dev.IdleExpiresAt {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeDeviceExpired, "设备授权已长期未使用而过期，请重新登录")
		return
	}
	acct, ok := s.db.Accounts[dev.User]
	if !ok || acct.Profile.Expires != 0 {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeMemberRevoked, "成员账号已失效")
		return
	}

	// Replace any previous device-kind session for this exact DeviceID without
	// disconnecting leases owned by this DeviceID.
	for oldSID, oldSess := range s.sessions {
		if oldSess.Kind == contract.SessionDevice && oldSess.DeviceID == dev.ID {
			delete(s.sessions, oldSID)
		}
	}
	dev.LastUsedAt = now
	dev.IdleExpiresAt = now + deviceIdleLifetime
	s.db.Devices[devID] = dev
	s.devicesDirty = true
	delete(s.throttle, "dev:"+devID)

	key := random(32)
	expires := now + duration
	s.sessions[digest(key)] = session{
		User:      dev.User,
		Kind:      contract.SessionDevice,
		DeviceID:  dev.ID,
		AuthEpoch: dev.AuthEpoch,
		Until:     expires,
	}
	handle := acct.Profile.Handle
	user := dev.User
	instID := s.db.InstanceID
	allowLegacy := s.db.AllowLegacyInstance
	s.mu.Unlock()

	s.setSessionCookie(w, key, duration)
	send(w, map[string]any{
		"ok":                  true,
		"user":                user,
		"handle":              handle,
		"deviceId":            devID,
		"expires":             expires,
		"instanceId":          instID,
		"allowLegacyInstance": allowLegacy,
	})
}

func (s *Server) deviceElevate(w http.ResponseWriter, sid string, in contract.Input, now int64) {
	select {
	case s.auth <- struct{}{}:
		defer func() { <-s.auth }()
	default:
		failCode(w, 429, contract.CodeRateLimited, "请稍后重试")
		return
	}
	if len(in.Password) < 12 || len(in.Password) > 256 {
		failCode(w, 403, contract.CodeInvalidPassword, "密码验证失败")
		return
	}
	var dropKeys []string
	var dropCancels []context.CancelFunc
	s.mu.Lock()
	sess, ok := s.sessions[sid]
	if !ok || now >= sess.Until {
		if ok {
			dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		}
		s.mu.Unlock()
		cancelAll(dropCancels)
		s.disconnectKeys(dropKeys)
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期")
		return
	}
	if sess.User == "admin" {
		s.mu.Unlock()
		send(w, map[string]any{"ok": true, "elevatedUntil": now + elevateLifetime})
		return
	}
	if sess.DeviceID != "" && !s.deviceAliveLocked(sess.DeviceID, sess.AuthEpoch, sess.User, now) {
		dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		s.mu.Unlock()
		cancelAll(dropCancels)
		s.disconnectKeys(dropKeys)
		failCode(w, 401, contract.CodeDeviceRevoked, "设备授权已失效")
		return
	}
	if !s.checkThrottleLocked("elev:"+sess.User, now) {
		s.mu.Unlock()
		failCode(w, 429, contract.CodeRateLimited, "尝试次数过多，请稍后重试")
		return
	}
	acct, exists := s.db.Accounts[sess.User]
	if !exists || acct.Profile.Expires != 0 {
		dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		s.mu.Unlock()
		cancelAll(dropCancels)
		s.disconnectKeys(dropKeys)
		failCode(w, 401, contract.CodeMemberRevoked, "成员账号已失效")
		return
	}
	s.mu.Unlock()

	if acct.Hash == "" || !equal(acct.Hash, password(in.Password, acct.Salt)) {
		failCode(w, 403, contract.CodeInvalidPassword, "密码验证失败")
		return
	}

	commitNow := time.Now().Unix()
	s.mu.Lock()
	cur, ok := s.sessions[sid]
	if !ok || commitNow >= cur.Until || cur.User != sess.User {
		if ok {
			dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		}
		s.mu.Unlock()
		cancelAll(dropCancels)
		s.disconnectKeys(dropKeys)
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期")
		return
	}
	if cur.DeviceID != "" && !s.deviceAliveLocked(cur.DeviceID, cur.AuthEpoch, cur.User, commitNow) {
		dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		s.mu.Unlock()
		cancelAll(dropCancels)
		s.disconnectKeys(dropKeys)
		failCode(w, 401, contract.CodeDeviceRevoked, "设备授权已失效")
		return
	}
	curAcct, stillExists := s.db.Accounts[cur.User]
	if !stillExists || curAcct.Profile.Expires != 0 {
		dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		s.mu.Unlock()
		cancelAll(dropCancels)
		s.disconnectKeys(dropKeys)
		failCode(w, 401, contract.CodeMemberRevoked, "成员账号已失效")
		return
	}
	if curAcct.PasswordRevision != acct.PasswordRevision || curAcct.Hash != acct.Hash || curAcct.Salt != acct.Salt {
		s.mu.Unlock()
		failCode(w, 403, contract.CodeInvalidPassword, "密码已被修改，请使用新密码重新验证")
		return
	}
	until := commitNow + elevateLifetime
	cur.ElevatedUntil = until
	s.sessions[sid] = cur
	delete(s.throttle, "elev:"+sess.User)
	s.mu.Unlock()

	send(w, map[string]any{"ok": true, "elevatedUntil": until})
}

func (s *Server) changePassword(w http.ResponseWriter, sid string, in contract.Input, now int64) {
	select {
	case s.auth <- struct{}{}:
		defer func() { <-s.auth }()
	default:
		failCode(w, 429, contract.CodeRateLimited, "请稍后重试")
		return
	}
	if len(in.Password) < 12 || len(in.Password) > 256 {
		failCode(w, 403, contract.CodeInvalidPassword, "当前密码不正确")
		return
	}
	if len(in.NewPassword) < 12 || len(in.NewPassword) > 256 {
		fail(w, 400, "新密码长度需为 12 至 256 位")
		return
	}
	if in.NewPassword == in.Password {
		fail(w, 400, "新密码不能与当前密码相同")
		return
	}

	var dropKeys []string
	var dropCancels []context.CancelFunc
	s.mu.Lock()
	sess, ok := s.sessions[sid]
	if !ok || now >= sess.Until {
		if ok {
			dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		}
		s.mu.Unlock()
		cancelAll(dropCancels)
		s.disconnectKeys(dropKeys)
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期，请重新登录")
		return
	}
	user := sess.User
	if user == "admin" {
		s.mu.Unlock()
		fail(w, 403, "管理员密码由环境变量 LINKPORT_ADMIN_SHA256 控制，请在部署平台修改")
		return
	}
	if sess.DeviceID != "" && !s.deviceAliveLocked(sess.DeviceID, sess.AuthEpoch, user, now) {
		dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		s.mu.Unlock()
		cancelAll(dropCancels)
		s.disconnectKeys(dropKeys)
		failCode(w, 401, contract.CodeDeviceRevoked, "设备授权已失效")
		return
	}
	if !s.checkThrottleLocked("pwd:"+user, now) {
		s.mu.Unlock()
		failCode(w, 429, contract.CodeRateLimited, "尝试次数过多，请稍后重试")
		return
	}
	acct, exists := s.db.Accounts[user]
	if !exists || acct.Profile.Expires != 0 {
		dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		s.mu.Unlock()
		cancelAll(dropCancels)
		s.disconnectKeys(dropKeys)
		failCode(w, 401, contract.CodeMemberRevoked, "成员账号已失效")
		return
	}
	s.mu.Unlock()

	computed := password(in.Password, acct.Salt)
	if acct.Hash == "" || !equal(acct.Hash, computed) {
		failCode(w, 403, contract.CodeInvalidPassword, "当前密码不正确")
		return
	}

	newSalt := random(16)
	newHash := password(in.NewPassword, newSalt)
	revokeOthers := true
	if in.RevokeOthers != nil {
		revokeOthers = *in.RevokeOthers
	}

	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	checkNow := time.Now().Unix()
	s.mu.Lock()
	curSess, stillOK := s.sessions[sid]
	if !stillOK || checkNow >= curSess.Until || curSess.User != user {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期，请重新登录")
		return
	}
	if curSess.DeviceID != "" && !s.deviceAliveLocked(curSess.DeviceID, curSess.AuthEpoch, user, checkNow) {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeDeviceRevoked, "设备授权已失效")
		return
	}
	curAcct, stillExists := s.db.Accounts[user]
	if !stillExists || curAcct.Profile.Expires != 0 || curAcct.Hash != acct.Hash || curAcct.PasswordRevision != acct.PasswordRevision {
		s.mu.Unlock()
		failCode(w, 409, contract.CodeTxConflict, "账号状态已变更，请重试")
		return
	}
	keepDev := curSess.DeviceID
	d := s.next()
	curAcct.Salt = newSalt
	curAcct.Hash = newHash
	curAcct.Invitation = ""
	curAcct.PasswordRevision++
	d.Accounts[user] = curAcct
	if revokeOthers {
		for devID, dev := range d.Devices {
			if dev.User == user && (keepDev == "" || devID != keepDev) {
				delete(d.Devices, devID)
			}
		}
	}
	logMsg := "修改密码  " + user
	if revokeOthers {
		logMsg += "（已注销其他会话与设备）"
	}
	txCandidate := withLogEvent(d, logMsg)
	txBaseVer := s.stateVer
	s.mu.Unlock()

	var (
		revSess     int
		revDev      int
		newKey      string
		maxAge      int
		prevDevices map[string]deviceRecord
	)
	st, code, msg, committed := s.commitPreparedTx(
		"password",
		txCandidate,
		txBaseVer,
		func(commitNow int64) (int, string, string) {
			cs, ok := s.sessions[sid]
			if !ok || commitNow >= cs.Until || cs.User != user {
				return 401, contract.CodeSessionExpired, "登录已过期，请重新登录"
			}
			if cs.DeviceID != "" && !s.deviceAliveLocked(cs.DeviceID, cs.AuthEpoch, user, commitNow) {
				return 401, contract.CodeDeviceRevoked, "设备授权已失效"
			}
			ca, exists := s.db.Accounts[user]
			if !exists || ca.Profile.Expires != 0 {
				return 401, contract.CodeMemberRevoked, "成员账号已失效"
			}
			if ca.Hash != acct.Hash || ca.PasswordRevision != acct.PasswordRevision {
				return 409, contract.CodeTxConflict, "账号状态已变更，请重试"
			}
			prevDevices = s.db.Devices
			curSess = cs
			return 0, "", ""
		},
		func(commitNow int64) ([]string, []context.CancelFunc) {
			var disconnect []string
			var cancels []context.CancelFunc
			delete(s.throttle, "pwd:"+user)

			// Rotate the active session cookie and elevate after verifying the current password.
			newKey = random(32)
			newSID := digest(newKey)
			delete(s.sessions, sid)
			curSess.ElevatedUntil = commitNow + elevateLifetime
			s.sessions[newSID] = curSess
			for k, as := range s.appSessions {
				if as.MainSID == sid {
					as.MainSID = newSID
					s.appSessions[k] = as
				}
			}
			for k, tk := range s.tickets {
				if tk.MainSID == sid {
					tk.MainSID = newSID
					s.tickets[k] = tk
				}
			}
			for id, l := range s.leases {
				if l.Session == sid {
					l.Session = newSID
					s.leases[id] = l
				}
			}
			for gid, vg := range s.visitors {
				if vg.Session == sid {
					vg.Session = newSID
					s.visitors[gid] = vg
				}
			}
			for id, ar := range s.activeReqs {
				if ar.MainSID == sid {
					ar.MainSID = newSID
					s.activeReqs[id] = ar
				}
			}

			if revokeOthers {
				kd := curSess.DeviceID
				for devID, dev := range prevDevices {
					if dev.User == user && (kd == "" || devID != kd) {
						revDev++
						k, cn := s.disconnectDeviceLocked(devID)
						disconnect = append(disconnect, k...)
						cancels = append(cancels, cn...)
					}
				}
				for k, other := range s.sessions {
					if other.User != user || k == newSID {
						continue
					}
					if kd != "" && other.DeviceID == kd {
						continue
					}
					dk, dc := s.invalidateSessionLocked(k, false)
					disconnect = append(disconnect, dk...)
					cancels = append(cancels, dc...)
					revSess++
				}
				for id, l := range s.leases {
					if l.Owner != user {
						continue
					}
					if l.DeviceID != "" && l.DeviceID == kd {
						continue
					}
					if l.DeviceID == "" && l.Session == newSID {
						continue
					}
					k, cn := s.disconnectLeaseLocked(id)
					disconnect = append(disconnect, k...)
					cancels = append(cancels, cn...)
				}
				for gid, vg := range s.visitors {
					if vg.User != user {
						continue
					}
					if vg.DeviceID != "" && vg.DeviceID == kd {
						continue
					}
					if vg.DeviceID == "" && vg.Session == newSID {
						continue
					}
					delete(s.visitors, gid)
					disconnect = append(disconnect, "visitor:"+gid)
				}
				cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
					if ar.User != user {
						return false
					}
					_, alive := s.sessions[ar.MainSID]
					return !alive
				})...)
			}
			maxAge = int(curSess.Until - commitNow)
			if maxAge < 60 {
				maxAge = 60
			}
			return disconnect, cancels
		},
	)
	if !committed {
		if code == "TX_CONFLICT" {
			code = contract.CodeTxConflict
		}
		failCode(w, st, code, msg)
		return
	}

	s.setSessionCookie(w, newKey, maxAge)
	send(w, map[string]any{
		"ok":              true,
		"revokedSessions": revSess,
		"revokedDevices":  revDev,
	})
}
