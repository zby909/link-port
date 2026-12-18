package control

import (
	"context"
	"strings"

	"linkport/internal/contract"
)

func (s *Server) handleDeviceIssueLocked(sid, name string, admin bool, sess session, in contract.Input, now int64, res *actionResult) {
	if admin || sess.Kind != contract.SessionInteractive {
		res.statusCode, res.errCode, res.errMsg = 403, contract.CodeReauthRequired, "请使用成员交互登录状态绑定本机设备"
		return
	}
	if sess.DeviceID != "" {
		res.statusCode, res.errMsg = 409, "当前登录会话已绑定设备，请重新登录后再绑定新设备"
		return
	}
	devCount := 0
	for _, dev := range s.db.Devices {
		if dev.User == name && now < dev.IdleExpiresAt {
			devCount++
		}
	}
	if devCount >= maxDevicesPerUser {
		res.statusCode, res.errMsg = 409, "该账号绑定设备数量已达上限（8），请先解绑旧设备"
		return
	}
	devName := sanitizeDeviceName(in.DeviceName)
	devID := random(12)
	devToken := random(32)
	rec := deviceRecord{
		ID:            devID,
		User:          name,
		Name:          devName,
		TokenHash:     digest(devToken),
		CreatedAt:     now,
		LastUsedAt:    now,
		IdleExpiresAt: now + deviceIdleLifetime,
		AuthEpoch:     1,
	}
	d := s.next()
	// Prune expired devices for this user while saving.
	for oldID, oldDev := range d.Devices {
		if oldDev.User == name && now >= oldDev.IdleExpiresAt {
			delete(d.Devices, oldID)
		}
	}
	d.Devices[devID] = rec
	res.txCandidate = withLogEvent(d, "绑定设备  "+name+" / "+devName)
	res.txBaseVer = s.stateVer
	res.hasTxCandidate = true
	res.txRequireInteractive = true
	boundDevID := devID
	boundEpoch := rec.AuthEpoch
	res.txCommitHook = func(int64) ([]string, []context.CancelFunc) {
		// Bind current interactive session to this new DeviceID so tunnels started
		// right after login survive subsequent 12h device refreshes cleanly AND so
		// revoking this device immediately invalidates this desktop session.
		if curSess, ok := s.sessions[sid]; ok {
			curSess.DeviceID = boundDevID
			curSess.AuthEpoch = boundEpoch
			s.sessions[sid] = curSess
		}
		return nil, nil
	}
	res.payload = map[string]any{
		"deviceId":    devID,
		"deviceToken": devToken,
		"deviceName":  devName,
		"idleExpires": rec.IdleExpiresAt,
	}
}

func (s *Server) handleDeviceRevokeLocked(name string, admin bool, sess session, in contract.Input, now int64, res *actionResult) {
	targetID := strings.TrimSpace(in.DeviceID)
	if targetID == "" {
		targetID = strings.TrimSpace(in.ID)
	}
	dev, exists := s.db.Devices[targetID]
	if !exists || (!admin && dev.User != name) {
		res.statusCode, res.errMsg = 404, "设备不存在"
		return
	}
	// A device session may only revoke itself; revoking OTHER devices requires elevation.
	if !admin && sess.Kind == contract.SessionDevice && sess.DeviceID != targetID && !canMutateConfig(sess, now) {
		res.statusCode, res.errCode, res.errMsg = 403, contract.CodeReauthRequired, "撤销其他设备需要重新验证密码"
		return
	}
	// Immediately revoke in memory and stage snapshot; unlock BEFORE severing
	// live sockets and persisting to disk so emergency disconnect never waits on disk.
	d := s.next()
	delete(d.Devices, targetID)
	k, cn := s.disconnectDeviceLocked(targetID)
	res.disconnect = append(res.disconnect, k...)
	res.cancels = append(res.cancels, cn...)
	res.emergSnap, res.emergVer = s.stageStateLocked(d, "解绑设备  "+dev.User+" / "+dev.Name)
	res.hasEmergSnap = true
	res.emergSaveErrCode = contract.CodeStoppedNotPersisted
	res.emergSaveErrMsg = "设备已在内存立即切断，但持久化写入失败"
	res.payload = map[string]bool{"ok": true}
}
