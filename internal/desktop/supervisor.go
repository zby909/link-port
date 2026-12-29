package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"linkport/internal/contract"
)

const supervisorInterval = 15 * time.Second

func (n *runtimeNote) retryAfter(delay time.Duration) {
	n.retryAt = time.Now().Add(delay)
	n.NextRetry = n.retryAt.Unix()
}

func (n runtimeNote) retryDeadline() time.Time {
	if n.retryAt.IsZero() && n.NextRetry > 0 {
		return time.Unix(n.NextRetry, 0)
	}
	return n.retryAt
}

func (a *App) nextSupervisorDelay(now time.Time) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	delay := supervisorInterval
	if a.paused || a.needsLogin || a.shuttingDown {
		return delay
	}
	if a.verifyActive && !a.verification.retryAt.IsZero() {
		delay = min(delay, a.verification.retryAt.Sub(now))
	}
	for _, notes := range []map[string]runtimeNote{a.pubNotes, a.visNotes} {
		for _, n := range notes {
			if !n.Blocked && !n.NeedsOK && n.NextRetry > 0 {
				delay = min(delay, n.retryDeadline().Sub(now))
			}
		}
	}
	return max(250*time.Millisecond, delay)
}

func (a *App) supervisorLoop(ctx context.Context) {
	timer := time.NewTimer(a.nextSupervisorDelay(time.Now()))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.reconcileCh:
		case <-timer.C:
		}
		a.reconcileOnce(ctx)
		timer.Reset(a.nextSupervisorDelay(time.Now()))
	}
}

// checkApprovedInstance enforces cross-instance isolation for auto-start entries.
//   - If an approval already records savedID, it MUST match a non-empty serverID
//     (never silently downgrade when talking to an older server lacking instanceId).
//   - If savedID is empty (pre-3.3.0 config), only an in-place migrated instance
//     (allowLegacy == true && serverID != "") may adopt it once and immediately
//     backfill serverID; brand-new and restored instances require re-approval.
func checkApprovedInstance(savedID, serverID string, allowLegacy bool) (ok bool, shouldBackfill bool) {
	if savedID != "" {
		return serverID != "" && savedID == serverID, false
	}
	if allowLegacy && serverID != "" {
		return true, true
	}
	return false, false
}

// Accept an explicit empty array (authoritative deletion), never missing or
// null services. Validate all entries before using even one to reap local jobs.
func decodeStatusSnapshot(body []byte, user string) (contract.Status, map[string]contract.Service, bool) {
	// Struct unmarshalling alone accepts "Services" and silently takes the
	// last of duplicate keys. Neither is an authoritative empty inventory.
	dec := json.NewDecoder(bytes.NewReader(body))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return contract.Status{}, nil, false
	}
	var st contract.Status
	seen := make(map[string]bool)
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return contract.Status{}, nil, false
		}
		seen[name] = true
		switch name {
		case "me":
			err = dec.Decode(&st.Me)
		case "services":
			err = dec.Decode(&st.Services)
		case "instanceId":
			err = dec.Decode(&st.InstanceID)
		case "allowLegacyInstance":
			err = dec.Decode(&st.AllowLegacyInstance)
		default:
			var discard json.RawMessage
			err = dec.Decode(&discard)
		}
		if err != nil {
			return contract.Status{}, nil, false
		}
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') || len(bytes.TrimSpace(body[dec.InputOffset():])) != 0 {
		return contract.Status{}, nil, false
	}
	if user == "" || st.Me.Name != user || st.Services == nil {
		return contract.Status{}, nil, false
	}
	services := make(map[string]contract.Service, len(st.Services))
	for _, svc := range st.Services {
		_, duplicate := services[svc.ID]
		if duplicate || !svc.Valid() || !contract.ValidEmail(svc.Owner) || (svc.Owner != user && !svc.Shared) ||
			(svc.StopReason != "" && svc.StopReason != contract.StopReasonAdmin && svc.StopReason != contract.StopReasonUser) {
			return contract.Status{}, nil, false
		}
		services[svc.ID] = svc
	}
	return st, services, true
}

func (a *App) reconcileOnce(ctx context.Context) {
	a.mu.Lock()
	if a.shuttingDown || a.paused || a.needsLogin {
		a.mu.Unlock()
		return
	}
	// Consume due timers once, even when authentication or /state fails. An
	// overdue retry must not turn a Portal outage into a 250ms polling loop.
	started := time.Now()
	a.expireClaimsLocked(started)
	// Consume only the deadline. A failed /state must leave the jobs queued
	// for the next successful snapshot without spinning on an overdue timer.
	if !a.verification.retryAt.After(started) {
		a.verification.retryAt = time.Time{}
	}
	for _, notes := range []map[string]runtimeNote{a.pubNotes, a.visNotes} {
		for id, n := range notes {
			if n.NextRetry > 0 && !n.retryDeadline().After(started) {
				n.retryAt, n.NextRetry = time.Time{}, 0
				notes[id] = n
			}
		}
	}
	hasDev := a.hasDevice
	hasDevSess := a.hasDeviceSess
	exp := a.deviceSessExpires
	authGen := a.authGen
	hasRunning := len(a.pubs) > 0 || len(a.visitors) > 0
	a.mu.Unlock()

	now := time.Now().Unix()
	// Proactively refresh device session 2h before 12h expiry without interrupting tunnels.
	if hasDev && (!hasDevSess || (exp > 0 && exp-now < 2*3600)) {
		if err := a.EnsureAuthenticated(ctx); err != nil {
			return
		}
	}

	a.mu.Lock()
	if a.shuttingDown || a.paused || a.needsLogin || a.authGen != authGen {
		a.mu.Unlock()
		return
	}
	// Background auto-recovery MUST require an active device session and NEVER
	// fall back to an interactive CookieJar (prevents revoked devices from auto-recovering).
	var client *http.Client
	var cookieGen uint64
	usedInteractive := false
	curGen := a.authGen
	canAutoStart := a.hasDevice && a.hasDeviceSess && !a.needsLogin
	if canAutoStart {
		client = a.deviceClient
		cookieGen = a.devCookieGen.Load()
	} else if hasRunning && a.hasInteractive {
		// Allow reaping server-stopped manual jobs while interactive-only session is active,
		// without auto-starting ApprovedPubs/ApprovedVisitors.
		client = a.interactiveClient
		cookieGen = a.intCookieGen.Load()
		usedInteractive = true
	}
	user := a.user
	if client == nil || user == "" {
		a.mu.Unlock()
		return
	}
	var desiredPubs []ApprovedPub
	desiredPubGen := map[string]uint64{}
	var desiredVis []ApprovedVisitor
	desiredVisGen := map[string]uint64{}
	if canAutoStart {
		for _, ap := range a.cfg.ApprovedPubs {
			if ap.Portal == a.portal && ap.Account == user && !a.suppressedPub[ap.ServiceID] {
				desiredPubs = append(desiredPubs, ap)
				desiredPubGen[ap.ServiceID] = a.svcGen[ap.ServiceID]
			}
		}
		for _, av := range a.cfg.ApprovedVisitors {
			if av.Portal == a.portal && av.Account == user && av.BindPort > 0 && !a.suppressedVis[av.ServiceID] {
				desiredVis = append(desiredVis, av)
				desiredVisGen[av.ServiceID] = a.svcGen[av.ServiceID]
			}
		}
	}
	hasRunning = len(a.pubs) > 0 || len(a.visitors) > 0
	pauseGen := a.pauseGen
	if !hasRunning {
		a.verifyActive = false
		a.verification = verificationBatch{epoch: a.verification.epoch + 1}
	}
	a.mu.Unlock()

	if len(desiredPubs) == 0 && len(desiredVis) == 0 && !hasRunning {
		a.notifySummary()
		return
	}

	stateFetchedAt := time.Now()
	sessionRecovered := false
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	body, code := a.postWithClient(rctx, client, "state", contract.Input{})
	cancel()
	if code == 401 {
		ae := parseAPIError(body)
		if isTerminalAuthCode(ae.Code) {
			a.revokeLocalAuthGen(curGen, ae.Code, ae.Error)
			return
		}
		if ae.Code == "" || ae.Code == contract.CodeSessionExpired {
			rotated, canceled := a.waitAndCheckRotatedClient(ctx, curGen, client, usedInteractive, cookieGen)
			if canceled {
				return
			}
			if rotated != nil {
				client = rotated
				stateFetchedAt = time.Now()
				rctxRot, cancelRot := context.WithTimeout(ctx, 10*time.Second)
				body, code = a.postWithClient(rctxRot, client, "state", contract.Input{})
				cancelRot()
			}
		}
	}
	if code == 401 {
		ae := parseAPIError(body)
		if isTerminalAuthCode(ae.Code) {
			a.revokeLocalAuthGen(curGen, ae.Code, ae.Error)
			return
		}
		if hasDev && (ae.Code == "" || ae.Code == contract.CodeSessionExpired) {
			if err := a.EnsureAuthenticated(ctx); err != nil {
				return
			}
			sessionRecovered = true
			a.mu.Lock()
			if a.authGen != curGen || a.shuttingDown || a.paused || a.needsLogin || !a.hasDevice || !a.hasDeviceSess {
				a.mu.Unlock()
				return
			}
			client = a.deviceClient
			a.mu.Unlock()
			stateFetchedAt = time.Now()
			rctx2, cancel2 := context.WithTimeout(ctx, 10*time.Second)
			body, code = a.postWithClient(rctx2, client, "state", contract.Input{})
			cancel2()
		}
	}
	if code != 200 {
		a.notifySummary()
		return
	}
	st, svcMap, valid := decodeStatusSnapshot(body, user)
	if !valid {
		a.logger.Logf("控制台状态快照不完整或账号不匹配，跳过本轮清理与协调")
		return
	}

	var deadPubs []*pubJob
	var deadVis []*visJob
	var checkVis []*visJob
	a.mu.Lock()
	if a.authGen != curGen || a.paused || a.pauseGen != pauseGen || a.shuttingDown {
		a.mu.Unlock()
		return
	}
	a.instanceID = st.InstanceID
	a.allowLegacyInstance = st.AllowLegacyInstance
	a.observeProbeInventoryLocked(svcMap, stateFetchedAt)
	for id, job := range a.pubs {
		if !job.startedAt.Before(stateFetchedAt) {
			continue
		}
		svc, exists := svcMap[id]
		if !exists || svc.StopReason != "" || (!svc.Active && !svc.Online) {
			a.removePublisherLocked(id)
			deadPubs = append(deadPubs, job)
			if exists && svc.StopReason != "" {
				msg := "服务已被停止，需手动恢复后再启动"
				errCode := contract.CodeUserStopped
				if svc.StopReason == contract.StopReasonAdmin {
					msg = "服务已被管理员强制停止，需手动恢复"
					errCode = contract.CodeAdminStopped
				}
				a.pubNotes[id] = runtimeNote{Phase: "已暂停", Error: msg, Code: errCode, Blocked: true}
			}
		}
	}
	for id, job := range a.visitors {
		if !job.startedAt.Before(stateFetchedAt) {
			continue
		}
		svc, exists := svcMap[id]
		if !exists || !svc.Online || svc.StopReason != "" {
			delete(a.visitors, id)
			deadVis = append(deadVis, job)
		} else if sessionRecovered {
			checkVis = append(checkVis, job)
		}
	}
	a.mu.Unlock()

	for _, job := range deadPubs {
		a.logger.Logf("检测到隧道 %s 服务端租约已失效或停止，正在清理旧连接", job.service.Alias)
		a.stopPubJob(job, nil, false)
	}
	for _, job := range deadVis {
		a.logger.Logf("检测到远程 TCP 映射 %s 目标已离线或失效，正在清理旧连接", job.service.Alias)
		a.stopVisJob(job, nil, false)
	}
	a.verifyJobs(ctx, nil, checkVis)

	for _, ap := range desiredPubs {
		a.reconcileOnePub(ctx, curGen, ap, desiredPubGen[ap.ServiceID], st.InstanceID, st.AllowLegacyInstance, svcMap)
	}
	for _, av := range desiredVis {
		a.reconcileOneVisitor(ctx, curGen, av, desiredVisGen[av.ServiceID], st.InstanceID, st.AllowLegacyInstance, svcMap)
	}
	a.notifySummary()
}

func (a *App) reconcileOnePub(ctx context.Context, authGen uint64, ap ApprovedPub, expectedSvcGen uint64, serverInstanceID string, allowLegacy bool, svcMap map[string]contract.Service) {
	a.mu.Lock()
	if a.authGen != authGen || a.paused || a.shuttingDown || a.svcGen[ap.ServiceID] != expectedSvcGen {
		a.mu.Unlock()
		return
	}
	if !a.isApprovedPubLocked(ap.ServiceID, ap.LocalPort) || a.cfg.ApprovedPubs[ap.ServiceID] != ap {
		a.mu.Unlock()
		return
	}
	instOK, shouldBackfill := checkApprovedInstance(ap.InstanceID, serverInstanceID, allowLegacy)
	if !instOK {
		a.pubNotes[ap.ServiceID] = runtimeNote{
			Phase: "待重新确认", Code: contract.CodeConfigChanged, NeedsOK: true,
			Error: "服务端实例缺失或已变更，请打开控制台核对并重新手动启动",
		}
		a.mu.Unlock()
		return
	}
	if job := a.pubs[ap.ServiceID]; job != nil && !job.handle.Done() {
		a.mu.Unlock()
		return
	}
	if _, starting := a.startingPubPorts[ap.ServiceID]; starting {
		a.mu.Unlock()
		return
	}
	svc, exists := svcMap[ap.ServiceID]
	startPauseGen := a.pauseGen
	note := a.pubNotes[ap.ServiceID]
	if exists && (note.Blocked || note.NeedsOK || note.retryDeadline().After(time.Now())) {
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()
	if !exists {
		if err := a.updateConfig(func(cfg *Config) (bool, error) {
			a.mu.Lock()
			sameGen := a.authGen == authGen && a.svcGen[ap.ServiceID] == expectedSvcGen
			a.mu.Unlock()
			if !sameGen {
				return false, nil
			}
			cur, ok := cfg.ApprovedPubs[ap.ServiceID]
			if !ok || cur != ap {
				return false, nil
			}
			delete(cfg.ApprovedPubs, ap.ServiceID)
			return true, nil
		}); err != nil {
			a.logger.Logf("警告：移除已删除服务 %s 的自启记录失败：%v", ap.Alias, err)
		}
		a.mu.Lock()
		if a.authGen == authGen {
			delete(a.pubNotes, ap.ServiceID)
		}
		a.mu.Unlock()
		a.logger.Logf("服务 %s 已删除，已移出自动挂机清单", ap.Alias)
		return
	}
	if svc.StopReason != "" {
		msg := "服务已被停止，需手动恢复后再启动"
		code := contract.CodeUserStopped
		if svc.StopReason == contract.StopReasonAdmin {
			msg = "服务已被管理员强制停止，需手动恢复"
			code = contract.CodeAdminStopped
		}
		a.mu.Lock()
		if a.authGen == authGen {
			a.pubNotes[ap.ServiceID] = runtimeNote{Phase: "已暂停", Error: msg, Code: code, Blocked: true}
		}
		a.mu.Unlock()
		return
	}
	if svc.Port != ap.LocalPort || svc.EffectiveProtocol() != ap.Protocol || svc.Shared != ap.Shared || svc.RewriteLocal != ap.RewriteLocal || (ap.ControlRevision != 0 && svc.ControlRevision != 0 && svc.ControlRevision != ap.ControlRevision) {
		a.mu.Lock()
		if a.authGen == authGen {
			a.pubNotes[ap.ServiceID] = runtimeNote{
				Phase:   "待重新确认",
				Error:   "服务端配置已变更，请打开控制台核对并手动启动",
				Code:    contract.CodeConfigChanged,
				NeedsOK: true,
			}
		}
		a.mu.Unlock()
		a.logger.Logf("服务 %s 配置已变更，暂停自动拉起等待确认", svc.Alias)
		return
	}
	if shouldBackfill {
		if err := a.updateConfig(func(cfg *Config) (bool, error) {
			cur, ok := cfg.ApprovedPubs[ap.ServiceID]
			if !ok || cur.InstanceID != "" || cur.Portal != ap.Portal || cur.Account != ap.Account {
				return false, nil
			}
			cur.InstanceID = serverInstanceID
			cfg.ApprovedPubs[ap.ServiceID] = cur
			return true, nil
		}); err != nil {
			a.logger.Logf("警告：回填服务 %s 实例标识失败：%v", svc.Alias, err)
			return
		}
	}

	_, code := a.startPublishWithGen(ctx, contract.Input{
		ID:              ap.ServiceID,
		Port:            ap.LocalPort,
		ControlRevision: ap.ControlRevision,
		Auto:            true,
	}, false, &authGen, &expectedSvcGen)
	if code != 200 {
		a.mu.Lock()
		if a.authGen == authGen && a.pauseGen == startPauseGen && a.svcGen[ap.ServiceID] == expectedSvcGen {
			cur := a.pubNotes[ap.ServiceID]
			if !cur.Blocked && !cur.NeedsOK {
				cur.RetryCount++
				cur.retryAfter(jitteredBackoff(cur.RetryCount - 1))
				if cur.Phase == "" {
					cur.Phase = "等待重连"
				}
				a.pubNotes[ap.ServiceID] = cur
			}
		}
		a.mu.Unlock()
	}
}

func (a *App) reconcileOneVisitor(ctx context.Context, authGen uint64, av ApprovedVisitor, expectedSvcGen uint64, serverInstanceID string, allowLegacy bool, svcMap map[string]contract.Service) {
	a.mu.Lock()
	if a.authGen != authGen || a.paused || a.shuttingDown || a.svcGen[av.ServiceID] != expectedSvcGen {
		a.mu.Unlock()
		return
	}
	if !a.isApprovedVisitorLocked(av.ServiceID, av.BindPort) || a.cfg.ApprovedVisitors[av.ServiceID] != av {
		a.mu.Unlock()
		return
	}
	instOK, shouldBackfill := checkApprovedInstance(av.InstanceID, serverInstanceID, allowLegacy)
	if !instOK {
		a.visNotes[av.ServiceID] = runtimeNote{
			Phase: "待重新确认", Code: contract.CodeConfigChanged, NeedsOK: true,
			Error: "服务端实例缺失或已变更，请重新手动建立 TCP 映射",
		}
		a.mu.Unlock()
		return
	}
	if job := a.visitors[av.ServiceID]; job != nil && !job.handle.Done() {
		a.mu.Unlock()
		return
	}
	if _, starting := a.startingVisPorts[av.ServiceID]; starting {
		a.mu.Unlock()
		return
	}
	svc, exists := svcMap[av.ServiceID]
	if exists && !av.matchesTarget(svc) {
		a.visNotes[av.ServiceID] = visitorTargetChanged()
		a.mu.Unlock()
		return
	}
	startPauseGen := a.pauseGen
	note := a.visNotes[av.ServiceID]
	if exists && (note.Blocked || note.NeedsOK || note.retryDeadline().After(time.Now())) {
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()

	if !exists {
		if err := a.updateConfig(func(cfg *Config) (bool, error) {
			a.mu.Lock()
			sameGen := a.authGen == authGen && a.svcGen[av.ServiceID] == expectedSvcGen
			a.mu.Unlock()
			if !sameGen {
				return false, nil
			}
			cur, ok := cfg.ApprovedVisitors[av.ServiceID]
			if !ok || cur != av {
				return false, nil
			}
			delete(cfg.ApprovedVisitors, av.ServiceID)
			return true, nil
		}); err != nil {
			a.logger.Logf("警告：移除已删除 TCP 映射 %s 的自启记录失败：%v", av.Alias, err)
		}
		a.mu.Lock()
		if a.authGen == authGen {
			delete(a.visNotes, av.ServiceID)
		}
		a.mu.Unlock()
		return
	}
	if shouldBackfill {
		if err := a.updateConfig(func(cfg *Config) (bool, error) {
			cur, ok := cfg.ApprovedVisitors[av.ServiceID]
			if !ok || cur.InstanceID != "" || cur.Portal != av.Portal || cur.Account != av.Account {
				return false, nil
			}
			cur.InstanceID = serverInstanceID
			cfg.ApprovedVisitors[av.ServiceID] = cur
			return true, nil
		}); err != nil {
			a.logger.Logf("警告：回填 TCP 映射 %s 实例标识失败：%v", av.Alias, err)
			return
		}
	}
	if !svc.Online || svc.StopReason != "" {
		a.mu.Lock()
		if a.authGen == authGen && a.svcGen[av.ServiceID] == expectedSvcGen && a.pauseGen == startPauseGen && a.isApprovedVisitorLocked(av.ServiceID, av.BindPort) {
			n := runtimeNote{Phase: "等待目标上线"}
			n.retryAfter(supervisorInterval)
			a.visNotes[av.ServiceID] = n
		}
		a.mu.Unlock()
		return
	}

	_, code := a.startVisitorWithGen(ctx, contract.Input{
		ID:       av.ServiceID,
		BindPort: av.BindPort,
		Auto:     true,
	}, false, &authGen, &expectedSvcGen, nil)
	if code != 200 {
		a.mu.Lock()
		if a.authGen == authGen && a.pauseGen == startPauseGen && a.svcGen[av.ServiceID] == expectedSvcGen {
			cur := a.visNotes[av.ServiceID]
			if !cur.Blocked && !cur.NeedsOK {
				cur.RetryCount++
				cur.retryAfter(jitteredBackoff(cur.RetryCount - 1))
				a.visNotes[av.ServiceID] = cur
			}
		}
		a.mu.Unlock()
	}
}
