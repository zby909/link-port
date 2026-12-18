package desktop

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"linkport/internal/contract"
)

func (a *App) supervisorLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.reconcileCh:
			a.reconcileOnce(ctx)
		case <-ticker.C:
			a.reconcileOnce(ctx)
		}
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

func (a *App) reconcileOnce(ctx context.Context) {
	a.mu.Lock()
	if a.shuttingDown || a.paused || a.needsLogin {
		a.mu.Unlock()
		return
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
	var st contract.Status
	if json.Unmarshal(body, &st) != nil {
		return
	}
	svcMap := make(map[string]contract.Service, len(st.Services))
	for _, s := range st.Services {
		svcMap[s.ID] = s
	}

	var deadPubs []*pubJob
	var deadVis []*visJob
	var checkVis []*visJob
	a.mu.Lock()
	if a.authGen == curGen {
		a.instanceID = st.InstanceID
		a.allowLegacyInstance = st.AllowLegacyInstance
		for id, job := range a.pubs {
			if !job.startedAt.Before(stateFetchedAt) {
				continue
			}
			svc, exists := svcMap[id]
			if !exists || svc.StopReason != "" || !svc.Active {
				delete(a.pubs, id)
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
	for _, job := range checkVis {
		_, hbCode, stopped := a.sendVisitorHeartbeat(ctx, job)
		if stopped {
			continue
		}
		if hbCode == 401 || hbCode == 403 || hbCode == 404 || hbCode == 410 {
			a.mu.Lock()
			isOwner := a.authGen == job.authGen && a.visitors[job.service.ID] == job
			if isOwner {
				delete(a.visitors, job.service.ID)
			}
			a.mu.Unlock()
			if isOwner {
				a.stopVisJob(job, nil, false)
			}
		}
	}

	for _, ap := range desiredPubs {
		a.reconcileOnePub(ctx, curGen, ap, desiredPubGen[ap.ServiceID], st.InstanceID, st.AllowLegacyInstance, svcMap)
	}
	for _, av := range desiredVis {
		a.reconcileOneVisitor(ctx, curGen, av, desiredVisGen[av.ServiceID], st.InstanceID, st.AllowLegacyInstance, svcMap)
	}
	a.notifySummary()
}

func (a *App) reconcileOnePub(ctx context.Context, authGen uint64, ap ApprovedPub, expectedSvcGen uint64, serverInstanceID string, allowLegacy bool, svcMap map[string]contract.Service) {
	now := time.Now().Unix()
	a.mu.Lock()
	if a.authGen != authGen || a.paused || a.shuttingDown || a.svcGen[ap.ServiceID] != expectedSvcGen {
		a.mu.Unlock()
		return
	}
	if !a.isApprovedPubLocked(ap.ServiceID, ap.LocalPort) {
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
	note := a.pubNotes[ap.ServiceID]
	if note.Blocked || note.NeedsOK || (note.NextRetry > 0 && now < note.NextRetry) {
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()

	svc, exists := svcMap[ap.ServiceID]
	if !exists {
		if err := a.updateConfig(func(cfg *Config) (bool, error) {
			a.mu.Lock()
			sameGen := a.authGen == authGen && a.svcGen[ap.ServiceID] == expectedSvcGen
			a.mu.Unlock()
			if !sameGen {
				return false, nil
			}
			cur, ok := cfg.ApprovedPubs[ap.ServiceID]
			if !ok || cur.Portal != ap.Portal || cur.Account != ap.Account {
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
	instOK, shouldBackfill := checkApprovedInstance(ap.InstanceID, serverInstanceID, allowLegacy)
	if !instOK {
		a.mu.Lock()
		if a.authGen == authGen {
			a.pubNotes[ap.ServiceID] = runtimeNote{
				Phase:   "待重新确认",
				Error:   "服务端实例已变更（例如从备份恢复），请打开控制台核对并重新手动启动",
				Code:    contract.CodeConfigChanged,
				NeedsOK: true,
			}
		}
		a.mu.Unlock()
		a.logger.Logf("服务 %s 所属服务端实例已变更，暂停自动拉起等待确认", svc.Alias)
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
		if a.authGen == authGen && a.svcGen[ap.ServiceID] == expectedSvcGen {
			cur := a.pubNotes[ap.ServiceID]
			if !cur.Blocked && !cur.NeedsOK {
				cur.RetryCount++
				cur.NextRetry = time.Now().Add(jitteredBackoff(cur.RetryCount - 1)).Unix()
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
	now := time.Now().Unix()
	a.mu.Lock()
	if a.authGen != authGen || a.paused || a.shuttingDown || a.svcGen[av.ServiceID] != expectedSvcGen {
		a.mu.Unlock()
		return
	}
	if !a.isApprovedVisitorLocked(av.ServiceID, av.BindPort) {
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
	note := a.visNotes[av.ServiceID]
	if note.Blocked || note.NeedsOK || (note.NextRetry > 0 && now < note.NextRetry) {
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()

	svc, exists := svcMap[av.ServiceID]
	if !exists {
		if err := a.updateConfig(func(cfg *Config) (bool, error) {
			a.mu.Lock()
			sameGen := a.authGen == authGen && a.svcGen[av.ServiceID] == expectedSvcGen
			a.mu.Unlock()
			if !sameGen {
				return false, nil
			}
			cur, ok := cfg.ApprovedVisitors[av.ServiceID]
			if !ok || cur.Portal != av.Portal || cur.Account != av.Account {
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
	instOK, shouldBackfill := checkApprovedInstance(av.InstanceID, serverInstanceID, allowLegacy)
	if !instOK {
		a.mu.Lock()
		if a.authGen == authGen {
			a.visNotes[av.ServiceID] = runtimeNote{
				Phase:   "待重新确认",
				Error:   "服务端实例已变更，请重新手动建立 TCP 映射",
				Code:    contract.CodeConfigChanged,
				NeedsOK: true,
			}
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
		if a.authGen == authGen {
			a.visNotes[av.ServiceID] = runtimeNote{
				Phase:     "等待目标上线",
				NextRetry: time.Now().Add(15 * time.Second).Unix(),
			}
		}
		a.mu.Unlock()
		return
	}

	_, code := a.startVisitorWithGen(ctx, contract.Input{
		ID:       av.ServiceID,
		BindPort: av.BindPort,
		Auto:     true,
	}, false, &authGen, &expectedSvcGen)
	if code != 200 {
		a.mu.Lock()
		if a.authGen == authGen && a.svcGen[av.ServiceID] == expectedSvcGen {
			cur := a.visNotes[av.ServiceID]
			if !cur.Blocked && !cur.NeedsOK {
				cur.RetryCount++
				cur.NextRetry = time.Now().Add(jitteredBackoff(cur.RetryCount - 1)).Unix()
				a.visNotes[av.ServiceID] = cur
			}
		}
		a.mu.Unlock()
	}
}
