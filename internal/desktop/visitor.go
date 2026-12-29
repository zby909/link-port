package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
)

// Desktop-only confirmation snapshot. The Portal receives only the service ID.
type visitorTarget struct {
	Owner    string  `json:"expectedOwner"`
	Port     int     `json:"expectedPort"`
	Protocol string  `json:"expectedProtocol"`
	Revision *uint64 `json:"expectedControlRevision"`
}

func (t visitorTarget) matches(s contract.Service) bool {
	return t.Owner == s.Owner && t.Port == s.Port && t.Protocol == s.Protocol &&
		(t.Revision == nil || *t.Revision == s.ControlRevision)
}

func validVisitorTarget(svc contract.Service) bool {
	return svc.Valid() && svc.Owner != "" && svc.EffectiveProtocol() == contract.ProtocolTCP
}

// Stop/resume can change ControlRevision without changing the approved TCP endpoint.
func (av ApprovedVisitor) matchesTarget(svc contract.Service) bool {
	return av.ServiceID == svc.ID && av.Owner != "" && av.TargetPort > 0 && av.Protocol == contract.ProtocolTCP &&
		svc.Owner == av.Owner && svc.Port == av.TargetPort && svc.EffectiveProtocol() == contract.ProtocolTCP
}

func (a *App) visitorApprovalLocked(svc contract.Service, bindPort int) ApprovedVisitor {
	return ApprovedVisitor{
		ServiceID: svc.ID, Alias: svc.Alias, Account: a.user, Portal: a.portal, InstanceID: a.instanceID,
		Owner: svc.Owner, TargetPort: svc.Port, Protocol: svc.EffectiveProtocol(), BindPort: bindPort,
	}
}

func visitorTargetChanged() runtimeNote {
	return runtimeNote{Phase: "待重新确认", Error: "远端 TCP 目标已变更或尚未确认，请刷新后重新确认所有者、端口和协议", Code: contract.CodeConfigChanged, NeedsOK: true}
}

func (a *App) startVisitor(ctx context.Context, in contract.Input, userInitiated bool) ([]byte, int) {
	return a.startVisitorWithGen(ctx, in, userInitiated, nil, nil, nil)
}

func (a *App) startVisitorWithGen(ctx context.Context, in contract.Input, userInitiated bool, expectAuthGen, expectSvcGen *uint64, expected *visitorTarget) ([]byte, int) {
	if ctx.Err() != nil {
		return rejected("接入已取消")
	}
	if in.ID == "" {
		return rejected("请选择要接入的在线 TCP 服务")
	}
	if in.BindPort < 0 || in.BindPort > 65535 {
		return rejected("本地映射端口应为 0（自动）或 1 至 65535")
	}

	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return rejected("程序正在退出")
	}
	if expectAuthGen != nil && a.authGen != *expectAuthGen {
		a.mu.Unlock()
		return rejected("账号会话已切换，跳过旧协调任务")
	}
	if err := a.checkPortConflictLocked(in.BindPort, "vis", in.ID); err != nil {
		a.mu.Unlock()
		return rejected(err.Error())
	}
	if _, busy := a.startingVisPorts[in.ID]; busy {
		a.mu.Unlock()
		return rejectedCode(409, "", "该 TCP 映射正在建立中")
	}
	cs := a.captureClientLocked(false)
	client, authGen := cs.client, cs.authGen
	if client == nil {
		a.mu.Unlock()
		return rejectedCode(401, contract.CodeSessionExpired, "请先登录")
	}
	if userInitiated {
		a.paused = false
		a.svcGen[in.ID]++
		a.forgetProbeLocked(in.ID)
		a.wakeProbesLocked()
		delete(a.pendingClaims, in.ID)
		// Do NOT clear suppressedVis here: a manual temporary connect (or a failed
		// connect) must bypass suppression for this call only, without reactivating
		// a stale fixed-port ApprovedVisitor left behind by a prior save failure.
	} else {
		if a.paused || a.needsLogin || !a.hasDevice || !a.hasDeviceSess {
			a.mu.Unlock()
			return rejected("后台自动恢复已暂停或未绑定设备")
		}
		if expectSvcGen != nil && a.svcGen[in.ID] != *expectSvcGen {
			a.mu.Unlock()
			return rejected("远程 TCP 映射已由用户主动断开，跳过旧协调任务")
		}
		if !a.isApprovedVisitorLocked(in.ID, in.BindPort) {
			a.mu.Unlock()
			return rejected("远程 TCP 映射已移出当前账号自动恢复清单")
		}
	}
	approval := a.cfg.ApprovedVisitors[in.ID]
	startPauseGen := a.pauseGen
	startSvcGen := a.svcGen[in.ID]
	startAppGen := a.visApproveGen[in.ID]
	prevRetry := 0
	if !userInitiated {
		prevRetry = a.visNotes[in.ID].RetryCount
	}
	a.jobSeq++
	jobGen := a.jobSeq
	ctx, cancel := context.WithCancel(context.Background())
	a.startingVisCancels[in.ID] = cancel
	a.startingVisPorts[in.ID] = in.BindPort
	a.visNotes[in.ID] = runtimeNote{Phase: "正在申请 TCP 接入", RetryCount: prevRetry}
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		if _, starting := a.startingVisCancels[in.ID]; starting {
			cancel()
			delete(a.startingVisCancels, in.ID)
		}
		delete(a.startingVisPorts, in.ID)
		a.mu.Unlock()
	}()

	data, code := a.postWithClient(ctx, client, "connect", contract.Input{ID: in.ID})
	if code == 401 {
		ae := parseAPIError(data)
		if isTerminalAuthCode(ae.Code) {
			a.revokeLocalAuthGen(authGen, ae.Code, ae.Error)
			return data, code
		}
		if ae.Code == "" || ae.Code == contract.CodeSessionExpired {
			if rotated, canceled := a.waitAndCheckRotatedClient(ctx, authGen, client, cs.usedInteractive, cs.cookieGen); canceled {
				return data, code
			} else if rotated != nil {
				client = rotated
				data, code = a.postWithClient(ctx, client, "connect", contract.Input{ID: in.ID})
				ae = parseAPIError(data)
				if code == 401 && isTerminalAuthCode(ae.Code) {
					a.revokeLocalAuthGen(authGen, ae.Code, ae.Error)
					return data, code
				}
			}
		}
		if code == 401 && (ae.Code == "" || ae.Code == contract.CodeSessionExpired) {
			a.mu.Lock()
			canRefresh := a.hasDevice && a.authGen == authGen
			a.mu.Unlock()
			if canRefresh && a.EnsureAuthenticated(ctx) == nil {
				a.mu.Lock()
				if a.authGen != authGen || !a.hasDeviceSess {
					a.mu.Unlock()
					return rejected("会话已变化，接入已取消")
				}
				client = a.deviceClient
				a.mu.Unlock()
				data, code = a.postWithClient(ctx, client, "connect", contract.Input{ID: in.ID})
			}
		}
	}
	if code != 200 {
		ae := parseAPIError(data)
		a.mu.Lock()
		if a.authGen == authGen && a.pauseGen == startPauseGen && a.svcGen[in.ID] == startSvcGen && ctx.Err() == nil {
			a.visNotes[in.ID] = runtimeNote{Phase: "接入失败", Error: ae.Error, Code: ae.Code, RetryCount: prevRetry}
		}
		a.mu.Unlock()
		a.notifySummary()
		return data, code
	}

	var vg contract.VisitorGrant
	grantErr := json.Unmarshal(data, &vg)
	if grantErr != nil || vg.GrantID == "" || vg.Service.ID != in.ID || !validVisitorTarget(vg.Service) ||
		(expected != nil && !expected.matches(vg.Service)) || (!userInitiated && !approval.matchesTarget(vg.Service)) {
		a.disconnectVisitorAsync(client, vg.GrantID)
		note := visitorTargetChanged()
		a.mu.Lock()
		if a.authGen == authGen && a.pauseGen == startPauseGen && a.svcGen[in.ID] == startSvcGen && a.visApproveGen[in.ID] == startAppGen {
			a.visNotes[in.ID] = note
		}
		a.mu.Unlock()
		a.notifySummary()
		return rejectedCode(409, note.Code, note.Error)
	}
	if vg.FRPToken == "" || vg.SecretKey == "" {
		a.disconnectVisitorAsync(client, vg.GrantID)
		return rejected("服务端返回的 TCP 接入授权无效")
	}

	// Approval can be cancelled or replaced while connect or FRP is in flight.
	staleApproval := func() bool {
		return !userInitiated && (a.visApproveGen[in.ID] != startAppGen || !a.isApprovedVisitorLocked(in.ID, in.BindPort) || a.cfg.ApprovedVisitors[in.ID] != approval)
	}
	a.mu.Lock()
	if a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen || staleApproval() {
		a.mu.Unlock()
		a.disconnectVisitorAsync(client, vg.GrantID)
		return rejected("会话或状态已变化")
	}
	oldVis := a.visitors[in.ID]
	delete(a.visitors, in.ID)
	a.mu.Unlock()
	if oldVis != nil {
		a.stopVisJob(oldVis, client, true)
	}

	job := &visJob{
		service:   vg.Service,
		gen:       jobGen,
		authGen:   authGen,
		grantID:   vg.GrantID,
		token:     vg.FRPToken,
		startedAt: time.Now(),
		cancel:    cancel,
	}

	h, err := tunnel.StartVisitor(tunnel.VisitorOptions{
		Context:    ctx,
		PortalURL:  a.portal,
		GrantID:    vg.GrantID,
		ServiceID:  vg.Service.ID,
		FRPUser:    vg.FRPUser,
		FRPToken:   vg.FRPToken,
		ServerUser: vg.ServerUser,
		ServerName: vg.ServerName,
		SecretKey:  vg.SecretKey,
		BindPort:   in.BindPort,
		CheckPort: func(actualPort int) error {
			a.mu.Lock()
			defer a.mu.Unlock()
			if ctx.Err() != nil {
				return errors.New("TCP 映射已取消")
			}
			if err := a.checkPortConflictLocked(actualPort, "vis", in.ID); err != nil {
				return err
			}
			if a.visitors[in.ID] == job {
				job.bindPort = actualPort
				return nil
			}
			if _, stillStarting := a.startingVisPorts[in.ID]; stillStarting {
				a.startingVisPorts[in.ID] = actualPort
				return nil
			}
			return errors.New("TCP 映射已取消")
		},
		OnStatusChange: func(st tunnel.Status) {
			a.mu.Lock()
			if a.visitors[in.ID] == job && st.BindAddr != "" {
				job.bindAddr = st.BindAddr
				if _, portStr, ok := strings.Cut(st.BindAddr, ":"); ok {
					_, _ = fmt.Sscanf(portStr, "%d", &job.bindPort)
				}
			}
			a.mu.Unlock()
			a.notifySummary()
		},
		OnStop: func() {
			a.onVisFinished(job, client)
		},
	})
	if err != nil {
		a.disconnectVisitorAsync(client, vg.GrantID)
		a.mu.Lock()
		if a.authGen == authGen && a.pauseGen == startPauseGen && a.svcGen[in.ID] == startSvcGen {
			a.visNotes[in.ID] = runtimeNote{Phase: "映射失败", Error: err.Error(), RetryCount: prevRetry}
		}
		a.mu.Unlock()
		a.notifySummary()
		return rejected("建立本地 TCP 映射失败：" + err.Error())
	}

	st := h.Status()
	var saveApproval *ApprovedVisitor
	a.mu.Lock()
	job.handle = h
	job.bindAddr = st.BindAddr
	if _, portStr, ok := strings.Cut(st.BindAddr, ":"); ok {
		_, _ = fmt.Sscanf(portStr, "%d", &job.bindPort)
	}
	if ctx.Err() != nil || !h.Status().Running || a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen || staleApproval() {
		a.mu.Unlock()
		a.stopVisJob(job, client, true)
		return rejected("会话或状态已变化")
	}
	delete(a.startingVisCancels, in.ID) // job now owns cancel
	a.visitors[in.ID] = job
	delete(a.visNotes, in.ID)
	// Fixed port visitors can opt in to auto-restore; port=0 ephemeral maps are never auto-restored.
	if userInitiated && in.BindPort > 0 && a.hasDevice && a.user != "" {
		wantAuto := false
		if in.AutoStart != nil {
			wantAuto = *in.AutoStart
		}
		if wantAuto && a.visApproveGen[in.ID] == startAppGen {
			av := a.visitorApprovalLocked(vg.Service, in.BindPort)
			saveApproval = &av
		}
	}
	if !a.wgWaiting {
		a.wg.Add(1)
		go a.keepVisitorAlive(ctx, job)
	}
	a.mu.Unlock()

	var warning string
	if saveApproval != nil {
		wroteApproval := false
		if err := a.updateConfigWithHook(func(cfg *Config) (bool, error) {
			a.mu.Lock()
			stillSame := a.authGen == authGen && a.svcGen[in.ID] == startSvcGen && a.visApproveGen[in.ID] == startAppGen
			a.mu.Unlock()
			if !stillSame {
				return false, nil
			}
			cfg.ApprovedVisitors[saveApproval.ServiceID] = *saveApproval
			wroteApproval = true
			return true, nil
		}, func() {
			if wroteApproval && a.authGen == authGen && a.svcGen[in.ID] == startSvcGen && a.visApproveGen[in.ID] == startAppGen {
				a.visApproveGen[in.ID]++
				if av, ok := a.cfg.ApprovedVisitors[in.ID]; ok && av.Portal == a.portal && av.Account == a.user {
					delete(a.suppressedVis, in.ID)
				}
			}
		}); err != nil {
			warning = "TCP 映射已建立，但保存自动恢复配置失败：" + err.Error()
			a.logger.Logf("警告：%s", warning)
		}
	}

	a.logger.Logf("远程 TCP 服务 %s 已映射到本地 %s", vg.Service.Alias, st.BindAddr)
	a.notifySummary()

	resp := map[string]any{
		"ok":       true,
		"grantId":  vg.GrantID,
		"bindAddr": st.BindAddr,
	}
	if warning != "" {
		resp["warning"] = warning
	}
	out, _ := json.Marshal(resp)
	return out, 200
}

func (a *App) onVisFinished(job *visJob, client *http.Client) {
	// A failed startup still owns its context until it reports the error.
	a.mu.Lock()
	isCurrent := a.visitors[job.service.ID] == job
	if isCurrent {
		delete(a.visitors, job.service.ID)
	}
	a.mu.Unlock()
	if isCurrent {
		a.stopVisJob(job, client, true)
	}
	a.notifySummary()
}

func (a *App) checkVisitorHeartbeat(ctx context.Context, job *visJob, verify bool) bool {
	if !job.heartbeat.enter(ctx) {
		return false
	}
	defer job.heartbeat.leave()
	id := job.service.ID
	a.mu.Lock()
	current := a.authGen == job.authGen && a.visitors[id] == job
	a.mu.Unlock()
	if !current {
		return true
	}
	body, code := a.jobHeartbeat(ctx, job.authGen, "visitor-heartbeat", contract.Input{ID: job.grantID, Lease: job.token})
	if ctx.Err() != nil {
		return false
	}
	broken := verify && code == 200 && job.handle != nil && !job.handle.Status().Online && time.Now().Round(0).Sub(job.startedAt.Round(0)) >= startupGrace
	if !broken && !heartbeatRejected(code) {
		return false
	}
	var ae apiError
	if !broken {
		ae = parseAPIError(body)
	}
	a.mu.Lock()
	if a.authGen != job.authGen || a.visitors[id] != job {
		a.mu.Unlock()
		return true
	}
	delete(a.visitors, id)
	a.visNotes[id] = runtimeNote{Phase: "映射已断开", Error: ae.Error, Code: ae.Code}
	client, _ := a.activeClientLocked(false)
	a.mu.Unlock()
	a.stopVisJob(job, client, broken)
	a.notifySummary()
	if !verify {
		a.TriggerReconcile()
	}
	return true
}

func (a *App) keepVisitorAlive(ctx context.Context, job *visJob) {
	defer a.wg.Done()
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if job.handle.Done() || a.checkVisitorHeartbeat(ctx, job, false) {
				return
			}
		}
	}
}
