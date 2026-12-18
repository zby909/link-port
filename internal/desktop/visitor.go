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

func (a *App) startVisitor(ctx context.Context, in contract.Input, userInitiated bool) ([]byte, int) {
	return a.startVisitorWithGen(ctx, in, userInitiated, nil, nil)
}

func (a *App) startVisitorWithGen(ctx context.Context, in contract.Input, userInitiated bool, expectAuthGen *uint64, expectSvcGen *uint64) ([]byte, int) {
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
	startPauseGen := a.pauseGen
	startSvcGen := a.svcGen[in.ID]
	startAppGen := a.visApproveGen[in.ID]
	prevRetry := 0
	if !userInitiated {
		prevRetry = a.visNotes[in.ID].RetryCount
	}
	a.jobSeq++
	jobGen := a.jobSeq
	a.startingVisPorts[in.ID] = in.BindPort
	a.visNotes[in.ID] = runtimeNote{Phase: "正在申请 TCP 接入", RetryCount: prevRetry}
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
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
		if a.authGen == authGen {
			a.visNotes[in.ID] = runtimeNote{Phase: "接入失败", Error: ae.Error, Code: ae.Code, RetryCount: prevRetry}
		}
		a.mu.Unlock()
		a.notifySummary()
		return data, code
	}

	var vg contract.VisitorGrant
	if json.Unmarshal(data, &vg) != nil || vg.GrantID == "" || vg.FRPToken == "" || vg.SecretKey == "" {
		return rejected("服务端返回的 TCP 接入授权无效")
	}

	a.mu.Lock()
	if a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen || (!userInitiated && !a.isApprovedVisitorLocked(in.ID, in.BindPort)) {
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

	hbCtx, hbCancel := context.WithCancel(context.Background())
	job := &visJob{
		service:   vg.Service,
		gen:       jobGen,
		authGen:   authGen,
		grantID:   vg.GrantID,
		token:     vg.FRPToken,
		startedAt: time.Now(),
		cancel:    hbCancel,
	}

	h, err := tunnel.StartVisitor(tunnel.VisitorOptions{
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
		hbCancel()
		a.disconnectVisitorAsync(client, vg.GrantID)
		a.mu.Lock()
		if a.authGen == authGen {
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
	if a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen || (!userInitiated && !a.isApprovedVisitorLocked(in.ID, in.BindPort)) {
		a.mu.Unlock()
		a.stopVisJob(job, client, true)
		return rejected("会话或状态已变化")
	}
	a.visitors[in.ID] = job
	delete(a.visNotes, in.ID)
	// Fixed port visitors can opt in to auto-restore; port=0 ephemeral maps are never auto-restored.
	if userInitiated && in.BindPort > 0 && a.hasDevice && a.user != "" {
		wantAuto := false
		if in.AutoStart != nil {
			wantAuto = *in.AutoStart
		}
		if wantAuto && a.visApproveGen[in.ID] == startAppGen {
			av := ApprovedVisitor{
				ServiceID:  in.ID,
				Alias:      vg.Service.Alias,
				Portal:     a.portal,
				Account:    a.user,
				InstanceID: a.instanceID,
				BindPort:   in.BindPort,
			}
			saveApproval = &av
		}
	}
	if !a.wgWaiting {
		a.wg.Add(1)
		go a.keepVisitorAlive(hbCtx, job)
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
	if job.cancel != nil {
		job.cancel()
	}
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

// sendVisitorHeartbeat posts a single visitor-heartbeat while honoring the
// in-flight password cookie-rotation barrier, terminal auth revocations, and
// singleflight device session recovery. Used by both keepVisitorAlive and
// post-recovery checks in supervisor.go.
func (a *App) sendVisitorHeartbeat(ctx context.Context, job *visJob) (body []byte, code int, stopped bool) {
	a.mu.Lock()
	cs := a.captureClientLocked(false)
	client, curGen := cs.client, cs.authGen
	hasDev := a.hasDevice
	a.mu.Unlock()
	if curGen != job.authGen || client == nil {
		a.stopVisJob(job, client, false)
		return nil, 0, true
	}
	hbCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	body, code = a.postWithClient(hbCtx, client, "visitor-heartbeat", contract.Input{ID: job.grantID, Lease: job.token})
	cancel()
	if code == 401 {
		ae := parseAPIError(body)
		if isTerminalAuthCode(ae.Code) {
			a.revokeLocalAuthGen(job.authGen, ae.Code, ae.Error)
			return body, code, true
		}
		if ae.Code == "" || ae.Code == contract.CodeSessionExpired {
			rotated, canceled := a.waitAndCheckRotatedClient(ctx, curGen, client, cs.usedInteractive, cs.cookieGen)
			if canceled {
				return nil, 0, true
			}
			if rotated != nil {
				client = rotated
				hbCtxRot, cancelRot := context.WithTimeout(ctx, 8*time.Second)
				body, code = a.postWithClient(hbCtxRot, client, "visitor-heartbeat", contract.Input{ID: job.grantID, Lease: job.token})
				cancelRot()
				ae = parseAPIError(body)
				if code == 401 && isTerminalAuthCode(ae.Code) {
					a.revokeLocalAuthGen(job.authGen, ae.Code, ae.Error)
					return body, code, true
				}
			}
		}
		if code == 401 && hasDev && (ae.Code == "" || ae.Code == contract.CodeSessionExpired) {
			if err := a.EnsureAuthenticated(ctx); err == nil {
				a.mu.Lock()
				client, curGen = a.activeClientLocked(false)
				a.mu.Unlock()
				if curGen != job.authGen || client == nil {
					a.stopVisJob(job, nil, false)
					return nil, 0, true
				}
				hbCtx2, cancel2 := context.WithTimeout(ctx, 8*time.Second)
				body, code = a.postWithClient(hbCtx2, client, "visitor-heartbeat", contract.Input{ID: job.grantID, Lease: job.token})
				cancel2()
				if code == 401 {
					if ae2 := parseAPIError(body); isTerminalAuthCode(ae2.Code) {
						a.revokeLocalAuthGen(job.authGen, ae2.Code, ae2.Error)
						return body, code, true
					}
				}
			}
		}
	}
	return body, code, false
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
			if job.handle.Done() {
				return
			}
			body, code, stopped := a.sendVisitorHeartbeat(ctx, job)
			if stopped {
				return
			}
			if code == 401 || code == 403 || code == 404 || code == 410 {
				ae := parseAPIError(body)
				a.mu.Lock()
				stillOwner := a.authGen == job.authGen && (a.visitors[job.service.ID] == job || a.visitors[job.service.ID] == nil)
				if a.visitors[job.service.ID] == job {
					delete(a.visitors, job.service.ID)
				}
				if stillOwner {
					a.visNotes[job.service.ID] = runtimeNote{Phase: "映射已断开", Error: ae.Error, Code: ae.Code}
				}
				a.mu.Unlock()
				a.stopVisJob(job, nil, false)
				a.notifySummary()
				if stillOwner && (ae.Code == contract.CodeLeaseExpired || ae.Code == contract.CodeTargetOffline) {
					a.TriggerReconcile()
				}
				return
			}
		}
	}
}
