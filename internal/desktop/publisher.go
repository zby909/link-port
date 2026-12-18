package desktop

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
)

// startPublish starts publishing a local loopback service (non-blocking: releases
// mutex during network and FRP operations, verifies generation before commit).
func (a *App) startPublish(ctx context.Context, in contract.Input, userInitiated bool) ([]byte, int) {
	return a.startPublishWithGen(ctx, in, userInitiated, nil, nil)
}

func (a *App) startPublishWithGen(ctx context.Context, in contract.Input, userInitiated bool, expectAuthGen *uint64, expectSvcGen *uint64) ([]byte, int) {
	if in.ID == "" || in.Port < 1 || in.Port > 65535 {
		return rejected("请指定有效的本机服务与端口（仅支持 127.0.0.1）")
	}

	// Phase 1: short lock to check conflicts, reserve port, capture generation & client.
	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return rejected("程序正在退出")
	}
	if expectAuthGen != nil && a.authGen != *expectAuthGen {
		a.mu.Unlock()
		return rejected("账号会话已切换，跳过旧协调任务")
	}
	if err := a.checkPortConflictLocked(in.Port, "pub", in.ID); err != nil {
		a.mu.Unlock()
		return rejected(err.Error())
	}
	if _, busy := a.startingPubPorts[in.ID]; busy {
		a.mu.Unlock()
		return rejectedCode(409, "", "该服务正在启动中，请稍候")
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
		// Do NOT clear suppressedPub here: a manual start with AutoStart=false (or
		// a failed start) must bypass suppression for this call only without
		// reactivating a stale ApprovedPub left behind by a prior save failure.
	} else {
		if a.paused || a.needsLogin || !a.hasDevice || !a.hasDeviceSess {
			a.mu.Unlock()
			return rejected("后台自动恢复已暂停或未绑定设备")
		}
		if expectSvcGen != nil && a.svcGen[in.ID] != *expectSvcGen {
			a.mu.Unlock()
			return rejected("服务已由用户手动停止，跳过旧协调任务")
		}
		if !a.isApprovedPubLocked(in.ID, in.Port) {
			a.mu.Unlock()
			return rejected("服务已移出当前账号自动挂机清单")
		}
	}
	startPauseGen := a.pauseGen
	startSvcGen := a.svcGen[in.ID]
	startAppGen := a.pubApproveGen[in.ID]
	prevRetry := 0
	if !userInitiated {
		prevRetry = a.pubNotes[in.ID].RetryCount
	}
	a.jobSeq++
	jobGen := a.jobSeq
	a.startingPubPorts[in.ID] = in.Port
	a.pubNotes[in.ID] = runtimeNote{Phase: "正在申请隧道授权", RetryCount: prevRetry}
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		delete(a.startingPubPorts, in.ID)
		a.mu.Unlock()
	}()

	reqID := randHex(12)
	claimIn := contract.Input{
		ID:              in.ID,
		Port:            in.Port,
		ControlRevision: in.ControlRevision,
		RequestID:       reqID,
		Auto:            in.Auto,
	}

	// Phase 2: network claim OUTSIDE global mutex.
	data, code := a.postWithClient(ctx, client, "claim", claimIn)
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
				data, code = a.postWithClient(ctx, client, "claim", claimIn)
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
					return rejected("会话已变化，启动已取消")
				}
				client = a.deviceClient
				a.mu.Unlock()
				data, code = a.postWithClient(ctx, client, "claim", claimIn)
			}
		}
	}
	if code != 200 {
		ae := parseAPIError(data)
		a.mu.Lock()
		if a.authGen == authGen {
			note := runtimeNote{Phase: "启动失败", Error: ae.Error, Code: ae.Code, RetryCount: prevRetry}
			if ae.Code == contract.CodeAdminStopped || ae.Code == contract.CodeUserStopped || ae.Code == contract.CodePortNotAllowed {
				note.Blocked = true
			} else if ae.Code == contract.CodeConfigChanged {
				note.NeedsOK = true
			}
			a.pubNotes[in.ID] = note
		}
		a.mu.Unlock()
		a.notifySummary()
		return data, code
	}

	var g contract.Grant
	if json.Unmarshal(data, &g) != nil || g.Service.ID != in.ID || !g.Service.Valid() || g.Service.Port != in.Port || g.Lease == "" || g.FRPToken == "" {
		return rejected("服务端返回的隧道授权信息无效")
	}

	// Verify generation/pause state before booting FRP; if stale, release the just-claimed lease!
	a.mu.Lock()
	if a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen || (!userInitiated && !a.isApprovedPubLocked(in.ID, in.Port)) {
		a.mu.Unlock()
		a.releaseLeaseAsync(client, g.Service.ID, g.Lease)
		return rejected("会话或状态已变化，启动已取消")
	}
	oldJob := a.pubs[in.ID]
	delete(a.pubs, in.ID)
	a.mu.Unlock()
	if oldJob != nil {
		a.stopPubJob(oldJob, client, false)
	}

	hbCtx, hbCancel := context.WithCancel(context.Background())
	job := &pubJob{
		service:   g.Service,
		gen:       jobGen,
		authGen:   authGen,
		leaseID:   g.LeaseID,
		lease:     g.Lease,
		requestID: reqID,
		startedAt: time.Now(),
		cancel:    hbCancel,
	}

	h, err := tunnel.StartPublisher(tunnel.PublishOptions{
		PortalURL:    a.portal,
		ServiceID:    g.Service.ID,
		FRPUser:      g.FRPUser,
		FRPToken:     g.FRPToken,
		ProxyName:    g.ProxyName,
		Protocol:     g.Service.EffectiveProtocol(),
		LocalPort:    g.Service.Port,
		Domain:       g.Domain,
		RewriteLocal: g.Service.RewriteLocal,
		SecretKey:    g.SecretKey,
		AllowUsers:   g.AllowUsers,
		OnStop: func() {
			a.onPubFinished(job, client)
		},
	})
	if err != nil {
		hbCancel()
		a.releaseLeaseAsync(client, g.Service.ID, g.Lease)
		a.mu.Lock()
		if a.authGen == authGen {
			a.pubNotes[in.ID] = runtimeNote{Phase: "连接失败", Error: err.Error(), RetryCount: prevRetry}
		}
		a.mu.Unlock()
		a.notifySummary()
		return rejected("启动 FRP 隧道失败：" + err.Error())
	}

	// Phase 3: re-acquire lock, verify generation & pause state, commit job.
	var saveApproval *ApprovedPub
	a.mu.Lock()
	job.handle = h
	if a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen || (!userInitiated && !a.isApprovedPubLocked(in.ID, in.Port)) {
		a.mu.Unlock()
		a.stopPubJob(job, client, true)
		return rejected("会话或状态已变化，启动已取消")
	}
	a.pubs[in.ID] = job
	delete(a.pubNotes, in.ID)
	if userInitiated && a.user != "" {
		wantAuto := a.hasDevice
		if in.AutoStart != nil {
			wantAuto = *in.AutoStart
		}
		if wantAuto && a.pubApproveGen[in.ID] == startAppGen {
			ap := ApprovedPub{
				ServiceID:       g.Service.ID,
				Alias:           g.Service.Alias,
				Portal:          a.portal,
				Account:         a.user,
				InstanceID:      a.instanceID,
				LocalPort:       g.Service.Port,
				Protocol:        g.Service.EffectiveProtocol(),
				Shared:          g.Service.Shared,
				RewriteLocal:    g.Service.RewriteLocal,
				ControlRevision: g.ControlRevision,
			}
			saveApproval = &ap
		}
	}
	if !a.wgWaiting {
		a.wg.Add(1)
		go a.keepPubAlive(hbCtx, job)
	}
	a.mu.Unlock()

	var warning string
	if saveApproval != nil {
		wroteApproval := false
		if err := a.updateConfigWithHook(func(cfg *Config) (bool, error) {
			a.mu.Lock()
			stillSame := a.authGen == authGen && a.svcGen[in.ID] == startSvcGen && a.pubApproveGen[in.ID] == startAppGen
			a.mu.Unlock()
			if !stillSame {
				return false, nil
			}
			cfg.ApprovedPubs[saveApproval.ServiceID] = *saveApproval
			wroteApproval = true
			return true, nil
		}, func() {
			if wroteApproval && a.authGen == authGen && a.svcGen[in.ID] == startSvcGen && a.pubApproveGen[in.ID] == startAppGen {
				a.pubApproveGen[in.ID]++
				if ap, ok := a.cfg.ApprovedPubs[in.ID]; ok && ap.Portal == a.portal && ap.Account == a.user {
					delete(a.suppressedPub, in.ID)
				}
			}
		}); err != nil {
			warning = "隧道已启动，但保存后台自启配置失败：" + err.Error()
			a.logger.Logf("警告：%s", warning)
		}
	}

	st := h.Status()
	a.logger.Logf("隧道 %s（127.0.0.1:%d）已启动，当前阶段：%s", g.Service.Alias, g.Service.Port, st.Phase)
	a.notifySummary()

	resp := map[string]any{
		"ok":     true,
		"online": st.Online,
		"phase":  st.Phase,
		"domain": g.Domain,
		"url":    g.Service.URL,
	}
	if warning != "" {
		resp["warning"] = warning
	}
	out, _ := json.Marshal(resp)
	return out, 200
}

func (a *App) onPubFinished(job *pubJob, client *http.Client) {
	if job.cancel != nil {
		job.cancel()
	}

	shouldReconcile := false
	var bgCtx context.Context
	a.mu.Lock()
	isCurrent := a.pubs[job.service.ID] == job
	if isCurrent {
		delete(a.pubs, job.service.ID)
		var st tunnel.Status
		if job.handle != nil {
			st = job.handle.Status()
		}
		if !a.shuttingDown && !a.paused && a.authGen == job.authGen {
			if st.Error != "" {
				cur := a.pubNotes[job.service.ID]
				if !cur.Blocked && !cur.NeedsOK {
					cur.Phase = "连接中断"
					cur.Error = st.Error
					a.pubNotes[job.service.ID] = cur
				}
			}
			if _, approved := a.cfg.ApprovedPubs[job.service.ID]; approved && !a.suppressedPub[job.service.ID] && !a.pubNotes[job.service.ID].Blocked && !a.pubNotes[job.service.ID].NeedsOK {
				shouldReconcile = true
				bgCtx = a.bgCtx
			}
		}
	}
	a.mu.Unlock()

	if isCurrent {
		a.stopPubJob(job, client, true)
	}
	a.notifySummary()
	if shouldReconcile {
		if bgCtx == nil {
			bgCtx = context.Background()
		}
		a.startBackground(func() {
			t := time.NewTimer(1500 * time.Millisecond)
			defer t.Stop()
			select {
			case <-bgCtx.Done():
				return
			case <-t.C:
				a.TriggerReconcile()
			}
		})
	}
}

func (a *App) keepPubAlive(ctx context.Context, job *pubJob) {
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
			a.mu.Lock()
			cs := a.captureClientLocked(false)
			client, curGen := cs.client, cs.authGen
			hasDev := a.hasDevice
			a.mu.Unlock()
			if curGen != job.authGen || client == nil {
				a.stopPubJob(job, client, false)
				return
			}

			hbCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			body, code := a.postWithClient(hbCtx, client, "heartbeat", contract.Input{ID: job.service.ID, Lease: job.lease})
			cancel()

			if code == 401 {
				ae := parseAPIError(body)
				if isTerminalAuthCode(ae.Code) {
					a.revokeLocalAuthGen(job.authGen, ae.Code, ae.Error)
					return
				}
				if ae.Code == "" || ae.Code == contract.CodeSessionExpired {
					if rotated, canceled := a.waitAndCheckRotatedClient(ctx, curGen, client, cs.usedInteractive, cs.cookieGen); canceled {
						return
					} else if rotated != nil {
						client = rotated
						hbCtxRot, cancelRot := context.WithTimeout(ctx, 8*time.Second)
						body, code = a.postWithClient(hbCtxRot, client, "heartbeat", contract.Input{ID: job.service.ID, Lease: job.lease})
						cancelRot()
						ae = parseAPIError(body)
						if code == 401 && isTerminalAuthCode(ae.Code) {
							a.revokeLocalAuthGen(job.authGen, ae.Code, ae.Error)
							return
						}
					}
				}
				if code == 401 && hasDev && (ae.Code == "" || ae.Code == contract.CodeSessionExpired) {
					if err := a.EnsureAuthenticated(ctx); err == nil {
						a.mu.Lock()
						client, curGen = a.activeClientLocked(false)
						a.mu.Unlock()
						if curGen != job.authGen || client == nil {
							a.stopPubJob(job, nil, false)
							return
						}
						hbCtx2, cancel2 := context.WithTimeout(ctx, 8*time.Second)
						body, code = a.postWithClient(hbCtx2, client, "heartbeat", contract.Input{ID: job.service.ID, Lease: job.lease})
						cancel2()
					}
				}
			}

			if code == 401 || code == 403 || code == 404 || code == 410 {
				ae := parseAPIError(body)
				removeApproved := false
				a.mu.Lock()
				stillOwner := a.authGen == job.authGen && (a.pubs[job.service.ID] == job || a.pubs[job.service.ID] == nil)
				if a.pubs[job.service.ID] == job {
					delete(a.pubs, job.service.ID)
				}
				if stillOwner {
					switch ae.Code {
					case contract.CodeAdminStopped, contract.CodeUserStopped:
						a.pubNotes[job.service.ID] = runtimeNote{Phase: "已暂停", Error: ae.Error, Code: ae.Code, Blocked: true}
						a.logger.Logf("服务 %s 已被停止（%s），暂停自动重连", job.service.Alias, ae.Code)
					case contract.CodeServiceDeleted:
						delete(a.pubNotes, job.service.ID)
						removeApproved = true
					default:
						a.pubNotes[job.service.ID] = runtimeNote{Phase: "租约已失效，准备恢复", Error: ae.Error, Code: ae.Code}
					}
				}
				a.mu.Unlock()
				if removeApproved {
					if err := a.updateConfig(func(cfg *Config) (bool, error) {
						a.mu.Lock()
						sameGen := a.authGen == job.authGen
						a.mu.Unlock()
						if !sameGen {
							return false, nil
						}
						if _, ok := cfg.ApprovedPubs[job.service.ID]; !ok {
							return false, nil
						}
						delete(cfg.ApprovedPubs, job.service.ID)
						return true, nil
					}); err != nil {
						a.logger.Logf("警告：移除已删除服务 %s 的自启记录失败：%v", job.service.Alias, err)
					}
				}
				a.stopPubJob(job, client, false)
				a.notifySummary()
				if stillOwner && (ae.Code == contract.CodeLeaseExpired || ae.Code == contract.CodeSessionExpired || ae.Code == "") {
					a.TriggerReconcile()
				}
				return
			}
		}
	}
}
