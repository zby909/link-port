package desktop

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"linkport/internal/contract"
)

const maxDeskSessions = 32

func (a *App) validateDeskSession(r *http.Request) (string, bool) {
	tok := r.Header.Get("X-Desk")
	if tok == "" {
		return "", false
	}
	now := time.Now().Unix()
	a.mu.Lock()
	defer a.mu.Unlock()
	ds, ok := a.deskSessions[tok]
	if !ok || now-ds.LastUsed > 24*3600 {
		delete(a.deskSessions, tok)
		return "", false
	}
	ds.LastUsed = now
	a.deskSessions[tok] = ds
	return tok, true
}

func (a *App) insertDeskSessionLocked(token string, now int64) {
	for k, ds := range a.deskSessions {
		if now-ds.LastUsed > 24*3600 {
			delete(a.deskSessions, k)
		}
	}
	for len(a.deskSessions) >= maxDeskSessions {
		var oldestKey string
		var oldestAt int64
		for k, ds := range a.deskSessions {
			if oldestKey == "" || ds.LastUsed < oldestAt {
				oldestKey = k
				oldestAt = ds.LastUsed
			}
		}
		if oldestKey == "" {
			break
		}
		delete(a.deskSessions, oldestKey)
	}
	a.deskSessions[token] = deskSession{LastUsed: now}
}

func deskSessionExpired(w http.ResponseWriter) {
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(apiError{Error: "当前控制台标签页会话已失效，请重新打开控制台", Code: contract.CodeDeskSessionExpired})
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origin, site := r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")
	if r.Method != http.MethodPost ||
		(origin != "" && origin != "http://"+r.Host) ||
		(site != "" && site != "same-origin") ||
		r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "request denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	action := strings.TrimPrefix(r.URL.Path, "/api/")
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, contract.MaxMessage))
	var in contract.Input
	var connect struct {
		ID        string `json:"id"`
		BindPort  int    `json:"bindPort"`
		AutoStart *bool  `json:"autoStart"`
		visitorTarget
	}
	if action == "connect" {
		dec.DisallowUnknownFields()
		if dec.Decode(&connect) != nil || dec.Decode(new(any)) != io.EOF {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(apiError{Error: "TCP 接入请求格式无效"})
			return
		}
	} else if action == "diagnose" {
		var ok bool
		if in.ID, ok = decodeDiagnosisID(dec); !ok || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(apiError{Error: "诊断请求只允许提供服务 id"})
			return
		}
	} else if dec.Decode(&in) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	// Single bootstrap endpoint exchanging a 30s one-time launch ticket for a tab session.
	if action == "exchange" {
		if r.Header.Get("X-LinkPort") != "1" {
			http.Error(w, "request denied", http.StatusForbidden)
			return
		}
		ticket := strings.TrimSpace(in.Ticket)
		now := time.Now().Unix()
		a.mu.Lock()
		tk, ok := a.tickets[ticket]
		if ok {
			delete(a.tickets, ticket)
		}
		if !ok || now >= tk.Until {
			a.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"控制台启动票据已过期，请重新点击托盘打开"}`))
			return
		}
		deskToken := randHex(32)
		a.insertDeskSessionLocked(deskToken, now)
		a.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"token": deskToken})
		return
	}

	callerTok, valid := a.validateDeskSession(r)
	if !valid {
		deskSessionExpired(w)
		return
	}

	var data []byte
	var code int

	switch action {
	case "exit":
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		if a.onQuit != nil {
			time.AfterFunc(150*time.Millisecond, a.onQuit)
		}
		return

	case "local":
		data = a.buildLocalSnapshot()
		code = 200

	case "diagnose":
		data, code = a.diagnose(r.Context(), in.ID)

	case "update/check":
		st := a.CheckUpdate(r.Context(), true)
		data, _ = json.Marshal(st)
		code = 200

	case "update/install":
		expVer := strings.TrimSpace(in.ExpectedVersion)
		expSHA := strings.TrimSpace(in.ExpectedSHA256)
		if expVer == "" || expSHA == "" {
			data, code = rejected("请先检查更新并确认目标版本")
			break
		}
		st, err := a.StartUpdateWithExpect(true, expVer, expSHA)
		if err != nil {
			data, code = rejected(err.Error())
			break
		}
		data, _ = json.Marshal(st)
		code = 200

	case "prefs":
		if in.LaunchOnStartup != nil {
			if err := a.SetLaunchOnStartup(*in.LaunchOnStartup); err != nil {
				data, code = rejectedCode(500, "", err.Error())
				break
			}
		}
		data, code = a.buildLocalSnapshot(), 200

	case "pause":
		a.PauseAll()
		data, code = []byte(`{"ok":true}`), 200

	case "reconnect":
		a.ReconnectAll()
		data, code = []byte(`{"ok":true}`), 200

	case "autostart":
		if in.ID == "" || in.AutoStart == nil {
			data, code = rejected("参数不完整")
			break
		}
		scope := strings.ToLower(strings.TrimSpace(in.Scope))
		if scope == "" {
			scope = "pub"
		}
		if scope != "pub" && scope != "visitor" {
			data, code = rejected("无效的自启作用域（仅支持 pub 或 visitor）")
			break
		}
		a.mu.Lock()
		preAuthGen := a.authGen
		preUser := a.user
		preSvcGen := a.svcGen[in.ID]
		var preAppGen uint64
		if !*in.AutoStart {
			// Register cancel intent immediately upon receipt so any earlier in-flight
			// start/connect or saveConfig cannot bump the generation out from under us
			// or silently re-add the approval after we cancel it.
			if scope == "visitor" {
				a.visApproveGen[in.ID]++
				preAppGen = a.visApproveGen[in.ID]
				a.suppressedVis[in.ID] = true
			} else {
				a.pubApproveGen[in.ID]++
				preAppGen = a.pubApproveGen[in.ID]
				a.suppressedPub[in.ID] = true
			}
		} else {
			if scope == "visitor" {
				preAppGen = a.visApproveGen[in.ID]
			} else {
				preAppGen = a.pubApproveGen[in.ID]
			}
		}
		a.mu.Unlock()
		wroteApproval := false
		conflict := false
		if err := a.updateConfigWithHook(func(cfg *Config) (bool, error) {
			if scope == "visitor" {
				if !*in.AutoStart {
					a.mu.Lock()
					authChanged := a.authGen != preAuthGen
					sameGen := !authChanged && a.visApproveGen[in.ID] == preAppGen
					a.mu.Unlock()
					if !sameGen {
						if authChanged {
							conflict = true
						} else if av, ok := cfg.ApprovedVisitors[in.ID]; ok && av.Portal == a.portal && (preUser == "" || av.Account == preUser) {
							conflict = true
						}
						return false, nil
					}
					if _, ok := cfg.ApprovedVisitors[in.ID]; !ok {
						return false, nil
					}
					delete(cfg.ApprovedVisitors, in.ID)
					return true, nil
				}
				a.mu.Lock()
				sameGen := a.authGen == preAuthGen && a.svcGen[in.ID] == preSvcGen && a.visApproveGen[in.ID] == preAppGen
				var approval ApprovedVisitor
				if vj := a.visitors[in.ID]; sameGen && vj != nil && vj.service.ID == in.ID && validVisitorTarget(vj.service) {
					approval = a.visitorApprovalLocked(vj.service, vj.bindPort)
				}
				a.mu.Unlock()
				if approval.BindPort <= 0 || approval.Account == "" {
					return false, nil
				}
				cfg.ApprovedVisitors[in.ID] = approval
				wroteApproval = true
				return true, nil
			}
			// scope == "pub"
			if !*in.AutoStart {
				a.mu.Lock()
				authChanged := a.authGen != preAuthGen
				sameGen := !authChanged && a.pubApproveGen[in.ID] == preAppGen
				a.mu.Unlock()
				if !sameGen {
					if authChanged {
						conflict = true
					} else if ap, ok := cfg.ApprovedPubs[in.ID]; ok && ap.Portal == a.portal && (preUser == "" || ap.Account == preUser) {
						conflict = true
					}
					return false, nil
				}
				if _, ok := cfg.ApprovedPubs[in.ID]; !ok {
					return false, nil
				}
				delete(cfg.ApprovedPubs, in.ID)
				return true, nil
			}
			a.mu.Lock()
			sameGen := a.authGen == preAuthGen && a.svcGen[in.ID] == preSvcGen && a.pubApproveGen[in.ID] == preAppGen
			var svc contract.Service
			hasJob := false
			if sameGen {
				if job := a.pubs[in.ID]; job != nil {
					svc = job.service
					hasJob = true
				}
			}
			user := a.user
			instID := a.instanceID
			a.mu.Unlock()
			if !sameGen || !hasJob || user == "" {
				return false, nil
			}
			cfg.ApprovedPubs[in.ID] = ApprovedPub{
				ServiceID:       svc.ID,
				Alias:           svc.Alias,
				Portal:          a.portal,
				Account:         user,
				InstanceID:      instID,
				LocalPort:       svc.Port,
				Protocol:        svc.EffectiveProtocol(),
				Shared:          svc.Shared,
				RewriteLocal:    svc.RewriteLocal,
				ControlRevision: svc.ControlRevision,
			}
			wroteApproval = true
			return true, nil
		}, func() {
			if a.authGen != preAuthGen || !wroteApproval {
				return
			}
			if scope == "visitor" {
				if a.visApproveGen[in.ID] == preAppGen && a.svcGen[in.ID] == preSvcGen {
					a.visApproveGen[in.ID]++
					if av, ok := a.cfg.ApprovedVisitors[in.ID]; ok && av.Portal == a.portal && av.Account == a.user {
						delete(a.suppressedVis, in.ID)
					}
				}
				return
			}
			if a.pubApproveGen[in.ID] == preAppGen && a.svcGen[in.ID] == preSvcGen {
				a.pubApproveGen[in.ID]++
				if ap, ok := a.cfg.ApprovedPubs[in.ID]; ok && ap.Portal == a.portal && ap.Account == a.user {
					delete(a.suppressedPub, in.ID)
				}
			}
		}); err != nil {
			data, code = rejectedCode(500, "", "保存自动启动配置失败："+err.Error())
			break
		}
		if *in.AutoStart && !wroteApproval {
			data, code = rejectedCode(409, contract.CodeTxConflict, "本机没有可设置自启的运行任务，请先在本机启动发布或建立固定端口映射")
			break
		}
		if conflict {
			data, code = rejectedCode(409, contract.CodeTxConflict, "自动启动配置已被并发更新，请重试")
			break
		}
		if !*in.AutoStart {
			a.mu.Lock()
			if a.authGen == preAuthGen {
				if scope == "visitor" && a.visApproveGen[in.ID] == preAppGen {
					if _, still := a.cfg.ApprovedVisitors[in.ID]; !still {
						delete(a.suppressedVis, in.ID)
					}
				} else if scope == "pub" && a.pubApproveGen[in.ID] == preAppGen {
					if _, still := a.cfg.ApprovedPubs[in.ID]; !still {
						delete(a.suppressedPub, in.ID)
					}
				}
			}
			a.mu.Unlock()
		}
		a.notifySummary()
		data, code = []byte(`{"ok":true}`), 200

	case "start":
		data, code = a.startPublish(r.Context(), in, true)

	case "connect":
		if connect.Owner == "" || connect.Port < 1 || connect.Port > 65535 || connect.Protocol != contract.ProtocolTCP {
			data, code = rejectedCode(409, contract.CodeConfigChanged, "缺少已确认的 TCP 目标，请刷新后重新确认")
			break
		}
		in = contract.Input{ID: connect.ID, BindPort: connect.BindPort, AutoStart: connect.AutoStart}
		data, code = a.startVisitorWithGen(r.Context(), in, true, nil, nil, &connect.visitorTarget)

	case "disconnect":
		a.mu.Lock()
		a.svcGen[in.ID]++
		a.cancelStartingLocked(in.ID)
		a.visApproveGen[in.ID]++
		curVisAppGen := a.visApproveGen[in.ID]
		curAuthGen := a.authGen
		a.suppressedVis[in.ID] = true
		v := a.visitors[in.ID]
		delete(a.visitors, in.ID)
		delete(a.visNotes, in.ID)
		client, _ := a.activeClientLocked(false)
		a.mu.Unlock()
		if v != nil {
			a.stopVisJob(v, client, true)
		}
		resp := map[string]any{"ok": true}
		if err := a.updateConfig(func(cfg *Config) (bool, error) {
			a.mu.Lock()
			sameGen := a.authGen == curAuthGen && a.visApproveGen[in.ID] == curVisAppGen
			a.mu.Unlock()
			if !sameGen {
				return false, nil
			}
			if _, ok := cfg.ApprovedVisitors[in.ID]; !ok {
				return false, nil
			}
			delete(cfg.ApprovedVisitors, in.ID)
			return true, nil
		}); err != nil {
			// Keep suppressedVis[in.ID] set so the background reconciler cannot
			// resurrect the visitor from the stale ApprovedVisitors entry.
			resp["warning"] = "已断开映射，但更新本地配置失败：" + err.Error()
			a.logger.Logf("警告：%s", resp["warning"])
		} else {
			a.mu.Lock()
			if a.authGen == curAuthGen && a.visApproveGen[in.ID] == curVisAppGen {
				if _, still := a.cfg.ApprovedVisitors[in.ID]; !still {
					delete(a.suppressedVis, in.ID)
				}
			}
			a.mu.Unlock()
		}
		a.notifySummary()
		data, _ = json.Marshal(resp)
		code = 200

	case "login":
		data, code = a.handleLogin(r.Context(), in)

	case "logout":
		newTok, result := a.logoutWithCaller(r.Context(), callerTok)
		if newTok == "" {
			deskSessionExpired(w)
			return
		}
		resp := map[string]any{"ok": true, "token": newTok}
		if warning := result.Warning(); warning != "" {
			resp["warning"] = warning
		}
		data, _ = json.Marshal(resp)
		code = 200

	case "device/elevate":
		data, code = a.forwardPortal(r.Context(), "device/elevate", contract.Input{Password: in.Password}, false)

	case "password":
		data, code = a.forwardPortal(r.Context(), "password", contract.Input{
			Password:     in.Password,
			NewPassword:  in.NewPassword,
			RevokeOthers: in.RevokeOthers,
		}, false)

	case "stop":
		a.mu.Lock()
		a.svcGen[in.ID]++
		a.cancelStartingLocked(in.ID)
		a.pubApproveGen[in.ID]++
		a.visApproveGen[in.ID]++
		curPubAppGen := a.pubApproveGen[in.ID]
		curVisAppGen := a.visApproveGen[in.ID]
		curAuthGen := a.authGen
		a.suppressedPub[in.ID] = true
		a.suppressedVis[in.ID] = true
		p := a.pubs[in.ID]
		a.removePublisherLocked(in.ID)
		delete(a.probes.blocked, in.ID)
		v := a.visitors[in.ID]
		delete(a.visitors, in.ID)
		delete(a.pubNotes, in.ID)
		delete(a.visNotes, in.ID)
		devClient, _ := a.activeClientLocked(false)
		a.mu.Unlock()

		if p != nil {
			a.stopPubJob(p, devClient, false)
		}
		if v != nil {
			a.stopVisJob(v, devClient, true)
		}
		if err := a.updateConfig(func(cfg *Config) (bool, error) {
			a.mu.Lock()
			samePub := a.authGen == curAuthGen && a.pubApproveGen[in.ID] == curPubAppGen
			sameVis := a.authGen == curAuthGen && a.visApproveGen[in.ID] == curVisAppGen
			a.mu.Unlock()
			changed := false
			if samePub {
				if _, hp := cfg.ApprovedPubs[in.ID]; hp {
					delete(cfg.ApprovedPubs, in.ID)
					changed = true
				}
			}
			if sameVis {
				if _, hv := cfg.ApprovedVisitors[in.ID]; hv {
					delete(cfg.ApprovedVisitors, in.ID)
					changed = true
				}
			}
			return changed, nil
		}); err != nil {
			a.logger.Logf("警告：停止服务后更新本地自启配置失败：%v", err)
		} else {
			a.mu.Lock()
			if a.authGen == curAuthGen {
				if a.pubApproveGen[in.ID] == curPubAppGen {
					if _, still := a.cfg.ApprovedPubs[in.ID]; !still {
						delete(a.suppressedPub, in.ID)
					}
				}
				if a.visApproveGen[in.ID] == curVisAppGen {
					if _, still := a.cfg.ApprovedVisitors[in.ID]; !still {
						delete(a.suppressedVis, in.ID)
					}
				}
			}
			a.mu.Unlock()
		}
		data, code = a.forwardPortal(r.Context(), "stop", contract.Input{ID: in.ID}, false)
		a.notifySummary()

	case "delete":
		// Forward delete to server FIRST so REAUTH_REQUIRED (403), 401, or network
		// failure NEVER kills an active tunnel or removes ApprovedPubs prematurely!
		a.mu.Lock()
		preAuthGen := a.authGen
		a.mu.Unlock()
		data, code = a.forwardPortal(r.Context(), "delete", contract.Input{ID: in.ID}, true)
		deletedInMemory := code == 200 || (code == 500 && parseAPIError(data).Code == contract.CodeStoppedNotPersisted)
		if deletedInMemory {
			var (
				sameAuth     bool
				curPubAppGen uint64
				curVisAppGen uint64
				p            *pubJob
				v            *visJob
				devClient    *http.Client
			)
			a.mu.Lock()
			if a.authGen == preAuthGen {
				sameAuth = true
				a.svcGen[in.ID]++
				a.cancelStartingLocked(in.ID)
				a.pubApproveGen[in.ID]++
				a.visApproveGen[in.ID]++
				curPubAppGen = a.pubApproveGen[in.ID]
				curVisAppGen = a.visApproveGen[in.ID]
				a.suppressedPub[in.ID] = true
				a.suppressedVis[in.ID] = true
				p = a.pubs[in.ID]
				a.removePublisherLocked(in.ID)
				delete(a.probes.blocked, in.ID)
				v = a.visitors[in.ID]
				delete(a.visitors, in.ID)
				delete(a.pubNotes, in.ID)
				delete(a.visNotes, in.ID)
				devClient, _ = a.activeClientLocked(false)
			}
			a.mu.Unlock()
			if sameAuth {
				if p != nil {
					a.stopPubJob(p, devClient, false)
				}
				if v != nil {
					a.stopVisJob(v, devClient, true)
				}
				if err := a.updateConfig(func(cfg *Config) (bool, error) {
					a.mu.Lock()
					samePub := a.authGen == preAuthGen && a.pubApproveGen[in.ID] == curPubAppGen
					sameVis := a.authGen == preAuthGen && a.visApproveGen[in.ID] == curVisAppGen
					a.mu.Unlock()
					changed := false
					if samePub {
						if _, hp := cfg.ApprovedPubs[in.ID]; hp {
							delete(cfg.ApprovedPubs, in.ID)
							changed = true
						}
					}
					if sameVis {
						if _, hv := cfg.ApprovedVisitors[in.ID]; hv {
							delete(cfg.ApprovedVisitors, in.ID)
							changed = true
						}
					}
					return changed, nil
				}); err != nil {
					a.logger.Logf("警告：删除服务后更新本地自启配置失败：%v", err)
				} else {
					a.mu.Lock()
					if a.authGen == preAuthGen {
						if a.pubApproveGen[in.ID] == curPubAppGen {
							if _, still := a.cfg.ApprovedPubs[in.ID]; !still {
								delete(a.suppressedPub, in.ID)
							}
						}
						if a.visApproveGen[in.ID] == curVisAppGen {
							if _, still := a.cfg.ApprovedVisitors[in.ID]; !still {
								delete(a.suppressedVis, in.ID)
							}
						}
					}
					a.mu.Unlock()
				}
				if code == 500 {
					a.logger.Logf("警告：服务 %s 已在服务端内存删除，本地已停止并清除自启配置，但服务端持久化失败", in.ID)
				}
				a.notifySummary()
			}
		}

	case "state", "create", "update", "resume", "device/revoke":
		preferInt := action != "state"
		a.mu.Lock()
		preAuthGen, preUser := a.authGen, a.user
		fetched := time.Now()
		a.mu.Unlock()
		cleanIn := in
		cleanIn.Lease = ""
		cleanIn.BindPort = 0
		data, code = a.forwardPortal(r.Context(), action, cleanIn, preferInt)
		if action == "state" && code == 200 {
			// Do not let a malformed UI poll overwrite the instance used by
			// subsequent manual approval saves.
			if stMeta, services, valid := decodeStatusSnapshot(data, preUser); valid {
				a.mu.Lock()
				if a.authGen == preAuthGen {
					a.observeProbeInventoryLocked(services, fetched)
					a.instanceID = stMeta.InstanceID
					a.allowLegacyInstance = stMeta.AllowLegacyInstance
				}
				a.mu.Unlock()
			}
		}
		if (action == "resume" || action == "update") && code == 200 {
			a.mu.Lock()
			if a.authGen == preAuthGen {
				delete(a.pendingClaims, in.ID)
				if action == "update" {
					a.forgetProbeLocked(in.ID)
					if ap, ok := a.cfg.ApprovedPubs[in.ID]; ok && in.Port != 0 && ap.LocalPort != in.Port {
						a.probes.blocked[in.ID] = true
					}
				}
				if action == "resume" {
					delete(a.pubNotes, in.ID)
				}
			}
			a.mu.Unlock()
			a.notifySummary()
		}
		if action == "device/revoke" {
			ae := parseAPIError(data)
			revokedInMemory := code == 200 || (code == 500 && ae.Code == contract.CodeStoppedNotPersisted)
			if revokedInMemory {
				targetID := strings.TrimSpace(in.DeviceID)
				if targetID == "" {
					targetID = strings.TrimSpace(in.ID)
				}
				persistErr := ""
				if code == 500 {
					persistErr = ae.Error
				}
				if !a.revokeSelfDevice(preAuthGen, targetID, persistErr) {
					a.notifySummary()
				}
			}
		}

	default:
		code = 404
	}

	if len(data) == 0 {
		data = []byte(`{"error":"控制台不可用或服务正在连接"}`)
	}
	w.WriteHeader(code)
	_, _ = w.Write(data)
}
