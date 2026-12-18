package desktop

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"linkport/internal/contract"
	"linkport/internal/credential"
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

	var in contract.Input
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, contract.MaxMessage)).Decode(&in) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/api/")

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
		http.Error(w, `{"error":"控制台会话已失效，请重新打开控制台"}`, http.StatusForbidden)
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
		code = 200
		toggledOS := false
		var prevOS bool
		if in.LaunchOnStartup != nil && a.autostart != nil && a.autostart.Supported() {
			prevOS, _ = a.autostart.Enabled()
			if err := a.autostart.SetEnabled(*in.LaunchOnStartup); err != nil {
				data, code = rejected("更新开机自启失败：" + err.Error())
				break
			}
			toggledOS = true
		}
		if err := a.updateConfig(func(cfg *Config) (bool, error) {
			changed := false
			if in.LaunchOnStartup != nil && a.autostart != nil && a.autostart.Supported() && cfg.LaunchOnStartup != *in.LaunchOnStartup {
				cfg.LaunchOnStartup = *in.LaunchOnStartup
				changed = true
			}
			if in.StartMinimized != nil && cfg.StartMinimized != *in.StartMinimized {
				cfg.StartMinimized = *in.StartMinimized
				changed = true
			}
			return changed, nil
		}); err != nil {
			if toggledOS {
				_ = a.autostart.SetEnabled(prevOS)
			}
			data, code = rejectedCode(500, "", "保存本机配置失败："+err.Error())
			break
		}
		if toggledOS {
			a.logger.Logf("开机自启已设置为：%v", *in.LaunchOnStartup)
		}
		data = a.buildLocalSnapshot()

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
				var bindPort int
				var alias string
				if sameGen {
					if vj := a.visitors[in.ID]; vj != nil {
						bindPort = vj.bindPort
						alias = vj.service.Alias
					}
				}
				user := a.user
				instID := a.instanceID
				a.mu.Unlock()
				if !sameGen || bindPort <= 0 || user == "" {
					return false, nil
				}
				cfg.ApprovedVisitors[in.ID] = ApprovedVisitor{
					ServiceID:  in.ID,
					Alias:      alias,
					Portal:     a.portal,
					Account:    user,
					InstanceID: instID,
					BindPort:   bindPort,
				}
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
		data, code = a.startVisitor(r.Context(), in, true)

	case "disconnect":
		a.mu.Lock()
		a.svcGen[in.ID]++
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
		newTok, clearErr := a.logoutWithCaller(r.Context(), callerTok)
		resp := map[string]any{"ok": true, "token": newTok}
		if clearErr != nil {
			resp["warning"] = "已退出登录，但清除本机凭据文件失败：" + clearErr.Error()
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
		a.pubApproveGen[in.ID]++
		a.visApproveGen[in.ID]++
		curPubAppGen := a.pubApproveGen[in.ID]
		curVisAppGen := a.visApproveGen[in.ID]
		curAuthGen := a.authGen
		a.suppressedPub[in.ID] = true
		a.suppressedVis[in.ID] = true
		p := a.pubs[in.ID]
		delete(a.pubs, in.ID)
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
				a.pubApproveGen[in.ID]++
				a.visApproveGen[in.ID]++
				curPubAppGen = a.pubApproveGen[in.ID]
				curVisAppGen = a.visApproveGen[in.ID]
				a.suppressedPub[in.ID] = true
				a.suppressedVis[in.ID] = true
				p = a.pubs[in.ID]
				delete(a.pubs, in.ID)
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
		preAuthGen := a.authGen
		a.mu.Unlock()
		cleanIn := in
		cleanIn.Lease = ""
		cleanIn.BindPort = 0
		data, code = a.forwardPortal(r.Context(), action, cleanIn, preferInt)
		if action == "state" && code == 200 {
			var stMeta struct {
				InstanceID          string `json:"instanceId"`
				AllowLegacyInstance bool   `json:"allowLegacyInstance"`
			}
			if json.Unmarshal(data, &stMeta) == nil {
				a.mu.Lock()
				if a.authGen == preAuthGen {
					a.instanceID = stMeta.InstanceID
					a.allowLegacyInstance = stMeta.AllowLegacyInstance
				}
				a.mu.Unlock()
			}
		}
		if action == "resume" && code == 200 {
			a.mu.Lock()
			if a.authGen == preAuthGen {
				delete(a.pubNotes, in.ID)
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
				var stalePubs []*pubJob
				var staleVis []*visJob
				var updateCancel func()
				var abortedPending *PendingUpdate
				selfRevoked := false
				a.mu.Lock()
				if a.authGen == preAuthGen && a.hasDevice && targetID != "" && targetID == a.device.DeviceID {
					selfRevoked = true
					a.authGen++
					a.nextLoginSeq++
					a.committedLoginSeq = a.nextLoginSeq
					a.hasDevice = false
					a.hasDeviceSess = false
					a.hasInteractive = false
					a.device = credential.ProtectedDevice{}
					a.deviceSessExpires = 0
					a.deviceClient = newTrackingHTTPClient(&a.devCookieGen)
					a.interactiveClient = newTrackingHTTPClient(&a.intCookieGen)
					a.needsLogin = true
					if code == 500 && ae.Error != "" {
						a.lastError = ae.Error
					}
					clear(a.suppressedPub)
					clear(a.suppressedVis)
					stalePubs, staleVis = a.detachAllJobsLocked()
					updateCancel, abortedPending = a.cancelPendingUpdateLocked()
					if cerr := a.credStore.Clear(); cerr != nil {
						a.logger.Logf("警告：清除已撤销设备的本地凭据失败：%v", cerr)
					}
				}
				a.mu.Unlock()
				if selfRevoked {
					if updateCancel != nil {
						updateCancel()
					}
					cleanupAbortedPendingUpdate(abortedPending)
					a.stopDetachedJobs(stalePubs, staleVis, nil, false)
					if code == 500 {
						a.logger.Logf("警告：当前设备已在服务端内存切断并清除本机凭据，但服务端持久化失败（%s）", ae.Error)
					}
				}
				a.notifySummary()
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
