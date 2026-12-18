package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"linkport/internal/contract"
	"linkport/internal/credential"
)

var errAuthTransient = errors.New("transient auth error")

// revokeLocalAuthGen atomically invalidates auth generation gen when the server
// reports a terminal revocation (MEMBER_REVOKED / DEVICE_REVOKED / DEVICE_EXPIRED),
// detaching all active tunnels of that generation inside a.mu so a concurrent
// newer login's jobs can never be stopped.
func (a *App) revokeLocalAuthGen(gen uint64, code, errMsg string) bool {
	a.mu.Lock()
	if a.authGen != gen {
		a.mu.Unlock()
		return false
	}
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
	a.lastError = errMsg
	clear(a.suppressedPub)
	clear(a.suppressedVis)
	stalePubs, staleVis := a.detachAllJobsLocked()
	updateCancel, abortedPending := a.cancelPendingUpdateLocked()
	clearErr := a.credStore.Clear()
	a.mu.Unlock()

	if updateCancel != nil {
		updateCancel()
	}
	cleanupAbortedPendingUpdate(abortedPending)
	if clearErr != nil {
		a.logger.Logf("警告：清除本地设备凭据失败：%v", clearErr)
	}
	a.logger.Logf("设备或账号授权已失效（%s），已清除本地会话并停止全部隧道，请重新登录", code)
	a.stopDetachedJobs(stalePubs, staleVis, nil, false)
	a.notifySummary()
	return true
}

// EnsureAuthenticated coalesces concurrent device re-authentication calls for the
// SAME authGen via singleflight and atomically swaps a fresh CookieJar.
func (a *App) EnsureAuthenticated(ctx context.Context) error {
	a.mu.Lock()
	if !a.hasDevice || a.shuttingDown {
		a.mu.Unlock()
		return errors.New("未绑定本机设备")
	}
	gen := a.authGen
	a.mu.Unlock()

	key := fmt.Sprintf("device-auth:%d", gen)
	_, err, _ := a.authGroup.Do(key, func() (any, error) {
		a.mu.Lock()
		if a.authGen != gen || !a.hasDevice || a.shuttingDown {
			a.mu.Unlock()
			return nil, errors.New("未绑定本机设备")
		}
		dev := a.device
		a.mu.Unlock()

		candidate := newTrackingHTTPClient(nil)
		body, code := a.postWithClient(ctx, candidate, "device/auth", contract.Input{
			DeviceID:    dev.DeviceID,
			DeviceToken: dev.DeviceToken,
		})
		if code != 200 {
			ae := parseAPIError(body)
			if code == 401 && isTerminalAuthCode(ae.Code) {
				a.revokeLocalAuthGen(gen, ae.Code, ae.Error)
				if ae.Error != "" {
					return nil, errors.New(ae.Error)
				}
				return nil, fmt.Errorf("设备认证失败（%s）", ae.Code)
			}
			a.mu.Lock()
			if a.authGen == gen {
				a.lastError = fmt.Sprintf("设备自动认证暂时失败（HTTP %d）", code)
			}
			a.mu.Unlock()
			a.notifySummary()
			return nil, fmt.Errorf("%w: HTTP %d", errAuthTransient, code)
		}

		var resp struct {
			User                string `json:"user"`
			Expires             int64  `json:"expires"`
			InstanceID          string `json:"instanceId"`
			AllowLegacyInstance bool   `json:"allowLegacyInstance"`
		}
		_ = json.Unmarshal(body, &resp)

		a.mu.Lock()
		if a.authGen != gen || a.shuttingDown {
			a.mu.Unlock()
			return nil, errors.New("认证状态已切换")
		}
		a.deviceClient = a.rebindClientJar(candidate, &a.devCookieGen)
		a.devCookieGen.Add(1)
		a.hasDeviceSess = true
		a.deviceSessExpires = resp.Expires
		a.needsLogin = false
		a.lastError = ""
		if resp.InstanceID != "" {
			a.instanceID = resp.InstanceID
			a.allowLegacyInstance = resp.AllowLegacyInstance
		}
		if resp.User != "" {
			a.user = resp.User
		}
		readyUser := a.user
		a.mu.Unlock()

		a.logger.Logf("后台设备会话已就绪（账号 %s）", readyUser)
		a.notifySummary()
		return nil, nil
	})
	return err
}

// revokeRemoteDevice attempts to revoke devID on the portal, preferring the
// valid deviceClient (which is always authorized to self-revoke and stays fresh
// past 12h) and falling back to interactiveClient on 401.
func (a *App) revokeRemoteDevice(ctx context.Context, devID string, devClient *http.Client, hadDevSess bool, intClient *http.Client, hadInt bool) {
	if devID == "" {
		return
	}
	lastCode := 0
	if hadDevSess && devClient != nil {
		rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		_, code := a.postWithClient(rctx, devClient, "device/revoke", contract.Input{DeviceID: devID})
		cancel()
		if code == 200 || code == 404 {
			return
		}
		lastCode = code
	}
	if hadInt && intClient != nil {
		rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		_, code := a.postWithClient(rctx, intClient, "device/revoke", contract.Input{DeviceID: devID})
		cancel()
		if code == 200 || code == 404 {
			return
		}
		lastCode = code
	}
	a.logger.Logf("警告：远端设备 %s 解绑未确认（HTTP %d），如控制台仍可见请在「已绑定设备」中手动解绑", devID, lastCode)
}

// Logout revokes the bound device (if any), clears DPAPI storage, stops all
// tunnels, cancels only the active update task (not bgCtx), and invalidates all
// local console sessions.
func (a *App) Logout(ctx context.Context) {
	_, _ = a.logoutWithCaller(ctx, "")
}

// logoutWithCaller performs Logout and, when callerToken is non-empty (HTTP
// /api/logout from an active tab), revokes all OTHER tab tokens while minting a
// rotated deskToken for the caller so the user can immediately log back in.
func (a *App) logoutWithCaller(ctx context.Context, callerToken string) (newToken string, clearErr error) {
	now := time.Now().Unix()
	a.mu.Lock()
	a.authGen++
	a.nextLoginSeq++
	a.committedLoginSeq = a.nextLoginSeq
	devID := a.device.DeviceID
	hasDev := a.hasDevice
	devClient := a.deviceClient
	intClient := a.interactiveClient
	hadInt := a.hasInteractive
	hadDevSess := a.hasDeviceSess

	a.hasDevice = false
	a.hasDeviceSess = false
	a.hasInteractive = false
	a.device = credential.ProtectedDevice{}
	a.user = ""
	a.needsLogin = false
	a.lastError = ""
	a.interactiveClient = newTrackingHTTPClient(&a.intCookieGen)
	a.deviceClient = newTrackingHTTPClient(&a.devCookieGen)
	clear(a.pubNotes)
	clear(a.visNotes)
	clear(a.suppressedPub)
	clear(a.suppressedVis)
	clear(a.deskSessions)
	if callerToken != "" {
		newToken = randHex(32)
		a.deskSessions[newToken] = deskSession{LastUsed: now}
	}

	updateCancel, abortedPending := a.cancelPendingUpdateLocked()
	pubs, visitors := a.detachAllJobsLocked()
	clearErr = a.credStore.Clear()
	a.mu.Unlock()

	if updateCancel != nil {
		updateCancel()
	}
	cleanupAbortedPendingUpdate(abortedPending)

	releaseClient := devClient
	if !hadDevSess {
		releaseClient = intClient
	}
	a.stopDetachedJobs(pubs, visitors, releaseClient, true)
	if hasDev && devID != "" {
		a.revokeRemoteDevice(ctx, devID, devClient, hadDevSess, intClient, hadInt)
	}
	if hadInt {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		a.postWithClient(rctx, intClient, "logout", contract.Input{})
		cancel()
	}
	if hadDevSess {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		a.postWithClient(rctx, devClient, "logout", contract.Input{})
		cancel()
	}
	if clearErr != nil {
		a.logger.Logf("已退出登录，但清除本机设备凭据失败：%v", clearErr)
	} else {
		a.logger.Logf("已退出登录并清除本机设备凭据")
	}
	a.notifySummary()
	return newToken, clearErr
}

func (a *App) handleLogin(ctx context.Context, in contract.Input) ([]byte, int) {
	if strings.EqualFold(strings.TrimSpace(in.Name), "admin") {
		return rejected("请在公网管理控制台登录管理员账号")
	}
	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return rejected("程序正在退出")
	}
	a.nextLoginSeq++
	mySeq := a.nextLoginSeq
	a.mu.Unlock()

	remember := a.credStore.Supported()
	if in.RememberDevice != nil {
		remember = *in.RememberDevice && a.credStore.Supported()
	}
	loginIn := contract.Input{
		Name:     in.Name,
		Password: in.Password,
		Code:     in.Code,
	}
	// Perform authentication against a fresh candidate CookieJar BEFORE touching
	// any running tunnels so a wrong password never disrupts active services!
	candidate := newTrackingHTTPClient(nil)
	data, code := a.postWithClient(ctx, candidate, "login", loginIn)
	if code != 200 {
		return data, code
	}
	var loginResp struct {
		InstanceID          string `json:"instanceId"`
		AllowLegacyInstance bool   `json:"allowLegacyInstance"`
	}
	_ = json.Unmarshal(data, &loginResp)

	accountName := strings.ToLower(strings.TrimSpace(in.Name))
	var issuedDev credential.ProtectedDevice
	var devClient *http.Client
	var devExpires int64
	devBound := false

	if remember {
		hostName, _ := os.Hostname()
		if hostName == "" {
			hostName = "LinkPort Desktop"
		}
		devBody, devCode := a.postWithClient(ctx, candidate, "device/issue", contract.Input{
			DeviceName: hostName,
		})
		if devCode == 200 {
			var res struct {
				DeviceID    string `json:"deviceId"`
				DeviceToken string `json:"deviceToken"`
			}
			if json.Unmarshal(devBody, &res) == nil && res.DeviceID != "" && res.DeviceToken != "" {
				pd := credential.ProtectedDevice{
					Version:      credential.CurrentVersion,
					PortalOrigin: a.portal,
					Account:      accountName,
					DeviceID:     res.DeviceID,
					DeviceToken:  res.DeviceToken,
				}
				dc := newTrackingHTTPClient(nil)
				authBody, authCode := a.postWithClient(ctx, dc, "device/auth", contract.Input{
					DeviceID:    pd.DeviceID,
					DeviceToken: pd.DeviceToken,
				})
				issuedDev = pd
				devBound = true
				if authCode == 200 {
					var ar struct {
						Expires int64 `json:"expires"`
					}
					_ = json.Unmarshal(authBody, &ar)
					devClient = dc
					devExpires = ar.Expires
				}
			}
		}
	}

	// Atomically persist DPAPI credential (if binding a device) and install the
	// new session only if no newer login, logout, revoke, or shutdown superseded
	// this request while it was in flight.
	var failedBoundDevID string
	var failedBoundDevClient *http.Client
	var failedBoundIntClient *http.Client
	var saveErr error

	a.mu.Lock()
	if a.shuttingDown || mySeq <= a.committedLoginSeq {
		a.mu.Unlock()
		a.discardOrphanLogin(devBound, issuedDev.DeviceID, devClient, candidate)
		return rejectedCode(409, contract.CodeTxConflict, "登录状态已变更，请重试")
	}
	if devBound {
		if err := a.credStore.Save(issuedDev); err != nil {
			// Do NOT commit the device-bound interactive session or mutate any
			// existing session yet: revoking issuedDev also invalidates candidate
			// on the server. First obtain a fresh, unbound interactive session
			// outside a.mu (without reusing any consumed one-time invite code).
			saveErr = err
			boundCandidate := candidate
			a.mu.Unlock()

			fallbackClient := newTrackingHTTPClient(nil)
			fbData, fbCode := a.postWithClient(ctx, fallbackClient, "login", contract.Input{
				Name:     in.Name,
				Password: in.Password,
			})
			if fbCode != 200 {
				a.discardOrphanLogin(true, issuedDev.DeviceID, devClient, boundCandidate)
				a.logger.Logf("错误：保存本机设备凭据失败（%v），且回退独立临时登录失败（HTTP %d）", saveErr, fbCode)
				return rejectedCode(500, "", fmt.Sprintf("保存本机设备凭据失败（%v），且无法建立临时登录，请重试", saveErr))
			}
			var fbResp struct {
				InstanceID          string `json:"instanceId"`
				AllowLegacyInstance bool   `json:"allowLegacyInstance"`
			}
			_ = json.Unmarshal(fbData, &fbResp)

			a.mu.Lock()
			if a.shuttingDown || mySeq <= a.committedLoginSeq {
				a.mu.Unlock()
				a.discardOrphanLogin(true, issuedDev.DeviceID, devClient, boundCandidate)
				a.discardOrphanLogin(false, "", nil, fallbackClient)
				return rejectedCode(409, contract.CodeTxConflict, "登录状态已变更，请重试")
			}
			failedBoundDevID = issuedDev.DeviceID
			failedBoundDevClient = devClient
			failedBoundIntClient = boundCandidate
			candidate = fallbackClient
			data = fbData
			loginResp.InstanceID = fbResp.InstanceID
			loginResp.AllowLegacyInstance = fbResp.AllowLegacyInstance
			devBound = false
			issuedDev = credential.ProtectedDevice{}
			devClient = nil
			devExpires = 0
		}
	}
	a.committedLoginSeq = mySeq

	hadPrevSession := a.user != "" || a.hasInteractive || a.hasDeviceSess || a.hasDevice
	oldDevID := a.device.DeviceID
	oldInt := a.interactiveClient
	oldHadInt := a.hasInteractive
	oldDevClient := a.deviceClient
	oldHadDevSess := a.hasDeviceSess
	oldHadDev := a.hasDevice

	// Detach existing jobs for BOTH account switches and same-account re-login
	// because authGen++ invalidates prior heartbeats; TriggerReconcile cleanly
	// re-claims approved tunnels under the fresh session/device.
	var oldPubs []*pubJob
	var oldVisitors []*visJob
	if hadPrevSession {
		oldPubs, oldVisitors = a.detachAllJobsLocked()
		clear(a.pubNotes)
		clear(a.visNotes)
	}
	clear(a.suppressedPub)
	clear(a.suppressedVis)
	a.authGen++
	a.user = accountName
	a.instanceID = loginResp.InstanceID
	a.allowLegacyInstance = loginResp.AllowLegacyInstance
	a.interactiveClient = a.rebindClientJar(candidate, &a.intCookieGen)
	a.intCookieGen.Add(1)
	a.hasInteractive = true
	a.needsLogin = false
	a.lastError = ""
	if devBound {
		a.device = issuedDev
		a.hasDevice = true
		if devClient != nil {
			a.deviceClient = a.rebindClientJar(devClient, &a.devCookieGen)
			a.devCookieGen.Add(1)
			a.hasDeviceSess = true
			a.deviceSessExpires = devExpires
		} else {
			a.deviceClient = newTrackingHTTPClient(&a.devCookieGen)
			a.hasDeviceSess = false
			a.deviceSessExpires = 0
		}
	} else {
		a.device = credential.ProtectedDevice{}
		a.hasDevice = false
		a.deviceClient = newTrackingHTTPClient(&a.devCookieGen)
		a.hasDeviceSess = false
		a.deviceSessExpires = 0
		if cerr := a.credStore.Clear(); cerr != nil {
			a.logger.Logf("警告：清除旧设备凭据失败：%v", cerr)
		}
	}
	a.mu.Unlock()

	if saveErr != nil {
		a.logger.Logf("警告：保存本机设备凭据失败（%v），已切换为独立临时登录并撤销未保存的设备", saveErr)
		a.discardOrphanLogin(failedBoundDevID != "", failedBoundDevID, failedBoundDevClient, failedBoundIntClient)
	}
	if hadPrevSession {
		releaseClient := oldDevClient
		if !oldHadDevSess {
			releaseClient = oldInt
		}
		a.stopDetachedJobs(oldPubs, oldVisitors, releaseClient, true)
		if oldHadDev && oldDevID != "" && oldDevID != issuedDev.DeviceID {
			a.startBackground(func() {
				a.revokeRemoteDevice(context.Background(), oldDevID, oldDevClient, oldHadDevSess, oldInt, oldHadInt)
			})
		}
		if oldHadInt && oldInt != nil {
			a.startBackground(func() {
				rctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				a.postWithClient(rctx, oldInt, "logout", contract.Input{})
			})
		}
	}

	a.logger.Logf("账号 %s 登录成功（设备持久化=%v）", accountName, devBound)
	a.notifySummary()
	a.TriggerReconcile()
	a.triggerUpdateCheck()
	return data, 200
}

func (a *App) discardOrphanLogin(devBound bool, devID string, devClient, intClient *http.Client) {
	a.startBackground(func() {
		if devBound && devID != "" {
			a.revokeRemoteDevice(context.Background(), devID, devClient, devClient != nil, intClient, true)
		}
		if intClient != nil {
			rctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			a.postWithClient(rctx, intClient, "logout", contract.Input{})
		}
	})
}
