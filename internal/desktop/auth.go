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

var (
	errAuthTransient     = errors.New("transient auth error")
	credClearRetryDelays = []time.Duration{3 * time.Second, 8 * time.Second, 20 * time.Second}
	credLoadRetryDelays  = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second}
)

// Called with credMu held for an unsupported store. A prior binding or marker
// always requires cleanup, even if the unavailable backend reports no entry.
func (a *App) cleanMemoryOnly(blockedDevID string) bool {
	if blockedDevID != "" || credMarkerExists(a.credStatePath) {
		return false
	}
	_, err := a.credStore.Load()
	return errors.Is(err, credential.ErrNotFound)
}

// Never drop a pending intent from a different Portal while storage is down.
func (a *App) clearCredentialOnce(blockedDevID string) (clearErr, markerErr error) {
	if !a.credStore.Supported() {
		if a.cleanMemoryOnly(blockedDevID) {
			return nil, nil
		}
		clearErr = credential.ErrBackendUnavailable
	} else if clearErr = a.credStore.Clear(); clearErr == nil {
		return nil, saveCredBlockState(a.credStatePath, credBlockState{Version: 1})
	}
	return clearErr, mergeCredBlockState(a.credStatePath, a.portal, blockedDevID, true)
}

// clearCredStoreForGen clears persisted OS device credentials strictly outside
// a.mu (serialized under a.credMu) only if auth/credential generation gen is
// still current so an older logout/revoke can never wipe a newer login's token.
// On failure, it persists a non-secret pending-clear intent (cred-state.json)
// so restarts never auto-restore the cleared identity, and runs bounded retries.
func (a *App) clearCredStoreForGen(gen uint64, blockedDevID string) error {
	a.credMu.Lock()
	a.mu.Lock()
	stale := a.credGen != gen
	a.mu.Unlock()
	if stale {
		a.credMu.Unlock()
		return nil
	}
	clearErr, persistMarkerErr := a.clearCredentialOnce(blockedDevID)
	retErr := errors.Join(clearErr, persistMarkerErr)

	shouldRetry := false
	a.mu.Lock()
	if a.credGen == gen {
		if clearErr == nil && persistMarkerErr == nil {
			a.credClearPending = false
			a.credClearStatus = ""
			if strings.HasPrefix(a.lastError, "本机") || strings.HasPrefix(a.lastError, "警告：本机") || strings.HasPrefix(a.lastError, "上次退出或解绑") || strings.HasPrefix(a.lastError, "检测到未提交或已解绑") {
				a.lastError = ""
			}
		} else {
			a.credClearPending = true
			shouldRetry = !errors.Is(clearErr, credential.ErrBackendUnavailable) && !a.shuttingDown && a.bgCtx != nil
			if shouldRetry {
				a.credClearStatus = "retrying"
			} else {
				a.credClearStatus = "failed"
			}
			if clearErr == nil && persistMarkerErr != nil {
				a.lastError = "本机设备凭据已清除，但移除防恢复标记失败（" + persistMarkerErr.Error() + "），后台正在重试"
			} else if persistMarkerErr != nil {
				a.lastError = "警告：本机设备凭据清除失败且无法写入防恢复标记（" + persistMarkerErr.Error() + "），请解锁钥匙串后再次退出登录，或在重启前确认设备已解绑"
			} else if a.lastError == "" || strings.HasPrefix(a.lastError, "上次退出或解绑") || strings.HasPrefix(a.lastError, "检测到未提交或已解绑") {
				if shouldRetry {
					a.lastError = "本机设备凭据清除尚未确认（" + clearErr.Error() + "），后台正在重试"
				} else {
					a.lastError = "本机设备凭据清除失败（" + clearErr.Error() + "），请解锁系统钥匙串后再次退出登录"
				}
			}
		}
	} else {
		retErr = nil
	}
	a.mu.Unlock()
	a.credMu.Unlock()

	if persistMarkerErr != nil {
		a.logger.Logf("警告：更新本地凭据防恢复标记失败：%v", persistMarkerErr)
	}
	if shouldRetry {
		a.scheduleCredClearRetry(gen, blockedDevID)
	}
	return retErr
}

func (a *App) scheduleCredClearRetry(gen uint64, blockedDevID string) {
	a.startBackground(func() {
		a.mu.Lock()
		ctx := a.bgCtx
		a.mu.Unlock()
		if ctx == nil {
			return
		}
		for _, delay := range credClearRetryDelays {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			a.credMu.Lock()
			a.mu.Lock()
			stillCurrent := !a.shuttingDown && a.credGen == gen && a.credClearPending
			a.mu.Unlock()
			if !stillCurrent {
				a.credMu.Unlock()
				return
			}
			err, markerErr := a.clearCredentialOnce(blockedDevID)
			done := false
			a.mu.Lock()
			if a.credGen == gen && err == nil && markerErr == nil {
				a.credClearPending = false
				a.credClearStatus = ""
				if strings.HasPrefix(a.lastError, "本机") || strings.HasPrefix(a.lastError, "警告：本机") || strings.HasPrefix(a.lastError, "上次退出或解绑") || strings.HasPrefix(a.lastError, "检测到未提交或已解绑") {
					a.lastError = ""
				}
				done = true
			} else if a.credGen != gen {
				done = true
			}
			a.mu.Unlock()
			a.credMu.Unlock()
			if err == nil && markerErr == nil {
				if done {
					a.logger.Logf("后台重试已成功清除本机设备凭据并同步防恢复标记")
					a.notifySummary()
				}
				return
			}
			if errors.Is(err, credential.ErrBackendUnavailable) {
				break
			}
			if err != nil {
				a.logger.Logf("警告：后台重试清除本机设备凭据仍失败：%v（防恢复标记写入错误=%v）", err, markerErr)
			} else {
				a.logger.Logf("警告：后台重试移除防恢复标记仍失败：%v", markerErr)
			}
		}
		// Exhausted retries: transition status from "retrying" to "failed" so UI
		// stops claiming retries are still active and instructs user action.
		changed := false
		a.mu.Lock()
		if !a.shuttingDown && a.credGen == gen && a.credClearPending {
			a.credClearStatus = "failed"
			a.lastError = "本机加密设备凭据自动清除或状态同步重试已失败，请解锁系统钥匙串后再次退出登录，或在控制台确认设备已解绑"
			changed = true
		}
		a.mu.Unlock()
		if changed {
			a.notifySummary()
		}
	})
}

func (a *App) retryCredLoadLoop(ctx context.Context) {
	for _, delay := range credLoadRetryDelays {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		a.credMu.Lock()
		a.mu.Lock()
		need := !a.shuttingDown && a.credLoadPending && !a.hasDevice && !a.hasInteractive
		portal := a.portal
		curCredGen := a.credGen
		a.mu.Unlock()
		if !need {
			a.credMu.Unlock()
			return
		}
		blockState, blockErr := loadCredBlockState(a.credStatePath)
		if blockErr != nil {
			a.mu.Lock()
			if a.credGen == curCredGen {
				a.credLoadPending = false
				a.credLoadStatus = "failed"
				a.credClearPending = true
				a.credClearStatus = "failed"
				a.needsLogin = true
				a.lastError = "本机凭据防恢复状态文件异常（" + blockErr.Error() + "），已禁止自动恢复设备登录，请重新登录"
			}
			a.mu.Unlock()
			a.credMu.Unlock()
			a.notifySummary()
			return
		}
		blockForThisPortal := blockState.appliesTo(portal)
		if blockState.PendingClear && blockForThisPortal {
			a.mu.Lock()
			if a.credGen == curCredGen {
				a.credLoadPending = false
				a.credLoadStatus = ""
			}
			a.mu.Unlock()
			a.credMu.Unlock()
			a.notifySummary()
			return
		}

		dev, err := a.credStore.Load()
		var loaded, blockedFound, stop bool
		a.mu.Lock()
		if a.shuttingDown || !a.credLoadPending || a.hasDevice || a.hasInteractive || a.credGen != curCredGen {
			stop = true
		} else if err == nil {
			a.credLoadPending = false
			a.credLoadStatus = ""
			stop = true
			if strings.EqualFold(strings.TrimRight(dev.PortalOrigin, "/"), portal) {
				if blockForThisPortal && blockState.isBlocked(dev.DeviceID) {
					a.credClearPending = true
					a.credClearStatus = "retrying"
					a.lastError = "检测到未提交或已解绑的残留本机设备凭据，已禁止自动恢复并将在后台清理"
					blockedFound = true
				} else {
					a.device = dev
					a.hasDevice = true
					a.user = dev.Account
					a.needsLogin = false
					a.lastError = ""
					loaded = true
				}
			} else {
				a.lastError = ""
				a.logger.Logf("检测到控制台地址变化（原 %s -> 现 %s），忽略旧设备凭据", dev.PortalOrigin, portal)
			}
		} else if errors.Is(err, credential.ErrNotFound) {
			a.credLoadPending = false
			a.credLoadStatus = ""
			a.lastError = ""
			stop = true
		}
		a.mu.Unlock()
		if blockedFound {
			if perr := mergeCredBlockState(a.credStatePath, portal, dev.DeviceID, true); perr != nil {
				a.logger.Logf("错误：后台重试发现已阻断设备（%s）后更新待清理标记失败：%v", dev.DeviceID, perr)
			}
		}
		a.credMu.Unlock()

		if blockedFound {
			a.logger.Logf("警告：后台重试加载时发现已阻断的设备（%s），已拒绝加载并触发清理", dev.DeviceID)
			_ = a.clearCredStoreForGen(curCredGen, dev.DeviceID)
			a.notifySummary()
			return
		}
		if loaded {
			a.logger.Logf("后台重试已加载受保护的本机设备凭据（账号 %s）", dev.Account)
			a.notifySummary()
			a.TriggerReconcile()
			return
		}
		if stop {
			a.notifySummary()
			return
		}
	}
	a.mu.Lock()
	if !a.shuttingDown && a.credLoadPending && !a.hasDevice && !a.hasInteractive {
		a.credLoadPending = false
		a.credLoadStatus = "failed"
		a.needsLogin = true
		a.lastError = "无法解锁本机加密凭据，请重新登录"
	}
	a.mu.Unlock()
	a.notifySummary()
}

// revokeLocalAuthGen atomically invalidates auth generation gen when the server
// reports a terminal revocation (MEMBER_REVOKED / DEVICE_REVOKED / DEVICE_EXPIRED),
// detaching all active tunnels of that generation inside a.mu so a concurrent
// newer login's jobs can never be stopped. Active tunnels are torn down FIRST
// outside a.mu, before update cleanup or slow OS credential I/O.
func (a *App) revokeLocalAuthGen(gen uint64, code, errMsg string) bool {
	a.mu.Lock()
	if a.authGen != gen {
		a.mu.Unlock()
		return false
	}
	oldDevID := a.device.DeviceID
	a.authGen++
	a.credGen++
	myCredGen := a.credGen
	a.nextLoginSeq++
	a.committedLoginSeq = a.nextLoginSeq
	a.hasDevice = false
	a.hasDeviceSess = false
	a.hasInteractive = false
	a.credLoadPending = false
	a.credLoadStatus = ""
	a.credClearPending = false
	a.credClearStatus = ""
	a.device = credential.ProtectedDevice{}
	a.deviceSessExpires = 0
	a.deviceClient = newTrackingHTTPClient(&a.devCookieGen)
	a.interactiveClient = newTrackingHTTPClient(&a.intCookieGen)
	a.needsLogin = true
	a.bindingWarning = ""
	a.lastError = errMsg
	clear(a.suppressedPub)
	clear(a.suppressedVis)
	stalePubs, staleVis := a.detachAllJobsLocked()
	updateCancel, abortedPending := a.cancelPendingUpdateLocked()
	a.mu.Unlock()

	if updateCancel != nil {
		updateCancel()
	}
	a.logger.Logf("设备或账号授权已失效（%s），已清除本地会话并停止全部隧道，请重新登录", code)
	a.stopDetachedJobs(stalePubs, staleVis, nil, false)
	cleanupAbortedPendingUpdate(abortedPending)
	if clearErr := a.clearCredStoreForGen(myCredGen, oldDevID); clearErr != nil {
		a.logger.Logf("警告：清除本地设备凭据失败：%v", clearErr)
	}
	a.notifySummary()
	return true
}

// revokeSelfDevice handles manual self-revocation from the desktop console's
// device/revoke endpoint (HTTP 200 or 500 STOPPED_NOT_PERSISTED) using the exact
// same lock-free tear-down and generation-scoped credential clear pipeline as
// terminal revocation and logout.
func (a *App) revokeSelfDevice(preAuthGen uint64, targetID, persistErrMsg string) bool {
	if targetID == "" {
		return false
	}
	a.mu.Lock()
	if a.authGen != preAuthGen || !a.hasDevice || targetID != a.device.DeviceID {
		a.mu.Unlock()
		return false
	}
	a.authGen++
	a.credGen++
	myCredGen := a.credGen
	a.nextLoginSeq++
	a.committedLoginSeq = a.nextLoginSeq
	a.hasDevice = false
	a.hasDeviceSess = false
	a.hasInteractive = false
	a.credLoadPending = false
	a.credLoadStatus = ""
	a.credClearPending = false
	a.credClearStatus = ""
	a.device = credential.ProtectedDevice{}
	a.deviceSessExpires = 0
	a.deviceClient = newTrackingHTTPClient(&a.devCookieGen)
	a.interactiveClient = newTrackingHTTPClient(&a.intCookieGen)
	a.needsLogin = true
	a.bindingWarning = ""
	if persistErrMsg != "" {
		a.lastError = persistErrMsg
	}
	clear(a.suppressedPub)
	clear(a.suppressedVis)
	stalePubs, staleVis := a.detachAllJobsLocked()
	updateCancel, abortedPending := a.cancelPendingUpdateLocked()
	a.mu.Unlock()

	if updateCancel != nil {
		updateCancel()
	}
	a.stopDetachedJobs(stalePubs, staleVis, nil, false)
	cleanupAbortedPendingUpdate(abortedPending)
	if clearErr := a.clearCredStoreForGen(myCredGen, targetID); clearErr != nil {
		a.logger.Logf("警告：清除已撤销设备的本地凭据失败：%v", clearErr)
	}
	if persistErrMsg != "" {
		a.logger.Logf("警告：当前设备已在服务端内存切断并执行本机凭据清理，但服务端持久化失败（%s）", persistErrMsg)
	}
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

// Try the device session first, with the interactive session as fallback.
func (a *App) revokeRemoteDevice(ctx context.Context, devID string, devClient *http.Client, hadDevSess bool, intClient *http.Client, hadInt bool) error {
	if devID == "" {
		return nil
	}
	failure := errors.New("当前没有可用的解绑会话")
	for _, attempt := range []struct {
		client *http.Client
		active bool
	}{{devClient, hadDevSess}, {intClient, hadInt}} {
		if !attempt.active || attempt.client == nil {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		body, code := a.postWithClient(rctx, attempt.client, "device/revoke", contract.Input{DeviceID: devID})
		cancel()
		if parseAPIError(body).Code == contract.CodeStoppedNotPersisted {
			// A second request can only see the in-memory removal (404),
			// which does not confirm that the revocation survived a restart.
			failure = errors.New("设备已切断，但服务端持久化未确认")
			break
		}
		if code == 200 || code == 404 {
			return nil
		}
		failure = fmt.Errorf("HTTP %d", code)
	}
	a.logger.Logf("警告：远端设备 %s 解绑未确认（%v），请在「已绑定设备」中核实", devID, failure)
	return failure
}

type LogoutResult struct {
	LocalClearErr   error
	RemoteRevokeErr error
}

func (r LogoutResult) Warning() string {
	var warnings []string
	if r.LocalClearErr != nil {
		warnings = append(warnings, "本机凭据清理未确认，请检查系统加密存储和数据目录后重试")
	}
	if r.RemoteRevokeErr != nil {
		warnings = append(warnings, "远端设备解绑未确认（"+r.RemoteRevokeErr.Error()+"），请在控制台「已绑定设备」中核实并手动解绑")
	}
	if len(warnings) == 0 {
		return ""
	}
	return "已退出登录，但" + strings.Join(warnings, "；")
}

func (a *App) persistLogoutIntent(gen uint64, deviceID string, hasDevice bool) error {
	a.credMu.Lock()
	defer a.credMu.Unlock()
	a.mu.Lock()
	current := a.credGen == gen
	a.mu.Unlock()
	if !current || (!hasDevice && a.cleanMemoryOnly(deviceID)) {
		return nil
	}
	return mergeCredBlockState(a.credStatePath, a.portal, deviceID, true)
}

// Logout clears local authorization immediately and reports both cleanup outcomes.
func (a *App) Logout(ctx context.Context) LogoutResult {
	_, result := a.logoutWithCaller(ctx, "")
	return result
}

// logoutWithCaller performs Logout and, when callerToken is non-empty (HTTP
// /api/logout from an active tab), revokes all OTHER tab tokens while minting a
// rotated deskToken for the caller so the user can immediately log back in.
func (a *App) logoutWithCaller(ctx context.Context, callerToken string) (newToken string, result LogoutResult) {
	now := time.Now().Unix()
	a.mu.Lock()
	if _, ok := a.deskSessions[callerToken]; callerToken != "" && !ok {
		a.mu.Unlock()
		return "", result
	}
	a.authGen++
	a.credGen++
	myCredGen := a.credGen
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
	a.credLoadPending = false
	a.credLoadStatus = ""
	a.credClearPending = hasDev || a.credClearPending
	if a.credClearPending && a.credClearStatus == "" {
		a.credClearStatus = "retrying"
	}
	a.device = credential.ProtectedDevice{}
	a.deviceSessExpires = 0
	a.user = ""
	a.bindingWarning = ""
	a.needsLogin = false
	a.lastError = ""
	a.interactiveClient = newTrackingHTTPClient(&a.intCookieGen)
	a.deviceClient = newTrackingHTTPClient(&a.devCookieGen)
	clear(a.pubNotes)
	clear(a.visNotes)
	clear(a.suppressedPub)
	clear(a.suppressedVis)
	clear(a.tickets)
	clear(a.deskSessions)
	if callerToken != "" {
		newToken = randHex(32)
		a.deskSessions[newToken] = deskSession{LastUsed: now}
	}

	updateCancel, abortedPending := a.cancelPendingUpdateLocked()
	pubs, visitors := a.detachAllJobsLocked()
	a.mu.Unlock()

	if updateCancel != nil {
		updateCancel()
	}

	// Even releasing leases may issue remote requests. Persist the intent
	// first, without holding mu or letting a stale logout block a new login.
	var intentErr error
	if hasDev || !a.credStore.Supported() {
		intentErr = a.persistLogoutIntent(myCredGen, devID, hasDev)
		if intentErr != nil {
			a.logger.Logf("警告：退出时写入凭据防恢复标记失败，立即尝试清理：%v", intentErr)
			result.LocalClearErr = errors.Join(intentErr, a.clearCredStoreForGen(myCredGen, devID))
		}
	}
	releaseClient := devClient
	if !hadDevSess {
		releaseClient = intClient
	}
	a.stopDetachedJobs(pubs, visitors, releaseClient, true)
	cleanupAbortedPendingUpdate(abortedPending)
	if hasDev && devID != "" {
		result.RemoteRevokeErr = a.revokeRemoteDevice(ctx, devID, devClient, hadDevSess, intClient, hadInt)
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
	if intentErr == nil {
		result.LocalClearErr = a.clearCredStoreForGen(myCredGen, devID)
	}
	if result.LocalClearErr != nil {
		a.logger.Logf("已退出登录，但清除本机设备凭据失败：%v", result.LocalClearErr)
	} else {
		a.logger.Logf("已退出登录并清除本机设备凭据")
	}
	a.notifySummary()
	return newToken, result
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

	requested := a.credStore.Supported()
	if in.RememberDevice != nil {
		requested = *in.RememberDevice
	}
	remember := requested && a.credStore.Supported()
	bindingWarning := ""
	if requested && !remember {
		bindingWarning = "本次为临时登录，本机加密存储不可用，请恢复后重新登录并记住设备。"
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
		if devCode == 409 && strings.Contains(parseAPIError(devBody).Error, "上限") {
			bindingWarning = "本次为临时登录，绑定设备数量已达上限，请在「已绑定设备」中解绑旧设备后重新登录。"
		} else if devCode != 200 {
			bindingWarning = fmt.Sprintf("本次为临时登录，服务端签发设备凭据失败（HTTP %d），请稍后重新登录并记住设备。", devCode)
		} else {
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
			} else {
				bindingWarning = "本次为临时登录，服务端返回的设备凭据无效，请检查控制台并重新登录。"
			}
		}
	}

	// Persist OS device credential strictly outside a.mu (under a.credMu) and
	// install the new session only if no newer login, logout, revoke, or
	// shutdown superseded this request while it was in flight.
	var failedBoundDevID string
	var failedBoundDevClient *http.Client
	var failedBoundIntClient *http.Client
	var saveErr error

	holdingCredMu := false
	if devBound {
		a.credMu.Lock()
		a.mu.Lock()
		superseded := a.shuttingDown || mySeq <= a.committedLoginSeq
		a.mu.Unlock()
		if superseded {
			a.credMu.Unlock()
			a.discardOrphanLogin(true, issuedDev.DeviceID, devClient, candidate)
			return rejectedCode(409, contract.CodeTxConflict, "登录状态已变更，请重试")
		}
		persistErr := a.credStore.Save(issuedDev)
		if persistErr == nil {
			// Clear any stale PendingClear / BlockedIDs marker BEFORE committing
			// the new bound device. If clearing the old marker fails (including
			// unlink-succeeded / syncDir-failed), roll back the newly written
			// credential; if Clear() rollback also fails, write a fail-closed
			// block marker for issuedDev BEFORE releasing credMu.
			if merr := saveCredBlockState(a.credStatePath, credBlockState{Version: 1}); merr != nil {
				persistErr = fmt.Errorf("移除旧凭据防恢复标记失败：%w", merr)
				if cerr := a.credStore.Clear(); cerr != nil {
					if perr := mergeCredBlockState(a.credStatePath, a.portal, issuedDev.DeviceID, true); perr != nil {
						a.logger.Logf("错误：移除旧防恢复标记失败后回滚新设备凭据（%s）失败（%v），且补写防恢复阻断标记失败（%v）", issuedDev.DeviceID, cerr, perr)
					} else {
						a.logger.Logf("警告：移除旧防恢复标记失败后回滚新设备凭据（%s）失败（%v），已补写防恢复阻断标记", issuedDev.DeviceID, cerr)
					}
				}
			}
		} else {
			// Save failed — inspect while STILL holding a.credMu so we handle
			// uncertain writes (e.g. Keychain write succeeded before readback
			// failed) without either leaving an uncommitted orphan credential
			// auto-loadable OR blindly deleting a valid previous device.
			cur, lerr := a.credStore.Load()
			if lerr == nil && cur.DeviceID == issuedDev.DeviceID {
				// The uncommitted credential actually landed in the store; try to clear it.
				if cerr := a.credStore.Clear(); cerr != nil {
					if perr := mergeCredBlockState(a.credStatePath, a.portal, issuedDev.DeviceID, true); perr != nil {
						a.logger.Logf("错误：回滚未提交设备凭据（%s）失败（%v），且写入防恢复阻断标记失败（%v）", issuedDev.DeviceID, cerr, perr)
					} else {
						a.logger.Logf("警告：回滚未提交设备凭据（%s）失败（%v），已写入防恢复阻断标记", issuedDev.DeviceID, cerr)
					}
				}
			} else if credential.IsWriteUncertain(persistErr) || (lerr != nil && !errors.Is(lerr, credential.ErrNotFound)) {
				// Store outcome is uncertain: isolate ONLY issuedDev.DeviceID in
				// cred-state.json without deleting any unrelated prior valid credential.
				// If reading existing cred-state.json fails or belonged to another
				// portal, mergeCredBlockState keeps global scope & fail-closed PendingClear.
				if perr := mergeCredBlockState(a.credStatePath, a.portal, issuedDev.DeviceID, false); perr != nil {
					a.logger.Logf("错误：写入未确认设备凭据（%s）阻断标记失败：%v", issuedDev.DeviceID, perr)
				}
			}
		}
		if persistErr != nil {
			a.credMu.Unlock()
			// Do NOT commit the device-bound interactive session or mutate any
			// existing session yet: revoking issuedDev also invalidates candidate
			// on the server. First obtain a fresh, unbound interactive session
			// outside a.mu (without reusing any consumed one-time invite code).
			saveErr = persistErr
			bindingWarning = "本次为临时登录，无法保存本机加密凭据，请检查系统加密存储和数据目录后重新登录。"
			boundCandidate := candidate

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
		} else {
			holdingCredMu = true
		}
	}

	a.mu.Lock()
	if a.shuttingDown || mySeq <= a.committedLoginSeq {
		a.mu.Unlock()
		if holdingCredMu {
			// Still holding a.credMu so no newer login has written to credStore yet;
			// clear the orphaned credential we just wrote and record a targeted
			// block marker if Clear() fails so it can never auto-load on restart.
			if cerr := a.credStore.Clear(); cerr != nil {
				if perr := mergeCredBlockState(a.credStatePath, a.portal, issuedDev.DeviceID, true); perr != nil {
					a.logger.Logf("错误：并发登录被取代后清理孤儿设备凭据（%s）失败（%v），且写入阻断标记失败（%v）", issuedDev.DeviceID, cerr, perr)
				} else {
					a.logger.Logf("警告：并发登录被取代后清理孤儿设备凭据（%s）失败（%v），已写入阻断标记", issuedDev.DeviceID, cerr)
				}
			}
			a.credMu.Unlock()
		}
		if failedBoundDevID != "" {
			a.discardOrphanLogin(true, failedBoundDevID, failedBoundDevClient, failedBoundIntClient)
		}
		a.discardOrphanLogin(devBound, issuedDev.DeviceID, devClient, candidate)
		return rejectedCode(409, contract.CodeTxConflict, "登录状态已变更，请重试")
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
	a.credGen++
	myCredGen := a.credGen
	a.credLoadPending = false
	a.credLoadStatus = ""
	if devBound {
		a.credClearPending = false
		a.credClearStatus = ""
	}
	clear(a.probes.blocked)
	a.user = accountName
	a.bindingWarning = bindingWarning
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
	}
	a.mu.Unlock()
	if holdingCredMu {
		a.credMu.Unlock()
	}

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
	if !devBound {
		if cerr := a.clearCredStoreForGen(myCredGen, oldDevID); cerr != nil {
			a.logger.Logf("警告：清除旧设备凭据失败：%v", cerr)
		}
	}

	a.logger.Logf("账号 %s 登录成功（设备持久化=%v）", accountName, devBound)
	a.notifySummary()
	a.TriggerReconcile()
	a.triggerUpdateCheck()
	// Extend only the desktop response, preserving existing portal fields.
	var response map[string]json.RawMessage
	if json.Unmarshal(data, &response) != nil || response == nil {
		response = map[string]json.RawMessage{}
	}
	response["deviceBound"], _ = json.Marshal(devBound)
	response["bindingWarning"], _ = json.Marshal(bindingWarning)
	data, _ = json.Marshal(response)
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
