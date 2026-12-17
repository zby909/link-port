package desktop

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"linkport/internal/contract"
)

const (
	maxUpdateManifestBytes = 64 << 10  // 64 KiB
	maxUpdateZipBytes      = 100 << 20 // 100 MiB
	maxUpdateBinBytes      = 150 << 20 // 150 MiB
	updateCheckInterval    = 6 * time.Hour
	updateDownloadTimeout  = 15 * time.Minute
	updateCheckTimeout     = 15 * time.Second
)

var updateInitialDelay = 15 * time.Second

// UpdateStatus describes the desktop updater's current state for the UI and tray.
type UpdateStatus struct {
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion,omitempty"`
	Available      bool   `json:"available"`
	CanSelfUpdate  bool   `json:"canSelfUpdate"`
	State          string `json:"state"` // idle, checking, available, up_to_date, downloading, restarting, error
	Progress       int    `json:"progress"`
	Downloaded     int64  `json:"downloaded,omitempty"`
	Total          int64  `json:"total,omitempty"`
	CheckedAt      int64  `json:"checkedAt,omitempty"`
	Error          string `json:"error,omitempty"`
	DownloadURL    string `json:"downloadUrl,omitempty"`
	File           string `json:"file,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	Size           int64  `json:"size,omitempty"`
}

// PendingUpdate records a verified replacement binary staged beside the running
// executable, ready to be swapped in right after shutdown releases locks.
type PendingUpdate struct {
	Target      string
	Staged      string
	Version     string
	OpenConsole bool
}

func (a *App) defaultUpdateStatus() UpdateStatus {
	return UpdateStatus{
		CurrentVersion: contract.Version,
		State:          "idle",
		DownloadURL:    a.portal + "/",
	}
}

func (a *App) updatePlatform() string {
	if a.platformKey != "" {
		return a.platformKey
	}
	return runtime.GOOS + "-" + runtime.GOARCH
}

func (a *App) resolveExecutable() (string, error) {
	fn := a.exePathFn
	if fn == nil {
		fn = os.Executable
	}
	exe, err := fn()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	return filepath.Clean(exe), nil
}

// UpdateState returns a copy of the latest update status.
func (a *App) UpdateState() UpdateStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.update
}

// PendingUpdate returns the staged replacement binary if an update is ready to apply.
func (a *App) PendingUpdate() *PendingUpdate {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pendingUpdate == nil {
		return nil
	}
	cp := *a.pendingUpdate
	return &cp
}

func (a *App) setUpdateStatus(st UpdateStatus, notify bool) {
	a.mu.Lock()
	a.update = st
	a.mu.Unlock()
	if notify {
		a.notifySummary()
	}
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func supportsSelfUpdatePlatform(platform string) bool {
	return platform == "windows-amd64" || platform == "linux-amd64"
}

func expectedAssetNames(platform string) (file, binary string) {
	file = "LinkPort-" + platform + ".zip"
	binary = "LinkPort-" + platform
	if strings.HasPrefix(platform, "windows-") {
		binary += ".exe"
	}
	return file, binary
}

func validateManifestAsset(platform string, asset contract.UpdateAsset) bool {
	wantFile, wantBin := expectedAssetNames(platform)
	if asset.File != wantFile || asset.Binary != wantBin {
		return false
	}
	if asset.Size <= 0 || asset.Size > maxUpdateZipBytes {
		return false
	}
	return isLowerHex64(asset.SHA256)
}

// fetchPortalGET performs an authenticated GET against the configured portal origin
// with redirects strictly disabled so cookies and downloads never leave the portal.
func (a *App) fetchPortalGET(ctx context.Context, reqPath string, timeout time.Duration) (*http.Response, error) {
	if !strings.HasPrefix(reqPath, "/") {
		return nil, errors.New("invalid portal path")
	}
	getClient := func() (*http.Client, uint64, bool, bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		var base *http.Client
		usedInteractive := false
		if a.hasDeviceSess {
			base = a.deviceClient
		} else if a.hasInteractive {
			base = a.interactiveClient
			usedInteractive = true
		}
		return base, a.authGen, a.hasDevice, usedInteractive
	}
	doOnce := func(base *http.Client) (*http.Response, error) {
		if base == nil {
			return nil, errors.New("请先登录 LinkPort 后再检查更新")
		}
		c := &http.Client{
			Jar:       base.Jar,
			Transport: base.Transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.portal+reqPath, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Cache-Control", "no-cache")
		return c.Do(req)
	}

	base, authGen, hasDev, usedInteractive := getClient()
	if base == nil && hasDev {
		if a.EnsureAuthenticated(ctx) == nil {
			a.mu.Lock()
			if a.authGen == authGen && a.hasDeviceSess {
				base = a.deviceClient
				usedInteractive = false
			}
			a.mu.Unlock()
		}
	}
	resp, err := doOnce(base)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	_ = resp.Body.Close()

	if usedInteractive {
		a.mu.Lock()
		var existingDev *http.Client
		if a.authGen == authGen && a.interactiveClient == base {
			a.hasInteractive = false
			a.interactiveClient = newHTTPClient()
			if a.hasDeviceSess {
				existingDev = a.deviceClient
			}
		}
		a.mu.Unlock()
		if existingDev != nil {
			resp, err = doOnce(existingDev)
			if err != nil || resp.StatusCode != http.StatusUnauthorized {
				return resp, err
			}
			_ = resp.Body.Close()
		}
	}

	a.mu.Lock()
	canRefresh := a.authGen == authGen && a.hasDevice
	a.mu.Unlock()
	if !canRefresh {
		return nil, errors.New("登录状态已失效，请重新登录后再试")
	}
	if err := a.EnsureAuthenticated(ctx); err != nil {
		return nil, errors.New("登录状态已失效，请重新登录后再试")
	}
	a.mu.Lock()
	var freshDev *http.Client
	if a.authGen == authGen && a.hasDeviceSess {
		freshDev = a.deviceClient
	}
	a.mu.Unlock()
	if freshDev == nil {
		return nil, errors.New("登录状态已失效，请重新登录后再试")
	}
	resp, err = doOnce(freshDev)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		_ = resp.Body.Close()
		return nil, errors.New("登录状态已失效，请重新登录后再试")
	}
	return resp, err
}

func (a *App) fetchUpdateManifest(ctx context.Context) (contract.UpdateManifest, error) {
	cctx, cancel := context.WithTimeout(ctx, updateCheckTimeout)
	defer cancel()
	resp, err := a.fetchPortalGET(cctx, "/downloads/manifest.json", updateCheckTimeout)
	if err != nil {
		return contract.UpdateManifest{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return contract.UpdateManifest{}, errors.New("当前服务端版本暂不支持在线更新清单")
	}
	if resp.StatusCode != http.StatusOK {
		return contract.UpdateManifest{}, fmt.Errorf("检查更新失败（HTTP %d）", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxUpdateManifestBytes+1))
	if err != nil {
		return contract.UpdateManifest{}, fmt.Errorf("读取更新清单失败：%w", err)
	}
	if len(raw) > maxUpdateManifestBytes {
		return contract.UpdateManifest{}, errors.New("更新清单体积异常")
	}
	var m contract.UpdateManifest
	if err := json.Unmarshal(raw, &m); err != nil || strings.TrimSpace(m.Version) == "" {
		return contract.UpdateManifest{}, errors.New("更新清单格式无效")
	}
	m.Version = strings.TrimSpace(m.Version)
	return m, nil
}

// CheckUpdate queries the portal's authenticated update manifest and updates local state.
// Silent background checks (manual=false) skip quietly when unauthenticated and avoid
// overwriting a previously detected available version on transient network errors.
func (a *App) CheckUpdate(ctx context.Context, manual bool) UpdateStatus {
	a.mu.Lock()
	prev := a.update
	authed := a.hasInteractive || a.hasDeviceSess
	hasDev := a.hasDevice
	if a.shuttingDown {
		a.mu.Unlock()
		return prev
	}
	if prev.State == "checking" || prev.State == "downloading" || prev.State == "restarting" {
		a.mu.Unlock()
		return prev
	}
	if !manual && !authed && !hasDev {
		a.mu.Unlock()
		return prev
	}
	a.update.State = "checking"
	a.update.Error = ""
	a.mu.Unlock()
	if manual {
		a.notifySummary()
	}

	manifest, err := a.fetchUpdateManifest(ctx)
	now := time.Now().Unix()
	if err != nil {
		if manual {
			st := a.defaultUpdateStatus()
			st.State = "error"
			st.CheckedAt = now
			st.Error = err.Error()
			if prev.Available {
				st.Available = true
				st.LatestVersion = prev.LatestVersion
				st.CanSelfUpdate = prev.CanSelfUpdate
				st.File = prev.File
				st.SHA256 = prev.SHA256
				st.Size = prev.Size
			}
			a.setUpdateStatus(st, true)
			a.logger.Logf("检查更新失败：%s", err.Error())
			return st
		}
		// Silent check: preserve previous status without alarming the user.
		a.setUpdateStatus(prev, false)
		return prev
	}

	platform := a.updatePlatform()
	st := a.defaultUpdateStatus()
	st.LatestVersion = manifest.Version
	st.CheckedAt = now
	if contract.CompareVersions(manifest.Version, contract.Version) > 0 {
		st.Available = true
		st.State = "available"
		if asset, ok := manifest.Assets[platform]; ok && validateManifestAsset(platform, asset) {
			st.CanSelfUpdate = supportsSelfUpdatePlatform(platform)
			st.File = asset.File
			st.SHA256 = asset.SHA256
			st.Size = asset.Size
		}
		if prev.LatestVersion != manifest.Version || !prev.Available {
			a.logger.Logf("发现 LinkPort 新版本 %s（当前 %s）", manifest.Version, contract.Version)
		}
	} else {
		st.State = "up_to_date"
		if manual {
			a.logger.Logf("检查更新：当前已是最新版本（%s）", contract.Version)
		}
	}
	a.setUpdateStatus(st, true)
	return st
}

// StartUpdate launches RunUpdate asynchronously inside the app's lifecycle WaitGroup
// and returns the immediate UpdateStatus (or an error if an update cannot begin).
func (a *App) StartUpdate(openConsole bool) (UpdateStatus, error) {
	a.mu.Lock()
	if a.shuttingDown || a.wgWaiting {
		st := a.update
		a.mu.Unlock()
		return st, errors.New("程序正在退出，无法更新")
	}
	if a.update.State == "downloading" || a.update.State == "restarting" {
		st := a.update
		a.mu.Unlock()
		return st, nil
	}
	if !a.hasInteractive && !a.hasDeviceSess && !a.hasDevice {
		st := a.update
		a.mu.Unlock()
		return st, errors.New("请先登录 LinkPort 后再更新")
	}
	parentCtx := a.bgCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	a.update.State = "downloading"
	a.update.Progress = 0
	a.update.Downloaded = 0
	a.update.Error = ""
	st := a.update
	a.wg.Add(1)
	a.mu.Unlock()
	a.notifySummary()

	go func() {
		defer a.wg.Done()
		_ = a.runUpdateLockedStarted(parentCtx, openConsole)
	}()
	return st, nil
}

// RunUpdate downloads, SHA-256 verifies, and stages the latest release binary, then
// schedules graceful application exit so main() can atomically swap and restart.
func (a *App) RunUpdate(ctx context.Context, openConsole bool) error {
	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return errors.New("程序正在退出，无法更新")
	}
	if a.update.State == "downloading" || a.update.State == "restarting" {
		a.mu.Unlock()
		return errors.New("更新正在进行中")
	}
	a.update.State = "downloading"
	a.update.Progress = 0
	a.update.Downloaded = 0
	a.update.Error = ""
	a.mu.Unlock()
	a.notifySummary()
	return a.runUpdateLockedStarted(ctx, openConsole)
}

func (a *App) runUpdateLockedStarted(ctx context.Context, openConsole bool) error {
	fail := func(msg string, manifest *contract.UpdateManifest) error {
		st := a.defaultUpdateStatus()
		st.State = "error"
		st.CheckedAt = time.Now().Unix()
		st.Error = msg
		if manifest != nil && contract.CompareVersions(manifest.Version, contract.Version) > 0 {
			st.Available = true
			st.LatestVersion = manifest.Version
			if asset, ok := manifest.Assets[a.updatePlatform()]; ok && validateManifestAsset(a.updatePlatform(), asset) {
				st.CanSelfUpdate = supportsSelfUpdatePlatform(a.updatePlatform())
				st.File = asset.File
				st.SHA256 = asset.SHA256
				st.Size = asset.Size
			}
		}
		a.setUpdateStatus(st, true)
		a.logger.Logf("更新失败：%s", msg)
		return errors.New(msg)
	}

	manifest, err := a.fetchUpdateManifest(ctx)
	if err != nil {
		return fail(err.Error(), nil)
	}
	if contract.CompareVersions(manifest.Version, contract.Version) <= 0 {
		st := a.defaultUpdateStatus()
		st.LatestVersion = manifest.Version
		st.State = "up_to_date"
		st.CheckedAt = time.Now().Unix()
		a.setUpdateStatus(st, true)
		return errors.New("当前已是最新版本（" + contract.Version + "）")
	}

	platform := a.updatePlatform()
	if !supportsSelfUpdatePlatform(platform) {
		return fail("当前平台暂不支持自动替换，请在控制台手动下载安装包", &manifest)
	}
	asset, ok := manifest.Assets[platform]
	if !ok || !validateManifestAsset(platform, asset) {
		return fail("服务端未提供当前平台（"+platform+"）的有效安装包，请手动下载", &manifest)
	}

	exePath, err := a.resolveExecutable()
	if err != nil {
		return fail("无法定位当前程序路径："+err.Error(), &manifest)
	}
	exeDir := filepath.Dir(exePath)

	// Verify target directory is writable BEFORE downloading the archive.
	tmpZip, err := os.CreateTemp(exeDir, ".linkport-update-*.zip.tmp")
	if err != nil {
		return fail("当前程序目录无写入权限，请在控制台手动下载新版替换", &manifest)
	}
	tmpZipPath := tmpZip.Name()
	cleanupZip := func() {
		_ = tmpZip.Close()
		_ = os.Remove(tmpZipPath)
	}

	a.logger.Logf("开始下载 LinkPort %s（%s，%.2f MB）", manifest.Version, asset.File, float64(asset.Size)/(1024*1024))
	dlCtx, cancel := context.WithTimeout(ctx, updateDownloadTimeout)
	defer cancel()
	resp, err := a.fetchPortalGET(dlCtx, "/downloads/"+asset.File, updateDownloadTimeout)
	if err != nil {
		cleanupZip()
		return fail("下载安装包失败："+err.Error(), &manifest)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cleanupZip()
		return fail(fmt.Sprintf("下载安装包失败（HTTP %d）", resp.StatusCode), &manifest)
	}

	hasher := sha256.New()
	reader := io.LimitReader(resp.Body, asset.Size+1)
	buf := make([]byte, 32*1024)
	var written int64
	lastPct := -1
	lastReport := time.Now()
	for {
		n, rerr := reader.Read(buf)
		if n > 0 {
			if _, werr := tmpZip.Write(buf[:n]); werr != nil {
				cleanupZip()
				return fail("写入临时安装包失败："+werr.Error(), &manifest)
			}
			_, _ = hasher.Write(buf[:n])
			written += int64(n)
			if written > asset.Size {
				cleanupZip()
				return fail("安装包大小超出清单声明，已中止更新", &manifest)
			}
			pct := int(written * 100 / asset.Size)
			if pct > 100 {
				pct = 100
			}
			if pct != lastPct && (pct-lastPct >= 2 || time.Since(lastReport) >= 250*time.Millisecond || pct == 100) {
				lastPct = pct
				lastReport = time.Now()
				a.mu.Lock()
				a.update.LatestVersion = manifest.Version
				a.update.Available = true
				a.update.CanSelfUpdate = true
				a.update.State = "downloading"
				a.update.Progress = pct
				a.update.Downloaded = written
				a.update.Total = asset.Size
				a.mu.Unlock()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			cleanupZip()
			return fail("下载中断："+rerr.Error(), &manifest)
		}
	}
	if err := tmpZip.Close(); err != nil {
		_ = os.Remove(tmpZipPath)
		return fail("保存临时安装包失败："+err.Error(), &manifest)
	}
	if written != asset.Size {
		_ = os.Remove(tmpZipPath)
		return fail("安装包下载不完整，请重试", &manifest)
	}
	gotSum := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSum), []byte(asset.SHA256)) != 1 {
		_ = os.Remove(tmpZipPath)
		return fail("安装包 SHA-256 校验不匹配，已拒绝安装", &manifest)
	}

	stagedPath, err := extractVerifiedBinary(tmpZipPath, exeDir, asset.Binary, platform)
	_ = os.Remove(tmpZipPath)
	if err != nil {
		return fail("解压校验新版程序失败："+err.Error(), &manifest)
	}

	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		_ = os.Remove(stagedPath)
		return errors.New("程序正在退出，已取消更新")
	}
	a.pendingUpdate = &PendingUpdate{
		Target:      exePath,
		Staged:      stagedPath,
		Version:     manifest.Version,
		OpenConsole: openConsole,
	}
	a.update = UpdateStatus{
		CurrentVersion: contract.Version,
		LatestVersion:  manifest.Version,
		Available:      true,
		CanSelfUpdate:  true,
		State:          "restarting",
		Progress:       100,
		Downloaded:     asset.Size,
		Total:          asset.Size,
		CheckedAt:      time.Now().Unix(),
		DownloadURL:    a.portal + "/",
		File:           asset.File,
		SHA256:         asset.SHA256,
		Size:           asset.Size,
	}
	onQuit := a.onQuit
	a.mu.Unlock()
	a.logger.Logf("LinkPort %s 校验通过，正在退出并替换重启", manifest.Version)
	a.notifySummary()

	if onQuit != nil {
		time.AfterFunc(300*time.Millisecond, onQuit)
	}
	return nil
}

func extractVerifiedBinary(zipPath, dstDir, wantBinary, platform string) (string, error) {
	if wantBinary == "" || strings.ContainsAny(wantBinary, `/\`) || wantBinary == "." || wantBinary == ".." {
		return "", errors.New("非法的目标可执行文件名")
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", err
	}
	defer zr.Close()

	var target *zip.File
	for _, f := range zr.File {
		if f.Name == wantBinary && !f.FileInfo().IsDir() && f.Mode()&os.ModeSymlink == 0 {
			target = f
			break
		}
	}
	if target == nil {
		return "", errors.New("安装包中缺少 " + wantBinary)
	}
	if target.UncompressedSize64 > maxUpdateBinBytes {
		return "", errors.New("解压后程序体积超出限制")
	}

	rc, err := target.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()

	tmpBin, err := os.CreateTemp(dstDir, ".linkport-new-*.tmp")
	if err != nil {
		return "", err
	}
	tmpBinPath := tmpBin.Name()
	cleanup := func() {
		_ = tmpBin.Close()
		_ = os.Remove(tmpBinPath)
	}

	var magic [4]byte
	mn, err := io.ReadFull(rc, magic[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		cleanup()
		return "", err
	}
	if !hasValidBinaryMagic(platform, magic[:mn]) {
		cleanup()
		return "", errors.New("新版程序文件头格式无效")
	}
	if _, err := tmpBin.Write(magic[:mn]); err != nil {
		cleanup()
		return "", err
	}
	copied, err := io.Copy(tmpBin, io.LimitReader(rc, maxUpdateBinBytes-int64(mn)+1))
	if err != nil {
		cleanup()
		return "", err
	}
	if int64(mn)+copied > maxUpdateBinBytes {
		cleanup()
		return "", errors.New("解压后程序体积超出限制")
	}
	_ = tmpBin.Chmod(0755)
	if err := tmpBin.Sync(); err != nil {
		cleanup()
		return "", err
	}
	if err := tmpBin.Close(); err != nil {
		_ = os.Remove(tmpBinPath)
		return "", err
	}
	return tmpBinPath, nil
}

func hasValidBinaryMagic(platform string, header []byte) bool {
	if strings.HasPrefix(platform, "windows-") {
		return len(header) >= 2 && header[0] == 'M' && header[1] == 'Z'
	}
	if strings.HasPrefix(platform, "linux-") {
		return len(header) >= 4 && header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F'
	}
	return len(header) > 0
}

func renameWithRetry(src, dst string) error {
	var lastErr error
	for i := 0; i < 5; i++ {
		if err := os.Rename(src, dst); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	return lastErr
}

// ApplyStagedUpdate moves the running executable aside to ".old" and promotes
// the verified staged binary into its place, rolling back automatically on error.
func ApplyStagedUpdate(p *PendingUpdate) error {
	if p == nil || p.Target == "" || p.Staged == "" {
		return errors.New("invalid pending update")
	}
	oldPath := p.Target + ".old"
	_ = os.Remove(oldPath)
	if err := renameWithRetry(p.Target, oldPath); err != nil {
		_ = os.Remove(p.Staged)
		return fmt.Errorf("无法备份当前程序：%w", err)
	}
	if err := renameWithRetry(p.Staged, p.Target); err != nil {
		_ = renameWithRetry(oldPath, p.Target)
		_ = os.Remove(p.Staged)
		return fmt.Errorf("无法替换新版程序：%w", err)
	}
	return nil
}

// RollbackStagedUpdate restores the ".old" backup if launching the updated binary failed.
func RollbackStagedUpdate(p *PendingUpdate) {
	if p == nil || p.Target == "" {
		return
	}
	oldPath := p.Target + ".old"
	if _, err := os.Stat(oldPath); err != nil {
		return
	}
	_ = os.Remove(p.Target + ".failed")
	if renameWithRetry(p.Target, p.Target+".failed") == nil {
		if renameWithRetry(oldPath, p.Target) == nil {
			_ = os.Remove(p.Target + ".failed")
		}
	}
	if p.Staged != "" {
		_ = os.Remove(p.Staged)
	}
}

// CleanupStagedUpdates removes leftover ".old" and stale temporary update files
// next to exePath after startup. Safe to run in a background goroutine.
func CleanupStagedUpdates(exePath string) {
	if exePath == "" {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil && resolved != "" {
		exePath = resolved
	}
	oldPath := exePath + ".old"
	for i := 0; i < 10; i++ {
		err := os.Remove(oldPath)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	_ = os.Remove(exePath + ".failed")

	dir := filepath.Dir(exePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-30 * time.Minute)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, ".linkport-update-") && !strings.HasPrefix(name, ".linkport-new-") {
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

func (a *App) triggerUpdateCheck() {
	a.mu.Lock()
	shouldTrigger := !a.shuttingDown && a.update.CheckedAt == 0
	a.mu.Unlock()
	if !shouldTrigger {
		return
	}
	select {
	case a.updateCheckCh <- struct{}{}:
	default:
	}
}

func (a *App) updateCheckLoop(ctx context.Context) {
	initial := updateInitialDelay
	if initial <= 0 {
		return
	}
	timer := time.NewTimer(initial)
	defer timer.Stop()
	ticker := time.NewTicker(updateCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			a.CheckUpdate(ctx, false)
		case <-a.updateCheckCh:
			a.CheckUpdate(ctx, false)
		case <-ticker.C:
			a.CheckUpdate(ctx, false)
		}
	}
}
