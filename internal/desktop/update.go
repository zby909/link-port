package desktop

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"debug/elf"
	"debug/macho"
	"debug/pe"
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
	maxUpdateZipEntries    = 32
	maxUpdateBinBytes      = 150 << 20 // 150 MiB
	updateCheckInterval    = 6 * time.Hour
	updateDownloadTimeout  = 15 * time.Minute
	updateCheckTimeout     = 15 * time.Second
)

var (
	updateInitialDelay = 15 * time.Second
	updateQuitDelay    = 1200 * time.Millisecond
)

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
// executable, ready to be swapped in right after shutdown stops active work.
type PendingUpdate struct {
	TxID          string
	Target        string
	Backup        string
	Staged        string
	Version       string
	SHA256        string
	BinarySHA256  string
	BinarySize    int64
	BackupSHA256  string
	BackupSize    int64
	TargetInfo    os.FileInfo
	StagedInfo    os.FileInfo
	BackupInfo    os.FileInfo
	VerifySelfExe bool
	OpenConsole   bool

	runnerLock *updateFileLock
}

// Close releases the non-inherited per-target runner lock held by the update
// transaction orchestrator. Safe to call multiple times or on nil.
func (p *PendingUpdate) Close() {
	if p == nil || p.runnerLock == nil {
		return
	}
	_ = p.runnerLock.Close()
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

func (a *App) resolveExecutable() (string, os.FileInfo, bool, error) {
	fn := a.exePathFn
	verifySelf := fn == nil
	if fn == nil {
		fn = os.Executable
	}
	exe, err := fn()
	if err != nil {
		return "", nil, false, err
	}
	norm := normalizeTargetPath(exe)
	if norm == "" {
		return "", nil, false, errors.New("无法解析当前程序路径")
	}
	info, err := verifyTargetIdentityLocked(norm, nil, verifySelf)
	if err != nil {
		return "", nil, false, err
	}
	return norm, info, verifySelf, nil
}

// UpdateState returns a copy of the latest update status.
func (a *App) UpdateState() UpdateStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.update
}

// WaitUpdate returns the completion channel for the currently active async
// StartUpdate operation (or nil if none is tracked).
func (a *App) WaitUpdate() <-chan error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.updateDone
}

// PendingUpdate returns a read-only snapshot of the staged replacement binary if an update is ready to apply.
func (a *App) PendingUpdate() *PendingUpdate {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pendingUpdate == nil {
		return nil
	}
	cp := *a.pendingUpdate
	cp.runnerLock = nil
	return &cp
}

// TakePendingUpdate transfers ownership of the staged PendingUpdate (including
// its active runner lock) out of App so main() can run Apply/Wait/Rollback and
// call Close() once complete.
func (a *App) TakePendingUpdate() *PendingUpdate {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.pendingUpdate
	a.pendingUpdate = nil
	return p
}

func (a *App) setUpdateStatusIfGen(gen uint64, st UpdateStatus, notify bool) bool {
	a.mu.Lock()
	if a.updateGen != gen || a.shuttingDown {
		a.mu.Unlock()
		return false
	}
	a.update = st
	a.mu.Unlock()
	if notify {
		a.notifySummary()
	}
	return true
}

// cancelPendingUpdateLocked cancels ONLY the in-flight update child context
// (leaving a.bgCtx intact so supervisor and updateCheckLoop keep running).
// If a restart timer is pending and has not fired yet, it is aborted and the
// staged PendingUpdate is returned for best-effort cleanup outside a.mu.
// Caller MUST hold a.mu.
func (a *App) cancelPendingUpdateLocked() (context.CancelFunc, *PendingUpdate) {
	a.updateGen++
	cancel := a.updateCancel
	a.updateCancel = nil
	var aborted *PendingUpdate
	if a.update.State == "restarting" {
		if a.updateQuitTimer == nil || a.updateQuitTimer.Stop() {
			a.updateQuitTimer = nil
			aborted = a.pendingUpdate
			a.pendingUpdate = nil
			a.update = a.defaultUpdateStatus()
		}
		// If updateQuitTimer already fired, onQuit is underway; preserve pendingUpdate.
	} else {
		if a.updateQuitTimer != nil {
			a.updateQuitTimer.Stop()
			a.updateQuitTimer = nil
		}
		a.update = a.defaultUpdateStatus()
	}
	return cancel, aborted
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
	switch platform {
	case "windows-amd64", "linux-amd64", "darwin-arm64", "darwin-amd64":
		return true
	default:
		return false
	}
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
	if err := json.Unmarshal(raw, &m); err != nil {
		return contract.UpdateManifest{}, errors.New("更新清单格式无效")
	}
	ver, err := contract.ParseStrictVersion(m.Version)
	if err != nil {
		return contract.UpdateManifest{}, errors.New("更新清单版本号无效")
	}
	m.Version = ver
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
	a.updateGen++
	myGen := a.updateGen
	childCtx, childCancel := context.WithCancel(ctx)
	a.updateCancel = childCancel
	a.update.State = "checking"
	a.update.Error = ""
	a.mu.Unlock()

	defer func() {
		childCancel()
		a.mu.Lock()
		if a.updateGen == myGen {
			a.updateCancel = nil
		}
		a.mu.Unlock()
	}()

	if manual {
		a.notifySummary()
	}

	manifest, err := a.fetchUpdateManifest(childCtx)
	now := time.Now().Unix()
	if err != nil {
		if childCtx.Err() != nil {
			a.setUpdateStatusIfGen(myGen, prev, false)
			return a.UpdateState()
		}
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
			a.setUpdateStatusIfGen(myGen, st, true)
			a.logger.Logf("检查更新失败：%s", err.Error())
			return a.UpdateState()
		}
		a.setUpdateStatusIfGen(myGen, prev, false)
		return a.UpdateState()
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
	a.setUpdateStatusIfGen(myGen, st, true)
	return a.UpdateState()
}

// StartUpdate launches an async update without expected version/SHA binding.
// User-facing entry points (console HTTP API and Windows tray) should use
// StartUpdateWithExpect so the installed artifact strictly matches the version
// and SHA-256 the user confirmed.
func (a *App) StartUpdate(openConsole bool) (UpdateStatus, error) {
	return a.StartUpdateWithExpect(openConsole, "", "")
}

// StartUpdateWithExpect launches an async update inside the app's lifecycle
// WaitGroup using a child context of bgCtx (so Logout cancels only this update
// and Shutdown cancels both). Returns an error if an update check is already in
// progress, if the user is signed out, or if the app is shutting down.
func (a *App) StartUpdateWithExpect(openConsole bool, expectedVersion, expectedSHA256 string) (UpdateStatus, error) {
	a.mu.Lock()
	if a.shuttingDown || a.wgWaiting {
		st := a.update
		a.mu.Unlock()
		return st, errors.New("程序正在退出，无法更新")
	}
	if a.update.State == "checking" {
		st := a.update
		a.mu.Unlock()
		return st, errors.New("正在检查更新，请稍候再试")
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
	a.updateGen++
	myGen := a.updateGen
	childCtx, childCancel := context.WithCancel(parentCtx)
	done := make(chan error, 1)
	a.updateCancel = childCancel
	a.updateDone = done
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
		defer childCancel()
		err := a.runUpdateLockedStarted(childCtx, myGen, openConsole, expectedVersion, expectedSHA256)
		done <- err
		close(done)
	}()
	return st, nil
}

// RunUpdate synchronously downloads, verifies, and stages the latest release
// binary, scheduling graceful exit so main() can atomically swap and restart.
func (a *App) RunUpdate(ctx context.Context, openConsole bool) error {
	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return errors.New("程序正在退出，无法更新")
	}
	if a.update.State == "checking" {
		a.mu.Unlock()
		return errors.New("正在检查更新，请稍候再试")
	}
	if a.update.State == "downloading" || a.update.State == "restarting" {
		a.mu.Unlock()
		return errors.New("更新正在进行中")
	}
	a.updateGen++
	myGen := a.updateGen
	childCtx, childCancel := context.WithCancel(ctx)
	a.updateCancel = childCancel
	a.update.State = "downloading"
	a.update.Progress = 0
	a.update.Downloaded = 0
	a.update.Error = ""
	a.mu.Unlock()
	defer childCancel()
	a.notifySummary()
	return a.runUpdateLockedStarted(childCtx, myGen, openConsole, "", "")
}

func (a *App) runUpdateLockedStarted(ctx context.Context, myGen uint64, openConsole bool, expectedVersion, expectedSHA256 string) error {
	defer func() {
		a.mu.Lock()
		if a.updateGen == myGen {
			a.updateCancel = nil
		}
		a.mu.Unlock()
	}()

	isStale := func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.updateGen != myGen || a.shuttingDown
	}

	fail := func(msg string, manifest *contract.UpdateManifest) error {
		if ctx.Err() != nil {
			a.setUpdateStatusIfGen(myGen, a.defaultUpdateStatus(), true)
			return ctx.Err()
		}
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
		if a.setUpdateStatusIfGen(myGen, st, true) {
			a.logger.Logf("更新失败：%s", msg)
		}
		return errors.New(msg)
	}

	manifest, err := a.fetchUpdateManifest(ctx)
	if err != nil {
		return fail(err.Error(), nil)
	}
	if isStale() {
		return context.Canceled
	}
	if contract.CompareVersions(manifest.Version, contract.Version) <= 0 {
		st := a.defaultUpdateStatus()
		st.LatestVersion = manifest.Version
		st.State = "up_to_date"
		st.CheckedAt = time.Now().Unix()
		a.setUpdateStatusIfGen(myGen, st, true)
		return errors.New("当前已是最新版本（" + contract.Version + "）")
	}
	if expectedVersion != "" && manifest.Version != expectedVersion {
		return fail(fmt.Sprintf("服务端版本已变更为 %s（原确认 %s），请重新检查更新", manifest.Version, expectedVersion), &manifest)
	}

	platform := a.updatePlatform()
	if !supportsSelfUpdatePlatform(platform) {
		return fail("当前平台暂不支持自动替换，请在控制台手动下载安装包", &manifest)
	}
	asset, ok := manifest.Assets[platform]
	if !ok || !validateManifestAsset(platform, asset) {
		return fail("服务端未提供当前平台（"+platform+"）的有效安装包，请手动下载", &manifest)
	}
	if expectedSHA256 != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(expectedSHA256)), []byte(asset.SHA256)) != 1 {
		return fail("服务端安装包校验和已变更，请重新检查更新", &manifest)
	}

	exePath, exeInfo, verifySelf, err := a.resolveExecutable()
	if err != nil {
		return fail("无法定位当前程序路径："+err.Error(), &manifest)
	}
	if err := checkCanStageUpdate(exePath, verifySelf); err != nil {
		return fail(err.Error(), &manifest)
	}
	exeDir := filepath.Dir(exePath)

	// Verify target directory is writable BEFORE downloading the archive.
	tmpZip, err := os.CreateTemp(exeDir, ".linkport-dl-*.zip.tmp")
	if err != nil {
		return fail("当前程序目录无写入权限，请在控制台手动下载新版替换", &manifest)
	}
	tmpZipPath := tmpZip.Name()
	cleanupZip := func() {
		_ = tmpZip.Close()
		_ = os.Remove(tmpZipPath)
	}
	defer cleanupZip()

	a.logger.Logf("开始下载 LinkPort %s（%s，%.2f MB）", manifest.Version, asset.File, float64(asset.Size)/(1024*1024))
	dlCtx, cancel := context.WithTimeout(ctx, updateDownloadTimeout)
	defer cancel()
	resp, err := a.fetchPortalGET(dlCtx, "/downloads/"+asset.File, updateDownloadTimeout)
	if err != nil {
		return fail("下载安装包失败："+err.Error(), &manifest)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Sprintf("下载安装包失败（HTTP %d）", resp.StatusCode), &manifest)
	}

	hasher := sha256.New()
	reader := io.LimitReader(resp.Body, asset.Size+1)
	buf := make([]byte, 32*1024)
	var written int64
	lastPct := -1
	lastReport := time.Now()
	for {
		if isStale() {
			return context.Canceled
		}
		n, rerr := reader.Read(buf)
		if n > 0 {
			if _, werr := tmpZip.Write(buf[:n]); werr != nil {
				return fail("写入临时安装包失败："+werr.Error(), &manifest)
			}
			_, _ = hasher.Write(buf[:n])
			written += int64(n)
			if written > asset.Size {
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
				if a.updateGen == myGen && !a.shuttingDown {
					a.update.LatestVersion = manifest.Version
					a.update.Available = true
					a.update.CanSelfUpdate = true
					a.update.State = "downloading"
					a.update.Progress = pct
					a.update.Downloaded = written
					a.update.Total = asset.Size
				}
				a.mu.Unlock()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fail("下载中断："+rerr.Error(), &manifest)
		}
	}
	if err := tmpZip.Sync(); err != nil {
		return fail("保存临时安装包失败："+err.Error(), &manifest)
	}
	if written != asset.Size {
		return fail("安装包下载不完整，请重试", &manifest)
	}
	gotSum := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSum), []byte(asset.SHA256)) != 1 {
		return fail("安装包 SHA-256 校验不匹配，已拒绝安装", &manifest)
	}

	txID := randHex(8)
	// Extract directly from the exact already-hashed *os.File (no path-reopen TOCTOU),
	// recording an independent binary SHA-256 and FileInfo for re-verification under
	// the target lock right before replacing the executable.
	stagedPath, binSHA, binSize, stagedInfo, err := extractVerifiedBinary(tmpZip, asset.Size, exePath, exeDir, txID, asset.Binary, platform)
	if err != nil {
		return fail("解压校验新版程序失败："+err.Error(), &manifest)
	}
	backupPath := filepath.Join(exeDir, backupFileName(txID, isWindowsTargetPath(exePath)))
	rec := updateReceipt{
		TxID:         txID,
		Target:       exePath,
		Backup:       backupPath,
		Staged:       stagedPath,
		Version:      manifest.Version,
		SHA256:       asset.SHA256,
		BinarySHA256: binSHA,
		BinarySize:   binSize,
		Stage:        receiptStageStaged,
	}
	runnerLock, err := stageUpdateReceipt(exePath, exeInfo, verifySelf, rec)
	if err != nil {
		_ = removeOwnedFileIfSame(exePath, txID, stagedPath, "staged", stagedInfo)
		return fail("写入更新事务回执失败："+err.Error(), &manifest)
	}
	pending := &PendingUpdate{
		TxID:          txID,
		Target:        exePath,
		Backup:        backupPath,
		Staged:        stagedPath,
		Version:       manifest.Version,
		SHA256:        asset.SHA256,
		BinarySHA256:  binSHA,
		BinarySize:    binSize,
		TargetInfo:    exeInfo,
		StagedInfo:    stagedInfo,
		VerifySelfExe: verifySelf,
		OpenConsole:   openConsole,
		runnerLock:    runnerLock,
	}

	a.mu.Lock()
	if a.shuttingDown || a.updateGen != myGen {
		a.mu.Unlock()
		cleanupAbortedPendingUpdate(pending)
		return context.Canceled
	}
	a.pendingUpdate = pending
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
	if onQuit != nil {
		a.updateQuitTimer = time.AfterFunc(updateQuitDelay, onQuit)
	}
	a.mu.Unlock()
	a.logger.Logf("LinkPort %s 校验通过，正在退出并替换重启", manifest.Version)
	a.notifySummary()
	return nil
}

func extractVerifiedBinary(zipFile *os.File, zipSize int64, exePath, dstDir, txID, wantBinary, platform string) (string, string, int64, os.FileInfo, error) {
	if wantBinary == "" || strings.ContainsAny(wantBinary, `/\`) || wantBinary == "." || wantBinary == ".." {
		return "", "", 0, nil, errors.New("非法的目标可执行文件名")
	}
	zr, err := zip.NewReader(zipFile, zipSize)
	if err != nil {
		return "", "", 0, nil, err
	}
	if len(zr.File) > maxUpdateZipEntries {
		return "", "", 0, nil, errors.New("安装包内文件条目数量超出限制")
	}

	var target *zip.File
	for _, f := range zr.File {
		if f.Name != wantBinary {
			continue
		}
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			return "", "", 0, nil, errors.New("安装包中目标程序条目类型非法")
		}
		if target != nil {
			return "", "", 0, nil, errors.New("安装包中包含重复的目标可执行文件条目")
		}
		target = f
	}
	if target == nil {
		return "", "", 0, nil, errors.New("安装包中缺少 " + wantBinary)
	}
	if target.UncompressedSize64 > maxUpdateBinBytes {
		return "", "", 0, nil, errors.New("解压后程序体积超出限制")
	}

	rc, err := target.Open()
	if err != nil {
		return "", "", 0, nil, err
	}
	defer rc.Close()

	mode := os.FileMode(0755)
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(exePath); err == nil {
			mode = info.Mode().Perm() | 0700
		}
	}
	stagedPath := filepath.Join(dstDir, stagedFileName(txID))
	tmpBin, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, mode)
	if err != nil {
		return "", "", 0, nil, err
	}
	cleanup := func() {
		_ = tmpBin.Close()
		_ = os.Remove(stagedPath)
	}

	binHasher := sha256.New()
	copied, err := io.Copy(io.MultiWriter(tmpBin, binHasher), io.LimitReader(rc, maxUpdateBinBytes+1))
	if err != nil {
		cleanup()
		return "", "", 0, nil, err
	}
	if copied <= 0 || copied > maxUpdateBinBytes {
		cleanup()
		return "", "", 0, nil, errors.New("解压后程序体积超出限制")
	}
	if err := validateBinaryHeader(tmpBin, platform); err != nil {
		cleanup()
		return "", "", 0, nil, err
	}
	if runtime.GOOS != "windows" {
		if err := tmpBin.Chmod(mode); err != nil {
			cleanup()
			return "", "", 0, nil, err
		}
	}
	if err := tmpBin.Sync(); err != nil {
		cleanup()
		return "", "", 0, nil, err
	}
	stagedInfo, err := tmpBin.Stat()
	if err != nil {
		cleanup()
		return "", "", 0, nil, err
	}
	if err := tmpBin.Close(); err != nil {
		_ = os.Remove(stagedPath)
		return "", "", 0, nil, err
	}
	return stagedPath, hex.EncodeToString(binHasher.Sum(nil)), copied, stagedInfo, nil
}

func validateBinaryHeader(f *os.File, platform string) error {
	switch platform {
	case "windows-amd64":
		pf, err := pe.NewFile(f)
		if err != nil {
			return errors.New("新版程序文件头格式无效（非合法 PE 可执行文件）")
		}
		defer pf.Close()
		if pf.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
			return errors.New("新版程序 CPU 架构不匹配（需要 windows-amd64）")
		}
		if _, ok := pf.OptionalHeader.(*pe.OptionalHeader64); !ok {
			return errors.New("新版程序文件头格式无效（缺少 PE32+ 可选头）")
		}
		return nil
	case "linux-amd64":
		ef, err := elf.NewFile(f)
		if err != nil {
			return errors.New("新版程序文件头格式无效（非合法 ELF 可执行文件）")
		}
		defer ef.Close()
		if ef.Class != elf.ELFCLASS64 || ef.Machine != elf.EM_X86_64 {
			return errors.New("新版程序 CPU 架构不匹配（需要 linux-amd64）")
		}
		return nil
	case "darwin-arm64":
		return validateMachOHeader(f, macho.CpuArm64, platform)
	case "darwin-amd64":
		return validateMachOHeader(f, macho.CpuAmd64, platform)
	default:
		return errors.New("当前平台暂不支持自动替换")
	}
}

func validateMachOHeader(f *os.File, wantCPU macho.Cpu, platform string) error {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 32 {
		return errors.New("新版程序文件无效（无法读取 Mach-O 大小）")
	}
	fileSize := uint64(info.Size())

	mf, err := macho.NewFile(f)
	if err != nil {
		return errors.New("新版程序文件头格式无效（非合法 Mach-O 可执行文件）")
	}
	defer mf.Close()
	if mf.Magic != macho.Magic64 || mf.Type != macho.TypeExec || mf.Ncmd == 0 {
		return errors.New("新版程序文件头格式无效（非 64 位 Mach-O 可执行文件）")
	}
	if mf.Cpu != wantCPU {
		return fmt.Errorf("新版程序 CPU 架构不匹配（需要 %s）", platform)
	}
	const (
		lcUnixThread    = 0x5
		lcCodeSignature = 0x1d
		lcMain          = 0x80000028
	)
	var hasText, hasEntry, hasCodeSig bool
	for _, load := range mf.Loads {
		if seg, ok := load.(*macho.Segment); ok && seg.Name == "__TEXT" {
			if seg.Filesz > 0 && seg.Offset <= fileSize && seg.Filesz <= fileSize-seg.Offset {
				hasText = true
			}
		}
		raw := load.Raw()
		if len(raw) >= 4 {
			cmd := mf.ByteOrder.Uint32(raw[:4])
			switch cmd {
			case lcMain:
				if len(raw) >= 24 {
					entryOff := mf.ByteOrder.Uint64(raw[8:16])
					if entryOff > 0 && entryOff < fileSize {
						hasEntry = true
					}
				}
			case lcUnixThread:
				if len(raw) >= 16 {
					hasEntry = true
				}
			case lcCodeSignature:
				if len(raw) >= 16 {
					dataOff := uint64(mf.ByteOrder.Uint32(raw[8:12]))
					dataSize := uint64(mf.ByteOrder.Uint32(raw[12:16]))
					if dataSize > 0 && dataOff <= fileSize && dataSize <= fileSize-dataOff {
						hasCodeSig = true
					}
				}
			}
		}
	}
	if !hasText || !hasEntry {
		return errors.New("新版程序文件结构不完整（缺少合法 __TEXT 段或程序入口指令）")
	}
	if wantCPU == macho.CpuArm64 && !hasCodeSig {
		return errors.New("新版 macOS Apple Silicon 程序缺少合法代码签名段（LC_CODE_SIGNATURE）")
	}
	return nil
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
