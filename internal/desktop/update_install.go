package desktop

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"linkport/internal/contract"
)

const (
	// EnvUpdateTx is passed to the newly launched updated binary so it can report
	// fatal startup errors immediately (without blocking on a modal dialog) and
	// trigger an automatic rollback in the waiting parent process.
	EnvUpdateTx = "LINKPORT_UPDATE_TX"

	receiptStageStaged         = "staged"
	receiptStageSwapping       = "swapping"
	receiptStageApplied        = "applied"
	receiptStageCommitted      = "committed"
	receiptStageFailed         = "failed"
	receiptStageRollbackFailed = "rollback_failed"

	maxReceiptBytes = 64 << 10
	maxMarkerBytes  = 4 << 10
)

// UpdateHandshakeStatus classifies the outcome of WaitAndCommitStartedUpdate so
// callers can distinguish rollback-worthy startup failures from commit failures
// after the new binary is already running and ready.
type UpdateHandshakeStatus int

const (
	HandshakeCommitted    UpdateHandshakeStatus = iota // child reported ready and receipt is durably committed
	HandshakeFailed                                    // child exited before ready or reported fatal startup failure; caller should rollback
	HandshakeTimeout                                   // child is still running past timeout; do NOT rollback, leave backup preserved
	HandshakeCommitFailed                              // child reported ready, but committing receipt failed; do NOT rollback, preserve backup & ready marker
)

var (
	updateTxIDPattern     = regexp.MustCompile(`^[0-9a-f]{16}$`)
	backupFileBasePattern = regexp.MustCompile(`^\.linkport-tx-([0-9a-f]{16})-backup(?:\.exe)?$`)

	errOwnedPathInvalid = errors.New("更新文件路径校验失败")
	errUpdateLockBusy   = errors.New("更新锁已被占用")

	// Optional test hooks for deterministic failure and race injection.
	writeUpdateReceiptHook      func(path string, r updateReceipt) error
	afterBackupBeforeRenameHook func()
	afterSwapBeforeVerifyHook   func()
	beforeRollbackMoveHook      func()
)

// updateReceipt is persisted atomically next to the target executable (scoped
// strictly per normalized target path, independent of DataDir) so concurrent
// instances targeting the same binary always serialize and share one state machine,
// and the updater ONLY ever modifies or deletes files explicitly owned by a
// recorded transaction.
type updateReceipt struct {
	TxID         string `json:"txId"`
	Target       string `json:"target"`
	Backup       string `json:"backup"`
	Staged       string `json:"staged"`
	Version      string `json:"version"`
	SHA256       string `json:"sha256"`
	BinarySHA256 string `json:"binarySha256"`
	BinarySize   int64  `json:"binarySize"`
	BackupSHA256 string `json:"backupSha256,omitempty"`
	BackupSize   int64  `json:"backupSize,omitempty"`
	Stage        string `json:"stage"`
	UpdatedAt    int64  `json:"updatedAt"`
}

// normalizeTargetPath resolves a filesystem path WITHOUT trimming whitespace
// (trailing/leading spaces are valid distinct filenames on POSIX filesystems).
func normalizeTargetPath(p string) string {
	if p == "" || strings.ContainsRune(p, '\x00') {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
		p = resolved
	}
	return filepath.Clean(p)
}

func sameTargetPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	a = filepath.Clean(a)
	b = filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func targetReceiptKey(normTarget string) string {
	key := filepath.Clean(normTarget)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

func isWindowsTargetPath(normTarget string) bool {
	return runtime.GOOS == "windows" || strings.HasSuffix(strings.ToLower(normTarget), ".exe")
}

func stagedFileName(txID string) string {
	return ".linkport-tx-" + txID + "-staged.tmp"
}

func backupFileName(txID string, isWin bool) string {
	if isWin {
		return ".linkport-tx-" + txID + "-backup.exe"
	}
	return ".linkport-tx-" + txID + "-backup"
}

func failedFileName(txID string, isWin bool) string {
	if isWin {
		return ".linkport-tx-" + txID + "-failed.exe"
	}
	return ".linkport-tx-" + txID + "-failed"
}

func updateReceiptPath(normTarget string) string {
	return filepath.Join(filepath.Dir(normTarget), ".linkport-update-"+targetReceiptKey(normTarget)+".receipt.json")
}

func updateReadyPath(normTarget string) string {
	return filepath.Join(filepath.Dir(normTarget), ".linkport-update-"+targetReceiptKey(normTarget)+".ready")
}

func updateFailPath(normTarget string) string {
	return filepath.Join(filepath.Dir(normTarget), ".linkport-update-"+targetReceiptKey(normTarget)+".failed")
}

func updateLockPath(normTarget string) string {
	return filepath.Join(filepath.Dir(normTarget), ".linkport-update-"+targetReceiptKey(normTarget)+".lock")
}

// updateRunnerLockPath identifies a non-inherited lock held by the active update
// orchestrator from staging through Apply/Wait/Rollback (never acquired in a
// blocking way while holding updateLockPath). Because the OS releases it
// immediately on process exit or crash, the new binary can deterministically
// distinguish a still-waiting parent from an exited/crashed parent with zero
// PID-reuse ambiguity.
func updateRunnerLockPath(normTarget string) string {
	return filepath.Join(filepath.Dir(normTarget), ".linkport-update-"+targetReceiptKey(normTarget)+".runner.lock")
}

func expectedOwnedPath(normTarget, txID, kind string) (string, error) {
	if normTarget == "" || !filepath.IsAbs(normTarget) {
		return "", fmt.Errorf("%w: 无效的目标程序路径", errOwnedPathInvalid)
	}
	if !updateTxIDPattern.MatchString(txID) {
		return "", fmt.Errorf("%w: 无效的更新事务标识", errOwnedPathInvalid)
	}
	isWin := isWindowsTargetPath(normTarget)
	var base string
	switch kind {
	case "staged":
		base = stagedFileName(txID)
	case "backup":
		base = backupFileName(txID, isWin)
	case "failed":
		base = failedFileName(txID, isWin)
	default:
		return "", fmt.Errorf("%w: 未知的更新文件类型", errOwnedPathInvalid)
	}
	return filepath.Join(filepath.Dir(normTarget), base), nil
}

// validateOwnedPathShape verifies that candidate strictly matches the canonical
// tx-owned path next to normTarget and is NOT normTarget itself, treating
// receipt contents as untrusted input.
func validateOwnedPathShape(normTarget, txID, candidate, kind string) error {
	want, err := expectedOwnedPath(normTarget, txID, kind)
	if err != nil {
		return err
	}
	if candidate == "" || !filepath.IsAbs(candidate) {
		return fmt.Errorf("%w: 更新文件路径非绝对路径", errOwnedPathInvalid)
	}
	if filepath.Clean(candidate) != candidate {
		return fmt.Errorf("%w: 更新文件路径包含非法片段", errOwnedPathInvalid)
	}
	if !sameTargetPath(filepath.Dir(candidate), filepath.Dir(normTarget)) {
		return fmt.Errorf("%w: 更新文件不在目标程序目录内", errOwnedPathInvalid)
	}
	if !sameTargetPath(candidate, want) {
		return fmt.Errorf("%w: 更新文件名与当前事务不匹配", errOwnedPathInvalid)
	}
	if sameTargetPath(candidate, normTarget) {
		return fmt.Errorf("%w: 禁止将目标可执行文件作为清理对象", errOwnedPathInvalid)
	}
	return nil
}

// validateOwnedRegularFile verifies both path shape and that the on-disk entry
// (if present) is strictly a regular file (never a directory, symlink, or
// Windows reparse point).
func validateOwnedRegularFile(normTarget, txID, candidate, kind string) error {
	if err := validateOwnedPathShape(normTarget, txID, candidate, kind); err != nil {
		return err
	}
	info, err := os.Lstat(candidate)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: 更新文件不是普通文件（拒绝操作目录或符号链接）", errOwnedPathInvalid)
	}
	return nil
}

// validateReceiptForStage enforces required fields for each transaction stage so
// partial/stripped receipts can never bypass digest or path validation.
func validateReceiptForStage(rec updateReceipt, normTarget string) error {
	if !updateTxIDPattern.MatchString(rec.TxID) || !sameTargetPath(rec.Target, normTarget) {
		return errors.New("更新事务标识或目标路径不匹配")
	}
	if strings.TrimSpace(rec.Version) == "" {
		return errors.New("更新回执缺少版本号")
	}
	switch rec.Stage {
	case receiptStageStaged:
		if err := validateOwnedPathShape(normTarget, rec.TxID, rec.Staged, "staged"); err != nil {
			return err
		}
		if err := validateOwnedPathShape(normTarget, rec.TxID, rec.Backup, "backup"); err != nil {
			return err
		}
		if !isLowerHex64(rec.BinarySHA256) || rec.BinarySize <= 0 {
			return errors.New("staged 回执缺少合法的二进制摘要或大小")
		}
	case receiptStageSwapping, receiptStageApplied, receiptStageRollbackFailed:
		if err := validateOwnedPathShape(normTarget, rec.TxID, rec.Staged, "staged"); err != nil {
			return err
		}
		if err := validateOwnedPathShape(normTarget, rec.TxID, rec.Backup, "backup"); err != nil {
			return err
		}
		if !isLowerHex64(rec.BinarySHA256) || rec.BinarySize <= 0 {
			return errors.New("更新回执缺少合法的新版二进制摘要或大小")
		}
		if !isLowerHex64(rec.BackupSHA256) || rec.BackupSize <= 0 {
			return errors.New("更新回执缺少合法的原版备份摘要或大小")
		}
	case receiptStageCommitted, receiptStageFailed:
		if rec.Backup != "" {
			if err := validateOwnedPathShape(normTarget, rec.TxID, rec.Backup, "backup"); err != nil {
				return err
			}
		}
		if rec.Staged != "" {
			if err := validateOwnedPathShape(normTarget, rec.TxID, rec.Staged, "staged"); err != nil {
				return err
			}
		}
		if rec.BinarySHA256 != "" && (!isLowerHex64(rec.BinarySHA256) || rec.BinarySize <= 0) {
			return errors.New("更新回执二进制摘要格式无效")
		}
		if rec.BackupSHA256 != "" && (!isLowerHex64(rec.BackupSHA256) || rec.BackupSize <= 0) {
			return errors.New("更新回执备份摘要格式无效")
		}
	default:
		return fmt.Errorf("未知的更新事务阶段（%s）", rec.Stage)
	}
	return nil
}

func readRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() || linfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("目标文件不是普通文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, errors.New("目标文件身份不一致")
	}
	if finfo.Size() > maxBytes {
		return nil, errors.New("文件体积超出限制")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, errors.New("文件体积超出限制")
	}
	return raw, nil
}

func readUpdateReceipt(path string) (updateReceipt, error) {
	raw, err := readRegularFileLimited(path, maxReceiptBytes)
	if err != nil {
		return updateReceipt{}, err
	}
	var r updateReceipt
	if err := json.Unmarshal(raw, &r); err != nil {
		return updateReceipt{}, fmt.Errorf("corrupt receipt: %w", err)
	}
	return r, nil
}

func writeUpdateReceipt(path string, r updateReceipt) error {
	r.UpdatedAt = time.Now().Unix()
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0600)
}

func persistUpdateReceipt(path string, r updateReceipt) error {
	if writeUpdateReceiptHook != nil {
		return writeUpdateReceiptHook(path, r)
	}
	return writeUpdateReceipt(path, r)
}

func readReadyMarker(path, txID string) bool {
	if !updateTxIDPattern.MatchString(txID) {
		return false
	}
	raw, err := readRegularFileLimited(path, maxMarkerBytes)
	return err == nil && strings.TrimSpace(string(raw)) == txID
}

func readFailMarker(path, txID string) (string, bool) {
	if !updateTxIDPattern.MatchString(txID) {
		return "", false
	}
	raw, err := readRegularFileLimited(path, maxMarkerBytes)
	if err != nil {
		return "", false
	}
	first, rest, hasNL := strings.Cut(string(raw), "\n")
	if strings.TrimSpace(first) != txID {
		return "", false
	}
	if !hasNL {
		return "", true
	}
	return sanitizeUpdateReason(rest), true
}

func sanitizeUpdateReason(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\x00' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	s := strings.TrimSpace(b.String())
	const maxBytes = 512
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

func hashRegularFile(path string, maxBytes int64) (string, int64, os.FileInfo, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return "", 0, nil, err
	}
	if !linfo.Mode().IsRegular() || linfo.Mode()&os.ModeSymlink != 0 {
		return "", 0, nil, errors.New("文件不是普通文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return "", 0, nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return "", 0, nil, errors.New("文件身份已变更")
	}
	if maxBytes > 0 && finfo.Size() > maxBytes {
		return "", 0, nil, errors.New("文件体积超出限制")
	}
	h := sha256.New()
	var n int64
	if maxBytes > 0 {
		n, err = io.Copy(h, io.LimitReader(f, maxBytes+1))
		if err != nil {
			return "", 0, nil, err
		}
		if n > maxBytes {
			return "", 0, nil, errors.New("文件体积超出限制")
		}
	} else {
		n, err = io.Copy(h, f)
		if err != nil {
			return "", 0, nil, err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), n, finfo, nil
}

// statRegularPinned verifies path is not a symlink/directory and returns an
// os.FileInfo captured from an open handle (f.Stat). On Windows, f.Stat()
// calls GetFileInformationByHandle eagerly so later os.SameFile comparisons
// stay pinned to this exact file even after the path is replaced (unlike
// os.Lstat, which loads the file ID lazily by reopening path).
func statRegularPinned(path string) (os.FileInfo, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() || linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: 文件不是普通文件（拒绝操作目录或符号链接）", errOwnedPathInvalid)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: 文件身份不一致", errOwnedPathInvalid)
	}
	return finfo, nil
}

func verifyRegularFileHash(path string, expectedInfo os.FileInfo, expectedSHA string, expectedSize int64) (os.FileInfo, error) {
	if !isLowerHex64(expectedSHA) || expectedSize <= 0 {
		return nil, errors.New("缺少有效的二进制摘要或大小")
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() || linfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("文件不是普通文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, errors.New("打开文件后身份发生变更")
	}
	if expectedInfo != nil && !os.SameFile(expectedInfo, finfo) {
		return nil, errors.New("文件身份与已校验对象不一致")
	}
	if finfo.Size() != expectedSize {
		return nil, errors.New("文件大小与已校验摘要不匹配")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, expectedSize+1))
	if err != nil {
		return nil, err
	}
	if n != expectedSize {
		return nil, errors.New("文件大小与已校验摘要不匹配")
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(expectedSHA)) != 1 {
		return nil, errors.New("文件 SHA-256 与已校验摘要不匹配")
	}
	return finfo, nil
}

func verifyTargetIdentityLocked(normTarget string, expectedInfo os.FileInfo, verifySelfExe bool) (os.FileInfo, error) {
	curInfo, err := statRegularPinned(normTarget)
	if err != nil {
		if errors.Is(err, errOwnedPathInvalid) {
			return nil, errors.New("目标程序路径不是普通文件（拒绝操作目录或符号链接）")
		}
		return nil, fmt.Errorf("无法读取目标程序信息：%w", err)
	}
	if expectedInfo != nil && !os.SameFile(expectedInfo, curInfo) {
		return nil, errors.New("目标程序文件身份已变更，已拒绝替换")
	}
	if verifySelfExe && runtime.GOOS == "linux" {
		selfInfo, err := statRegularPinned("/proc/self/exe")
		if err != nil {
			selfInfo, err = os.Stat("/proc/self/exe")
		}
		if err != nil || !os.SameFile(selfInfo, curInfo) {
			return nil, errors.New("目标程序与当前运行进程不一致，已拒绝替换")
		}
	}
	return curInfo, nil
}

func renameNoReplaceWithRetry(src, dst string) error {
	return renameNoReplaceChecked(src, dst, nil)
}

func renameNoReplaceChecked(src, dst string, check func() error) error {
	var lastErr error
	for i := 0; i < 5; i++ {
		if check != nil {
			if cerr := check(); cerr != nil {
				return cerr
			}
		}
		err := renameNoReplace(src, dst)
		if err == nil {
			return nil
		}
		if isRenameDestExists(err) {
			return err
		}
		lastErr = err
		if i+1 < 5 {
			time.Sleep(200 * time.Millisecond)
		}
	}
	return lastErr
}

func renameReplacingWithCheck(src, dst string, check func() error) error {
	var lastErr error
	for i := 0; i < 5; i++ {
		if check != nil {
			if cerr := check(); cerr != nil {
				return cerr
			}
		}
		err := os.Rename(src, dst)
		if err == nil {
			return nil
		}
		lastErr = err
		if i+1 < 5 {
			time.Sleep(200 * time.Millisecond)
		}
	}
	return lastErr
}

func checkUpdateInstallDirPermissions(normTarget string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir := filepath.Dir(normTarget)
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("无法检查目标程序所在目录权限：%w", err)
	}
	if !info.IsDir() {
		return errors.New("目标程序父路径不是目录")
	}
	if info.Mode().Perm()&0002 != 0 {
		return errors.New("目标程序位于全局可写目录（如 /tmp），为防止本地竞态篡改已拒绝自动更新；请移至用户私有目录后重试")
	}
	return nil
}

func copyFileAtomic(src string, expectedInfo os.FileInfo, expectedSHA string, expectedSize int64, dst string, mode os.FileMode) (os.FileInfo, error) {
	in, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	if info, err := in.Stat(); err != nil || !info.Mode().IsRegular() || (expectedInfo != nil && !os.SameFile(expectedInfo, info)) {
		return nil, errors.New("待备份源文件身份已变更")
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".linkport-copy-*.tmp")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	h := sha256.New()
	copied, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(in, maxUpdateBinBytes+1))
	if err != nil {
		cleanup()
		return nil, err
	}
	if copied != expectedSize || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(h.Sum(nil))), []byte(expectedSHA)) != 1 {
		cleanup()
		return nil, errors.New("备份过程中原程序内容发生变化，已中止备份")
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(mode); err != nil {
			cleanup()
			return nil, err
		}
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return nil, err
	}
	dstInfo, err := tmp.Stat()
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	// Use atomic no-replace promotion so a concurrent file created at dst is never overwritten.
	if err := renameNoReplace(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := syncDirPath(dir); err != nil {
		// Return dstInfo even on syncDir error so callers know dst was created and can verify identity.
		return dstInfo, err
	}
	return dstInfo, nil
}

// removeOwnedFileIfSame removes candidate ONLY if it matches the exact tx-owned
// path shape, is a regular file, AND (when expectedInfo is provided) matches
// expectedInfo via os.SameFile. Never deletes a replacement/unrelated file.
func removeOwnedFileIfSame(normTarget, txID, candidate, kind string, expectedInfo os.FileInfo) error {
	if candidate == "" {
		return nil
	}
	if err := validateOwnedPathShape(normTarget, txID, candidate, kind); err != nil {
		return err
	}
	info, err := statRegularPinned(candidate)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if expectedInfo != nil && !os.SameFile(expectedInfo, info) {
		return fmt.Errorf("%w: 文件身份已变更，拒绝删除", errOwnedPathInvalid)
	}
	err = os.Remove(candidate)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func removeOwnedFileIfSameWithRetry(normTarget, txID, candidate, kind string, expectedInfo os.FileInfo, attempts int, delay time.Duration) error {
	if candidate == "" {
		return nil
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		err := removeOwnedFileIfSame(normTarget, txID, candidate, kind, expectedInfo)
		if err == nil || errors.Is(err, errOwnedPathInvalid) {
			return err
		}
		lastErr = err
		if i+1 < attempts {
			time.Sleep(delay)
		}
	}
	return lastErr
}

// cleanupCommittedReceiptLocked validates ALL referenced paths and requires a
// valid digest/size for EVERY actually-existing Backup/Staged file BEFORE
// deleting ANY file, syncs the parent directory first so the "committed"
// receipt is durably on disk, and deletes ONLY the exact verified FileInfos
// via removeOwnedFileIfSame (skipping files that did not exist during validation).
// Caller MUST hold the target update lock.
func cleanupCommittedReceiptLocked(normTarget, rPath string, cur updateReceipt) (cleaned bool, invalid bool) {
	if cur.Stage != receiptStageCommitted || validateReceiptForStage(cur, normTarget) != nil {
		return false, true
	}
	type pendingDelete struct {
		path string
		kind string
		info os.FileInfo
	}
	candidates := []struct {
		path string
		kind string
		sha  string
		size int64
	}{
		{cur.Backup, "backup", cur.BackupSHA256, cur.BackupSize},
		{cur.Staged, "staged", cur.BinarySHA256, cur.BinarySize},
	}
	var toDelete []pendingDelete
	for _, c := range candidates {
		if c.path == "" {
			continue
		}
		if err := validateOwnedPathShape(normTarget, cur.TxID, c.path, c.kind); err != nil {
			return false, true
		}
		if _, lerr := os.Lstat(c.path); errors.Is(lerr, os.ErrNotExist) {
			// File did not exist during validation; never add to this deletion batch.
			continue
		} else if lerr != nil {
			return false, true
		}
		if !isLowerHex64(c.sha) || c.size <= 0 {
			log.Printf("警告：已提交更新回执缺少 %s 文件的合法摘要或大小，拒绝删除并保留现场", c.kind)
			return false, true
		}
		pinnedInfo, verr := verifyRegularFileHash(c.path, nil, c.sha, c.size)
		if verr != nil {
			log.Printf("警告：已提交更新的 %s 文件摘要或身份与回执不一致，已保留现场：%v", c.kind, verr)
			return false, true
		}
		toDelete = append(toDelete, pendingDelete{path: c.path, kind: c.kind, info: pinnedInfo})
	}

	// Before removing any backup file, confirm the installed target still exists
	// and matches the committed binary digest (when present in the receipt) so we
	// never discard the last valid backup if the target vanished or was corrupted.
	if isLowerHex64(cur.BinarySHA256) && cur.BinarySize > 0 {
		if _, verr := verifyRegularFileHash(normTarget, nil, cur.BinarySHA256, cur.BinarySize); verr != nil {
			log.Printf("警告：清理已提交更新的备份前校验目标程序失败（%v），已保留备份文件", verr)
			return false, true
		}
	}

	// Ensure the "committed" receipt rename is durably synced BEFORE removing backups
	// (handles the case where parent renamed committed then failed syncDirPath).
	if err := syncDirPath(filepath.Dir(rPath)); err != nil {
		log.Printf("警告：确认 committed 回执目录同步失败，暂缓清理备份以保留恢复现场：%v", err)
		return false, false
	}

	allRemoved := true
	for _, item := range toDelete {
		if err := removeOwnedFileIfSame(normTarget, cur.TxID, item.path, item.kind, item.info); err != nil {
			if errors.Is(err, errOwnedPathInvalid) {
				log.Printf("警告：清理已提交更新的 %s 文件时身份发生变更，已保留现场：%v", item.kind, err)
				return false, true
			}
			allRemoved = false
		}
	}
	if !allRemoved {
		return false, false
	}

	_ = os.Remove(updateReadyPath(normTarget))
	_ = os.Remove(updateFailPath(normTarget))
	if err := syncDirPath(filepath.Dir(rPath)); err != nil {
		log.Printf("警告：删除备份后同步目录失败，保留回执以便后续重试：%v", err)
		return false, false
	}
	if rmErr := os.Remove(rPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return false, false
	}
	if err := syncDirPath(filepath.Dir(rPath)); err != nil {
		log.Printf("警告：移除更新回执后同步目录失败：%v", err)
	}
	return true, false
}

// tryRecoverAppliedReceiptLocked completes an orphaned "applied" transaction
// (e.g. after HandshakeTimeout, HandshakeCommitFailed, or a parent crash) ONLY
// when the non-inherited runner lock is free, the ready marker matches rec.TxID,
// and the running binary matches rec.Version, identity, and mandatory SHA-256.
// Caller MUST hold updateLockPath and MUST NOT hold updateRunnerLockPath.
func tryRecoverAppliedReceiptLocked(normTarget, rPath string, rec updateReceipt, verifySelfExe bool) bool {
	if rec.Stage != receiptStageApplied || validateReceiptForStage(rec, normTarget) != nil {
		return false
	}
	if rec.Version != contract.Version {
		return false
	}
	rl, rerr := tryAcquireUpdateLock(updateRunnerLockPath(normTarget))
	if rerr != nil {
		return false
	}
	defer rl.Close()

	if !readReadyMarker(updateReadyPath(normTarget), rec.TxID) {
		return false
	}
	if _, err := verifyTargetIdentityLocked(normTarget, nil, verifySelfExe); err != nil {
		return false
	}
	if _, err := verifyRegularFileHash(normTarget, nil, rec.BinarySHA256, rec.BinarySize); err != nil {
		return false
	}
	rec.Stage = receiptStageCommitted
	if err := persistUpdateReceipt(rPath, rec); err != nil {
		log.Printf("警告：补交已就绪更新事务 %s 失败：%v", rec.TxID, err)
		return false
	}
	log.Printf("检测到原更新进程已退出且当前新版已就绪，已自动补交更新事务 %s", rec.TxID)
	return true
}

// tryRecoverSwappingReceiptLocked recovers an orphaned "swapping" transaction
// after a process crash or power loss ONCE the non-inherited runner lock proves
// the original updater process is no longer running.
// Caller MUST hold updateLockPath and MUST NOT hold updateRunnerLockPath.
func tryRecoverSwappingReceiptLocked(normTarget, rPath string, rec updateReceipt, verifySelfExe bool) (recovered bool, committed bool, err error) {
	if rec.Stage != receiptStageSwapping || validateReceiptForStage(rec, normTarget) != nil {
		return false, false, errors.New("无效的 swapping 更新回执")
	}
	rl, rerr := tryAcquireUpdateLock(updateRunnerLockPath(normTarget))
	if rerr != nil {
		return false, false, fmt.Errorf("另一个 LinkPort 更新进程正在执行（事务 %s，阶段 swapping），请稍后重试", rec.TxID)
	}
	defer rl.Close()

	removeVerifiedOwned := func(candidate, kind, wantSHA string, wantSize int64) error {
		if candidate == "" {
			return nil
		}
		if _, serr := os.Lstat(candidate); errors.Is(serr, os.ErrNotExist) {
			return nil
		} else if serr != nil {
			return serr
		}
		if err := validateOwnedRegularFile(normTarget, rec.TxID, candidate, kind); err != nil {
			return err
		}
		pinnedInfo, err := verifyRegularFileHash(candidate, nil, wantSHA, wantSize)
		if err != nil {
			return err
		}
		return removeOwnedFileIfSame(normTarget, rec.TxID, candidate, kind, pinnedInfo)
	}

	_, targetStatErr := os.Lstat(normTarget)
	switch {
	case errors.Is(targetStatErr, os.ErrNotExist):
		// Target was moved to backup right before a crash (e.g. Windows mid-swap).
		// Restore only from a strictly verified tx-owned backup, re-checking the
		// backup identity and digest on every retry attempt and verifying the
		// restored target immediately after rename.
		if err := validateOwnedRegularFile(normTarget, rec.TxID, rec.Backup, "backup"); err != nil {
			return false, false, fmt.Errorf("检测到中断的 swapping 事务 %s 且目标程序缺失，但备份文件非法（%v）；已保留现场，请人工核对回执 %s", rec.TxID, err, rPath)
		}
		backupInfo, err := verifyRegularFileHash(rec.Backup, nil, rec.BackupSHA256, rec.BackupSize)
		if err != nil {
			return false, false, fmt.Errorf("检测到中断的 swapping 事务 %s 且目标程序缺失，但备份校验失败（%v）；已保留现场，请人工核对回执 %s", rec.TxID, err, rPath)
		}
		checkBackup := func() error {
			_, verr := verifyRegularFileHash(rec.Backup, backupInfo, rec.BackupSHA256, rec.BackupSize)
			return verr
		}
		if err := renameNoReplaceChecked(rec.Backup, normTarget, checkBackup); err != nil {
			return false, false, fmt.Errorf("检测到中断的 swapping 事务 %s，自动恢复原程序备份失败：%w", rec.TxID, err)
		}
		if _, err := verifyRegularFileHash(normTarget, backupInfo, rec.BackupSHA256, rec.BackupSize); err != nil {
			return false, false, fmt.Errorf("从中断的 swapping 事务恢复原程序后完整性校验失败：%w", err)
		}
		if err := syncDirPath(filepath.Dir(normTarget)); err != nil {
			return false, false, fmt.Errorf("已从中断的 swapping 事务恢复原程序，但同步目录失败：%w", err)
		}
		if err := removeVerifiedOwned(rec.Staged, "staged", rec.BinarySHA256, rec.BinarySize); err != nil {
			return false, false, fmt.Errorf("已恢复原程序，但残留暂存文件校验异常（%v），请人工确认回执 %s", err, rPath)
		}
		if err := os.Remove(rPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, false, err
		}
		_ = syncDirPath(filepath.Dir(rPath))
		log.Printf("检测到中断的 swapping 事务 %s（目标程序缺失），已自动从校验通过的备份恢复原程序", rec.TxID)
		return true, false, nil

	case targetStatErr != nil:
		return false, false, fmt.Errorf("无法检查中断的 swapping 事务目标程序：%w", targetStatErr)

	default:
		// Case 1: Target still matches the original backup digest -> swap never happened.
		// Pre-validate ALL existing candidate files and pin their identities BEFORE
		// deleting anything so partial anomalies never cause premature backup deletion.
		if _, err := verifyRegularFileHash(normTarget, nil, rec.BackupSHA256, rec.BackupSize); err == nil {
			type pendingDel struct {
				path string
				kind string
				info os.FileInfo
			}
			candidates := []struct {
				path string
				kind string
				sha  string
				size int64
			}{
				{rec.Backup, "backup", rec.BackupSHA256, rec.BackupSize},
				{rec.Staged, "staged", rec.BinarySHA256, rec.BinarySize},
			}
			var toDelete []pendingDel
			for _, c := range candidates {
				if c.path == "" {
					continue
				}
				if _, serr := os.Lstat(c.path); errors.Is(serr, os.ErrNotExist) {
					continue
				} else if serr != nil {
					return false, false, fmt.Errorf("无法检查残留 %s 文件（%v），已保留现场，请人工确认回执 %s", c.kind, serr, rPath)
				}
				if err := validateOwnedRegularFile(normTarget, rec.TxID, c.path, c.kind); err != nil {
					return false, false, fmt.Errorf("残留 %s 路径异常（%v），已保留现场，请人工确认回执 %s", c.kind, err, rPath)
				}
				pinnedInfo, err := verifyRegularFileHash(c.path, nil, c.sha, c.size)
				if err != nil {
					return false, false, fmt.Errorf("残留 %s 文件校验异常（%v），已保留现场，请人工确认回执 %s", c.kind, err, rPath)
				}
				toDelete = append(toDelete, pendingDel{path: c.path, kind: c.kind, info: pinnedInfo})
			}
			for _, item := range toDelete {
				if err := removeOwnedFileIfSame(normTarget, rec.TxID, item.path, item.kind, item.info); err != nil {
					return false, false, fmt.Errorf("清理残留 %s 文件失败（%v），已保留回执 %s", item.kind, err, rPath)
				}
			}
			if err := os.Remove(rPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return false, false, err
			}
			_ = syncDirPath(filepath.Dir(rPath))
			log.Printf("检测到未完成替换的 swapping 事务 %s（原程序完好），已自动清理残留事务", rec.TxID)
			return true, false, nil
		}

		// Case 2: Target already matches the new binary digest -> swap completed right
		// before persisting "applied". Commit only if version and target file match
		// (plus kernel /proc/self/exe verification on Linux).
		if _, err := verifyRegularFileHash(normTarget, nil, rec.BinarySHA256, rec.BinarySize); err == nil {
			if rec.Version == contract.Version {
				if _, idErr := verifyTargetIdentityLocked(normTarget, nil, verifySelfExe); idErr == nil {
					rec.Stage = receiptStageCommitted
					if perr := persistUpdateReceipt(rPath, rec); perr != nil {
						return false, false, fmt.Errorf("检测到已完成替换的 swapping 事务 %s，但补交回执失败：%w", rec.TxID, perr)
					}
					log.Printf("检测到中断前已完成替换的 swapping 事务 %s，目标文件摘要与当前版本（%s）一致，已自动补交", rec.TxID, contract.Version)
					return true, true, nil
				}
			}
			return false, false, fmt.Errorf("检测到中断的 swapping 事务 %s：磁盘上已是新版程序，但尚未完成新版启动确认；请重启一次新版程序或核对回执 %s（备份：%s）", rec.TxID, rPath, rec.Backup)
		}

		// Case 3: Target matches neither original backup nor staged binary -> preserve everything.
		return false, false, fmt.Errorf("检测到中断的 swapping 事务 %s，但目标程序摘要与新旧版本均不匹配；为防止覆盖未知文件已保留现场，请人工核对回执 %s 与备份 %s", rec.TxID, rPath, rec.Backup)
	}
}

// RecoverInterruptedSwapFromBackup provides a real user-launchable recovery
// entry when a mid-swap crash or power loss (most notably on Windows) leaves
// the original target executable missing while its verified backup binary
// (.linkport-tx-<txID>-backup[.exe]) remains in the same directory.
// Launching that backup binary directly verifies the receipt, runner lock, and
// backup digest, atomically copies the backup back to rec.Target using
// no-replace semantics, cleans verified staged/receipt files, and returns
// rec.Target so main() can immediately re-launch the restored executable.
func RecoverInterruptedSwapFromBackup(exePath string) (string, error) {
	if exePath == "" {
		return "", nil
	}
	normSelf := normalizeTargetPath(exePath)
	if normSelf == "" {
		return "", nil
	}
	m := backupFileBasePattern.FindStringSubmatch(filepath.Base(normSelf))
	if m == nil {
		return "", nil
	}
	txID := m[1]
	if err := checkUpdateInstallDirPermissions(normSelf); err != nil {
		return "", err
	}
	dir := filepath.Dir(normSelf)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, ".linkport-update-") || !strings.HasSuffix(name, ".receipt.json") {
			continue
		}
		rPath := filepath.Join(dir, name)
		rec, rerr := readUpdateReceipt(rPath)
		if rerr != nil || rec.TxID != txID || rec.Stage != receiptStageSwapping {
			continue
		}
		normTarget := normalizeTargetPath(rec.Target)
		if normTarget == "" || !sameTargetPath(filepath.Dir(normTarget), dir) || !sameTargetPath(updateReceiptPath(normTarget), rPath) {
			continue
		}
		if validateReceiptForStage(rec, normTarget) != nil || !sameTargetPath(rec.Backup, normSelf) {
			continue
		}

		lock, lerr := acquireUpdateLock(updateLockPath(normTarget))
		if lerr != nil {
			return "", fmt.Errorf("恢复中断的更新事务失败（无法获取目标锁）：%w", lerr)
		}
		restored, recErr := func() (string, error) {
			defer lock.Close()
			cur, cerr := readUpdateReceipt(rPath)
			if cerr != nil || cur.TxID != txID || cur.Stage != receiptStageSwapping || validateReceiptForStage(cur, normTarget) != nil || !sameTargetPath(cur.Backup, normSelf) {
				return "", errors.New("更新事务回执状态已变更，已取消自动恢复")
			}
			rl, rlockErr := tryAcquireUpdateLock(updateRunnerLockPath(normTarget))
			if rlockErr != nil {
				return "", errors.New("另一个 LinkPort 更新进程仍在运行，请稍后重试")
			}
			defer rl.Close()

			if _, serr := os.Lstat(normTarget); serr == nil {
				return "", fmt.Errorf("原程序路径 %s 已存在文件，为避免覆盖已取消自动恢复；请直接运行原程序", normTarget)
			} else if !errors.Is(serr, os.ErrNotExist) {
				return "", fmt.Errorf("无法检查原程序路径：%w", serr)
			}

			selfInfo, verr := verifyRegularFileHash(normSelf, nil, cur.BackupSHA256, cur.BackupSize)
			if verr != nil {
				return "", fmt.Errorf("当前备份程序完整性校验失败，拒绝恢复：%w", verr)
			}

			mode := selfInfo.Mode().Perm() | 0700
			if _, cerr := copyFileAtomic(normSelf, selfInfo, cur.BackupSHA256, cur.BackupSize, normTarget, mode); cerr != nil {
				if isRenameDestExists(cerr) {
					return "", fmt.Errorf("恢复过程中原程序路径 %s 意外出现新文件，已拒绝覆盖", normTarget)
				}
				return "", fmt.Errorf("从备份恢复原程序失败：%w", cerr)
			}
			if _, verr := verifyRegularFileHash(normTarget, nil, cur.BackupSHA256, cur.BackupSize); verr != nil {
				return "", fmt.Errorf("恢复后原程序完整性校验失败：%w", verr)
			}

			// Pre-validate staged file before deleting anything; preserve receipt if anomalous.
			var stagedInfo os.FileInfo
			if cur.Staged != "" {
				if _, serr := os.Lstat(cur.Staged); serr == nil {
					if err := validateOwnedRegularFile(normTarget, cur.TxID, cur.Staged, "staged"); err != nil {
						return normTarget, nil
					}
					si, verr := verifyRegularFileHash(cur.Staged, nil, cur.BinarySHA256, cur.BinarySize)
					if verr != nil {
						return normTarget, nil
					}
					stagedInfo = si
				}
			}
			if stagedInfo != nil {
				_ = removeOwnedFileIfSame(normTarget, cur.TxID, cur.Staged, "staged", stagedInfo)
			}
			_ = os.Remove(rPath)
			_ = syncDirPath(dir)
			log.Printf("已从备份程序 %s 自动恢复中断的 swapping 事务 %s 至 %s", normSelf, cur.TxID, normTarget)
			return normTarget, nil
		}()
		return restored, recErr
	}
	return "", nil
}

// ensureCanStageUpdateLocked refuses to overwrite active, corrupt, mismatched,
// or ambiguous receipts, while safely recovering orphaned committed, ready-applied,
// or crashed-staged receipts once the original runner lock is confirmed released.
// Caller MUST hold updateLockPath and MUST NOT hold updateRunnerLockPath.
func ensureCanStageUpdateLocked(normTarget string, verifySelfExe bool) error {
	rPath := updateReceiptPath(normTarget)
	rec, err := readUpdateReceipt(rPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("存在无法解析的更新事务回执（%s），为保护现有文件已拒绝覆盖；请人工确认后手动移除该回执：%w", rPath, err)
	}
	if err := validateReceiptForStage(rec, normTarget); err != nil {
		return fmt.Errorf("存在不完整或不匹配的更新事务回执（%s），已拒绝覆盖（%v）；请人工确认后手动清理", rPath, err)
	}
	switch rec.Stage {
	case receiptStageCommitted:
		cleaned, invalid := cleanupCommittedReceiptLocked(normTarget, rPath, rec)
		if cleaned {
			return nil
		}
		if invalid {
			return fmt.Errorf("已提交更新回执（%s）关联文件校验异常，已保留现场，请人工确认后手动清理", rPath)
		}
		return fmt.Errorf("上一次已提交更新的残留文件尚未清理完成（%s），请稍后重试", rPath)
	case receiptStageApplied:
		if tryRecoverAppliedReceiptLocked(normTarget, rPath, rec, verifySelfExe) {
			rec.Stage = receiptStageCommitted
			if cleaned, invalid := cleanupCommittedReceiptLocked(normTarget, rPath, rec); cleaned {
				return nil
			} else if invalid {
				return fmt.Errorf("补交后的更新回执（%s）关联文件校验异常，已保留现场，请人工确认后手动清理", rPath)
			}
			return fmt.Errorf("已自动补交上一次更新，但旧备份尚未清理完成，请稍后重试")
		}
		return fmt.Errorf("检测到未结束的更新事务（事务 %s，阶段 applied），请等待另一实例完成或手动检查回执 %s（备份：%s）", rec.TxID, rPath, rec.Backup)
	case receiptStageSwapping:
		recovered, committed, rerr := tryRecoverSwappingReceiptLocked(normTarget, rPath, rec, verifySelfExe)
		if rerr != nil {
			return rerr
		}
		if !recovered {
			return fmt.Errorf("检测到未结束的更新事务（事务 %s，阶段 swapping），请人工核对回执 %s 与备份 %s 后再试", rec.TxID, rPath, rec.Backup)
		}
		if committed {
			rec.Stage = receiptStageCommitted
			if cleaned, invalid := cleanupCommittedReceiptLocked(normTarget, rPath, rec); cleaned {
				return nil
			} else if invalid {
				return fmt.Errorf("补交后的更新回执（%s）关联文件校验异常，已保留现场，请人工确认后手动清理", rPath)
			}
			return fmt.Errorf("已自动补交上一次更新，但旧备份尚未清理完成，请稍后重试")
		}
		return nil
	case receiptStageStaged:
		rl, rerr := tryAcquireUpdateLock(updateRunnerLockPath(normTarget))
		if rerr != nil {
			return fmt.Errorf("另一个 LinkPort 更新进程正在执行（事务 %s，阶段 staged），请稍后重试", rec.TxID)
		}
		defer rl.Close()
		// Original staging process exited/crashed before swapping; normTarget was untouched.
		if _, serr := os.Lstat(rec.Staged); serr == nil {
			if err := validateOwnedRegularFile(normTarget, rec.TxID, rec.Staged, "staged"); err != nil {
				return fmt.Errorf("残留的暂存路径异常（%s），已拒绝删除，请人工确认后清理回执 %s", rec.Staged, rPath)
			}
			stagedInfo, verr := verifyRegularFileHash(rec.Staged, nil, rec.BinarySHA256, rec.BinarySize)
			if verr != nil {
				return fmt.Errorf("残留的暂存文件校验不匹配（%s），已保留现场，请人工确认后清理回执 %s", rec.Staged, rPath)
			}
			if rmErr := removeOwnedFileIfSame(normTarget, rec.TxID, rec.Staged, "staged", stagedInfo); rmErr != nil {
				return fmt.Errorf("无法清理残留的暂存文件 %s：%w", rec.Staged, rmErr)
			}
		} else if !errors.Is(serr, os.ErrNotExist) {
			return fmt.Errorf("无法检查残留暂存文件 %s：%w", rec.Staged, serr)
		}
		if rmErr := os.Remove(rPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("无法清理残留的 staged 回执 %s：%w", rPath, rmErr)
		}
		_ = syncDirPath(filepath.Dir(rPath))
		log.Printf("检测到已退出的旧更新进程遗留的 staged 事务 %s，已自动清理", rec.TxID)
		return nil
	default:
		return fmt.Errorf("检测到未结束的更新事务（事务 %s，阶段 %s），为保护现有程序已拒绝自动覆盖；请人工核对回执 %s 与备份 %s 后再试", rec.TxID, rec.Stage, rPath, rec.Backup)
	}
}

func checkCanStageUpdate(normTarget string, verifySelfExe bool) error {
	if runtime.GOOS != "windows" {
		if err := checkUpdateInstallDirPermissions(normTarget); err != nil {
			return err
		}
	}
	lock, err := acquireUpdateLock(updateLockPath(normTarget))
	if err != nil {
		return err
	}
	defer lock.Close()
	return ensureCanStageUpdateLocked(normTarget, verifySelfExe)
}

func stageUpdateReceipt(normTarget string, expectedTargetInfo os.FileInfo, verifySelfExe bool, rec updateReceipt) (*updateFileLock, error) {
	if err := validateReceiptForStage(rec, normTarget); err != nil || rec.Stage != receiptStageStaged {
		return nil, errors.New("无效的暂存更新回执")
	}
	if runtime.GOOS != "windows" {
		if err := checkUpdateInstallDirPermissions(normTarget); err != nil {
			return nil, err
		}
	}
	lock, err := acquireUpdateLock(updateLockPath(normTarget))
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := ensureCanStageUpdateLocked(normTarget, verifySelfExe); err != nil {
		return nil, err
	}
	runnerLock, err := tryAcquireUpdateLock(updateRunnerLockPath(normTarget))
	if err != nil {
		if errors.Is(err, errUpdateLockBusy) {
			return nil, errors.New("另一个 LinkPort 更新进程正在执行，请稍后重试")
		}
		return nil, err
	}
	if _, err := verifyTargetIdentityLocked(normTarget, expectedTargetInfo, verifySelfExe); err != nil {
		_ = runnerLock.Close()
		return nil, err
	}
	if err := validateOwnedRegularFile(normTarget, rec.TxID, rec.Staged, "staged"); err != nil {
		_ = runnerLock.Close()
		return nil, err
	}
	if err := validateOwnedPathShape(normTarget, rec.TxID, rec.Backup, "backup"); err != nil {
		_ = runnerLock.Close()
		return nil, err
	}
	if err := persistUpdateReceipt(updateReceiptPath(normTarget), rec); err != nil {
		_ = runnerLock.Close()
		return nil, err
	}
	return runnerLock, nil
}

func cleanupAbortedPendingUpdate(p *PendingUpdate) {
	if p == nil || p.Target == "" || !updateTxIDPattern.MatchString(p.TxID) {
		if p != nil {
			p.Close()
		}
		return
	}
	defer p.Close()
	normTarget := normalizeTargetPath(p.Target)
	if normTarget == "" {
		return
	}
	lock, err := acquireUpdateLock(updateLockPath(normTarget))
	if err != nil {
		log.Printf("警告：清理已取消的更新事务 %s 时无法获取锁：%v", p.TxID, err)
		return
	}
	defer lock.Close()

	// Verify receipt ownership and stage BEFORE touching any file on disk.
	rPath := updateReceiptPath(normTarget)
	r, err := readUpdateReceipt(rPath)
	if err != nil || r.TxID != p.TxID || !sameTargetPath(r.Target, normTarget) || r.Stage != receiptStageStaged || !sameTargetPath(r.Staged, p.Staged) {
		log.Printf("警告：已取消的更新事务 %s 回执缺失或不匹配，已跳过文件删除", p.TxID)
		return
	}
	if _, err := os.Lstat(p.Staged); err == nil && isLowerHex64(p.BinarySHA256) && p.BinarySize > 0 {
		if _, verr := verifyRegularFileHash(p.Staged, p.StagedInfo, p.BinarySHA256, p.BinarySize); verr != nil {
			log.Printf("警告：暂存文件身份或摘要异常，已保留该文件与回执：%v", verr)
			return
		}
	}
	if err := removeOwnedFileIfSameWithRetry(normTarget, p.TxID, p.Staged, "staged", p.StagedInfo, 3, 50*time.Millisecond); err != nil {
		log.Printf("警告：暂存文件身份或状态异常，已保留该文件与回执：%v", err)
		return
	}
	_ = os.Remove(rPath)
	_ = syncDirPath(filepath.Dir(rPath))
}

// ApplyStagedUpdate atomically promotes the verified staged binary into p.Target
// under an exclusive per-target lock. Inside the lock it:
//   - validates the receipt, target identity (incl. /proc/self/exe on Linux), and
//     staged file identity;
//   - hashes and backs up the current target;
//   - performs the final SHA-256 + os.SameFile check on p.Staged immediately
//     before os.Rename;
//   - re-verifies the installed normTarget immediately after os.Rename;
//   - records BackupSHA256/BackupSize/BackupInfo on p for trusted rollback.
//
// Returns (swapped, err):
//   - swapped == false, err != nil: do NOT launch and do NOT call RollbackStagedUpdate.
//   - swapped == true, err != nil: target was verified-swapped, but persisting
//     the "applied" receipt failed; caller SHOULD call RollbackStagedUpdate.
//   - swapped == true, err == nil: target was verified-swapped and receipt is "applied".
func ApplyStagedUpdate(p *PendingUpdate) (swapped bool, err error) {
	if p == nil || p.Target == "" || p.Staged == "" || p.Backup == "" ||
		!updateTxIDPattern.MatchString(p.TxID) ||
		!isLowerHex64(p.BinarySHA256) || p.BinarySize <= 0 ||
		p.TargetInfo == nil || p.StagedInfo == nil {
		return false, errors.New("无效的待安装更新参数")
	}
	normTarget := normalizeTargetPath(p.Target)
	if normTarget == "" {
		return false, errors.New("无效的目标程序路径")
	}

	lock, err := acquireUpdateLock(updateLockPath(normTarget))
	if err != nil {
		return false, err
	}
	defer lock.Close()

	if p.runnerLock == nil {
		rl, rerr := tryAcquireUpdateLock(updateRunnerLockPath(normTarget))
		if rerr != nil {
			if errors.Is(rerr, errUpdateLockBusy) {
				return false, errors.New("另一个 LinkPort 更新进程正在执行，请稍后重试")
			}
			return false, rerr
		}
		p.runnerLock = rl
	}

	rPath := updateReceiptPath(normTarget)
	readyPath := updateReadyPath(normTarget)
	failPath := updateFailPath(normTarget)

	rec, err := readUpdateReceipt(rPath)
	if err != nil || validateReceiptForStage(rec, normTarget) != nil ||
		rec.TxID != p.TxID || rec.Stage != receiptStageStaged ||
		!sameTargetPath(rec.Staged, p.Staged) || !sameTargetPath(rec.Backup, p.Backup) ||
		subtle.ConstantTimeCompare([]byte(rec.BinarySHA256), []byte(p.BinarySHA256)) != 1 ||
		rec.BinarySize != p.BinarySize {
		return false, errors.New("更新事务回执缺失或不匹配，已拒绝替换")
	}
	abortStagedIfOwned := func() {
		if rmErr := removeOwnedFileIfSameWithRetry(normTarget, p.TxID, p.Staged, "staged", p.StagedInfo, 3, 50*time.Millisecond); rmErr != nil {
			log.Printf("警告：中止更新时未删除暂存文件（已保留现场）：%v", rmErr)
			return
		}
		_ = os.Remove(rPath)
		_ = syncDirPath(filepath.Dir(rPath))
	}

	// Verify path shape and identity BEFORE mutating backup or receipt; never delete if identity changed.
	if runtime.GOOS != "windows" {
		if err := checkUpdateInstallDirPermissions(normTarget); err != nil {
			return false, err
		}
	}
	if sinfo, serr := statRegularPinned(p.Staged); serr != nil {
		return false, fmt.Errorf("待安装文件校验失败（已保留现场）：%w", serr)
	} else if err := validateOwnedPathShape(normTarget, p.TxID, p.Staged, "staged"); err != nil {
		return false, fmt.Errorf("待安装文件校验失败（已保留现场）：%w", err)
	} else if !os.SameFile(p.StagedInfo, sinfo) {
		return false, errors.New("待安装文件身份已变更，已保留现场并拒绝替换")
	}
	if err := validateOwnedPathShape(normTarget, p.TxID, p.Backup, "backup"); err != nil {
		return false, fmt.Errorf("备份文件路径校验失败：%w", err)
	}
	if _, berr := os.Lstat(p.Backup); berr == nil {
		return false, errors.New("备份文件路径已存在，已拒绝覆盖")
	} else if !errors.Is(berr, os.ErrNotExist) {
		return false, fmt.Errorf("无法检查备份文件路径：%w", berr)
	}

	curTargetInfo, err := verifyTargetIdentityLocked(normTarget, p.TargetInfo, p.VerifySelfExe)
	if err != nil {
		return false, err
	}
	if runtime.GOOS == "windows" {
		// Pre-check staged binary before moving normTarget away on Windows.
		if _, err := verifyRegularFileHash(p.Staged, p.StagedInfo, p.BinarySHA256, p.BinarySize); err != nil {
			return false, fmt.Errorf("待安装文件校验失败（已保留现场）：%w", err)
		}
	}
	backupSHA, backupSize, hashedTargetInfo, err := hashRegularFile(normTarget, maxUpdateBinBytes)
	if err != nil || !os.SameFile(curTargetInfo, hashedTargetInfo) || backupSize <= 0 {
		return false, errors.New("无法校验当前程序完整性，已中止替换")
	}

	_ = os.Remove(readyPath)
	_ = os.Remove(failPath)

	rec.Stage = receiptStageSwapping
	rec.BackupSHA256 = backupSHA
	rec.BackupSize = backupSize
	if err := persistUpdateReceipt(rPath, rec); err != nil {
		abortStagedIfOwned()
		return false, fmt.Errorf("无法写入更新事务状态：%w", err)
	}

	var backupInfo os.FileInfo
	if runtime.GOOS != "windows" {
		mode := curTargetInfo.Mode().Perm() | 0700
		backupInfo, err = copyFileAtomic(normTarget, curTargetInfo, backupSHA, backupSize, p.Backup, mode)
		if err != nil {
			if backupInfo != nil {
				_ = removeOwnedFileIfSameWithRetry(normTarget, p.TxID, p.Backup, "backup", backupInfo, 3, 50*time.Millisecond)
			}
			abortStagedIfOwned()
			return false, fmt.Errorf("无法备份当前程序：%w", err)
		}
		if afterBackupBeforeRenameHook != nil {
			afterBackupBeforeRenameHook()
		}
		targetStillIntact := func() bool {
			_, err := verifyRegularFileHash(normTarget, curTargetInfo, backupSHA, backupSize)
			return err == nil
		}
		// Final staged hash FIRST, then full target identity + digest check
		// immediately before rename (and identity re-verified on every retry).
		// NEVER delete the verified backup unless normTarget is freshly confirmed
		// to still match the exact original binary digest!
		if _, err := verifyRegularFileHash(p.Staged, p.StagedInfo, p.BinarySHA256, p.BinarySize); err != nil {
			if targetStillIntact() {
				_ = removeOwnedFileIfSameWithRetry(normTarget, p.TxID, p.Backup, "backup", backupInfo, 3, 50*time.Millisecond)
				rec.Stage = receiptStageFailed
				_ = persistUpdateReceipt(rPath, rec)
				return false, fmt.Errorf("替换前最终校验暂存文件失败（原程序完好，已保留回执）：%w", err)
			}
			rec.Stage = receiptStageFailed
			_ = persistUpdateReceipt(rPath, rec)
			return false, fmt.Errorf("替换前最终校验暂存文件失败且原程序状态异常，已保留原程序备份（%s）：%w", p.Backup, err)
		}
		if _, err := verifyTargetIdentityLocked(normTarget, curTargetInfo, p.VerifySelfExe); err != nil {
			rec.Stage = receiptStageFailed
			_ = persistUpdateReceipt(rPath, rec)
			return false, fmt.Errorf("备份完成后目标程序身份已变更，已保留原程序备份（%s）供恢复：%w", p.Backup, err)
		}
		if _, err := verifyRegularFileHash(normTarget, curTargetInfo, backupSHA, backupSize); err != nil {
			rec.Stage = receiptStageFailed
			_ = persistUpdateReceipt(rPath, rec)
			return false, fmt.Errorf("替换前目标程序内容校验失败，已保留原程序备份（%s）供恢复：%w", p.Backup, err)
		}
		checkBeforeReplace := func() error {
			if _, err := verifyTargetIdentityLocked(normTarget, curTargetInfo, p.VerifySelfExe); err != nil {
				return err
			}
			sinfo, err := statRegularPinned(p.Staged)
			if err != nil || !os.SameFile(p.StagedInfo, sinfo) {
				return errors.New("暂存文件身份已变更")
			}
			return nil
		}
		if err := renameReplacingWithCheck(p.Staged, normTarget, checkBeforeReplace); err != nil {
			if targetStillIntact() {
				_ = removeOwnedFileIfSameWithRetry(normTarget, p.TxID, p.Backup, "backup", backupInfo, 3, 50*time.Millisecond)
				abortStagedIfOwned()
				return false, fmt.Errorf("无法替换新版程序（原程序保持完好）：%w", err)
			}
			rec.Stage = receiptStageFailed
			_ = persistUpdateReceipt(rPath, rec)
			return false, fmt.Errorf("无法替换新版程序且原程序状态异常，已保留原程序备份（%s）供恢复：%w", p.Backup, err)
		}
	} else {
		if err := renameNoReplaceWithRetry(normTarget, p.Backup); err != nil {
			if isRenameDestExists(err) {
				return false, errors.New("备份路径意外出现已有文件，已保留现场并拒绝覆盖")
			}
			abortStagedIfOwned()
			return false, fmt.Errorf("无法备份当前程序：%w", err)
		}
		backupInfo = curTargetInfo
		if afterBackupBeforeRenameHook != nil {
			afterBackupBeforeRenameHook()
		}
		restoreWindowsBackup := func() error {
			pinnedBackup, verr := verifyRegularFileHash(p.Backup, backupInfo, backupSHA, backupSize)
			if verr != nil {
				return fmt.Errorf("原程序备份校验失败（%w）", verr)
			}
			checkBackup := func() error {
				_, herr := verifyRegularFileHash(p.Backup, pinnedBackup, backupSHA, backupSize)
				return herr
			}
			if rerr := renameNoReplaceChecked(p.Backup, normTarget, checkBackup); rerr != nil {
				if isRenameDestExists(rerr) {
					return errors.New("目标路径已出现新文件，拒绝覆盖")
				}
				return rerr
			}
			if _, verr := verifyRegularFileHash(normTarget, pinnedBackup, backupSHA, backupSize); verr != nil {
				return fmt.Errorf("恢复后原程序完整性校验失败（%w）", verr)
			}
			return nil
		}
		// Final staged verification immediately adjacent to non-overwriting promote.
		if _, err := verifyRegularFileHash(p.Staged, p.StagedInfo, p.BinarySHA256, p.BinarySize); err != nil {
			if rbErr := restoreWindowsBackup(); rbErr != nil {
				rec.Stage = receiptStageRollbackFailed
				_ = persistUpdateReceipt(rPath, rec)
				return false, fmt.Errorf("替换前最终校验暂存文件失败（%v），且无法安全恢复原程序（%v）；已保留现场，原程序备份位于：%s", err, rbErr, p.Backup)
			}
			rec.Stage = receiptStageFailed
			_ = persistUpdateReceipt(rPath, rec)
			return false, fmt.Errorf("替换前最终校验暂存文件失败（已恢复原程序并保留现场）：%w", err)
		}
		if err := renameNoReplaceWithRetry(p.Staged, normTarget); err != nil {
			if isRenameDestExists(err) {
				// A new unknown file appeared at normTarget during the gap; preserve it and backup.
				rec.Stage = receiptStageRollbackFailed
				_ = persistUpdateReceipt(rPath, rec)
				return false, fmt.Errorf("目标路径在替换前意外出现新文件，已保留现场并禁止覆盖；原程序备份位于：%s", p.Backup)
			}
			if rbErr := restoreWindowsBackup(); rbErr != nil {
				rec.Stage = receiptStageRollbackFailed
				_ = persistUpdateReceipt(rPath, rec)
				return false, fmt.Errorf("无法替换新版程序（%v），且无法安全恢复原程序（%v）；已保留现场，原程序备份位于：%s", err, rbErr, p.Backup)
			}
			abortStagedIfOwned()
			return false, fmt.Errorf("无法替换新版程序（已自动恢复原程序）：%w", err)
		}
	}

	p.BackupSHA256 = backupSHA
	p.BackupSize = backupSize
	p.BackupInfo = backupInfo

	if afterSwapBeforeVerifyHook != nil {
		afterSwapBeforeVerifyHook()
	}
	// Re-verify the installed target immediately after rename before marking applied or launching.
	if _, err := verifyRegularFileHash(normTarget, p.StagedInfo, p.BinarySHA256, p.BinarySize); err != nil {
		// If normTarget is missing or is STILL our staged inode (e.g. in-place
		// corruption/truncation), safely roll back to the verified backup right
		// here under updateLock. Only refuse rollback when an unrelated inode
		// replaced normTarget so we never overwrite a third-party file.
		curInfo, serr := statRegularPinned(normTarget)
		isMissing := errors.Is(serr, os.ErrNotExist)
		sameStagedInode := serr == nil && p.StagedInfo != nil && os.SameFile(p.StagedInfo, curInfo)
		if isMissing || sameStagedInode {
			restoreAfterSwap := func() error {
				if err := validateOwnedRegularFile(normTarget, p.TxID, p.Backup, "backup"); err != nil {
					return fmt.Errorf("找不到合法的原程序备份：%w", err)
				}
				if _, err := verifyRegularFileHash(p.Backup, backupInfo, backupSHA, backupSize); err != nil {
					return fmt.Errorf("原程序备份校验失败：%w", err)
				}
				checkBackupSame := func() error {
					_, berr := verifyRegularFileHash(p.Backup, backupInfo, backupSHA, backupSize)
					if berr != nil {
						return fmt.Errorf("原程序备份校验失败：%w", berr)
					}
					return nil
				}
				checkTargetSame := func() error {
					ti, terr := statRegularPinned(normTarget)
					if terr != nil || p.StagedInfo == nil || !os.SameFile(p.StagedInfo, ti) {
						return errors.New("当前目标程序身份已变更")
					}
					return nil
				}
				if beforeRollbackMoveHook != nil {
					beforeRollbackMoveHook()
				}
				if isMissing {
					// When normTarget is missing, ALWAYS use atomic no-replace promotion
					// on BOTH POSIX and Windows so a concurrently reappearing external
					// file at normTarget can never be overwritten.
					if rerr := renameNoReplaceChecked(p.Backup, normTarget, checkBackupSame); rerr != nil {
						if isRenameDestExists(rerr) {
							return errors.New("回滚时目标路径意外出现新文件，已拒绝覆盖")
						}
						return rerr
					}
				} else if runtime.GOOS != "windows" {
					// Keep an open fd pinned to the staged inode across rename so the
					// kernel cannot recycle its inode number mid-check.
					var pinnedTarget *os.File
					if f, oerr := os.Open(normTarget); oerr == nil {
						if fi, serr := f.Stat(); serr == nil && os.SameFile(p.StagedInfo, fi) {
							pinnedTarget = f
						} else {
							_ = f.Close()
						}
					}
					if pinnedTarget != nil {
						defer pinnedTarget.Close()
					}
					checkBoth := func() error {
						if err := checkBackupSame(); err != nil {
							return err
						}
						return checkTargetSame()
					}
					if rerr := renameReplacingWithCheck(p.Backup, normTarget, checkBoth); rerr != nil {
						return rerr
					}
				} else {
					failedPath, ferr := expectedOwnedPath(normTarget, p.TxID, "failed")
					if ferr != nil {
						return ferr
					}
					if rerr := renameNoReplaceChecked(normTarget, failedPath, checkTargetSame); rerr != nil {
						return rerr
					}
					if rerr := renameNoReplaceChecked(p.Backup, normTarget, checkBackupSame); rerr != nil {
						if !isRenameDestExists(rerr) {
							checkFailedSame := func() error {
								fi, ferr := statRegularPinned(failedPath)
								if ferr != nil || p.StagedInfo == nil || !os.SameFile(p.StagedInfo, fi) {
									return errors.New("失败程序文件身份已变更")
								}
								return nil
							}
							if restoreErr := renameNoReplaceChecked(failedPath, normTarget, checkFailedSame); restoreErr == nil {
								if ti, terr := statRegularPinned(normTarget); terr != nil || p.StagedInfo == nil || !os.SameFile(p.StagedInfo, ti) {
									log.Printf("警告：回迁失败程序后身份校验异常，保留现场与备份 %s", p.Backup)
								}
							}
						}
						return rerr
					}
					_ = removeOwnedFileIfSameWithRetry(normTarget, p.TxID, failedPath, "failed", p.StagedInfo, 3, 50*time.Millisecond)
				}
				if _, verr := verifyRegularFileHash(normTarget, backupInfo, backupSHA, backupSize); verr != nil {
					return fmt.Errorf("回滚后原程序完整性校验失败：%w", verr)
				}
				return syncDirPath(filepath.Dir(normTarget))
			}
			if rbErr := restoreAfterSwap(); rbErr == nil {
				_ = os.Remove(readyPath)
				_ = os.Remove(failPath)
				_ = os.Remove(rPath)
				_ = syncDirPath(filepath.Dir(rPath))
				return false, fmt.Errorf("替换后目标程序完整性校验失败（已自动回滚原程序）：%w", err)
			} else {
				rec.Stage = receiptStageRollbackFailed
				_ = persistUpdateReceipt(rPath, rec)
				return false, fmt.Errorf("替换后目标程序完整性校验失败（%w），且自动回滚失败（%v）；原程序备份位于：%s", err, rbErr, p.Backup)
			}
		}
		rec.Stage = receiptStageRollbackFailed
		_ = persistUpdateReceipt(rPath, rec)
		return false, fmt.Errorf("替换后目标程序已被外部文件替换，为避免覆盖未知文件已拒绝回滚（原程序备份位于：%s）：%w", p.Backup, err)
	}
	if err := syncDirPath(filepath.Dir(normTarget)); err != nil {
		return true, fmt.Errorf("新版程序已替换，但同步目标目录失败：%w", err)
	}

	rec.Stage = receiptStageApplied
	if err := persistUpdateReceipt(rPath, rec); err != nil {
		return true, fmt.Errorf("新版程序已替换，但更新事务回执写入失败：%w", err)
	}
	return true, nil
}

// VerifyAppliedUpdate re-checks the installed target binary (StagedInfo, exact
// size, and independent SHA-256) and receipt under the target lock right before
// launching the updated child process.
func VerifyAppliedUpdate(p *PendingUpdate) error {
	if p == nil || p.Target == "" || !updateTxIDPattern.MatchString(p.TxID) ||
		!isLowerHex64(p.BinarySHA256) || p.BinarySize <= 0 ||
		!isLowerHex64(p.BackupSHA256) || p.BackupSize <= 0 ||
		p.StagedInfo == nil {
		return errors.New("无效的已应用更新参数")
	}
	normTarget := normalizeTargetPath(p.Target)
	if normTarget == "" {
		return errors.New("无效的目标程序路径")
	}
	lock, err := acquireUpdateLock(updateLockPath(normTarget))
	if err != nil {
		return err
	}
	defer lock.Close()

	rec, err := readUpdateReceipt(updateReceiptPath(normTarget))
	if err != nil || validateReceiptForStage(rec, normTarget) != nil ||
		rec.TxID != p.TxID || rec.Stage != receiptStageApplied ||
		subtle.ConstantTimeCompare([]byte(rec.BinarySHA256), []byte(p.BinarySHA256)) != 1 ||
		rec.BinarySize != p.BinarySize ||
		subtle.ConstantTimeCompare([]byte(rec.BackupSHA256), []byte(p.BackupSHA256)) != 1 ||
		rec.BackupSize != p.BackupSize {
		return errors.New("启动前更新事务回执校验失败")
	}
	_, err = verifyRegularFileHash(normTarget, p.StagedInfo, p.BinarySHA256, p.BinarySize)
	return err
}

// RollbackStagedUpdate restores the tx-owned backup if launching the updated
// binary failed, persisting the "applied" receipt failed right after swap, or
// the child exited before reporting ready. Always requires and cross-checks the
// parent's in-memory trusted digests against the receipt; never skips checks.
func RollbackStagedUpdate(p *PendingUpdate) error {
	if p == nil || p.Target == "" || p.Backup == "" ||
		!updateTxIDPattern.MatchString(p.TxID) ||
		!isLowerHex64(p.BinarySHA256) || p.BinarySize <= 0 ||
		!isLowerHex64(p.BackupSHA256) || p.BackupSize <= 0 {
		return errors.New("无效的回滚参数（缺少受信任的新旧版本摘要）")
	}
	normTarget := normalizeTargetPath(p.Target)
	if normTarget == "" {
		return errors.New("无效的回滚目标路径")
	}

	lock, err := acquireUpdateLock(updateLockPath(normTarget))
	if err != nil {
		return err
	}
	defer lock.Close()

	rPath := updateReceiptPath(normTarget)
	readyPath := updateReadyPath(normTarget)
	failPath := updateFailPath(normTarget)

	rec, err := readUpdateReceipt(rPath)
	if err != nil || validateReceiptForStage(rec, normTarget) != nil ||
		rec.TxID != p.TxID || !sameTargetPath(rec.Backup, p.Backup) {
		return errors.New("更新事务回执缺失、不完整或已被新事务接管，已拒绝回滚")
	}
	if rec.Stage != receiptStageApplied && rec.Stage != receiptStageSwapping {
		return fmt.Errorf("当前更新事务阶段（%s）不允许回滚", rec.Stage)
	}
	if subtle.ConstantTimeCompare([]byte(rec.BinarySHA256), []byte(p.BinarySHA256)) != 1 ||
		rec.BinarySize != p.BinarySize ||
		subtle.ConstantTimeCompare([]byte(rec.BackupSHA256), []byte(p.BackupSHA256)) != 1 ||
		rec.BackupSize != p.BackupSize {
		return errors.New("回执摘要与内存受信任摘要不一致，已拒绝回滚")
	}
	if readReadyMarker(readyPath, p.TxID) {
		return errors.New("新版程序已报告就绪，已拒绝回滚")
	}
	if err := validateOwnedRegularFile(normTarget, p.TxID, p.Backup, "backup"); err != nil {
		return fmt.Errorf("找不到合法的原版本备份：%w", err)
	}
	if _, err := verifyRegularFileHash(p.Backup, p.BackupInfo, p.BackupSHA256, p.BackupSize); err != nil {
		return fmt.Errorf("原版本备份完整性校验失败，已拒绝回滚：%w", err)
	}

	targetMissing := false
	if _, statErr := os.Lstat(normTarget); statErr == nil {
		if _, err := verifyRegularFileHash(normTarget, p.StagedInfo, p.BinarySHA256, p.BinarySize); err != nil {
			// Allow rolling back our own staged inode even if it was corrupted
			// in-place after swap, while still refusing to overwrite any unrelated file.
			curInfo, pinErr := statRegularPinned(normTarget)
			if pinErr != nil || p.StagedInfo == nil || !os.SameFile(p.StagedInfo, curInfo) {
				return fmt.Errorf("当前目标程序已不再属于本次更新事务，已拒绝回滚：%w", err)
			}
		}
	} else if errors.Is(statErr, os.ErrNotExist) {
		targetMissing = true
	} else {
		return fmt.Errorf("无法检查当前目标程序：%w", statErr)
	}

	checkBackupSame := func() error {
		_, berr := verifyRegularFileHash(p.Backup, p.BackupInfo, p.BackupSHA256, p.BackupSize)
		if berr != nil {
			return fmt.Errorf("原版本备份校验失败：%w", berr)
		}
		return nil
	}
	checkTargetSame := func() error {
		tinfo, err := statRegularPinned(normTarget)
		if err != nil || (p.StagedInfo != nil && !os.SameFile(p.StagedInfo, tinfo)) {
			return errors.New("当前目标程序身份已变更")
		}
		return nil
	}
	if beforeRollbackMoveHook != nil {
		beforeRollbackMoveHook()
	}

	if targetMissing {
		// Always use no-replace promotion when normTarget is missing so a newly
		// appeared external file is never overwritten on either POSIX or Windows.
		if err := renameNoReplaceChecked(p.Backup, normTarget, checkBackupSame); err != nil {
			markRollbackFailed(rPath, p.TxID)
			if isRenameDestExists(err) {
				return fmt.Errorf("回滚时目标路径意外出现新文件，已保留现场并拒绝覆盖；原版本备份仍位于：%s", p.Backup)
			}
			return fmt.Errorf("无法恢复原版本备份（%w），原版本备份仍位于：%s", err, p.Backup)
		}
	} else if runtime.GOOS != "windows" {
		// Pin an open read-only handle on the staged inode across rename so the
		// inode cannot be recycled mid-check on POSIX.
		var pinnedTarget *os.File
		if f, oerr := os.Open(normTarget); oerr == nil {
			if fi, serr := f.Stat(); serr == nil && (p.StagedInfo == nil || os.SameFile(p.StagedInfo, fi)) {
				pinnedTarget = f
			} else {
				_ = f.Close()
			}
		}
		if pinnedTarget != nil {
			defer pinnedTarget.Close()
		}
		checkRollback := func() error {
			if err := checkBackupSame(); err != nil {
				return err
			}
			return checkTargetSame()
		}
		if err := renameReplacingWithCheck(p.Backup, normTarget, checkRollback); err != nil {
			markRollbackFailed(rPath, p.TxID)
			return fmt.Errorf("无法恢复原版本备份（%w），原版本备份仍位于：%s", err, p.Backup)
		}
	} else {
		failedPath, err := expectedOwnedPath(normTarget, p.TxID, "failed")
		if err != nil {
			return err
		}
		if err := renameNoReplaceChecked(normTarget, failedPath, checkTargetSame); err != nil {
			markRollbackFailed(rPath, p.TxID)
			return fmt.Errorf("无法移开失败的新版程序（%w），原版本备份仍位于：%s", err, p.Backup)
		}
		if err := renameNoReplaceChecked(p.Backup, normTarget, checkBackupSame); err != nil {
			if !isRenameDestExists(err) {
				checkFailedSame := func() error {
					fi, ferr := statRegularPinned(failedPath)
					if ferr != nil || p.StagedInfo == nil || !os.SameFile(p.StagedInfo, fi) {
						return errors.New("失败程序文件身份已变更")
					}
					return nil
				}
				if restoreErr := renameNoReplaceChecked(failedPath, normTarget, checkFailedSame); restoreErr == nil {
					if ti, terr := statRegularPinned(normTarget); terr != nil || p.StagedInfo == nil || !os.SameFile(p.StagedInfo, ti) {
						log.Printf("警告：回迁失败程序后身份校验异常，保留现场与备份 %s", p.Backup)
					}
				}
			}
			markRollbackFailed(rPath, p.TxID)
			if isRenameDestExists(err) {
				return fmt.Errorf("回滚时目标路径意外出现新文件，已保留现场并拒绝覆盖；原版本备份仍位于：%s", p.Backup)
			}
			return fmt.Errorf("无法恢复原版本备份（%w），原版本备份仍位于：%s", err, p.Backup)
		}
		_ = removeOwnedFileIfSameWithRetry(normTarget, p.TxID, failedPath, "failed", p.StagedInfo, 3, 100*time.Millisecond)
	}

	// Re-verify the restored normTarget digest before syncing & deleting receipt/markers.
	if _, err := verifyRegularFileHash(normTarget, p.BackupInfo, p.BackupSHA256, p.BackupSize); err != nil {
		markRollbackFailed(rPath, p.TxID)
		return fmt.Errorf("回滚后原版本完整性校验失败（%w）；已保留回执以便排查：%s", err, rPath)
	}

	// Ensure the restored normTarget is durably synced before deleting receipt/markers.
	if err := syncDirPath(filepath.Dir(normTarget)); err != nil {
		markRollbackFailed(rPath, p.TxID)
		return fmt.Errorf("已将原版本移回目标路径，但同步目录失败（%w）；已保留回执以便排查：%s", err, rPath)
	}

	_ = removeOwnedFileIfSameWithRetry(normTarget, p.TxID, p.Staged, "staged", p.StagedInfo, 3, 50*time.Millisecond)
	_ = os.Remove(readyPath)
	_ = os.Remove(failPath)
	if cur, err := readUpdateReceipt(rPath); err == nil && cur.TxID == p.TxID {
		_ = os.Remove(rPath)
	}
	if err := syncDirPath(filepath.Dir(rPath)); err != nil {
		return fmt.Errorf("已恢复原版本，但清理回执后同步目录失败（%w）", err)
	}
	return nil
}

func markRollbackFailed(rPath, txID string) {
	if rec, err := readUpdateReceipt(rPath); err == nil && rec.TxID == txID {
		rec.Stage = receiptStageRollbackFailed
		_ = persistUpdateReceipt(rPath, rec)
	}
}

// ReportUpdateStartFailure is called by an updated child process when it hits a
// fatal error before reporting ready, allowing it to exit immediately without
// blocking on a modal dialog while passing the exact error message to its parent.
func ReportUpdateStartFailure(exePath, txID, reason string) {
	if exePath == "" || !updateTxIDPattern.MatchString(txID) {
		return
	}
	normTarget := normalizeTargetPath(exePath)
	if normTarget == "" {
		return
	}
	lock, err := acquireUpdateLock(updateLockPath(normTarget))
	if err != nil {
		return
	}
	defer lock.Close()

	rec, err := readUpdateReceipt(updateReceiptPath(normTarget))
	if err != nil || validateReceiptForStage(rec, normTarget) != nil || rec.TxID != txID || rec.Stage != receiptStageApplied {
		return
	}
	payload := txID + "\n" + sanitizeUpdateReason(reason)
	_ = writeFileAtomic(updateFailPath(normTarget), []byte(payload), 0600)
}

// WaitAndCommitStartedUpdate waits for the newly launched process to emit its
// ready marker (without holding the target update lock, while keeping the
// non-inherited runner lock held) and transitions the receipt from "applied" to
// "committed" inside the update lock.
func WaitAndCommitStartedUpdate(p *PendingUpdate, cmd *exec.Cmd, timeout time.Duration) (UpdateHandshakeStatus, error) {
	if p == nil || cmd == nil || cmd.Process == nil || !updateTxIDPattern.MatchString(p.TxID) ||
		!isLowerHex64(p.BinarySHA256) || p.BinarySize <= 0 {
		return HandshakeFailed, errors.New("invalid started process")
	}
	normTarget := normalizeTargetPath(p.Target)
	if normTarget == "" {
		return HandshakeFailed, errors.New("invalid target path")
	}
	readyPath := updateReadyPath(normTarget)
	failPath := updateFailPath(normTarget)
	rPath := updateReceiptPath(normTarget)

	commit := func() (UpdateHandshakeStatus, error) {
		lock, err := acquireUpdateLock(updateLockPath(normTarget))
		if err != nil {
			return HandshakeCommitFailed, fmt.Errorf("无法获取更新锁以提交回执：%w", err)
		}
		defer lock.Close()
		rec, err := readUpdateReceipt(rPath)
		if err != nil {
			return HandshakeCommitFailed, fmt.Errorf("读取更新事务回执失败：%w", err)
		}
		if err := validateReceiptForStage(rec, normTarget); err != nil {
			return HandshakeCommitFailed, fmt.Errorf("更新事务回执校验失败：%w", err)
		}
		if rec.TxID != p.TxID {
			return HandshakeCommitFailed, errors.New("更新事务回执已被其他事务修改")
		}
		if rec.Stage == receiptStageCommitted {
			_ = os.Remove(readyPath)
			_ = os.Remove(failPath)
			_ = syncDirPath(filepath.Dir(rPath))
			return HandshakeCommitted, nil
		}
		if rec.Stage != receiptStageApplied {
			return HandshakeCommitFailed, fmt.Errorf("意外的更新事务阶段（%s）", rec.Stage)
		}
		if subtle.ConstantTimeCompare([]byte(rec.BinarySHA256), []byte(p.BinarySHA256)) != 1 || rec.BinarySize != p.BinarySize {
			return HandshakeCommitFailed, errors.New("回执二进制摘要与本次更新不匹配")
		}
		rec.Stage = receiptStageCommitted
		if err := persistUpdateReceipt(rPath, rec); err != nil {
			// Keep backup and ready marker intact so nothing is silently lost.
			return HandshakeCommitFailed, fmt.Errorf("写入 committed 回执失败：%w", err)
		}
		_ = os.Remove(readyPath)
		_ = os.Remove(failPath)
		_ = syncDirPath(filepath.Dir(rPath))
		return HandshakeCommitted, nil
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	waitForChildExit := func(reason string) (UpdateHandshakeStatus, error) {
		select {
		case <-waitCh:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			select {
			case <-waitCh:
			case <-time.After(2 * time.Second):
			}
		}
		if readReadyMarker(readyPath, p.TxID) {
			return commit()
		}
		if reason != "" {
			return HandshakeFailed, errors.New(reason)
		}
		return HandshakeFailed, errors.New("新版程序启动后报告初始化失败")
	}

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		if readReadyMarker(readyPath, p.TxID) {
			return commit()
		}
		if reason, failed := readFailMarker(failPath, p.TxID); failed {
			return waitForChildExit(reason)
		}
		select {
		case werr := <-waitCh:
			if readReadyMarker(readyPath, p.TxID) {
				return commit()
			}
			if reason, failed := readFailMarker(failPath, p.TxID); failed && reason != "" {
				return HandshakeFailed, errors.New(reason)
			}
			if werr != nil {
				return HandshakeFailed, fmt.Errorf("新版程序启动后未确认就绪即异常退出：%w", werr)
			}
			return HandshakeFailed, errors.New("新版程序启动后未确认就绪即提前退出")
		case <-ticker.C:
		case <-timer.C:
			if readReadyMarker(readyPath, p.TxID) {
				return commit()
			}
			if reason, failed := readFailMarker(failPath, p.TxID); failed {
				return waitForChildExit(reason)
			}
			return HandshakeTimeout, nil
		}
	}
}

// WriteUpdateReadyMarker performs the synchronous startup handshake phase of
// MarkUpdateReadyAndCleanup, cleanly separating permanent version/integrity
// mismatches (where a child spawned by an active update should report failure
// and exit so the waiting parent rolls back instead of stranding in "applied")
// from transient I/O or lock errors that can be retried in the background.
func WriteUpdateReadyMarker(exePath, expectedTxID string) (permanentErr error, retryableErr error) {
	_, _, permErr, retryErr := writeUpdateReadyMarkerInternal(exePath, expectedTxID, true)
	return permErr, retryErr
}

func writeUpdateReadyMarkerInternal(exePath, expectedTxID string, verifySelfExe bool) (txID string, stage string, permanentErr error, retryableErr error) {
	if exePath == "" {
		return "", "", nil, nil
	}
	normTarget := normalizeTargetPath(exePath)
	if normTarget == "" {
		return "", "", nil, nil
	}
	rPath := updateReceiptPath(normTarget)
	if _, err := os.Lstat(rPath); errors.Is(err, os.ErrNotExist) {
		return "", "", nil, nil
	}
	if runtime.GOOS != "windows" {
		if err := checkUpdateInstallDirPermissions(normTarget); err != nil {
			log.Printf("警告：跳过全局可写目录内的更新回执恢复：%v", err)
			return "", "", err, nil
		}
	}
	readyPath := updateReadyPath(normTarget)

	lock, err := acquireUpdateLock(updateLockPath(normTarget))
	if err != nil {
		log.Printf("警告：无法获取更新锁以核对回执：%v", err)
		return "", "", nil, err
	}
	defer lock.Close()

	rec, err := readUpdateReceipt(rPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("警告：更新事务回执 %s 损坏，已保留原文件且未执行清理：%v", rPath, err)
			return "", "", err, nil
		}
		return "", "", nil, nil
	}
	if err := validateReceiptForStage(rec, normTarget); err != nil {
		log.Printf("警告：更新事务回执不完整或不匹配（%v），已跳过清理", err)
		return "", "", err, nil
	}
	if expectedTxID != "" && rec.TxID != expectedTxID {
		return "", "", errors.New("更新事务标识与当前回执不匹配"), nil
	}
	if rec.Stage == receiptStageSwapping {
		recovered, committed, rerr := tryRecoverSwappingReceiptLocked(normTarget, rPath, rec, verifySelfExe)
		if rerr != nil {
			log.Printf("警告：启动时恢复中断的 swapping 更新事务失败：%v", rerr)
			return "", "", nil, rerr
		}
		if recovered && committed {
			return rec.TxID, receiptStageCommitted, nil, nil
		}
		return "", "", nil, nil
	}
	if rec.Stage == receiptStageApplied {
		if rec.Version != contract.Version {
			err := fmt.Errorf("当前运行版本（%s）与更新回执版本（%s）不一致", contract.Version, rec.Version)
			log.Printf("警告：%v，保留备份文件", err)
			return "", "", err, nil
		}
		if _, err := verifyTargetIdentityLocked(normTarget, nil, verifySelfExe); err != nil {
			log.Printf("警告：目标程序身份校验失败，跳过更新就绪标记：%v", err)
			return "", "", err, nil
		}
		// Mandatory digest verification (never skipped when fields are absent).
		if _, err := verifyRegularFileHash(normTarget, nil, rec.BinarySHA256, rec.BinarySize); err != nil {
			log.Printf("警告：目标程序摘要与更新回执不一致，跳过就绪标记：%v", err)
			return "", "", err, nil
		}
		if err := writeFileAtomic(readyPath, []byte(rec.TxID), 0600); err != nil {
			log.Printf("警告：写入更新就绪标记失败：%v", err)
			return rec.TxID, rec.Stage, nil, err
		}
	}
	return rec.TxID, rec.Stage, nil, nil
}

// MarkUpdateReadyAndCleanup runs in the newly started process AFTER its local
// console listener and platform/tray UI are initialized. It writes the ready
// marker under the target lock for a strictly validated "applied" update, polls
// without holding the lock until the parent commits (or safely self-commits once
// the parent's runner lock is released after timeout/commit-failure/crash), and
// ONLY THEN deletes files explicitly validated by that transaction.
func MarkUpdateReadyAndCleanup(exePath, expectedTxID string) {
	markUpdateReadyAndCleanupWithTimeout(exePath, expectedTxID, 20*time.Second, true)
}

func markUpdateReadyAndCleanupWithTimeout(exePath, expectedTxID string, waitCommit time.Duration, verifySelfExe bool) {
	if exePath == "" {
		return
	}
	normTarget := normalizeTargetPath(exePath)
	if normTarget == "" {
		return
	}
	rPath := updateReceiptPath(normTarget)
	// Fast lock-free exit on normal startups when no update receipt exists,
	// avoiding creating a lockfile in read-only or untouched directories.
	if _, err := os.Lstat(rPath); errors.Is(err, os.ErrNotExist) {
		return
	}
	if runtime.GOOS != "windows" {
		if err := checkUpdateInstallDirPermissions(normTarget); err != nil {
			log.Printf("警告：跳过全局可写目录内的更新清理：%v", err)
			return
		}
	}

	var txID, stage string
	for attempt := 0; attempt < 5; attempt++ {
		var permErr, retryErr error
		txID, stage, permErr, retryErr = writeUpdateReadyMarkerInternal(exePath, expectedTxID, verifySelfExe)
		if permErr != nil {
			return
		}
		if retryErr == nil {
			break
		}
		if attempt < 4 {
			time.Sleep(150 * time.Millisecond)
		}
	}
	if txID == "" {
		return
	}
	if stage == receiptStageApplied {
		deadline := time.Now().Add(waitCommit)
		for {
			lock, err := acquireUpdateLock(updateLockPath(normTarget))
			if err == nil {
				cur, rerr := readUpdateReceipt(rPath)
				if rerr != nil || cur.TxID != txID {
					_ = lock.Close()
					return
				}
				if cur.Stage == receiptStageCommitted {
					stage = cur.Stage
					_ = lock.Close()
					break
				}
				if cur.Stage == receiptStageApplied && tryRecoverAppliedReceiptLocked(normTarget, rPath, cur, verifySelfExe) {
					stage = receiptStageCommitted
					_ = lock.Close()
					break
				}
				_ = lock.Close()
			}
			if !time.Now().Before(deadline) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	if stage != receiptStageCommitted {
		return
	}

	for i := 0; i < 40; i++ {
		done := func() bool {
			lock, err := acquireUpdateLock(updateLockPath(normTarget))
			if err != nil {
				return false
			}
			defer lock.Close()

			cur, rerr := readUpdateReceipt(rPath)
			if rerr != nil || cur.TxID != txID || !sameTargetPath(cur.Target, normTarget) || cur.Stage != receiptStageCommitted {
				return true
			}
			cleaned, invalid := cleanupCommittedReceiptLocked(normTarget, rPath, cur)
			if invalid {
				log.Printf("警告：更新事务回执包含非法文件路径或摘要异常，已保留现场且未执行清理")
				return true
			}
			return cleaned
		}()
		if done {
			return
		}
		if i < 39 {
			time.Sleep(250 * time.Millisecond)
		}
	}
}
