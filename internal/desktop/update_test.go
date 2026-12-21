package desktop

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"linkport/internal/contract"
)

func minimalPE(machine uint16, tag string) []byte {
	// DOS header (64 bytes, e_lfanew=0x40) + PE\0\0 (4) + COFF header (20) + optional PE32+ header (240)
	buf := make([]byte, 0x40+4+20+240+len(tag))
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:], 0x40)
	copy(buf[0x40:], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[0x44:], machine)
	binary.LittleEndian.PutUint16(buf[0x44+16:], 240) // SizeOfOptionalHeader
	binary.LittleEndian.PutUint16(buf[0x44+20:], 0x20b)
	binary.LittleEndian.PutUint32(buf[0x44+20+108:], 16) // NumberOfRvaAndSizes (16 * 8 = 128)
	copy(buf[0x40+4+20+240:], tag)
	return buf
}

func minimalELF64(machine elf.Machine, tag string) []byte {
	buf := make([]byte, 64+len(tag))
	copy(buf[:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(buf[52:], 64) // e_ehsize
	copy(buf[64:], tag)
	return buf
}

func minimalMachO64(cpu macho.Cpu, ftype macho.Type, withText, withEntry, withCodeSig bool, tag string) []byte {
	return buildTestMachO64(cpu, ftype, withText, withEntry, 16, withCodeSig, 16, tag)
}

func buildTestMachO64(cpu macho.Cpu, ftype macho.Type, withText, withEntry bool, entryOff uint64, withCodeSig bool, sigSize uint32, tag string) []byte {
	// Construct a valid 64-bit little-endian Mach-O header + load commands:
	// LC_SEGMENT_64 ("__TEXT", 72 bytes), LC_MAIN (24 bytes), LC_CODE_SIGNATURE (16 bytes).
	var cmdSize int
	var ncmd uint32
	if withText {
		cmdSize += 72
		ncmd++
	}
	if withEntry {
		cmdSize += 24
		ncmd++
	}
	if withCodeSig {
		cmdSize += 16
		ncmd++
	}
	sigOff := uint32(32 + cmdSize)
	totalLen := 32 + cmdSize + int(sigSize) + len(tag) + 64
	if totalLen < 0x100 {
		totalLen = 0x100
	}

	var loads bytes.Buffer
	if withText {
		seg := make([]byte, 72)
		binary.LittleEndian.PutUint32(seg[0:], uint32(macho.LoadCmdSegment64))
		binary.LittleEndian.PutUint32(seg[4:], 72)
		copy(seg[8:24], "__TEXT")
		binary.LittleEndian.PutUint64(seg[24:], 0x100000000) // vmaddr
		binary.LittleEndian.PutUint64(seg[32:], 0x1000)      // vmsize
		binary.LittleEndian.PutUint64(seg[40:], 0)           // fileoff
		binary.LittleEndian.PutUint64(seg[48:], 0x100)       // filesz
		loads.Write(seg)
	}
	if withEntry {
		lcMain := make([]byte, 24)
		binary.LittleEndian.PutUint32(lcMain[0:], 0x80000028) // LC_MAIN
		binary.LittleEndian.PutUint32(lcMain[4:], 24)
		binary.LittleEndian.PutUint64(lcMain[8:], entryOff)
		loads.Write(lcMain)
	}
	if withCodeSig {
		lcSig := make([]byte, 16)
		binary.LittleEndian.PutUint32(lcSig[0:], 0x1d) // LC_CODE_SIGNATURE
		binary.LittleEndian.PutUint32(lcSig[4:], 16)
		binary.LittleEndian.PutUint32(lcSig[8:], sigOff)
		binary.LittleEndian.PutUint32(lcSig[12:], sigSize)
		loads.Write(lcSig)
	}

	hdr := make([]byte, 32)
	binary.LittleEndian.PutUint32(hdr[0:], macho.Magic64)
	binary.LittleEndian.PutUint32(hdr[4:], uint32(cpu))
	binary.LittleEndian.PutUint32(hdr[8:], 0)
	binary.LittleEndian.PutUint32(hdr[12:], uint32(ftype))
	binary.LittleEndian.PutUint32(hdr[16:], ncmd)
	binary.LittleEndian.PutUint32(hdr[20:], uint32(loads.Len()))

	out := make([]byte, totalLen)
	copy(out, hdr)
	copy(out[32:], loads.Bytes())
	copy(out[32+loads.Len():], tag)
	return out
}

func buildTestUpdateZip(t *testing.T, entryName string, content []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(entryName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func stageTestPending(t *testing.T, exePath, txID string, newBytes []byte, version string) *PendingUpdate {
	t.Helper()
	normTarget := normalizeTargetPath(exePath)
	exeDir := filepath.Dir(normTarget)
	targetInfo, err := statRegularPinned(normTarget)
	if err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(exeDir, stagedFileName(txID))
	backup := filepath.Join(exeDir, backupFileName(txID, isWindowsTargetPath(normTarget)))
	if err := os.WriteFile(staged, newBytes, 0755); err != nil {
		t.Fatal(err)
	}
	stagedInfo, err := statRegularPinned(staged)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(newBytes)
	binSHA := hex.EncodeToString(sum[:])
	rec := updateReceipt{
		TxID:         txID,
		Target:       normTarget,
		Backup:       backup,
		Staged:       staged,
		Version:      version,
		BinarySHA256: binSHA,
		BinarySize:   int64(len(newBytes)),
		Stage:        receiptStageStaged,
	}
	runnerLock, err := stageUpdateReceipt(normTarget, targetInfo, false, rec)
	if err != nil {
		t.Fatal(err)
	}
	p := &PendingUpdate{
		TxID:         txID,
		Target:       normTarget,
		Backup:       backup,
		Staged:       staged,
		Version:      version,
		BinarySHA256: binSHA,
		BinarySize:   int64(len(newBytes)),
		TargetInfo:   targetInfo,
		StagedInfo:   stagedInfo,
		runnerLock:   runnerLock,
	}
	t.Cleanup(p.Close)
	return p
}

func TestDesktopUpdateCheckDownloadSwapRollbackAndCleanup(t *testing.T) {
	prevDelay := updateQuitDelay
	updateQuitDelay = 50 * time.Millisecond
	defer func() { updateQuitDelay = prevDelay }()

	origExeBytes := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "old-3.2.1")
	newExeBytes := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "new-9.9.9")
	zipBytes, zipSum := buildTestUpdateZip(t, "LinkPort-windows-amd64.exe", newExeBytes)

	manifest := contract.UpdateManifest{
		Version: "9.9.9",
		Assets: map[string]contract.UpdateAsset{
			"windows-amd64": {
				File:   "LinkPort-windows-amd64.zip",
				Binary: "LinkPort-windows-amd64.exe",
				SHA256: zipSum,
				Size:   int64(len(zipBytes)),
			},
		},
	}

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/downloads/manifest.json":
			c, err := r.Cookie("sid")
			if err != nil || c.Value != "ok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(manifest)
		case "/downloads/LinkPort-windows-amd64.zip":
			c, err := r.Cookie("sid")
			if err != nil || c.Value != "ok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer portal.Close()

	exeDir := normalizeTargetPath(t.TempDir())
	exePath := filepath.Join(exeDir, "LinkPort-windows-amd64.exe")
	if err := os.WriteFile(exePath, origExeBytes, 0755); err != nil {
		t.Fatal(err)
	}
	// Plant user-owned .old and .failed files — updater MUST NEVER touch them!
	userOld := exePath + ".old"
	userFailed := exePath + ".failed"
	if err := os.WriteFile(userOld, []byte("user-backup"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userFailed, []byte("user-failed"), 0600); err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	var quitCalled atomic.Bool
	app := NewApp(Options{
		PortalURL:   portal.URL,
		DataDir:     dataDir,
		ConsolePort: 19099,
		CredStore:   &memCredStore{},
		OnQuit:      func() { quitCalled.Store(true) },
	})
	app.platformKey = "windows-amd64"
	app.exePathFn = func() (string, error) { return exePath, nil }
	defer app.Shutdown()

	unauth := app.CheckUpdate(context.Background(), true)
	if unauth.State != "error" || !strings.Contains(unauth.Error, "登录") {
		t.Fatalf("expected login-required error, got %+v", unauth)
	}

	rememberFalse := false
	_, code := app.handleLogin(context.Background(), contract.Input{
		Name:           "alice@co.test",
		Password:       "alice-pass-123456",
		RememberDevice: &rememberFalse,
	})
	if code != 200 {
		t.Fatalf("mock login failed: %d", code)
	}

	st := app.CheckUpdate(context.Background(), true)
	if !st.Available || !st.CanSelfUpdate || st.State != "available" || st.LatestVersion != "9.9.9" {
		t.Fatalf("unexpected update check result: %+v", st)
	}
	if sum := app.Summary(); sum.UpdateAvailable != "9.9.9" {
		t.Fatalf("expected summary UpdateAvailable=9.9.9, got %+v", sum)
	}

	if err := app.RunUpdate(context.Background(), true); err != nil {
		t.Fatalf("RunUpdate failed: %v", err)
	}
	pending := app.TakePendingUpdate()
	if pending == nil || pending.Target != exePath || !pending.OpenConsole || pending.Version != "9.9.9" || pending.TxID == "" {
		t.Fatalf("unexpected pending update: %+v", pending)
	}
	defer pending.Close()
	deadline := time.Now().Add(2 * time.Second)
	for !quitCalled.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !quitCalled.Load() {
		t.Fatal("expected OnQuit to be invoked after staging update")
	}

	if swapped, err := ApplyStagedUpdate(pending); !swapped || err != nil {
		t.Fatalf("ApplyStagedUpdate failed: swapped=%v err=%v", swapped, err)
	}
	gotNew, err := os.ReadFile(exePath)
	if err != nil || !bytes.Equal(gotNew, newExeBytes) {
		t.Fatalf("target binary mismatch after apply: err=%v", err)
	}
	gotOld, err := os.ReadFile(pending.Backup)
	if err != nil || !bytes.Equal(gotOld, origExeBytes) {
		t.Fatalf("tx backup binary mismatch: err=%v", err)
	}

	// Simulate committed receipt -> MarkUpdateReadyAndCleanup deletes ONLY tx backup, NOT user .old/.failed!
	rPath := updateReceiptPath(exePath)
	rec, err := readUpdateReceipt(rPath)
	if err != nil || rec.Stage != receiptStageApplied {
		t.Fatalf("unexpected receipt after apply: %+v err=%v", rec, err)
	}
	// Before commit, cleanup with matching version waits & does NOT delete if uncommitted.
	rec.Version = contract.Version
	_ = writeUpdateReceipt(rPath, rec)
	markUpdateReadyAndCleanupWithTimeout(exePath, pending.TxID, 200*time.Millisecond, false)
	if _, err := os.Stat(pending.Backup); err != nil {
		t.Fatalf("backup must NOT be deleted before committed handshake: %v", err)
	}
	// Now mark committed -> tx backup removed, receipt removed, user .old/.failed intact!
	rec.Stage = receiptStageCommitted
	_ = writeUpdateReceipt(rPath, rec)
	markUpdateReadyAndCleanupWithTimeout(exePath, pending.TxID, time.Second, false)
	if _, err := os.Stat(pending.Backup); !os.IsNotExist(err) {
		t.Fatalf("expected tx backup cleaned after commit, err=%v", err)
	}
	if _, err := os.Stat(userOld); err != nil {
		t.Fatalf("user-owned .old file was wrongly deleted: %v", err)
	}
	if _, err := os.Stat(userFailed); err != nil {
		t.Fatalf("user-owned .failed file was wrongly deleted: %v", err)
	}

	// Rollback returns explicit error when backup/receipt is missing.
	if err := RollbackStagedUpdate(pending); err == nil {
		t.Fatal("expected rollback error when backup is missing")
	}
	pending.Close()

	// Apply a second transaction and verify RollbackStagedUpdate restores original bytes cleanly.
	p2 := stageTestPending(t, exePath, "fedcba9876543210", origExeBytes, "9.9.10")
	if swapped, err := ApplyStagedUpdate(p2); !swapped || err != nil {
		t.Fatalf("ApplyStagedUpdate(p2) failed: swapped=%v err=%v", swapped, err)
	}
	if err := RollbackStagedUpdate(p2); err != nil {
		t.Fatalf("RollbackStagedUpdate(p2) failed: %v", err)
	}
	if got, err := os.ReadFile(exePath); err != nil || !bytes.Equal(got, newExeBytes) {
		t.Fatalf("rollback did not restore prior target binary: err=%v", err)
	}
}

func TestCleanupPreservesCorruptAndTamperedReceipts(t *testing.T) {
	exeDir := normalizeTargetPath(t.TempDir())
	exePath := filepath.Join(exeDir, "LinkPort-windows-amd64.exe")
	victim := filepath.Join(exeDir, "important-user.txt")
	if err := os.WriteFile(exePath, []byte("exe"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victim, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	rPath := updateReceiptPath(exePath)

	// 1. Corrupt JSON receipt is preserved and nothing deleted.
	if err := os.WriteFile(rPath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	markUpdateReadyAndCleanupWithTimeout(exePath, "", 100*time.Millisecond, false)
	if _, err := os.Stat(rPath); err != nil {
		t.Fatalf("corrupt receipt should be preserved: %v", err)
	}
	// Staging must refuse to overwrite a corrupt receipt.
	if err := checkCanStageUpdate(exePath, false); err == nil {
		t.Fatal("expected checkCanStageUpdate to refuse overwriting corrupt receipt")
	}

	// 2. Tampered receipt pointing Backup to victim file or target itself is ignored.
	for _, badBackup := range []string{victim, exePath, filepath.Join(t.TempDir(), ".linkport-tx-0123456789abcdef-backup.exe")} {
		_ = writeUpdateReceipt(rPath, updateReceipt{
			TxID:    "0123456789abcdef",
			Target:  exePath,
			Backup:  badBackup,
			Version: "9.9.9",
			Stage:   receiptStageCommitted,
		})
		markUpdateReadyAndCleanupWithTimeout(exePath, "", 100*time.Millisecond, false)
		if _, err := os.Stat(victim); err != nil {
			t.Fatalf("victim file deleted by tampered receipt (%s): %v", badBackup, err)
		}
		if _, err := os.Stat(exePath); err != nil {
			t.Fatalf("target exe deleted by tampered receipt (%s): %v", badBackup, err)
		}
	}

	// 3. Partially tampered committed receipt (valid Backup, invalid Staged) must NOT delete Backup either.
	validBackup := filepath.Join(exeDir, backupFileName("0123456789abcdef", isWindowsTargetPath(exePath)))
	_ = os.WriteFile(validBackup, []byte("keep-backup"), 0600)
	_ = writeUpdateReceipt(rPath, updateReceipt{
		TxID:    "0123456789abcdef",
		Target:  exePath,
		Backup:  validBackup,
		Staged:  victim,
		Version: "9.9.9",
		Stage:   receiptStageCommitted,
	})
	markUpdateReadyAndCleanupWithTimeout(exePath, "", 100*time.Millisecond, false)
	if _, err := os.Stat(validBackup); err != nil {
		t.Fatalf("valid backup was deleted before validating staged path in committed receipt: %v", err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("victim staged file was deleted: %v", err)
	}

	// 4. Committed receipt with valid Backup filename but MISSING BackupSHA256/BackupSize must NOT delete Backup.
	_ = writeUpdateReceipt(rPath, updateReceipt{
		TxID:    "0123456789abcdef",
		Target:  exePath,
		Backup:  validBackup,
		Version: "9.9.9",
		Stage:   receiptStageCommitted,
	})
	markUpdateReadyAndCleanupWithTimeout(exePath, "", 100*time.Millisecond, false)
	if _, err := os.Stat(validBackup); err != nil {
		t.Fatalf("backup file was deleted by committed receipt lacking digest/size: %v", err)
	}
	if _, err := os.Stat(rPath); err != nil {
		t.Fatalf("receipt should be preserved when backup digest is missing: %v", err)
	}

	// 5. Committed cleanup waits (preserves backup & receipt) when syncDirPath fails (un-synced committed rename).
	bakBytes := []byte("keep-backup")
	bakSumBytes := sha256.Sum256(bakBytes)
	validRec := updateReceipt{
		TxID:         "0123456789abcdef",
		Target:       exePath,
		Backup:       validBackup,
		BackupSHA256: hex.EncodeToString(bakSumBytes[:]),
		BackupSize:   int64(len(bakBytes)),
		Version:      "9.9.9",
		Stage:        receiptStageCommitted,
	}
	_ = writeUpdateReceipt(rPath, validRec)
	syncDirHook = func(string) error { return os.ErrPermission }
	cleaned, invalid := cleanupCommittedReceiptLocked(exePath, rPath, validRec)
	syncDirHook = nil
	if cleaned || invalid {
		t.Fatalf("expected (false, false) on syncDir failure, got cleaned=%v invalid=%v", cleaned, invalid)
	}
	if _, err := os.Stat(validBackup); err != nil {
		t.Fatalf("backup was deleted before committed syncDir succeeded: %v", err)
	}
	if _, err := os.Stat(rPath); err != nil {
		t.Fatalf("receipt was deleted before committed syncDir succeeded: %v", err)
	}
	cleaned, invalid = cleanupCommittedReceiptLocked(exePath, rPath, validRec)
	if !cleaned || invalid {
		t.Fatalf("expected cleanup to succeed after syncDir recovered: cleaned=%v invalid=%v", cleaned, invalid)
	}
	if _, err := os.Stat(validBackup); !os.IsNotExist(err) {
		t.Fatalf("expected backup deleted after syncDir recovery, err=%v", err)
	}
}

func TestDesktopUpdateSecurityRejections(t *testing.T) {
	goodPE := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "ok")
	goodZip, goodSum := buildTestUpdateZip(t, "LinkPort-windows-amd64.exe", goodPE)
	badMagicZip, badMagicSum := buildTestUpdateZip(t, "LinkPort-windows-amd64.exe", []byte("#!/bin/sh\necho bad"))
	badArchZip, badArchSum := buildTestUpdateZip(t, "LinkPort-windows-amd64.exe", minimalPE(pe.IMAGE_FILE_MACHINE_I386, "386"))

	// Duplicate entry zip.
	var dupBuf bytes.Buffer
	zw := zip.NewWriter(&dupBuf)
	w1, _ := zw.Create("LinkPort-windows-amd64.exe")
	_, _ = w1.Write(goodPE)
	w2, _ := zw.Create("LinkPort-windows-amd64.exe")
	_, _ = w2.Write(goodPE)
	_ = zw.Close()
	dupZip := dupBuf.Bytes()
	dupSumBytes := sha256.Sum256(dupZip)
	dupSum := hex.EncodeToString(dupSumBytes[:])

	// >32 entries zip.
	var manyBuf bytes.Buffer
	mw := zip.NewWriter(&manyBuf)
	for i := 0; i < 35; i++ {
		ew, _ := mw.Create("f" + string(rune('a'+(i%26))) + string(rune('0'+(i/26))))
		_, _ = ew.Write([]byte("x"))
	}
	_ = mw.Close()
	manyZip := manyBuf.Bytes()
	manySumBytes := sha256.Sum256(manyZip)
	manySum := hex.EncodeToString(manySumBytes[:])

	var (
		mu          sync.Mutex
		curManifest contract.UpdateManifest
		curZip      []byte
		redirectZip bool
	)

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/downloads/manifest.json":
			mu.Lock()
			m := curManifest
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(m)
		case "/downloads/LinkPort-windows-amd64.zip":
			mu.Lock()
			redir := redirectZip
			body := append([]byte(nil), curZip...)
			mu.Unlock()
			if redir {
				http.Redirect(w, r, "https://evil.example/payload.zip", http.StatusFound)
				return
			}
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer portal.Close()

	exeDir := normalizeTargetPath(t.TempDir())
	exePath := filepath.Join(exeDir, "LinkPort-windows-amd64.exe")
	if err := os.WriteFile(exePath, goodPE, 0755); err != nil {
		t.Fatal(err)
	}

	app := NewApp(Options{
		PortalURL:   portal.URL,
		DataDir:     t.TempDir(),
		ConsolePort: 19098,
		CredStore:   &memCredStore{},
	})
	app.platformKey = "windows-amd64"
	app.exePathFn = func() (string, error) { return exePath, nil }
	defer app.Shutdown()

	rememberFalse := false
	app.handleLogin(context.Background(), contract.Input{
		Name:           "alice@co.test",
		Password:       "alice-pass-123456",
		RememberDevice: &rememberFalse,
	})

	setState := func(m contract.UpdateManifest, z []byte, redir bool) {
		mu.Lock()
		curManifest = m
		curZip = z
		redirectZip = redir
		mu.Unlock()
	}
	makeWinManifest := func(ver, sum string, sz int) contract.UpdateManifest {
		return contract.UpdateManifest{
			Version: ver,
			Assets: map[string]contract.UpdateAsset{
				"windows-amd64": {
					File:   "LinkPort-windows-amd64.zip",
					Binary: "LinkPort-windows-amd64.exe",
					SHA256: sum,
					Size:   int64(sz),
				},
			},
		}
	}

	// 1. Up-to-date.
	setState(contract.UpdateManifest{Version: contract.Version}, nil, false)
	if st := app.CheckUpdate(context.Background(), true); st.State != "up_to_date" || st.Available {
		t.Fatalf("expected up_to_date, got %+v", st)
	}
	// 2. Malformed manifest version.
	setState(contract.UpdateManifest{Version: "03.9.0"}, nil, false)
	if st := app.CheckUpdate(context.Background(), true); st.State != "error" {
		t.Fatalf("expected error for malformed version, got %+v", st)
	}
	// 3. SHA-256 mismatch.
	setState(makeWinManifest("9.9.9", strings.Repeat("0", 64), len(goodZip)), goodZip, false)
	if err := app.RunUpdate(context.Background(), true); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch, got %v", err)
	}
	// 4. Invalid magic header.
	setState(makeWinManifest("9.9.9", badMagicSum, len(badMagicZip)), badMagicZip, false)
	if err := app.RunUpdate(context.Background(), true); err == nil || !strings.Contains(err.Error(), "文件头") {
		t.Fatalf("expected magic rejection, got %v", err)
	}
	// 5. Wrong PE architecture (i386 instead of amd64).
	setState(makeWinManifest("9.9.9", badArchSum, len(badArchZip)), badArchZip, false)
	if err := app.RunUpdate(context.Background(), true); err == nil || !strings.Contains(err.Error(), "架构") {
		t.Fatalf("expected arch rejection, got %v", err)
	}
	// 6. Duplicate target entry.
	setState(makeWinManifest("9.9.9", dupSum, len(dupZip)), dupZip, false)
	if err := app.RunUpdate(context.Background(), true); err == nil || !strings.Contains(err.Error(), "重复") {
		t.Fatalf("expected duplicate entry rejection, got %v", err)
	}
	// 7. Too many zip entries.
	setState(makeWinManifest("9.9.9", manySum, len(manyZip)), manyZip, false)
	if err := app.RunUpdate(context.Background(), true); err == nil || !strings.Contains(err.Error(), "数量") {
		t.Fatalf("expected entry count rejection, got %v", err)
	}
	// 8. Redirect rejected.
	setState(makeWinManifest("9.9.9", goodSum, len(goodZip)), goodZip, true)
	if err := app.RunUpdate(context.Background(), true); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected 302 rejection, got %v", err)
	}
	// 9. Expected version mismatch in StartUpdateWithExpect.
	setState(makeWinManifest("9.9.9", goodSum, len(goodZip)), goodZip, false)
	if _, err := app.StartUpdateWithExpect(true, "9.9.8", goodSum); err != nil {
		t.Fatalf("StartUpdateWithExpect launch failed: %v", err)
	}
	if err := <-app.WaitUpdate(); err == nil || !strings.Contains(err.Error(), "版本已变更") {
		t.Fatalf("expected version mismatch error, got %v", err)
	}
	// 10. Validate ELF64 architecture helper (amd64 accepted, aarch64 rejected).
	elfGood := filepath.Join(t.TempDir(), "ok")
	_ = os.WriteFile(elfGood, minimalELF64(elf.EM_X86_64, "ok"), 0755)
	fg, _ := os.Open(elfGood)
	if err := validateBinaryHeader(fg, "linux-amd64"); err != nil {
		t.Fatalf("expected valid linux-amd64 ELF accepted: %v", err)
	}
	_ = fg.Close()
	elfBad := filepath.Join(t.TempDir(), "arm")
	_ = os.WriteFile(elfBad, minimalELF64(elf.EM_AARCH64, "arm"), 0755)
	fb, _ := os.Open(elfBad)
	if err := validateBinaryHeader(fb, "linux-amd64"); err == nil {
		t.Fatal("expected arm64 ELF rejected for linux-amd64")
	}
	_ = fb.Close()

	// 11. Validate Mach-O 64-bit architecture, file type, __TEXT, entry point & LC_CODE_SIGNATURE checks.
	if !supportsSelfUpdatePlatform("darwin-arm64") || !supportsSelfUpdatePlatform("darwin-amd64") {
		t.Fatal("expected darwin-arm64 and darwin-amd64 self-update enabled")
	}
	macArm := filepath.Join(t.TempDir(), "mac-arm64")
	_ = os.WriteFile(macArm, minimalMachO64(macho.CpuArm64, macho.TypeExec, true, true, true, "arm64"), 0755)
	fma, _ := os.Open(macArm)
	if err := validateBinaryHeader(fma, "darwin-arm64"); err != nil {
		t.Fatalf("expected valid darwin-arm64 Mach-O accepted: %v", err)
	}
	if err := validateBinaryHeader(fma, "darwin-amd64"); err == nil {
		t.Fatal("expected arm64 Mach-O rejected for darwin-amd64")
	}
	_ = fma.Close()

	macAmd := filepath.Join(t.TempDir(), "mac-amd64")
	_ = os.WriteFile(macAmd, minimalMachO64(macho.CpuAmd64, macho.TypeExec, true, true, false, "amd64"), 0755)
	fmx, _ := os.Open(macAmd)
	if err := validateBinaryHeader(fmx, "darwin-amd64"); err != nil {
		t.Fatalf("expected valid darwin-amd64 Mach-O accepted: %v", err)
	}
	if err := validateBinaryHeader(fmx, "darwin-arm64"); err == nil {
		t.Fatal("expected amd64 Mach-O rejected for darwin-arm64")
	}
	_ = fmx.Close()

	for _, bad := range []struct {
		name string
		plat string
		raw  []byte
	}{
		{"dylib", "darwin-arm64", minimalMachO64(macho.CpuArm64, macho.TypeDylib, true, true, true, "dylib")},
		{"empty-ncmd", "darwin-arm64", minimalMachO64(macho.CpuArm64, macho.TypeExec, false, false, false, "empty")},
		{"missing-text", "darwin-arm64", minimalMachO64(macho.CpuArm64, macho.TypeExec, false, true, true, "notext")},
		{"missing-entry", "darwin-amd64", minimalMachO64(macho.CpuAmd64, macho.TypeExec, true, false, false, "noentry")},
		{"zero-entryoff", "darwin-amd64", buildTestMachO64(macho.CpuAmd64, macho.TypeExec, true, true, 0, false, 0, "zeroentry")},
		{"oob-entryoff", "darwin-amd64", buildTestMachO64(macho.CpuAmd64, macho.TypeExec, true, true, 999999, false, 0, "oobentry")},
		{"arm64-missing-codesig", "darwin-arm64", minimalMachO64(macho.CpuArm64, macho.TypeExec, true, true, false, "nosig")},
		{"arm64-zero-codesig", "darwin-arm64", buildTestMachO64(macho.CpuArm64, macho.TypeExec, true, true, 16, true, 0, "zerosig")},
	} {
		p := filepath.Join(t.TempDir(), bad.name)
		_ = os.WriteFile(p, bad.raw, 0755)
		f, _ := os.Open(p)
		err := validateBinaryHeader(f, bad.plat)
		_ = f.Close()
		if err == nil {
			t.Fatalf("expected Mach-O case %s rejected for %s", bad.name, bad.plat)
		}
	}
}

func TestUpdateCheckMutualExclusionAndLogoutCancelsChildOnly(t *testing.T) {
	checkEntered := make(chan struct{})
	releaseCheck := make(chan struct{})
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/logout":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/downloads/manifest.json":
			select {
			case checkEntered <- struct{}{}:
			default:
			}
			select {
			case <-releaseCheck:
				_, _ = w.Write([]byte(`{"version":"` + contract.Version + `","assets":{}}`))
			case <-r.Context().Done():
			}
		}
	}))
	defer portal.Close()
	defer close(releaseCheck)

	app := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: &memCredStore{}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app.Start(ctx)
	defer app.Shutdown()

	rem := false
	app.handleLogin(ctx, contract.Input{Name: "a@co.test", Password: "password-123456", RememberDevice: &rem})

	checkDone := make(chan UpdateStatus, 1)
	go func() {
		checkDone <- app.CheckUpdate(ctx, true)
	}()
	<-checkEntered

	// StartUpdate must be rejected while CheckUpdate is in "checking" state.
	if _, err := app.StartUpdateWithExpect(true, "9.9.9", strings.Repeat("a", 64)); err == nil || !strings.Contains(err.Error(), "正在检查") {
		t.Fatalf("expected checking mutual exclusion error, got %v", err)
	}

	// Logout cancels the in-flight update check WITHOUT canceling app.bgCtx!
	app.Logout(context.Background())
	select {
	case <-checkDone:
	case <-time.After(2 * time.Second):
		t.Fatal("CheckUpdate was not canceled by Logout")
	}
	app.mu.Lock()
	bgCanceled := app.bgCtx.Err() != nil
	app.mu.Unlock()
	if bgCanceled {
		t.Fatal("Logout must NOT cancel bgCtx")
	}
}

func TestHelperUpdateChild(t *testing.T) {
	if os.Getenv("LP_TEST_UPDATE_CHILD") != "1" {
		return
	}
	if readyPath := os.Getenv("LP_TEST_READY_PATH"); readyPath != "" {
		_ = writeFileAtomic(readyPath, []byte(os.Getenv("LP_TEST_TX_ID")), 0600)
	}
	if failExe := os.Getenv("LP_TEST_FAIL_EXE"); failExe != "" {
		ReportUpdateStartFailure(failExe, os.Getenv("LP_TEST_TX_ID"), os.Getenv("LP_TEST_FAIL_REASON"))
		os.Exit(1)
	}
	if os.Getenv("LP_TEST_EXIT_NOW") == "1" {
		os.Exit(0)
	}
	time.Sleep(5 * time.Second)
	os.Exit(0)
}

func TestWaitAndCommitStartedUpdate(t *testing.T) {
	exeDir := normalizeTargetPath(t.TempDir())
	exePath := filepath.Join(exeDir, "LinkPort-windows-amd64.exe")
	exeBytes := []byte("exe-new-payload")
	_ = os.WriteFile(exePath, exeBytes, 0755)
	exeSumBytes := sha256.Sum256(exeBytes)
	exeSum := hex.EncodeToString(exeSumBytes[:])
	bakSum := strings.Repeat("b", 64)
	txID := "0123456789abcdef"
	rPath := updateReceiptPath(exePath)
	p := &PendingUpdate{
		TxID:         txID,
		Target:       exePath,
		Backup:       filepath.Join(exeDir, backupFileName(txID, isWindowsTargetPath(exePath))),
		Staged:       filepath.Join(exeDir, stagedFileName(txID)),
		Version:      "9.9.9",
		BinarySHA256: exeSum,
		BinarySize:   int64(len(exeBytes)),
		BackupSHA256: bakSum,
		BackupSize:   10,
	}
	writeApplied := func() {
		if err := writeUpdateReceipt(rPath, updateReceipt{
			TxID:         txID,
			Target:       exePath,
			Backup:       p.Backup,
			Staged:       p.Staged,
			Version:      p.Version,
			BinarySHA256: p.BinarySHA256,
			BinarySize:   p.BinarySize,
			BackupSHA256: p.BackupSHA256,
			BackupSize:   p.BackupSize,
			Stage:        receiptStageApplied,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Child exiting with code 0 WITHOUT writing ready marker must fail handshake.
	writeApplied()
	cmd1 := exec.Command(os.Args[0], "-test.run=^TestHelperUpdateChild$")
	cmd1.Env = append(os.Environ(), "LP_TEST_UPDATE_CHILD=1", "LP_TEST_EXIT_NOW=1")
	if err := cmd1.Start(); err != nil {
		t.Fatal(err)
	}
	outcome, err := WaitAndCommitStartedUpdate(p, cmd1, 3*time.Second)
	if outcome != HandshakeFailed || err == nil {
		t.Fatalf("expected early exit-0 without ready marker to fail: outcome=%v err=%v", outcome, err)
	}

	// 2. Child reporting pre-ready startup failure triggers immediate HandshakeFailed with exact reason.
	writeApplied()
	cmdFail := exec.Command(os.Args[0], "-test.run=^TestHelperUpdateChild$")
	cmdFail.Env = append(os.Environ(),
		"LP_TEST_UPDATE_CHILD=1",
		"LP_TEST_FAIL_EXE="+exePath,
		"LP_TEST_TX_ID="+txID,
		"LP_TEST_FAIL_REASON=tray init boom",
	)
	if err := cmdFail.Start(); err != nil {
		t.Fatal(err)
	}
	outcome, err = WaitAndCommitStartedUpdate(p, cmdFail, 5*time.Second)
	if outcome != HandshakeFailed || err == nil || !strings.Contains(err.Error(), "tray init boom") {
		t.Fatalf("expected HandshakeFailed with child reason, got outcome=%v err=%v", outcome, err)
	}

	// 3. Child writing ready marker transitions receipt from applied -> committed.
	writeApplied()
	cmd2 := exec.Command(os.Args[0], "-test.run=^TestHelperUpdateChild$")
	cmd2.Env = append(os.Environ(),
		"LP_TEST_UPDATE_CHILD=1",
		"LP_TEST_READY_PATH="+updateReadyPath(exePath),
		"LP_TEST_TX_ID="+txID,
	)
	if err := cmd2.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd2.Process != nil {
			_ = cmd2.Process.Kill()
		}
	}()
	outcome, err = WaitAndCommitStartedUpdate(p, cmd2, 5*time.Second)
	if outcome != HandshakeCommitted || err != nil {
		t.Fatalf("expected ready child to commit: outcome=%v err=%v", outcome, err)
	}
	rec, rerr := readUpdateReceipt(rPath)
	if rerr != nil || rec.Stage != receiptStageCommitted {
		t.Fatalf("expected receipt stage committed, got %+v err=%v", rec, rerr)
	}
}

func TestNormalizeTargetPathPreservesWhitespaceAndLocksByTarget(t *testing.T) {
	dir := normalizeTargetPath(t.TempDir())
	plain := filepath.Join(dir, "LinkPort")
	withLeading := filepath.Join(dir, " LinkPort")
	if err := os.WriteFile(plain, []byte("user-plain-file"), 0600); err != nil {
		t.Fatal(err)
	}
	// Leading whitespace is valid and distinct on both POSIX and Windows.
	if normLead := normalizeTargetPath(withLeading); filepath.Base(normLead) != " LinkPort" || sameTargetPath(normLead, plain) {
		t.Fatalf("normalizeTargetPath trimmed leading whitespace: got %q vs plain %q", normLead, plain)
	}
	if runtime.GOOS != "windows" {
		// On POSIX, trailing whitespace is also a distinct filename (Win32 aliases trailing spaces on existing files).
		withSpace := filepath.Join(dir, "LinkPort ")
		if err := os.WriteFile(withSpace, []byte("running-space-exe"), 0755); err != nil {
			t.Fatal(err)
		}
		normSpace := normalizeTargetPath(withSpace)
		if !strings.HasSuffix(normSpace, " ") || sameTargetPath(normSpace, plain) {
			t.Fatalf("normalizeTargetPath trimmed trailing whitespace: got %q vs plain %q", normSpace, plain)
		}
		p := stageTestPending(t, withSpace, "1111111111111111", []byte("updated-space-exe"), "9.9.9")
		if swapped, err := ApplyStagedUpdate(p); !swapped || err != nil {
			t.Fatalf("ApplyStagedUpdate on trailing-space exe failed: swapped=%v err=%v", swapped, err)
		}
		gotPlain, _ := os.ReadFile(plain)
		if string(gotPlain) != "user-plain-file" {
			t.Fatalf("unrelated file without trailing space was overwritten: %q", string(gotPlain))
		}
	}
}

func TestUpdaterTamperUnfinishedTxAndStaleRollbackGuards(t *testing.T) {
	orig := minimalELF64(elf.EM_X86_64, "orig-v1")
	v2 := minimalELF64(elf.EM_X86_64, "new-v2")
	v3 := minimalELF64(elf.EM_X86_64, "new-v3")

	newExe := func(name string) (string, string) {
		dir := normalizeTargetPath(t.TempDir())
		exe := filepath.Join(dir, name)
		if err := os.WriteFile(exe, orig, 0755); err != nil {
			t.Fatal(err)
		}
		return dir, exe
	}

	// 1. Tampering with staged file contents before Apply is rejected and preserves scene.
	_, exe1 := newExe("LinkPort-app")
	p1 := stageTestPending(t, exe1, "aaaaaaaaaaaaaaaa", v2, "9.9.2")
	if err := checkCanStageUpdate(exe1, false); err == nil {
		t.Fatal("expected checkCanStageUpdate to refuse overwriting active staged tx while runnerLock is held")
	}
	if err := os.WriteFile(p1.Staged, minimalELF64(elf.EM_X86_64, "evil!!"), 0755); err != nil {
		t.Fatal(err)
	}
	if swapped, err := ApplyStagedUpdate(p1); swapped || err == nil {
		t.Fatalf("expected tampered staged binary rejected: swapped=%v err=%v", swapped, err)
	}
	if got, _ := os.ReadFile(exe1); !bytes.Equal(got, orig) {
		t.Fatal("target modified after tampered staged rejection")
	}
	p1.Close()

	// 2. Replacing target file (different identity) before Apply is rejected.
	dir2, exe2 := newExe("LinkPort-app")
	p2 := stageTestPending(t, exe2, "bbbbbbbbbbbbbbbb", v2, "9.9.2")
	other := filepath.Join(dir2, "other")
	_ = os.WriteFile(other, orig, 0755)
	_ = os.Rename(other, exe2)
	if swapped, err := ApplyStagedUpdate(p2); swapped || err == nil {
		t.Fatalf("expected replaced target identity rejected: swapped=%v err=%v", swapped, err)
	}
	p2.Close()

	// 3. Stale rollback cannot overwrite a newer tx's binary.
	_, exe3 := newExe("LinkPort-app")
	pOld := stageTestPending(t, exe3, "cccccccccccccccc", v2, "9.9.2")
	if swapped, err := ApplyStagedUpdate(pOld); !swapped || err != nil {
		t.Fatalf("apply pOld failed: swapped=%v err=%v", swapped, err)
	}
	rPath := updateReceiptPath(exe3)
	rec, _ := readUpdateReceipt(rPath)
	rec.TxID = "dddddddddddddddd"
	_ = writeUpdateReceipt(rPath, rec)
	_ = os.WriteFile(exe3, v3, 0755)
	if err := RollbackStagedUpdate(pOld); err == nil {
		t.Fatal("stale rollback should have been rejected when receipt belongs to newer tx")
	}
	if got, _ := os.ReadFile(exe3); !bytes.Equal(got, v3) {
		t.Fatal("stale rollback overwrote newer target binary")
	}
	pOld.Close()

	// 4. Staged mutated DURING backup (before rename) is caught immediately before rename & not launched.
	_, exe4 := newExe("LinkPort-app")
	p4 := stageTestPending(t, exe4, "eeeeeeeeeeeeeeee", v2, "9.9.2")
	afterBackupBeforeRenameHook = func() {
		_ = os.WriteFile(p4.Staged, minimalELF64(elf.EM_X86_64, "midchg"), 0755)
	}
	swapped, err := ApplyStagedUpdate(p4)
	afterBackupBeforeRenameHook = nil
	if swapped || err == nil {
		t.Fatalf("expected mid-backup staged tamper rejected: swapped=%v err=%v", swapped, err)
	}
	if got, _ := os.ReadFile(exe4); !bytes.Equal(got, orig) {
		t.Fatal("target modified when staged changed during backup")
	}
	if _, serr := os.Stat(p4.Staged); serr != nil {
		t.Fatalf("tampered staged file should be preserved as evidence: %v", serr)
	}
	p4.Close()

	// 5. Post-swap mutation before VerifyAppliedUpdate is rejected and not launched.
	_, exe5 := newExe("LinkPort-app")
	p5 := stageTestPending(t, exe5, "abababababababab", v2, "9.9.2")
	if swapped, err := ApplyStagedUpdate(p5); !swapped || err != nil {
		t.Fatalf("apply p5 failed: swapped=%v err=%v", swapped, err)
	}
	if err := VerifyAppliedUpdate(p5); err != nil {
		t.Fatalf("VerifyAppliedUpdate failed on unmodified target: %v", err)
	}
	_ = os.WriteFile(exe5, minimalELF64(elf.EM_X86_64, "post!!"), 0755)
	if err := VerifyAppliedUpdate(p5); err == nil {
		t.Fatal("expected VerifyAppliedUpdate to reject target modified after swap")
	}
	p5.Close()

	// 6. Staged replaced by a different file identity before cancel -> cleanupAbortedPendingUpdate preserves new file.
	dir6, exe6 := newExe("LinkPort-app")
	p6 := stageTestPending(t, exe6, "cdcdcdcdcdcdcdcd", v2, "9.9.2")
	replacement := filepath.Join(dir6, "replacement-file")
	_ = os.WriteFile(replacement, []byte("precious-new-file"), 0600)
	_ = os.Rename(replacement, p6.Staged)
	cleanupAbortedPendingUpdate(p6)
	gotRep, rerr := os.ReadFile(p6.Staged)
	if rerr != nil || string(gotRep) != "precious-new-file" {
		t.Fatalf("cleanupAbortedPendingUpdate deleted replacement file: err=%v got=%q", rerr, string(gotRep))
	}
	if _, rstat := os.Stat(updateReceiptPath(exe6)); rstat != nil {
		t.Fatalf("receipt should be preserved when staged identity changed: %v", rstat)
	}

	// 7. Missing digest/size in receipt blocks both ready marker and rollback.
	_, exe7 := newExe("LinkPort-app")
	p7 := stageTestPending(t, exe7, "efefefefefefefef", v2, contract.Version)
	if swapped, err := ApplyStagedUpdate(p7); !swapped || err != nil {
		t.Fatalf("apply p7 failed: swapped=%v err=%v", swapped, err)
	}
	rPath7 := updateReceiptPath(exe7)
	rec7, _ := readUpdateReceipt(rPath7)
	rec7.BinarySHA256 = ""
	rec7.BinarySize = 0
	_ = writeUpdateReceipt(rPath7, rec7)
	markUpdateReadyAndCleanupWithTimeout(exe7, p7.TxID, 100*time.Millisecond, false)
	if readReadyMarker(updateReadyPath(exe7), p7.TxID) {
		t.Fatal("ready marker must NOT be written when receipt lacks BinarySHA256/BinarySize")
	}
	if err := RollbackStagedUpdate(p7); err == nil {
		t.Fatal("rollback must fail when receipt lacks BinarySHA256/BinarySize")
	}
	rec7.BinarySHA256 = p7.BinarySHA256
	rec7.BinarySize = p7.BinarySize
	rec7.BackupSHA256 = ""
	_ = writeUpdateReceipt(rPath7, rec7)
	if err := RollbackStagedUpdate(p7); err == nil {
		t.Fatal("rollback must fail when receipt lacks BackupSHA256")
	}
	p7.Close()

	// 8. Parent timeout + late child ready recovers transaction and permits subsequent update.
	_, exe8 := newExe("LinkPort-app")
	p8 := stageTestPending(t, exe8, "9090909090909090", v2, contract.Version)
	if swapped, err := ApplyStagedUpdate(p8); !swapped || err != nil {
		t.Fatalf("apply p8 failed: swapped=%v err=%v", swapped, err)
	}
	// Simulate parent timing out and exiting (releases non-inherited runnerLock without committing).
	p8.Close()
	// Late child reports ready -> automatically self-commits and cleans up backup & receipt!
	markUpdateReadyAndCleanupWithTimeout(exe8, p8.TxID, 2*time.Second, false)
	if _, err := os.Stat(updateReceiptPath(exe8)); !os.IsNotExist(err) {
		t.Fatalf("expected receipt cleaned after orphan applied recovery: err=%v", err)
	}
	if _, err := os.Stat(p8.Backup); !os.IsNotExist(err) {
		t.Fatalf("expected backup cleaned after orphan applied recovery: err=%v", err)
	}
	if err := checkCanStageUpdate(exe8, false); err != nil {
		t.Fatalf("expected subsequent update allowed after recovery, got %v", err)
	}

	// 9. Crashed staged tx (runnerLock released) is safely recovered when staged hash matches.
	p9 := stageTestPending(t, exe8, "7878787878787878", v3, "9.9.9")
	p9.Close()
	if err := checkCanStageUpdate(exe8, false); err != nil {
		t.Fatalf("expected crashed staged tx recovered after runner exit, got %v", err)
	}
	if _, err := os.Stat(p9.Staged); !os.IsNotExist(err) {
		t.Fatalf("expected crashed staged file removed, err=%v", err)
	}
	p9.Close()

	// 10. Newly reappeared/replaced file at target path after backup is NEVER overwritten.
	dir10, exe10 := newExe("LinkPort-app")
	p10 := stageTestPending(t, exe10, "5656565656565656", v2, "9.9.9")
	afterBackupBeforeRenameHook = func() {
		if runtime.GOOS == "windows" {
			// On Windows exe10 was moved to p10.Backup; simulate sync tool recreating exe10 in the gap.
			_ = os.WriteFile(exe10, []byte("unknown-recreated-file"), 0600)
		} else {
			// On POSIX atomically swap a different file into exe10.
			alt := filepath.Join(dir10, "alt-recreated")
			_ = os.WriteFile(alt, []byte("unknown-recreated-file"), 0600)
			_ = os.Rename(alt, exe10)
		}
	}
	swapped10, err10 := ApplyStagedUpdate(p10)
	afterBackupBeforeRenameHook = nil
	if swapped10 || err10 == nil {
		t.Fatalf("expected reappeared target file to block apply: swapped=%v err=%v", swapped10, err10)
	}
	got10, _ := os.ReadFile(exe10)
	if string(got10) != "unknown-recreated-file" {
		t.Fatalf("reappeared target file was overwritten: got %q", string(got10))
	}
	if runtime.GOOS == "windows" {
		if _, berr := os.Stat(p10.Backup); berr != nil {
			t.Fatalf("original backup should be preserved when target reappeared: %v", berr)
		}
	}
	p10.Close()
}

func TestApplyAndCommitReceiptWriteFailures(t *testing.T) {
	defer func() { writeUpdateReceiptHook = nil }()

	dir := normalizeTargetPath(t.TempDir())
	exePath := filepath.Join(dir, "LinkPort-failtest")
	orig := minimalELF64(elf.EM_X86_64, "orig")
	next := minimalELF64(elf.EM_X86_64, "next")
	if err := os.WriteFile(exePath, orig, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. Failure writing "applied" receipt after swap returns (true, err) and Rollback restores orig.
	p1 := stageTestPending(t, exePath, "1212121212121212", next, "9.9.5")
	writeUpdateReceiptHook = func(path string, r updateReceipt) error {
		if r.Stage == receiptStageApplied {
			return os.ErrPermission
		}
		return writeUpdateReceipt(path, r)
	}
	swapped, err := ApplyStagedUpdate(p1)
	writeUpdateReceiptHook = nil
	if !swapped || err == nil {
		t.Fatalf("expected (true, err) when applied receipt write fails, got swapped=%v err=%v", swapped, err)
	}
	if err := RollbackStagedUpdate(p1); err != nil {
		t.Fatalf("RollbackStagedUpdate after applied-write failure failed: %v", err)
	}
	if got, _ := os.ReadFile(exePath); !bytes.Equal(got, orig) {
		t.Fatal("rollback did not restore original binary after applied-write failure")
	}
	p1.Close()

	// 2. Failure writing "committed" receipt preserves backup & ready marker and returns HandshakeCommitFailed.
	p2 := stageTestPending(t, exePath, "3434343434343434", next, "9.9.6")
	if swapped, err := ApplyStagedUpdate(p2); !swapped || err != nil {
		t.Fatalf("ApplyStagedUpdate(p2) failed: swapped=%v err=%v", swapped, err)
	}
	writeUpdateReceiptHook = func(path string, r updateReceipt) error {
		if r.Stage == receiptStageCommitted {
			return os.ErrPermission
		}
		return writeUpdateReceipt(path, r)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperUpdateChild$")
	cmd.Env = append(os.Environ(),
		"LP_TEST_UPDATE_CHILD=1",
		"LP_TEST_READY_PATH="+updateReadyPath(exePath),
		"LP_TEST_TX_ID="+p2.TxID,
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()
	outcome, err := WaitAndCommitStartedUpdate(p2, cmd, 5*time.Second)
	writeUpdateReceiptHook = nil
	if outcome != HandshakeCommitFailed || err == nil {
		t.Fatalf("expected HandshakeCommitFailed, got outcome=%v err=%v", outcome, err)
	}
	if _, err := os.Stat(updateReadyPath(exePath)); err != nil {
		t.Fatalf("ready marker must be preserved on commit failure: %v", err)
	}
	if _, err := os.Stat(p2.Backup); err != nil {
		t.Fatalf("backup must be preserved on commit failure: %v", err)
	}
	if err := RollbackStagedUpdate(p2); err == nil {
		t.Fatal("rollback must refuse once child wrote ready marker")
	}

	// 3. Rollback reports syncDirPath failure and preserves diagnostic receipt.
	dir3 := normalizeTargetPath(t.TempDir())
	exe3 := filepath.Join(dir3, "LinkPort-rb-sync")
	_ = os.WriteFile(exe3, orig, 0755)
	p3 := stageTestPending(t, exe3, "5656565656565657", next, "9.9.7")
	if swapped, err := ApplyStagedUpdate(p3); !swapped || err != nil {
		t.Fatalf("ApplyStagedUpdate(p3) failed: swapped=%v err=%v", swapped, err)
	}
	syncDirHook = func(string) error { return os.ErrPermission }
	rbSyncErr := RollbackStagedUpdate(p3)
	syncDirHook = nil
	if rbSyncErr == nil {
		t.Fatal("expected RollbackStagedUpdate to report syncDir failure")
	}
	if _, statErr := os.Stat(updateReceiptPath(exe3)); statErr != nil {
		t.Fatalf("diagnostic receipt should be preserved on rollback syncDir failure: %v", statErr)
	}
}

func TestApplyStagedUpdatePostSwapCorruptionAutoRollback(t *testing.T) {
	defer func() { afterSwapBeforeVerifyHook = nil }()

	orig := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "orig-v1")
	next := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "next-v2")

	// 1. Same-inode post-swap corruption triggers automatic rollback to verified backup.
	dir1 := normalizeTargetPath(t.TempDir())
	exe1 := filepath.Join(dir1, "LinkPort-postswap")
	if err := os.WriteFile(exe1, orig, 0755); err != nil {
		t.Fatal(err)
	}
	p1 := stageTestPending(t, exe1, "7171717171717171", next, "9.9.9")
	defer p1.Close()

	afterSwapBeforeVerifyHook = func() {
		// Corrupt the staged binary IN PLACE (preserving inode).
		f, err := os.OpenFile(exe1, os.O_WRONLY, 0)
		if err == nil {
			_, _ = f.WriteAt([]byte("CORRUPT"), 0)
			_ = f.Close()
		}
	}
	swapped, err := ApplyStagedUpdate(p1)
	afterSwapBeforeVerifyHook = nil
	if swapped || err == nil || !strings.Contains(err.Error(), "已自动回滚") {
		t.Fatalf("expected auto-rollback on same-inode post-swap corruption, got swapped=%v err=%v", swapped, err)
	}
	got1, err := os.ReadFile(exe1)
	if err != nil || !bytes.Equal(got1, orig) {
		t.Fatalf("expected original binary restored after post-swap corruption, err=%v match=%v", err, bytes.Equal(got1, orig))
	}
	if _, err := os.Stat(updateReceiptPath(exe1)); !os.IsNotExist(err) {
		t.Fatalf("expected receipt cleaned up after clean auto-rollback, got %v", err)
	}

	// 2. Post-swap corruption caught by VerifyAppliedUpdate -> RollbackStagedUpdate restores original.
	dir2 := normalizeTargetPath(t.TempDir())
	exe2 := filepath.Join(dir2, "LinkPort-verify-rb")
	if err := os.WriteFile(exe2, orig, 0755); err != nil {
		t.Fatal(err)
	}
	p2 := stageTestPending(t, exe2, "7272727272727272", next, "9.9.9")
	defer p2.Close()
	if sw, err := ApplyStagedUpdate(p2); !sw || err != nil {
		t.Fatalf("ApplyStagedUpdate(p2) failed: sw=%v err=%v", sw, err)
	}
	f2, err := os.OpenFile(exe2, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f2.WriteAt([]byte("BADDATA"), 0)
	_ = f2.Close()
	if err := VerifyAppliedUpdate(p2); err == nil {
		t.Fatal("expected VerifyAppliedUpdate failure after in-place corruption")
	}
	if err := RollbackStagedUpdate(p2); err != nil {
		t.Fatalf("expected RollbackStagedUpdate to restore original binary on same-inode corruption: %v", err)
	}
	got2, err := os.ReadFile(exe2)
	if err != nil || !bytes.Equal(got2, orig) {
		t.Fatalf("expected original binary restored by RollbackStagedUpdate")
	}

	// 3. External unrelated file replacing normTarget post-swap must NOT be overwritten.
	dir3 := normalizeTargetPath(t.TempDir())
	exe3 := filepath.Join(dir3, "LinkPort-ext-replace")
	if err := os.WriteFile(exe3, orig, 0755); err != nil {
		t.Fatal(err)
	}
	p3 := stageTestPending(t, exe3, "7373737373737373", next, "9.9.9")
	defer p3.Close()
	extBytes := []byte("unrelated-third-party-binary")
	afterSwapBeforeVerifyHook = func() {
		extTmp := filepath.Join(dir3, "ext-new")
		_ = os.WriteFile(extTmp, extBytes, 0755)
		_ = os.Rename(extTmp, exe3)
	}
	swapped3, err3 := ApplyStagedUpdate(p3)
	afterSwapBeforeVerifyHook = nil
	if swapped3 || err3 == nil || !strings.Contains(err3.Error(), "拒绝回滚") {
		t.Fatalf("expected refusal to overwrite unrelated file, got swapped=%v err=%v", swapped3, err3)
	}
	got3, _ := os.ReadFile(exe3)
	if !bytes.Equal(got3, extBytes) {
		t.Fatal("unrelated third-party file must not be overwritten")
	}
}

func TestSwappingCrashRecoveryScenarios(t *testing.T) {
	orig := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "swap-orig")
	next := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "swap-next")
	origSum := sha256.Sum256(orig)
	nextSum := sha256.Sum256(next)
	origSHA := hex.EncodeToString(origSum[:])
	nextSHA := hex.EncodeToString(nextSum[:])

	writeSwappingReceipt := func(t *testing.T, exePath, txID, ver string) updateReceipt {
		t.Helper()
		norm := normalizeTargetPath(exePath)
		staged, err := expectedOwnedPath(norm, txID, "staged")
		if err != nil {
			t.Fatal(err)
		}
		backup, err := expectedOwnedPath(norm, txID, "backup")
		if err != nil {
			t.Fatal(err)
		}
		rec := updateReceipt{
			TxID:         txID,
			Target:       norm,
			Backup:       backup,
			Staged:       staged,
			Version:      ver,
			BinarySHA256: nextSHA,
			BinarySize:   int64(len(next)),
			BackupSHA256: origSHA,
			BackupSize:   int64(len(orig)),
			Stage:        receiptStageSwapping,
		}
		if err := persistUpdateReceipt(updateReceiptPath(norm), rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	// Case 1: Crash before swap (normTarget still matches origSHA) -> cleanly removes backup/staged/receipt.
	dir1 := normalizeTargetPath(t.TempDir())
	exe1 := filepath.Join(dir1, "LinkPort-crash-before")
	_ = os.WriteFile(exe1, orig, 0755)
	rec1 := writeSwappingReceipt(t, exe1, "8181818181818181", "9.9.9")
	_ = os.WriteFile(rec1.Backup, orig, 0755)
	_ = os.WriteFile(rec1.Staged, next, 0755)
	if err := checkCanStageUpdate(exe1, false); err != nil {
		t.Fatalf("expected crash-before-swap recovery to succeed, got %v", err)
	}
	if _, err := os.Stat(updateReceiptPath(exe1)); !os.IsNotExist(err) {
		t.Fatalf("expected receipt removed after pre-swap recovery")
	}

	// Case 2: Crash mid-swap (normTarget missing, valid backup present) -> restores orig to normTarget.
	dir2 := normalizeTargetPath(t.TempDir())
	exe2 := filepath.Join(dir2, "LinkPort-crash-mid")
	rec2 := writeSwappingReceipt(t, exe2, "8282828282828282", "9.9.9")
	_ = os.WriteFile(rec2.Backup, orig, 0755)
	_ = os.WriteFile(rec2.Staged, next, 0755)
	if err := checkCanStageUpdate(exe2, false); err != nil {
		t.Fatalf("expected mid-swap missing-target recovery to succeed, got %v", err)
	}
	got2, err := os.ReadFile(exe2)
	if err != nil || !bytes.Equal(got2, orig) {
		t.Fatalf("expected original binary restored from backup, err=%v", err)
	}

	// Case 3: Crash after swap before "applied" persist -> running new version commits and cleans backup.
	dir3 := normalizeTargetPath(t.TempDir())
	exe3 := filepath.Join(dir3, "LinkPort-crash-after")
	_ = os.WriteFile(exe3, next, 0755)
	rec3 := writeSwappingReceipt(t, exe3, "8383838383838383", contract.Version)
	_ = os.WriteFile(rec3.Backup, orig, 0755)
	markUpdateReadyAndCleanupWithTimeout(exe3, "", time.Second, false)
	if _, err := os.Stat(rec3.Backup); !os.IsNotExist(err) {
		t.Fatalf("expected backup cleaned after post-swap swapping recovery")
	}
	if _, err := os.Stat(updateReceiptPath(exe3)); !os.IsNotExist(err) {
		t.Fatalf("expected receipt cleaned after post-swap swapping recovery")
	}

	// Case 4: Ambiguous / tampered target (matches neither orig nor next) -> refuse and preserve evidence.
	dir4 := normalizeTargetPath(t.TempDir())
	exe4 := filepath.Join(dir4, "LinkPort-crash-tamper")
	_ = os.WriteFile(exe4, []byte("unknown-binary-content"), 0755)
	rec4 := writeSwappingReceipt(t, exe4, "8484848484848484", "9.9.9")
	_ = os.WriteFile(rec4.Backup, orig, 0755)
	if err := checkCanStageUpdate(exe4, false); err == nil {
		t.Fatal("expected ambiguous swapping recovery to refuse and preserve evidence")
	}
	if _, err := os.Stat(rec4.Backup); err != nil {
		t.Fatalf("backup must be preserved on ambiguous swapping receipt: %v", err)
	}
}

func TestWindowsInterruptedSwapRealRecoveryEntry(t *testing.T) {
	orig := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "win-rec-orig")
	next := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "win-rec-next")
	origSum := sha256.Sum256(orig)
	nextSum := sha256.Sum256(next)
	origSHA := hex.EncodeToString(origSum[:])
	nextSHA := hex.EncodeToString(nextSum[:])

	dir := normalizeTargetPath(t.TempDir())
	targetPath := filepath.Join(dir, "LinkPort-windows-amd64.exe")
	const txID = "9191919191919191"
	backupPath, err := expectedOwnedPath(targetPath, txID, "backup")
	if err != nil {
		t.Fatal(err)
	}
	stagedPath, err := expectedOwnedPath(targetPath, txID, "staged")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupPath, orig, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedPath, next, 0755); err != nil {
		t.Fatal(err)
	}
	rec := updateReceipt{
		TxID:         txID,
		Target:       targetPath,
		Backup:       backupPath,
		Staged:       stagedPath,
		Version:      "9.9.9",
		BinarySHA256: nextSHA,
		BinarySize:   int64(len(next)),
		BackupSHA256: origSHA,
		BackupSize:   int64(len(orig)),
		Stage:        receiptStageSwapping,
	}
	rPath := updateReceiptPath(targetPath)
	if err := persistUpdateReceipt(rPath, rec); err != nil {
		t.Fatal(err)
	}

	// 1. Must refuse if runner.lock is currently held by a running parent updater.
	rl, err := tryAcquireUpdateLock(updateRunnerLockPath(targetPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverInterruptedSwapFromBackup(backupPath); err == nil {
		_ = rl.Close()
		t.Fatal("expected RecoverInterruptedSwapFromBackup to refuse while runner.lock is held")
	}
	_ = rl.Close()

	// 2. Must refuse and never overwrite if targetPath already exists.
	extContent := []byte("existing-file-must-not-be-overwritten")
	if err := os.WriteFile(targetPath, extContent, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverInterruptedSwapFromBackup(backupPath); err == nil {
		t.Fatal("expected RecoverInterruptedSwapFromBackup to refuse when targetPath already exists")
	}
	gotExt, _ := os.ReadFile(targetPath)
	if !bytes.Equal(gotExt, extContent) {
		t.Fatal("existing targetPath must not be overwritten")
	}
	_ = os.Remove(targetPath)

	// 3. When targetPath is missing and runner.lock is free, running backup binary restores targetPath cleanly.
	restored, err := RecoverInterruptedSwapFromBackup(backupPath)
	if err != nil {
		t.Fatalf("RecoverInterruptedSwapFromBackup failed: %v", err)
	}
	if !sameTargetPath(restored, targetPath) {
		t.Fatalf("restored path = %q, want %q", restored, targetPath)
	}
	gotOrig, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(gotOrig, orig) {
		t.Fatalf("restored binary mismatch: err=%v", err)
	}
	if _, err := os.Stat(stagedPath); !os.IsNotExist(err) {
		t.Fatalf("expected staged file removed after backup recovery, got %v", err)
	}
	if _, err := os.Stat(rPath); !os.IsNotExist(err) {
		t.Fatalf("expected receipt removed after backup recovery, got %v", err)
	}
}

func TestPOSIXTargetCorruptedAfterBackupPreservesBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX copy-before-rename backup preservation test")
	}
	defer func() { afterBackupBeforeRenameHook = nil }()

	orig := minimalELF64(elf.EM_X86_64, "posix-orig")
	next := minimalELF64(elf.EM_X86_64, "posix-next")

	for _, tc := range []struct {
		name   string
		mutate func(exePath string)
	}{
		{
			name: "in-place-corrupt",
			mutate: func(exePath string) {
				if f, err := os.OpenFile(exePath, os.O_WRONLY, 0); err == nil {
					_, _ = f.WriteAt([]byte("CORRUPTED"), 0)
					_ = f.Close()
				}
			},
		},
		{
			name: "removed",
			mutate: func(exePath string) {
				_ = os.Remove(exePath)
			},
		},
		{
			name: "replaced",
			mutate: func(exePath string) {
				tmp := exePath + ".ext"
				_ = os.WriteFile(tmp, []byte("other-binary"), 0755)
				_ = os.Rename(tmp, exePath)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := normalizeTargetPath(t.TempDir())
			exe := filepath.Join(dir, "LinkPort-posix")
			if err := os.WriteFile(exe, orig, 0755); err != nil {
				t.Fatal(err)
			}
			p := stageTestPending(t, exe, "a1a1a1a1a1a1a1a1", next, "9.9.9")
			defer p.Close()

			afterBackupBeforeRenameHook = func() {
				tc.mutate(exe)
			}
			swapped, err := ApplyStagedUpdate(p)
			afterBackupBeforeRenameHook = nil
			if swapped || err == nil {
				t.Fatalf("expected failure when target mutated after backup, got swapped=%v err=%v", swapped, err)
			}
			gotBackup, berr := os.ReadFile(p.Backup)
			if berr != nil || !bytes.Equal(gotBackup, orig) {
				t.Fatalf("verified backup must be preserved when target is %s! berr=%v", tc.name, berr)
			}
		})
	}
}

func TestRollbackTargetReappearsDuringRestore(t *testing.T) {
	defer func() { beforeRollbackMoveHook = nil }()

	orig := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "rb-reappear-orig")
	next := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "rb-reappear-next")
	ext := []byte("external-file-appeared-during-rollback")

	// Case 1: Target was missing before rollback, then an external file appears right before move.
	dir1 := normalizeTargetPath(t.TempDir())
	exe1 := filepath.Join(dir1, "LinkPort-rb1")
	if err := os.WriteFile(exe1, orig, 0755); err != nil {
		t.Fatal(err)
	}
	p1 := stageTestPending(t, exe1, "b1b1b1b1b1b1b1b1", next, "9.9.9")
	defer p1.Close()
	if sw, err := ApplyStagedUpdate(p1); !sw || err != nil {
		t.Fatalf("ApplyStagedUpdate failed: sw=%v err=%v", sw, err)
	}
	if err := os.Remove(exe1); err != nil {
		t.Fatal(err)
	}
	beforeRollbackMoveHook = func() {
		_ = os.WriteFile(exe1, ext, 0755)
	}
	err1 := RollbackStagedUpdate(p1)
	beforeRollbackMoveHook = nil
	if err1 == nil {
		t.Fatal("expected rollback refusal when external file reappears at missing target")
	}
	got1, _ := os.ReadFile(exe1)
	if !bytes.Equal(got1, ext) {
		t.Fatal("reappeared external file must never be overwritten")
	}
	if _, err := os.Stat(p1.Backup); err != nil {
		t.Fatalf("backup must be preserved: %v", err)
	}

	// Case 2: Target existed as staged inode during verify, then was replaced by external file right before move.
	dir2 := normalizeTargetPath(t.TempDir())
	exe2 := filepath.Join(dir2, "LinkPort-rb2")
	if err := os.WriteFile(exe2, orig, 0755); err != nil {
		t.Fatal(err)
	}
	p2 := stageTestPending(t, exe2, "b2b2b2b2b2b2b2b2", next, "9.9.9")
	defer p2.Close()
	if sw, err := ApplyStagedUpdate(p2); !sw || err != nil {
		t.Fatalf("ApplyStagedUpdate failed: sw=%v err=%v", sw, err)
	}
	beforeRollbackMoveHook = func() {
		extTmp := filepath.Join(dir2, "ext-swap-in")
		_ = os.WriteFile(extTmp, ext, 0755)
		_ = os.Remove(exe2)
		_ = os.Rename(extTmp, exe2)
	}
	err2 := RollbackStagedUpdate(p2)
	beforeRollbackMoveHook = nil
	if err2 == nil {
		t.Fatal("expected rollback refusal when external file replaces target right before move")
	}
	got2, _ := os.ReadFile(exe2)
	if !bytes.Equal(got2, ext) {
		t.Fatal("external replacement file must never be moved away or overwritten")
	}
}

func TestSwappingRecoveryPrevalidatesAllFiles(t *testing.T) {
	orig := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "preval-orig")
	next := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "preval-next")
	origSum := sha256.Sum256(orig)
	nextSum := sha256.Sum256(next)
	origSHA := hex.EncodeToString(origSum[:])
	nextSHA := hex.EncodeToString(nextSum[:])

	dir := normalizeTargetPath(t.TempDir())
	exe := filepath.Join(dir, "LinkPort-preval")
	_ = os.WriteFile(exe, orig, 0755)
	const txID = "c1c1c1c1c1c1c1c1"
	backupPath, _ := expectedOwnedPath(exe, txID, "backup")
	stagedPath, _ := expectedOwnedPath(exe, txID, "staged")
	_ = os.WriteFile(backupPath, orig, 0755)
	_ = os.WriteFile(stagedPath, []byte("tampered-staged-file"), 0755)
	rec := updateReceipt{
		TxID:         txID,
		Target:       exe,
		Backup:       backupPath,
		Staged:       stagedPath,
		Version:      "9.9.9",
		BinarySHA256: nextSHA,
		BinarySize:   int64(len(next)),
		BackupSHA256: origSHA,
		BackupSize:   int64(len(orig)),
		Stage:        receiptStageSwapping,
	}
	if err := persistUpdateReceipt(updateReceiptPath(exe), rec); err != nil {
		t.Fatal(err)
	}

	if err := checkCanStageUpdate(exe, false); err == nil {
		t.Fatal("expected swapping recovery to fail when staged file is tampered")
	}
	// Crucial: valid backup must NOT have been deleted before staged validation failed!
	if _, err := os.Stat(backupPath); err != nil {
		t.Fatalf("backup was prematurely deleted despite staged validation failure: %v", err)
	}
}

func TestWorldWritableDirRejectsUpdateAndRecovery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 0002 world-writable directory permission check")
	}
	dir := normalizeTargetPath(t.TempDir())
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0700) }()

	exe := filepath.Join(dir, "LinkPort-ww")
	orig := minimalELF64(elf.EM_X86_64, "ww-orig")
	if err := os.WriteFile(exe, orig, 0755); err != nil {
		t.Fatal(err)
	}

	if err := checkCanStageUpdate(exe, false); err == nil || !strings.Contains(err.Error(), "全局可写") {
		t.Fatalf("expected checkCanStageUpdate to reject world-writable dir, got %v", err)
	}
	const txID = "d1d1d1d1d1d1d1d1"
	backupPath, _ := expectedOwnedPath(exe, txID, "backup")
	_ = os.WriteFile(backupPath, orig, 0755)
	if _, err := RecoverInterruptedSwapFromBackup(backupPath); err == nil || !strings.Contains(err.Error(), "全局可写") {
		t.Fatalf("expected RecoverInterruptedSwapFromBackup to reject world-writable dir, got %v", err)
	}
}

func TestReadyMarkerFailureDoesNotStrandApplied(t *testing.T) {
	orig := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "ready-orig")
	next := minimalPE(pe.IMAGE_FILE_MACHINE_AMD64, "ready-next")

	dir := normalizeTargetPath(t.TempDir())
	exe := filepath.Join(dir, "LinkPort-readyfail")
	_ = os.WriteFile(exe, orig, 0755)
	p := stageTestPending(t, exe, "e1e1e1e1e1e1e1e1", next, "9.9.9-mismatch")
	defer p.Close()
	if sw, err := ApplyStagedUpdate(p); !sw || err != nil {
		t.Fatalf("ApplyStagedUpdate failed: sw=%v err=%v", sw, err)
	}

	// Version mismatch (receipt says "9.9.9-mismatch" != contract.Version) must
	// return a PERMANENT error so the child calls ReportUpdateStartFailure and
	// exits instead of silently stranding the transaction in "applied".
	_, _, permErr, retryErr := writeUpdateReadyMarkerInternal(exe, p.TxID, false)
	if permErr == nil || retryErr != nil {
		t.Fatalf("expected permanent error on version mismatch, got perm=%v retry=%v", permErr, retryErr)
	}
	ReportUpdateStartFailure(exe, p.TxID, permErr.Error())
	if reason, ok := readFailMarker(updateFailPath(exe), p.TxID); !ok || !strings.Contains(reason, "不一致") {
		t.Fatalf("expected fail marker written for parent rollback, got ok=%v reason=%q", ok, reason)
	}
}
