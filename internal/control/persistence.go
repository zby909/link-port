package control

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

var errNotExist = os.ErrNotExist

var persistBackoffSecs = []int64{5, 10, 20, 30, 60}

func ensureDir(path string) error {
	return os.MkdirAll(filepath.Dir(path), 0700)
}

func readStateFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// prepareAtomicFile writes data to a unique temp file in the target directory
// and fsyncs it to storage without yet replacing path.
func prepareAtomicFile(path string, data []byte) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(0600); err != nil {
		cleanup()
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return "", err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// renameAtomicFile atomically replaces path with a prepared temp file without
// calling directory fsync (so callers can hold s.mu only across the rename and
// sync the parent directory outside s.mu).
func renameAtomicFile(tmp, path string) error {
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// syncDir flushes the parent directory entry on POSIX platforms so the renamed
// state file survives sudden power loss.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func abortAtomicFile(tmp string) {
	if tmp != "" {
		_ = os.Remove(tmp)
	}
}

func (s *Server) callPrepareFile(path string, data []byte) (string, error) {
	if s.prepareFileFn != nil {
		return s.prepareFileFn(path, data)
	}
	return prepareAtomicFile(path, data)
}

func (s *Server) callRenameFile(tmp, path string) error {
	if s.renameFileFn != nil {
		return s.renameFileFn(tmp, path)
	}
	return renameAtomicFile(tmp, path)
}

func (s *Server) callSyncDir(dir string) error {
	if s.syncDirFn != nil {
		return s.syncDirFn(dir)
	}
	return syncDir(dir)
}

// prepareStateDiskLocked marshals and fsyncs snap to a temporary file without
// replacing s.path yet. Caller MUST hold s.saveMu and MUST NOT hold s.mu.
func (s *Server) prepareStateDiskLocked(snap state) (string, error) {
	if snap.Devices == nil {
		snap.Devices = map[string]deviceRecord{}
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	return s.callPrepareFile(s.path, data)
}

// publishStateLocked publishes a renamed candidate into s.db while preserving
// any concurrent device LastUsedAt/IdleExpiresAt renewals for surviving devices
// (same DeviceID + AuthEpoch). Returns the new monotonic stateVer; durableVer is
// intentionally NOT advanced until syncDir succeeds outside s.mu.
// Caller MUST hold both s.saveMu (outer) and s.mu (inner).
func (s *Server) publishStateLocked(d state) uint64 {
	if d.Devices == nil {
		d.Devices = map[string]deviceRecord{}
	}
	stillDirty := false
	for devID, liveDev := range s.db.Devices {
		candDev, exists := d.Devices[devID]
		if !exists || candDev.AuthEpoch != liveDev.AuthEpoch {
			continue
		}
		if liveDev.LastUsedAt > candDev.LastUsedAt {
			candDev.LastUsedAt = liveDev.LastUsedAt
			stillDirty = true
		}
		if liveDev.IdleExpiresAt > candDev.IdleExpiresAt {
			candDev.IdleExpiresAt = liveDev.IdleExpiresAt
			stillDirty = true
		}
		d.Devices[devID] = candDev
	}
	s.db = d
	s.devicesDirty = stillDirty
	if !stillDirty {
		s.lastDevFlush = time.Now().Unix()
	}
	s.stateVer++
	s.renamedVer = s.stateVer
	s.persistDirty = true
	s.rebuildIndexesLocked()
	return s.stateVer
}

func (s *Server) markDurable(ver uint64) {
	s.mu.Lock()
	if ver > s.durableVer {
		s.durableVer = ver
	}
	if s.durableVer >= s.stateVer {
		s.persistDirty = false
		s.persistErr = ""
		s.persistFailures = 0
	}
	s.mu.Unlock()
}

func (s *Server) markPersistFailed(err error) {
	now := time.Now().Unix()
	s.mu.Lock()
	s.persistDirty = true
	if err != nil {
		s.persistErr = err.Error()
	}
	s.persistFailures++
	s.lastPersistRetry = now
	s.mu.Unlock()
}

func (s *Server) persistRetryDueLocked(now int64) bool {
	if !s.persistDirty && s.durableVer >= s.stateVer {
		return false
	}
	idx := s.persistFailures - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(persistBackoffSecs) {
		idx = len(persistBackoffSecs) - 1
	}
	return now-s.lastPersistRetry >= persistBackoffSecs[idx]
}

// stageStateLocked immediately installs an emergency state change into memory
// and marks persistDirty until commitSnapshot durably persists it.
// Caller MUST hold s.mu (and need NOT hold s.saveMu).
func (s *Server) stageStateLocked(d state, event string) (state, uint64) {
	d = withLogEvent(d, event)
	s.db = d
	s.devicesDirty = false
	s.lastDevFlush = time.Now().Unix()
	s.stateVer++
	s.persistDirty = true
	s.rebuildIndexesLocked()
	return cloneState(d), s.stateVer
}

func (s *Server) stageQuietSnapshotLocked() (state, uint64) {
	if s.db.Devices == nil {
		s.db.Devices = map[string]deviceRecord{}
	}
	s.devicesDirty = false
	s.lastDevFlush = time.Now().Unix()
	s.stateVer++
	s.persistDirty = true
	return cloneState(s.db), s.stateVer
}

// commitSnapshot serializes emergency/quiet disk persistence outside s.mu using
// monotonic stateVer / renamedVer / durableVer so an older snapshot can never
// overwrite a newer state and a failed rename or syncDir stays flagged for retry.
func (s *Server) commitSnapshot(snap state, ver uint64) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	return s.commitSnapshotSaveLocked(snap, ver)
}

func (s *Server) commitSnapshotSaveLocked(snap state, ver uint64) error {
	s.mu.Lock()
	if ver <= s.durableVer {
		s.mu.Unlock()
		return nil
	}
	targetVer := ver
	alreadyRenamed := false
	if ver <= s.renamedVer {
		alreadyRenamed = true
		targetVer = s.renamedVer
	}
	s.mu.Unlock()

	if !alreadyRenamed {
		tmp, err := s.prepareStateDiskLocked(snap)
		if err != nil {
			s.markPersistFailed(err)
			return err
		}
		s.mu.Lock()
		if ver <= s.durableVer {
			s.mu.Unlock()
			abortAtomicFile(tmp)
			return nil
		}
		if ver <= s.renamedVer {
			targetVer = s.renamedVer
			s.mu.Unlock()
			abortAtomicFile(tmp)
		} else {
			if err := s.callRenameFile(tmp, s.path); err != nil {
				s.mu.Unlock()
				s.markPersistFailed(err)
				return err
			}
			s.renamedVer = ver
			targetVer = ver
			s.mu.Unlock()
		}
	}

	if err := s.callSyncDir(filepath.Dir(s.path)); err != nil {
		s.markPersistFailed(err)
		return err
	}
	s.markDurable(targetVer)
	return nil
}

// commitPreparedTx executes the unified two-phase non-emergency commit protocol:
//  1. Write + fsync temp file OUTSIDE s.mu (while caller holds s.saveMu).
//  2. Under short s.mu, verify s.stateVer == baseVer and verifyFn(commitNow);
//     if valid, rename temp file into s.path, publishStateLocked, and invoke
//     onCommitLocked (returning any cancels/disconnect keys to fire immediately).
//  3. Outside s.mu, fire cancels and disconnectKeys BEFORE calling syncDir so
//     slow directory fsync never stalls emergency cutoff.
//  4. Call syncDir outside s.mu (still holding s.saveMu). If syncDir fails after
//     rename+publish succeeded, the mutation remains committed in memory and on
//     disk, while persistDirty stays true for background retry and admin warning.
//
// Caller MUST hold s.saveMu and MUST NOT hold s.mu.
func (s *Server) commitPreparedTx(
	action string,
	candidate state,
	baseVer uint64,
	verifyLocked func(commitNow int64) (status int, code, msg string),
	onCommitLocked func(commitNow int64) (disconnect []string, cancels []context.CancelFunc),
) (status int, code, msg string, committed bool) {
	tmpPath, err := s.prepareStateDiskLocked(candidate)
	if err != nil {
		log.Printf("save %s: %v", action, err)
		return 500, "", "无法写入数据目录", false
	}

	commitNow := time.Now().Unix()
	var (
		disconnect []string
		cancels    []context.CancelFunc
	)
	s.mu.Lock()
	if verifyLocked != nil {
		if st, c, m := verifyLocked(commitNow); st != 0 {
			s.mu.Unlock()
			abortAtomicFile(tmpPath)
			return st, c, m, false
		}
	}
	if s.stateVer != baseVer {
		s.mu.Unlock()
		abortAtomicFile(tmpPath)
		return 409, "TX_CONFLICT", "并发操作冲突，请重试", false
	}
	if err := s.callRenameFile(tmpPath, s.path); err != nil {
		s.mu.Unlock()
		log.Printf("commit %s: %v", action, err)
		return 500, "", "无法写入数据目录", false
	}
	ver := s.publishStateLocked(candidate)
	if onCommitLocked != nil {
		disconnect, cancels = onCommitLocked(commitNow)
	}
	s.mu.Unlock()

	cancelAll(cancels)
	s.disconnectKeys(disconnect)

	if err := s.callSyncDir(filepath.Dir(s.path)); err != nil {
		log.Printf("sync state dir (%s): %v", action, err)
		s.markPersistFailed(err)
	} else {
		s.markDurable(ver)
	}
	return 200, "", "", true
}

// save is used only during New() initialization before serving concurrent traffic.
func (s *Server) save(d state, event string) error {
	snap, ver := s.stageStateLocked(d, event)
	return s.commitSnapshot(snap, ver)
}

// saveQuiet persists s.db during New() initialization without appending a log
// entry, preserving the single "服务初始化" line on pristine empty instances so
// they remain eligible for /api/restore after an in-place upgrade.
func (s *Server) saveQuiet() error {
	snap, ver := s.stageQuietSnapshotLocked()
	s.rebuildIndexesLocked()
	return s.commitSnapshot(snap, ver)
}

// Expire periodically sweeps expired sessions/leases/grants and delegates failed
// persistence retries and device LastUsedAt persistence to a dedicated
// non-blocking background flusher so slow disk I/O never stalls cutoff.
func (s *Server) Expire(ctx context.Context) {
	flushCh := make(chan struct{}, 1)
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		for {
			select {
			case <-ctx.Done():
				return
			case <-flushCh:
				if !s.saveMu.TryLock() {
					continue
				}
				now := time.Now().Unix()
				s.mu.Lock()
				var snap state
				var ver uint64
				shouldWrite := false
				if s.persistRetryDueLocked(now) {
					snap = cloneState(s.db)
					ver = s.stateVer
					shouldWrite = true
				} else if s.devicesDirty && now-s.lastDevFlush >= 300 {
					snap, ver = s.stageQuietSnapshotLocked()
					shouldWrite = true
				}
				s.mu.Unlock()
				if shouldWrite {
					if err := s.commitSnapshotSaveLocked(snap, ver); err != nil {
						log.Printf("background state flush failed: %v", err)
					}
				}
				s.saveMu.Unlock()
			}
		}
	}()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			select {
			case <-flushDone:
			case <-time.After(2 * time.Second):
			}
			return
		case nowT := <-ticker.C:
			now := nowT.Unix()
			s.mu.Lock()
			keys, cancels := s.cleanLocked(now)
			needFlush := s.persistRetryDueLocked(now) || (s.devicesDirty && now-s.lastDevFlush >= 300)
			s.mu.Unlock()
			cancelAll(cancels)
			s.disconnectKeys(keys)
			if needFlush {
				select {
				case flushCh <- struct{}{}:
				default:
				}
			}
		}
	}
}
