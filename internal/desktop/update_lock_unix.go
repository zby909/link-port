//go:build unix

package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type updateFileLock struct {
	f      *os.File
	closed atomic.Bool
}

func (l *updateFileLock) Close() error {
	if l == nil || l.f == nil || l.closed.Swap(true) {
		return nil
	}
	_ = unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
	return l.f.Close()
}

// tryAcquireUpdateLock performs a single non-blocking exclusive flock on lockPath.
// Returns errUpdateLockBusy if another open file description currently holds it.
// Go opens files with O_CLOEXEC, so child processes never inherit this lock.
func tryAcquireUpdateLock(lockPath string) (*updateFileLock, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if info, serr := f.Stat(); serr != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("更新锁路径不是普通文件")
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, errUpdateLockBusy
		}
		return nil, err
	}
	return &updateFileLock{f: f}, nil
}

func acquireUpdateLock(lockPath string) (*updateFileLock, error) {
	for i := 0; i < 20; i++ {
		lock, err := tryAcquireUpdateLock(lockPath)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, errUpdateLockBusy) {
			return nil, err
		}
		if i+1 < 20 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil, errors.New("另一个 LinkPort 更新进程正在执行，请稍后重试")
}

// renameNoReplace moves src to dst without overwriting an existing dst via
// hard-link + unlink (atomic fail-if-exists on POSIX).
func renameNoReplace(src, dst string) error {
	if err := os.Link(src, dst); err != nil {
		return err
	}
	if err := os.Remove(src); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

func isRenameDestExists(err error) bool {
	return errors.Is(err, os.ErrExist) || errors.Is(err, unix.EEXIST)
}
