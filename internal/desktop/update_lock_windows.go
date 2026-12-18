//go:build windows

package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

type updateFileLock struct {
	h      windows.Handle
	closed atomic.Bool
}

func (l *updateFileLock) Close() error {
	if l == nil || l.h == 0 || l.h == windows.InvalidHandle || l.closed.Swap(true) {
		return nil
	}
	return windows.CloseHandle(l.h)
}

// tryAcquireUpdateLock performs a single non-blocking exclusive open (shareMode=0).
// Returns errUpdateLockBusy if another handle currently holds the file. Because
// SecurityAttributes is nil, child processes never inherit this handle.
func tryAcquireUpdateLock(lockPath string) (*updateFileLock, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		return nil, err
	}
	if info, lerr := os.Lstat(lockPath); lerr == nil && !info.Mode().IsRegular() {
		return nil, errors.New("更新锁路径不是普通文件")
	}
	p, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	// FILE_FLAG_OPEN_REPARSE_POINT prevents transparently following symlinks/junctions.
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil || h == windows.InvalidHandle {
		if errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, errUpdateLockBusy
		}
		if err != nil {
			return nil, err
		}
		return nil, errors.New("无法获取更新独占锁")
	}
	var info windows.ByHandleFileInformation
	if gerr := windows.GetFileInformationByHandle(h, &info); gerr != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, errors.New("更新锁路径不是普通文件")
	}
	return &updateFileLock{h: h}, nil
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

// renameNoReplace moves src to dst WITHOUT MOVEFILE_REPLACE_EXISTING so an
// unexpectedly re-created file at an expected-empty dst is never overwritten.
func renameNoReplace(src, dst string) error {
	from, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, 0)
}

func isRenameDestExists(err error) bool {
	return errors.Is(err, os.ErrExist) ||
		errors.Is(err, windows.ERROR_ALREADY_EXISTS) ||
		errors.Is(err, windows.ERROR_FILE_EXISTS)
}
