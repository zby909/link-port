//go:build darwin

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"linkport/internal/desktop"
)

const (
	darwinMaxUnixSockPath = 96
	darwinWakeCommand     = "OPEN\n"
)

type darwinInstance struct {
	lockFile *os.File
	sockPath string
	listener net.Listener
	done     chan struct{}
	connMu   sync.Mutex
	curConn  net.Conn
	closing  bool
	once     sync.Once
}

func acquireSingleInstance(onWake func()) (*darwinInstance, bool, error) {
	return acquireDarwinSingleInstance(desktop.DefaultDataDir(), onWake)
}

func acquireDarwinSingleInstance(dataDir string, onWake func()) (*darwinInstance, bool, error) {
	if dataDir == "" || strings.ContainsRune(dataDir, '\x00') {
		return nil, false, errors.New("数据目录无效")
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, false, err
	}
	_ = os.Chmod(dataDir, 0700)

	sockPath, err := resolveDarwinSocketPath(dataDir)
	if err != nil {
		return nil, false, err
	}

	lockPath := filepath.Join(dataDir, "instance.lock")
	fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, false, fmt.Errorf("打开实例锁失败: %w", err)
	}
	lockFile := os.NewFile(uintptr(fd), lockPath)
	info, err := lockFile.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = lockFile.Close()
		return nil, false, errors.New("实例锁路径不是普通文件")
	}

	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lockFile.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			signalDarwinInstance(sockPath)
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("锁定单实例文件失败: %w", err)
	}

	// Now holding LOCK_EX on instance.lock: safe to clean up any stale wake socket.
	if st, serr := os.Lstat(sockPath); serr == nil {
		if st.Mode()&os.ModeSocket == 0 {
			_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
			_ = lockFile.Close()
			return nil, false, errors.New("实例唤醒通道路径类型非法")
		}
		if rerr := os.Remove(sockPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
			_ = lockFile.Close()
			return nil, false, rerr
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
		return nil, false, serr
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
		return nil, false, fmt.Errorf("创建实例唤醒通道失败: %w", err)
	}
	_ = os.Chmod(sockPath, 0600)

	inst := &darwinInstance{
		lockFile: lockFile,
		sockPath: sockPath,
		listener: ln,
		done:     make(chan struct{}),
	}
	go inst.serveWake(onWake)
	return inst, false, nil
}

func (s *darwinInstance) serveWake(onWake func()) {
	defer close(s.done)
	myUID := uint32(os.Geteuid())
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		func() {
			s.connMu.Lock()
			if s.closing {
				s.connMu.Unlock()
				_ = conn.Close()
				return
			}
			s.curConn = conn
			s.connMu.Unlock()
			defer func() {
				s.connMu.Lock()
				if s.curConn == conn {
					s.curConn = nil
				}
				s.connMu.Unlock()
				_ = conn.Close()
			}()
			if !verifyDarwinPeerUID(conn, myUID) {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			var buf [16]byte
			n, rerr := conn.Read(buf[:])
			if rerr != nil && n == 0 {
				return
			}
			if strings.HasPrefix(string(buf[:n]), "OPEN") && onWake != nil {
				onWake()
			}
		}()
	}
}

func verifyDarwinPeerUID(conn net.Conn, wantUID uint32) bool {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Xucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return false
	}
	return sockErr == nil && cred != nil && cred.Uid == wantUID
}

func signalDarwinInstance(sockPath string) {
	for i := 0; i < 4; i++ {
		conn, err := net.DialTimeout("unix", sockPath, time.Second)
		if err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = conn.Write([]byte(darwinWakeCommand))
			_ = conn.Close()
			return
		}
		if i < 3 {
			time.Sleep(80 * time.Millisecond)
		}
	}
}

func resolveDarwinSocketPath(dataDir string) (string, error) {
	primary := filepath.Join(dataDir, "instance.sock")
	if len(primary) <= darwinMaxUnixSockPath {
		return primary, nil
	}

	norm := filepath.Clean(dataDir)
	if abs, err := filepath.Abs(norm); err == nil && abs != "" {
		norm = filepath.Clean(abs)
	}
	sum := sha256.Sum256([]byte(norm))
	tag := fmt.Sprintf("lp-%d-%s", os.Geteuid(), hex.EncodeToString(sum[:6]))

	for _, base := range []string{os.TempDir(), "/tmp"} {
		if base == "" {
			continue
		}
		dir := filepath.Join(base, tag)
		sock := filepath.Join(dir, "instance.sock")
		if len(sock) > darwinMaxUnixSockPath {
			continue
		}
		if err := ensurePrivateOwnedDir(dir); err == nil {
			return sock, nil
		}
	}
	return "", errors.New("无法创建受保护的本机单实例通信目录")
}

func ensurePrivateOwnedDir(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("实例通信目录类型非法")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return errors.New("实例通信目录归属异常")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	info2, err := os.Lstat(dir)
	if err != nil || info2.Mode().Perm()&0077 != 0 {
		return errors.New("实例通信目录权限不安全")
	}
	return nil
}

func (s *darwinInstance) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.connMu.Lock()
		s.closing = true
		active := s.curConn
		s.connMu.Unlock()
		if active != nil {
			_ = active.Close()
		}
		if s.listener != nil {
			_ = s.listener.Close()
		}
		if s.done != nil {
			<-s.done
		}
		// Remove sockPath BEFORE releasing flock so a newly starting instance
		// can never have its fresh socket deleted by an exiting process.
		if s.sockPath != "" {
			if st, err := os.Lstat(s.sockPath); err == nil && st.Mode()&os.ModeSocket != 0 {
				_ = os.Remove(s.sockPath)
			}
		}
		if s.lockFile != nil {
			_ = unix.Flock(int(s.lockFile.Fd()), unix.LOCK_UN)
			_ = s.lockFile.Close()
		}
	})
}
