package desktop

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	maxLogFileSize = 2 << 20 // 2 MiB per log file
	maxLogBackups  = 2
	maxRingEntries = 100
)

// RingLogger writes sanitized diagnostic lines to a bounded rolling file and
// keeps the latest lines in memory for display in the local desktop console.
type RingLogger struct {
	mu      sync.Mutex
	dir     string
	path    string
	file    *os.File
	size    int64
	entries []string
}

func NewRingLogger(logDir string) *RingLogger {
	rl := &RingLogger{dir: logDir}
	if logDir != "" {
		_ = os.MkdirAll(logDir, 0700)
		rl.path = filepath.Join(logDir, "linkport.log")
		if f, err := os.OpenFile(rl.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); err == nil {
			rl.file = f
			if st, err := f.Stat(); err == nil {
				rl.size = st.Size()
			}
		}
	}
	return rl
}

func (l *RingLogger) Dir() string {
	return l.dir
}

func (l *RingLogger) Logf(format string, args ...any) {
	line := time.Now().Format("2006-01-02 15:04:05") + "  " + fmt.Sprintf(format, args...)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, line)
	if len(l.entries) > maxRingEntries {
		l.entries = l.entries[len(l.entries)-maxRingEntries:]
	}
	if l.file == nil {
		return
	}
	n, err := fmt.Fprintln(l.file, line)
	if err == nil {
		l.size += int64(n)
		if l.size >= maxLogFileSize {
			l.rotateLocked()
		}
	}
}

func (l *RingLogger) rotateLocked() {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	for i := maxLogBackups; i >= 1; i-- {
		dst := fmt.Sprintf("%s.%d", l.path, i)
		src := l.path
		if i > 1 {
			src = fmt.Sprintf("%s.%d", l.path, i-1)
		}
		_ = os.Remove(dst)
		_ = os.Rename(src, dst)
	}
	if f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); err == nil {
		l.file = f
		l.size = 0
	}
}

func (l *RingLogger) Recent(limit int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 || limit > len(l.entries) {
		limit = len(l.entries)
	}
	out := make([]string, limit)
	// Return newest first for UI display.
	for i := 0; i < limit; i++ {
		out[i] = l.entries[len(l.entries)-1-i]
	}
	return out
}

func (l *RingLogger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}
