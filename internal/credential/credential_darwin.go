//go:build darwin

package credential

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
)

const maxSecurityOutputBytes = 64 << 10

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = l.buf.Write(p[:rem])
		} else {
			_, _ = l.buf.Write(p)
		}
	}
	return len(p), nil
}

type execSecurityRunner struct{}

func (execSecurityRunner) Run(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, securityBinaryPath, args...)
	cmd.Env = envWithLCAllC(os.Environ())
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr limitedBuffer
	stdout.max = maxSecurityOutputBytes
	stderr.max = maxSecurityOutputBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), exitCode, err
}

func envWithLCAllC(base []string) []string {
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, "LC_ALL=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "LC_ALL=C")
}

// NewStore returns a macOS Keychain current-user credential store scoped to path.
// Only an explicitly empty path selects memory-only storage.
func NewStore(path string) Store {
	if path == "" {
		return memoryOnlyStore{}
	}
	if _, err := exec.LookPath(securityBinaryPath); err != nil {
		return unavailableStore{cause: err}
	}
	// Check invocation as well as execute permissions without accessing any keychain.
	ctx, cancel := context.WithTimeout(context.Background(), keychainCmdTimeout)
	defer cancel()
	if err := exec.CommandContext(ctx, securityBinaryPath, "help").Run(); err != nil {
		return unavailableStore{cause: err}
	}
	return newKeychainStore(path, execSecurityRunner{})
}
