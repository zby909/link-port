//go:build darwin

package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDarwinSingleInstanceAndWakeSocket(t *testing.T) {
	// Test both normal short path and >96-byte fallback path.
	cases := []struct {
		name string
		dir  string
	}{
		{
			name: "standard",
			dir:  t.TempDir(),
		},
		{
			name: "long-path-fallback",
			dir:  filepath.Join(t.TempDir(), strings.Repeat("nested-dir-", 10)),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			woke := make(chan struct{}, 2)
			inst1, already1, err := acquireDarwinSingleInstance(tc.dir, func() {
				woke <- struct{}{}
			})
			if err != nil || already1 || inst1 == nil {
				t.Fatalf("first acquire failed: inst=%v already=%v err=%v", inst1, already1, err)
			}
			defer inst1.Close()

			// Second instance must detect alreadyRunning and wake the first.
			inst2, already2, err := acquireDarwinSingleInstance(tc.dir, nil)
			if err != nil || !already2 || inst2 != nil {
				t.Fatalf("second acquire unexpected: inst=%v already=%v err=%v", inst2, already2, err)
			}
			select {
			case <-woke:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for wake signal from second instance")
			}

			// After closing first instance, a new instance must acquire cleanly.
			inst1.Close()
			inst3, already3, err := acquireDarwinSingleInstance(tc.dir, nil)
			if err != nil || already3 || inst3 == nil {
				t.Fatalf("re-acquire after close failed: inst=%v already=%v err=%v", inst3, already3, err)
			}
			inst3.Close()
		})
	}
}
