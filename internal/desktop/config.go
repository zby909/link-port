// Package desktop implements the non-blocking background supervisor, desired-state
// reconciler, local console API, and configuration store for the LinkPort desktop app.
package desktop

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

type ApprovedPub struct {
	ServiceID       string `json:"serviceId"`
	Alias           string `json:"alias,omitempty"`
	Portal          string `json:"portal"`
	Account         string `json:"account"`
	InstanceID      string `json:"instanceId,omitempty"`
	LocalPort       int    `json:"localPort"`
	Protocol        string `json:"protocol"`
	Shared          bool   `json:"shared"`
	RewriteLocal    bool   `json:"rewriteLocal"`
	ControlRevision uint64 `json:"controlRevision"`
}

type ApprovedVisitor struct {
	ServiceID  string `json:"serviceId"`
	Alias      string `json:"alias,omitempty"`
	Portal     string `json:"portal"`
	Account    string `json:"account"`
	InstanceID string `json:"instanceId,omitempty"`
	BindPort   int    `json:"bindPort"` // Fixed port > 0 only for auto-restore
}

type Config struct {
	Version          int                        `json:"version"`
	Portal           string                     `json:"portal,omitempty"`
	LaunchOnStartup  bool                       `json:"launchOnStartup"`
	StartMinimized   bool                       `json:"startMinimized"`
	ApprovedPubs     map[string]ApprovedPub     `json:"approvedPubs,omitempty"`
	ApprovedVisitors map[string]ApprovedVisitor `json:"approvedVisitors,omitempty"`
}

func DefaultDataDir() string {
	if base := os.Getenv("LOCALAPPDATA"); base != "" {
		return filepath.Join(base, "LinkPort")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "LinkPort")
	}
	return filepath.Join(os.TempDir(), "LinkPort")
}

func defaultConfig() Config {
	return Config{
		Version:          1,
		ApprovedPubs:     map[string]ApprovedPub{},
		ApprovedVisitors: map[string]ApprovedVisitor{},
	}
}

func loadConfig(path string) Config {
	cfg := defaultConfig()
	if path == "" {
		return cfg
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return defaultConfig()
	}
	if cfg.ApprovedPubs == nil {
		cfg.ApprovedPubs = map[string]ApprovedPub{}
	}
	if cfg.ApprovedVisitors == nil {
		cfg.ApprovedVisitors = map[string]ApprovedVisitor{}
	}
	cfg.Version = 1
	return cfg
}

var syncDirHook func(dir string) error

func syncDirPath(dir string) error {
	if syncDirHook != nil {
		return syncDirHook(dir)
	}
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

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDirPath(dir)
}

func saveConfig(path string, cfg Config) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0600)
}

func (c Config) Clone() Config {
	out := Config{
		Version:          c.Version,
		Portal:           c.Portal,
		LaunchOnStartup:  c.LaunchOnStartup,
		StartMinimized:   c.StartMinimized,
		ApprovedPubs:     make(map[string]ApprovedPub, len(c.ApprovedPubs)),
		ApprovedVisitors: make(map[string]ApprovedVisitor, len(c.ApprovedVisitors)),
	}
	for k, v := range c.ApprovedPubs {
		out.ApprovedPubs[k] = v
	}
	for k, v := range c.ApprovedVisitors {
		out.ApprovedVisitors[k] = v
	}
	return out
}
