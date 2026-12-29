// Package desktop implements the non-blocking background supervisor, desired-state
// reconciler, local console API, and configuration store for the LinkPort desktop app.
package desktop

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	Owner      string `json:"owner,omitempty"`
	TargetPort int    `json:"targetPort,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	BindPort   int    `json:"bindPort"` // Fixed port > 0 only for auto-restore
}

type Config struct {
	Version          int                        `json:"version"`
	Portal           string                     `json:"portal,omitempty"`
	LaunchOnStartup  bool                       `json:"launchOnStartup"`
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
	cfg, err := loadConfigStrict(path)
	if err != nil {
		return defaultConfig()
	}
	return cfg
}

func loadConfigStrict(path string) (Config, error) {
	cfg := defaultConfig()
	if path == "" {
		return cfg, nil
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return Config{}, err
	}
	if !info.Mode().IsRegular() {
		return Config{}, errors.New("配置文件路径不是普通文件")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	// Version must be explicitly present. A missing optional portal is valid
	// for legacy configs, but a malformed/empty explicit origin is not.
	var parsed struct {
		Config
		Portal json.RawMessage `json:"portal"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Config{}, err
	}
	if parsed.Version != 1 {
		return Config{}, errors.New("配置文件版本无效")
	}
	cfg = parsed.Config
	if parsed.Portal != nil {
		if err := json.Unmarshal(parsed.Portal, &cfg.Portal); err != nil || strings.TrimSpace(cfg.Portal) == "" {
			return Config{}, errors.New("配置文件中的控制台地址无效")
		}
	}
	if cfg.ApprovedPubs == nil {
		cfg.ApprovedPubs = map[string]ApprovedPub{}
	}
	if cfg.ApprovedVisitors == nil {
		cfg.ApprovedVisitors = map[string]ApprovedVisitor{}
	}
	return cfg, nil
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

// LoadSavedPortal reads the previously configured portal origin from config.json
// inside dataDir (if present).
func LoadSavedPortal(dataDir string) string {
	portal, _ := LoadSavedPortalStrict(dataDir)
	return portal
}

// LoadSavedPortalStrict distinguishes an absent preference from an unreadable
// config so startup never silently redirects credentials to another portal.
func LoadSavedPortalStrict(dataDir string) (string, error) {
	if dataDir == "" {
		return "", nil
	}
	cfg, err := loadConfigStrict(filepath.Join(dataDir, "config.json"))
	return cfg.Portal, err
}

// SavePreferredPortal persists an explicitly specified portal origin to
// config.json inside dataDir so subsequent launches without -portal continue
// targeting the user's self-hosted portal instead of reverting to any default.
// Refuses to silently clobber an unreadable, corrupt, symlink, or non-regular config.json.
func SavePreferredPortal(dataDir, portal string) error {
	if dataDir == "" || portal == "" {
		return nil
	}
	cfgPath := filepath.Join(dataDir, "config.json")
	cfg, err := loadConfigStrict(cfgPath)
	if err != nil {
		return err
	}
	if cfg.Portal == portal {
		return nil
	}
	cfg.Portal = portal
	return saveConfig(cfgPath, cfg)
}

type credBlockState struct {
	Version      int      `json:"version"`
	PortalOrigin string   `json:"portalOrigin,omitempty"`
	PendingClear bool     `json:"pendingClear,omitempty"`
	BlockedIDs   []string `json:"blockedDeviceIds,omitempty"`
}

const maxBlockedCredIDs = 16

func (s credBlockState) appliesTo(portal string) bool {
	return s.PortalOrigin == "" || samePortalOrigin(s.PortalOrigin, portal)
}

func (s credBlockState) isBlocked(deviceID string) bool {
	if deviceID == "" {
		return false
	}
	for _, id := range s.BlockedIDs {
		if id == deviceID {
			return true
		}
	}
	return false
}

func (s *credBlockState) addBlocked(deviceID string) {
	if deviceID == "" || s.isBlocked(deviceID) {
		return
	}
	s.BlockedIDs = append(s.BlockedIDs, deviceID)
	if len(s.BlockedIDs) > maxBlockedCredIDs {
		// Fail closed on capacity overflow: never silently evict an unconfirmed
		// blocked device ID without escalating to global PendingClear=true.
		s.BlockedIDs = s.BlockedIDs[len(s.BlockedIDs)-maxBlockedCredIDs:]
		s.PendingClear = true
		s.PortalOrigin = ""
	}
}

func credMarkerExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Lstat(path)
	return !os.IsNotExist(err)
}

// loadCredBlockState reads cred-state.json strictly fail-closed: only a missing
// file (os.ErrNotExist) or empty path returns an empty state with nil error;
// any non-regular/symlink path, read error, non-object JSON (including null/{}),
// or invalid version returns a non-nil error so callers refuse to auto-load
// persisted OS credentials.
func loadCredBlockState(path string) (credBlockState, error) {
	if path == "" {
		return credBlockState{Version: 1}, nil
	}
	info, lerr := os.Lstat(path)
	if lerr != nil {
		if os.IsNotExist(lerr) {
			return credBlockState{Version: 1}, nil
		}
		return credBlockState{}, lerr
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return credBlockState{}, errors.New("凭据防恢复状态路径不是普通文件")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return credBlockState{}, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return credBlockState{}, errors.New("凭据防恢复状态格式无效")
	}
	var st credBlockState
	if err := json.Unmarshal(trimmed, &st); err != nil {
		return credBlockState{}, err
	}
	if st.Version != 1 {
		return credBlockState{}, errors.New("凭据防恢复状态版本无效")
	}
	return st, nil
}

func saveCredBlockState(path string, st credBlockState) error {
	if path == "" {
		return nil
	}
	if !st.PendingClear && len(st.BlockedIDs) == 0 {
		err := os.Remove(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		dirInfo, derr := os.Stat(filepath.Dir(path))
		if derr != nil {
			if os.IsNotExist(derr) {
				return nil
			}
			return derr
		}
		if !dirInfo.IsDir() {
			return errors.New("凭据防恢复状态父路径不是目录")
		}
		return syncDirPath(filepath.Dir(path))
	}
	st.Version = 1
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0600)
}

// mergeCredBlockState merges a new block/pending-clear intent into cred-state.json
// without losing prior intents across portals. When existing state cannot be read
// or belongs to a different portal, PortalOrigin is cleared (global scope) and
// unreadable prior state forces PendingClear=true (strictly fail-closed).
func mergeCredBlockState(path, portal, deviceID string, forcePendingClear bool) error {
	st, err := loadCredBlockState(path)
	if err != nil {
		// Unreadable/corrupt prior state: stay strictly fail-closed globally
		// across all portals so an unknown portal's block intent is never lost.
		st = credBlockState{
			Version:      1,
			PortalOrigin: "",
			PendingClear: true,
		}
	} else {
		hasExisting := st.PendingClear || len(st.BlockedIDs) > 0
		if !hasExisting {
			st.PortalOrigin = portal
		} else if portal != "" && !st.appliesTo(portal) {
			// Existing state belonged to another portal; widen to global scope.
			st.PortalOrigin = ""
		}
	}
	if forcePendingClear {
		st.PendingClear = true
	}
	st.addBlocked(deviceID)
	return saveCredBlockState(path, st)
}

func samePortalOrigin(a, b string) bool {
	na := trimTrailingSlashes(a)
	nb := trimTrailingSlashes(b)
	if len(na) != len(nb) {
		return false
	}
	for i := 0; i < len(na); i++ {
		ca, cb := na[i], nb[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func trimTrailingSlashes(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func (c Config) Clone() Config {
	out := Config{
		Version:          c.Version,
		Portal:           c.Portal,
		LaunchOnStartup:  c.LaunchOnStartup,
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
