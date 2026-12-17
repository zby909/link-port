package control

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"linkport/internal/contract"
)

var errNotExist = os.ErrNotExist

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

// commitAtomicFile atomically replaces path with a previously prepared temp file.
func commitAtomicFile(tmp, path string) error {
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if runtime.GOOS != "windows" {
		if df, err := os.Open(filepath.Dir(path)); err == nil {
			_ = df.Sync()
			_ = df.Close()
		}
	}
	return nil
}

func abortAtomicFile(tmp string) {
	if tmp != "" {
		_ = os.Remove(tmp)
	}
}

func atomicWriteFile(path string, data []byte) error {
	tmp, err := prepareAtomicFile(path, data)
	if err != nil {
		return err
	}
	return commitAtomicFile(tmp, path)
}

// normalizeLegacyService applies unified 2.x/3.0 -> 3.1 defaults for services
// whose Protocol or ControlRevision fields were omitted in older persisted data.
func normalizeLegacyService(v contract.Service) (contract.Service, bool) {
	updated := false
	if v.Protocol == "" {
		v.Protocol = contract.ProtocolHTTP
		v.RewriteLocal = true
		updated = true
	}
	if v.ControlRevision == 0 {
		v.ControlRevision = 1
		updated = true
	}
	return v, updated
}

// initialRoster builds a pristine instance state from an encrypted backup.
// Every member starts inactive with a fresh single-use invitation verifier.
// Device tokens and runtime sessions are intentionally never restored.
func initialRoster(in contract.Roster, now int64) (state, error) {
	invalid := errors.New("成员、服务或授权数据不匹配")
	if len(in.Members) < 1 || len(in.Members) > 300 || len(in.Invitations) != len(in.Members) || len(in.History) > 80 {
		return state{}, invalid
	}
	d := state{
		Accounts: map[string]account{},
		Services: map[string]contract.Service{},
		Devices:  map[string]deviceRecord{},
		Log:      slices.Clone(in.History),
	}
	usedHashes := map[string]bool{}
	usedHandles := map[string]bool{}
	aliases := map[string]map[string]bool{}
	for _, m := range in.Members {
		if !contract.ValidEmail(m.Name) || m.Expires != 0 {
			return state{}, invalid
		}
		if !m.AllowAllPorts && (len(m.Ports) < 1 || len(m.Ports) > 32) {
			return state{}, invalid
		}
		if _, exists := d.Accounts[m.Name]; exists {
			return state{}, invalid
		}
		hash := in.Invitations[m.Name]
		raw, e := hex.DecodeString(hash)
		if e != nil || len(raw) != 32 || usedHashes[hash] || hex.EncodeToString(raw) != hash {
			return state{}, invalid
		}
		usedHashes[hash] = true
		for _, port := range m.Ports {
			if port < 1 || port > 65535 {
				return state{}, invalid
			}
		}
		if m.AllowAllPorts {
			m.Ports = nil
		} else {
			slices.Sort(m.Ports)
			m.Ports = slices.Compact(m.Ports)
		}
		handle := strings.ToLower(strings.TrimSpace(m.Handle))
		if handle == "" {
			handle = uniqueHandle(contract.SanitizeHandle(m.Name), usedHandles)
		} else if !contract.ValidHandle(handle) || usedHandles[handle] {
			return state{}, invalid
		}
		usedHandles[handle] = true
		m.Handle = handle
		m.Expires = now + 86400
		d.Accounts[m.Name] = account{Profile: m, Invitation: hash}
		aliases[m.Name] = map[string]bool{}
	}
	for _, v := range in.Services {
		a, found := d.Accounts[v.Owner]
		_, duplicate := d.Services[v.ID]
		byName := aliases[v.Owner]
		if !contract.ValidProtocol(v.Protocol) {
			return state{}, invalid
		}
		v, _ = normalizeLegacyService(v)
		portOK := a.Profile.AllowAllPorts || slices.Contains(a.Profile.Ports, v.Port)
		if !found || duplicate || !v.Valid() || len(byName) >= 24 || byName[v.Alias] || !portOK {
			return state{}, invalid
		}
		byName[v.Alias] = true
		d.Services[v.ID] = contract.Service{
			Owner:           v.Owner,
			ID:              v.ID,
			Alias:           v.Alias,
			Protocol:        v.Protocol,
			Port:            v.Port,
			RewriteLocal:    v.RewriteLocal,
			Shared:          v.Shared,
			ControlRevision: 1,
		}
	}
	for _, line := range d.Log {
		if len(line) > 1024 || strings.ContainsAny(line, "\x00\r\n") {
			return state{}, invalid
		}
	}
	return d, nil
}

func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		failCode(w, 401, contract.CodeSessionExpired, "请先登录")
		return
	}
	sid := digest(c.Value)
	checkPermitted := func() (int, string, string) {
		sess, ok := s.sessions[sid]
		if !ok || sess.Until <= time.Now().Unix() {
			return 401, contract.CodeSessionExpired, "登录已过期"
		}
		if sess.User != "admin" {
			return 403, "", "仅管理员可操作"
		}
		if len(s.db.Accounts) != 0 || len(s.db.Services) != 0 || len(s.db.Devices) != 0 || len(s.leases) != 0 || len(s.db.Log) != 1 || !strings.HasSuffix(s.db.Log[0], "  服务初始化") {
			return 409, "", "仅限全新空实例，禁止覆盖现有数据"
		}
		return 0, "", ""
	}
	s.mu.Lock()
	status, code, msg := checkPermitted()
	s.mu.Unlock()
	if status != 0 {
		failCode(w, status, code, msg)
		return
	}
	var in contract.Roster
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(&struct{}{}) != io.EOF {
		fail(w, 400, "迁移数据格式错误")
		return
	}
	d, err := initialRoster(in, time.Now().Unix())
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	s.mu.Lock()
	status, code, msg = checkPermitted()
	if status != 0 {
		s.mu.Unlock()
		failCode(w, status, code, msg)
		return
	}
	baseVer := s.stateVer
	candidate := withLogEvent(d, "管理员恢复成员与服务，等待重新激活")
	membersCount := len(candidate.Accounts)
	servicesCount := len(candidate.Services)
	s.mu.Unlock()

	tmpPath, err := s.prepareStateDiskLocked(candidate)
	if err != nil {
		fail(w, 500, "无法写入数据目录")
		return
	}

	s.mu.Lock()
	status, code, msg = checkPermitted()
	if status != 0 {
		s.mu.Unlock()
		abortAtomicFile(tmpPath)
		failCode(w, status, code, msg)
		return
	}
	if s.stateVer != baseVer {
		s.mu.Unlock()
		abortAtomicFile(tmpPath)
		failCode(w, 409, contract.CodeTxConflict, "实例状态已变更，请重试")
		return
	}
	if err := commitAtomicFile(tmpPath, s.path); err != nil {
		s.mu.Unlock()
		fail(w, 500, "无法写入数据目录")
		return
	}
	s.publishStateLocked(candidate)
	s.mu.Unlock()
	send(w, map[string]int{"members": membersCount, "services": servicesCount})
}
