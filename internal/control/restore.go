package control

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"linkport/internal/contract"
)

// initialRoster builds a pristine instance state from an encrypted backup.
// Every member starts inactive with a fresh single-use invitation verifier,
// and a brand-new InstanceID with AllowLegacyInstance=false forces all desktop
// clients to re-confirm auto-start approvals instead of inheriting another
// instance's authorization. Device tokens and runtime sessions are never restored.
func initialRoster(in contract.Roster, now int64) (state, error) {
	invalid := errors.New("成员、服务或授权数据不匹配")
	if len(in.Members) < 1 || len(in.Members) > 300 || len(in.Invitations) != len(in.Members) || len(in.History) > 80 {
		return state{}, invalid
	}
	d := state{
		InstanceID:          random(8),
		AllowLegacyInstance: false,
		Accounts:            map[string]account{},
		Services:            map[string]contract.Service{},
		Devices:             map[string]deviceRecord{},
		Log:                 slices.Clone(in.History),
	}
	usedHashes := map[string]bool{}
	usedHandles := map[string]bool{}
	aliases := map[string]map[string]bool{}
	for _, m := range in.Members {
		if !contract.ValidEmail(m.Name) || m.Expires != 0 {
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
		m.AllowAllPorts = true
		m.Ports = nil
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
		_, found := d.Accounts[v.Owner]
		_, duplicate := d.Services[v.ID]
		byName := aliases[v.Owner]
		if !contract.ValidProtocol(v.Protocol) {
			return state{}, invalid
		}
		if v.StopReason != "" && v.StopReason != contract.StopReasonAdmin && v.StopReason != contract.StopReasonUser {
			return state{}, invalid
		}
		origRev := v.ControlRevision
		v, _ = normalizeLegacyService(v)
		if origRev > 0 {
			v.ControlRevision = origRev + 1
		}
		if !found || duplicate || !v.Valid() || len(byName) >= 24 || byName[v.Alias] {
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
			StopReason:      v.StopReason,
			ControlRevision: v.ControlRevision,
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
	checkPermitted := func(now int64) (int, string, string) {
		sess, ok := s.sessions[sid]
		if !ok || sess.Until <= now {
			return 401, contract.CodeSessionExpired, "登录已过期"
		}
		if sess.User != "admin" {
			return 403, "", "仅管理员可操作"
		}
		if !isPristineEmptyState(s.db) || len(s.leases) != 0 {
			return 409, "", "仅限全新空实例，禁止覆盖现有数据"
		}
		return 0, "", ""
	}
	s.mu.Lock()
	status, code, msg := checkPermitted(time.Now().Unix())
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
	status, code, msg = checkPermitted(time.Now().Unix())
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

	st, errCode, errMsg, committed := s.commitPreparedTx(
		"restore",
		candidate,
		baseVer,
		checkPermitted,
		nil,
	)
	if !committed {
		if errCode == "TX_CONFLICT" {
			errCode = contract.CodeTxConflict
			errMsg = "实例状态已变更，请重试"
		}
		failCode(w, st, errCode, errMsg)
		return
	}
	send(w, map[string]int{"members": membersCount, "services": servicesCount})
}
