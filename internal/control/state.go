package control

import (
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"linkport/internal/contract"
)

// isPristineEmptyState reports whether d is a freshly initialized, untouched
// instance containing zero accounts, services, or devices and exactly one
// "服务初始化" log line (the precondition required by /api/restore).
func isPristineEmptyState(d state) bool {
	return len(d.Accounts) == 0 && len(d.Services) == 0 && len(d.Devices) == 0 &&
		len(d.Log) == 1 && strings.HasSuffix(d.Log[0], "  服务初始化")
}

// migrateLoadedState upgrades persisted states from earlier LinkPort versions:
//   - Backfills InstanceID and marks AllowLegacyInstance=true for in-place upgrades
//     so existing 3.2.x desktop approvals can smoothly migrate once (while brand-new
//     and restored instances keep AllowLegacyInstance=false).
//   - Backfills missing handles, default protocols, and unrestricted loopback ports.
func (s *Server) migrateLoadedState() error {
	pristineEmpty := isPristineEmptyState(s.db)
	used := map[string]bool{}
	for _, a := range s.db.Accounts {
		if contract.ValidHandle(a.Profile.Handle) {
			used[a.Profile.Handle] = true
		}
	}
	instanceIDBackfilled := false
	otherChanged := false
	if strings.TrimSpace(s.db.InstanceID) == "" {
		s.db.InstanceID = random(8)
		s.db.AllowLegacyInstance = len(s.db.Accounts) > 0 || len(s.db.Services) > 0
		instanceIDBackfilled = true
	}
	for _, name := range slices.Sorted(maps.Keys(s.db.Accounts)) {
		a := s.db.Accounts[name]
		acctChanged := false
		if !contract.ValidHandle(a.Profile.Handle) {
			a.Profile.Handle = uniqueHandle(contract.SanitizeHandle(name), used)
			used[a.Profile.Handle] = true
			acctChanged = true
		}
		if !a.Profile.AllowAllPorts || len(a.Profile.Ports) > 0 {
			a.Profile.AllowAllPorts = true
			a.Profile.Ports = nil
			acctChanged = true
		}
		if acctChanged {
			s.db.Accounts[name] = a
			otherChanged = true
		}
	}
	for id, svc := range s.db.Services {
		norm, updated := normalizeLegacyService(svc)
		if updated {
			s.db.Services[id] = norm
			otherChanged = true
		}
	}
	if otherChanged {
		return s.save(s.db, "升级至 LinkPort "+contract.Version+" 数据格式")
	}
	if instanceIDBackfilled {
		if pristineEmpty {
			return s.saveQuiet()
		}
		return s.save(s.db, "升级至 LinkPort "+contract.Version+" 数据格式")
	}
	return nil
}

// normalizeLegacyService applies unified 2.x/3.0 -> 3.x defaults for services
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
	if v.StopReason != "" && v.StopReason != contract.StopReasonAdmin && v.StopReason != contract.StopReasonUser {
		v.StopReason = contract.StopReasonAdmin
		updated = true
	}
	return v, updated
}

func (s *Server) rebuildIndexesLocked() {
	idx := make(map[string]string, len(s.db.Services))
	for id, svc := range s.db.Services {
		if svc.EffectiveProtocol() != contract.ProtocolHTTP {
			continue
		}
		acct, ok := s.db.Accounts[svc.Owner]
		if !ok || acct.Profile.Handle == "" {
			continue
		}
		if d := s.domainFor(acct.Profile.Handle, svc.Alias); d != "" {
			idx[d] = id
		}
	}
	s.domainIndex = idx
}

func cloneState(d state) state {
	accts := make(map[string]account, len(d.Accounts))
	for k, a := range d.Accounts {
		a.Profile.Ports = slices.Clone(a.Profile.Ports)
		accts[k] = a
	}
	devs := maps.Clone(d.Devices)
	if devs == nil {
		devs = map[string]deviceRecord{}
	}
	svcs := maps.Clone(d.Services)
	if svcs == nil {
		svcs = map[string]contract.Service{}
	}
	return state{
		InstanceID:          d.InstanceID,
		AllowLegacyInstance: d.AllowLegacyInstance,
		Accounts:            accts,
		Services:            svcs,
		Devices:             devs,
		Log:                 slices.Clone(d.Log),
	}
}

func (s *Server) next() state {
	return cloneState(s.db)
}

func sanitizeSingleLine(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\x00' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func sanitizeDeviceName(raw string) string {
	clean := sanitizeSingleLine(raw)
	if clean == "" {
		return "LinkPort Desktop"
	}
	return truncateUTF8Bytes(clean, 64)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		if maxBytes <= 0 {
			return ""
		}
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

func withLogEvent(d state, event string) state {
	if d.Devices == nil {
		d.Devices = map[string]deviceRecord{}
	}
	line := time.Now().UTC().Format(time.RFC3339) + "  " + sanitizeSingleLine(event)
	line = truncateUTF8Bytes(line, 1024)
	d.Log = append([]string{line}, d.Log...)
	if len(d.Log) > 80 {
		d.Log = d.Log[:80]
	}
	return d
}
