package control

import (
	"context"
	"encoding/json"
	"net/http"

	"linkport/internal/contract"
)

func send(w http.ResponseWriter, value any) { _ = json.NewEncoder(w).Encode(value) }
func fail(w http.ResponseWriter, status int, err string) {
	failCode(w, status, "", err)
}
func failCode(w http.ResponseWriter, status int, code, err string) {
	w.WriteHeader(status)
	body := map[string]string{"error": err}
	if code != "" {
		body["code"] = code
	}
	send(w, body)
}

func (s *Server) setSessionCookie(w http.ResponseWriter, key string, age int) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    key,
		MaxAge:   age,
		Path:     "/",
		Secure:   s.secureCookies,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) setAppCookie(w http.ResponseWriter, key string, age int) {
	http.SetCookie(w, &http.Cookie{
		Name:     appCookieName,
		Value:    key,
		MaxAge:   age,
		Path:     "/",
		Secure:   s.secureCookies,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) unregisterRequest(id uint64) {
	s.mu.Lock()
	delete(s.activeReqs, id)
	s.mu.Unlock()
}

func (s *Server) collectCancelsLocked(match func(activeRequest) bool) []context.CancelFunc {
	var out []context.CancelFunc
	for id, ar := range s.activeReqs {
		if match(ar) {
			out = append(out, ar.Cancel)
			delete(s.activeReqs, id)
		}
	}
	return out
}

func cancelAll(cancels []context.CancelFunc) {
	for _, fn := range cancels {
		if fn != nil {
			fn()
		}
	}
}

// invalidateAppSessionLocked deletes a single subdomain app session and returns
// cancellation handles for all in-flight requests bound to it.
func (s *Server) invalidateAppSessionLocked(appHash string) []context.CancelFunc {
	if _, ok := s.appSessions[appHash]; ok {
		delete(s.appSessions, appHash)
	}
	return s.collectCancelsLocked(func(ar activeRequest) bool {
		return ar.AppSID == appHash
	})
}

// invalidateSessionLocked removes a main portal session along with any derived
// app sessions, SSO tickets, and active streaming requests. When disconnectNonDevice
// is true, leases and visitor grants tied solely to this session (not a DeviceID)
// are also disconnected.
func (s *Server) invalidateSessionLocked(sid string, disconnectNonDevice bool) ([]string, []context.CancelFunc) {
	var keys []string
	var cancels []context.CancelFunc
	delete(s.sessions, sid)
	for k, as := range s.appSessions {
		if as.MainSID == sid {
			delete(s.appSessions, k)
		}
	}
	for k, tk := range s.tickets {
		if tk.MainSID == sid {
			delete(s.tickets, k)
		}
	}
	cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
		return ar.MainSID == sid
	})...)
	if disconnectNonDevice {
		for id, cur := range s.leases {
			if cur.DeviceID == "" && cur.Session == sid {
				k, cn := s.disconnectLeaseLocked(id)
				keys = append(keys, k...)
				cancels = append(cancels, cn...)
			}
		}
		for gid, vg := range s.visitors {
			if vg.DeviceID == "" && vg.Session == sid {
				delete(s.visitors, gid)
				keys = append(keys, "visitor:"+gid)
			}
		}
	}
	return keys, cancels
}

func (s *Server) deviceAliveLocked(deviceID string, authEpoch uint64, owner string, now int64) bool {
	dev, ok := s.db.Devices[deviceID]
	if !ok || dev.AuthEpoch != authEpoch || dev.User != owner || now >= dev.IdleExpiresAt {
		return false
	}
	acct, exists := s.db.Accounts[owner]
	return exists && acct.Profile.Expires == 0
}

func (s *Server) sessionValidLocked(sid string, now int64) (session, bool) {
	sess, ok := s.sessions[sid]
	if !ok || now >= sess.Until {
		return session{}, false
	}
	if sess.User != "admin" {
		acct, exists := s.db.Accounts[sess.User]
		if !exists || acct.Profile.Expires != 0 {
			return session{}, false
		}
		if sess.DeviceID != "" && !s.deviceAliveLocked(sess.DeviceID, sess.AuthEpoch, sess.User, now) {
			return session{}, false
		}
	}
	return sess, true
}

func (s *Server) leaseAliveLocked(l lease, now int64) bool {
	if l.Token == "" || now >= l.Until {
		return false
	}
	if l.DeviceID != "" {
		return s.deviceAliveLocked(l.DeviceID, l.AuthEpoch, l.Owner, now)
	}
	sess, ok := s.sessions[l.Session]
	return ok && now < sess.Until && sess.User == l.Owner
}

func (s *Server) visitorAliveLocked(vg visitorGrant, now int64) bool {
	if vg.GrantID == "" || now >= vg.Until {
		return false
	}
	if vg.DeviceID != "" {
		return s.deviceAliveLocked(vg.DeviceID, vg.AuthEpoch, vg.User, now)
	}
	sess, ok := s.sessions[vg.Session]
	return ok && now < sess.Until && sess.User == vg.User
}

func (s *Server) ownsLeaseLocked(sess session, sid string, l lease) bool {
	if l.Owner != sess.User {
		return false
	}
	if l.DeviceID != "" {
		return sess.DeviceID != "" && sess.DeviceID == l.DeviceID && sess.AuthEpoch == l.AuthEpoch
	}
	return l.Session == sid
}

func (s *Server) ownsVisitorLocked(sess session, sid string, vg visitorGrant) bool {
	if vg.User != sess.User {
		return false
	}
	if vg.DeviceID != "" {
		return sess.DeviceID != "" && sess.DeviceID == vg.DeviceID && sess.AuthEpoch == vg.AuthEpoch
	}
	return vg.Session == sid
}

func canMutateConfig(sess session, now int64) bool {
	if sess.User == "admin" || sess.Kind == contract.SessionInteractive {
		return true
	}
	return sess.Kind == contract.SessionDevice && now < sess.ElevatedUntil
}

func (s *Server) disconnectLeaseLocked(serviceID string) ([]string, []context.CancelFunc) {
	var keys []string
	var cancels []context.CancelFunc
	if l, ok := s.leases[serviceID]; ok {
		delete(s.leases, serviceID)
		keys = append(keys, "lease:"+l.ID)
		leaseID := l.ID
		cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
			return ar.LeaseID == leaseID
		})...)
	}
	for gid, vg := range s.visitors {
		if vg.ServiceID == serviceID {
			delete(s.visitors, gid)
			keys = append(keys, "visitor:"+gid)
		}
	}
	return keys, cancels
}

func (s *Server) disconnectDeviceLocked(deviceID string) ([]string, []context.CancelFunc) {
	var keys []string
	var cancels []context.CancelFunc
	// Invalidate ALL sessions bound to this device (both SessionDevice and the
	// issuing desktop SessionInteractive) so a revoked desktop can never fall back
	// to its original interactive cookie to auto-recover tunnels.
	for sid, sess := range s.sessions {
		if sess.DeviceID == deviceID {
			k, c := s.invalidateSessionLocked(sid, false)
			keys = append(keys, k...)
			cancels = append(cancels, c...)
		}
	}
	for id, l := range s.leases {
		if l.DeviceID == deviceID {
			k, c := s.disconnectLeaseLocked(id)
			keys = append(keys, k...)
			cancels = append(cancels, c...)
		}
	}
	for gid, vg := range s.visitors {
		if vg.DeviceID == deviceID {
			delete(s.visitors, gid)
			keys = append(keys, "visitor:"+gid)
		}
	}
	return keys, cancels
}

// severUserLocked clears all in-memory sessions, app sessions, SSO tickets,
// leases, device bindings, visitors, and active requests for user.
// Caller must hold s.mu and execute the returned cancels/keys after unlocking.
func (s *Server) severUserLocked(user string) ([]string, []context.CancelFunc) {
	var disconnect []string
	var cancels []context.CancelFunc
	for id, v := range s.db.Services {
		if v.Owner == user {
			k, cn := s.disconnectLeaseLocked(id)
			disconnect = append(disconnect, k...)
			cancels = append(cancels, cn...)
		}
	}
	for id, l := range s.leases {
		if l.Owner == user {
			k, cn := s.disconnectLeaseLocked(id)
			disconnect = append(disconnect, k...)
			cancels = append(cancels, cn...)
		}
	}
	for devID, dev := range s.db.Devices {
		if dev.User == user {
			k, cn := s.disconnectDeviceLocked(devID)
			disconnect = append(disconnect, k...)
			cancels = append(cancels, cn...)
		}
	}
	for k, v := range s.sessions {
		if v.User == user {
			delete(s.sessions, k)
		}
	}
	for k, as := range s.appSessions {
		if as.User == user {
			delete(s.appSessions, k)
		}
	}
	for k, tk := range s.tickets {
		if tk.User == user {
			delete(s.tickets, k)
		}
	}
	for gid, vg := range s.visitors {
		if vg.User == user {
			delete(s.visitors, gid)
			disconnect = append(disconnect, "visitor:"+gid)
		}
	}
	cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
		return ar.User == user
	})...)
	return disconnect, cancels
}

func (s *Server) disconnectKeys(keys []string) {
	if len(keys) == 0 {
		return
	}
	s.mu.Lock()
	t := s.tunnel
	s.mu.Unlock()
	if t == nil {
		return
	}
	for _, k := range keys {
		t.Disconnect(k)
	}
}

func (s *Server) pruneExpiredTicketsLocked(now int64) {
	for k, tk := range s.tickets {
		if now >= tk.Until {
			delete(s.tickets, k)
		}
	}
}

func (s *Server) pruneExpiredAppSessionsLocked(now int64) []context.CancelFunc {
	var cancels []context.CancelFunc
	for k, as := range s.appSessions {
		if sess, ok := s.sessions[as.MainSID]; !ok || now >= sess.Until || now >= as.Until {
			cancels = append(cancels, s.invalidateAppSessionLocked(k)...)
		}
	}
	return cancels
}

func (s *Server) cleanLocked(now int64) ([]string, []context.CancelFunc) {
	var keys []string
	var cancels []context.CancelFunc

	for key, a := range s.throttle {
		if now >= a.until {
			delete(s.throttle, key)
		}
	}
	for k, sess := range s.sessions {
		if now >= sess.Until {
			dk, dc := s.invalidateSessionLocked(k, true)
			keys = append(keys, dk...)
			cancels = append(cancels, dc...)
		}
	}
	s.pruneExpiredTicketsLocked(now)
	cancels = append(cancels, s.pruneExpiredAppSessionsLocked(now)...)
	for id, l := range s.leases {
		if !s.leaseAliveLocked(l, now) {
			k, c := s.disconnectLeaseLocked(id)
			keys = append(keys, k...)
			cancels = append(cancels, c...)
		}
	}
	for gid, vg := range s.visitors {
		target, active := s.leases[vg.ServiceID]
		if !s.visitorAliveLocked(vg, now) || !active || !s.leaseAliveLocked(target, now) || target.ID != vg.LeaseID {
			delete(s.visitors, gid)
			keys = append(keys, "visitor:"+gid)
		}
	}
	// Defense in depth: cancel any orphaned activeRequest whose main session or
	// app session was removed or expired elsewhere.
	cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
		if ar.MainSID != "" {
			sess, ok := s.sessions[ar.MainSID]
			if !ok || now >= sess.Until {
				return true
			}
		}
		if ar.AppSID != "" {
			as, ok := s.appSessions[ar.AppSID]
			if !ok || now >= as.Until {
				return true
			}
		}
		return false
	})...)
	return keys, cancels
}

func (s *Server) checkThrottleLocked(key string, now int64) bool {
	entry, exists := s.throttle[key]
	if exists && entry.until != 0 && now >= entry.until {
		delete(s.throttle, key)
		entry = attempt{}
		exists = false
	}
	if !exists && len(s.throttle) >= maxThrottleEntries {
		for k, a := range s.throttle {
			if now >= a.until {
				delete(s.throttle, k)
			}
		}
		if len(s.throttle) >= maxThrottleEntries {
			var oldestKey string
			var oldestUntil int64
			for k, a := range s.throttle {
				if oldestKey == "" || a.until < oldestUntil {
					oldestKey = k
					oldestUntil = a.until
				}
			}
			if oldestKey != "" {
				delete(s.throttle, oldestKey)
			}
		}
	}
	if entry.n >= 12 {
		return false
	}
	if entry.until == 0 {
		entry.until = now + 60
	}
	entry.n++
	s.throttle[key] = entry
	return true
}

func (s *Server) countInteractiveSessionsLocked(now int64) int {
	n := 0
	for _, sess := range s.sessions {
		if sess.Kind == contract.SessionInteractive && sess.User != "admin" && now < sess.Until {
			n++
		}
	}
	return n
}
