package control

import (
	"slices"
	"time"

	"linkport/internal/contract"
)

// AuthorizeLogin implements tunnel.Authorizer for frps OpLogin.
func (s *Server) AuthorizeLogin(user, token, clientAddr string) (string, bool, string) {
	if user == "" || token == "" {
		return "", false, "missing credentials"
	}
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, l := range s.leases {
		if l.FRPUser == user && equal(l.FRPToken, token) && now < l.Until {
			if _, ok := s.sessions[l.Session]; ok {
				return "lease:" + id, true, ""
			}
		}
	}
	for gid, vg := range s.visitors {
		if vg.FRPUser == user && equal(vg.FRPToken, token) && now < vg.Until {
			if _, ok := s.sessions[vg.Session]; ok {
				if l, active := s.leases[vg.ServiceID]; active && l.Online {
					return "visitor:" + gid, true, ""
				}
			}
		}
	}
	return "", false, "invalid or expired tunnel token"
}

// AuthorizeNewProxy implements tunnel.Authorizer for frps OpNewProxy.
func (s *Server) AuthorizeNewProxy(user, token, proxyName, proxyType string, customDomains []string, secretKey string, allowUsers []string) (bool, string) {
	if user == "" || token == "" {
		return false, "missing credentials"
	}
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, l := range s.leases {
		if l.FRPUser != user || !equal(l.FRPToken, token) || now >= l.Until {
			continue
		}
		if _, ok := s.sessions[l.Session]; !ok {
			return false, "session expired"
		}
		svc, ok := s.db.Services[id]
		if !ok {
			return false, "service removed"
		}
		expectedName := l.FRPUser + "." + l.ProxyName
		if proxyName != expectedName {
			return false, "proxy name mismatch"
		}
		switch svc.EffectiveProtocol() {
		case contract.ProtocolHTTP:
			if proxyType != "http" || len(customDomains) != 1 || customDomains[0] != l.Domain {
				return false, "domain or protocol mismatch"
			}
		case contract.ProtocolTCP:
			if proxyType != "stcp" || !equal(secretKey, l.SecretKey) {
				return false, "tcp tunnel credentials mismatch"
			}
			for _, u := range allowUsers {
				if !slices.Contains(l.AllowUsers, u) {
					return false, "unauthorized allowUsers"
				}
			}
		default:
			return false, "unsupported protocol"
		}
		l.Online = true
		l.Updated = now
		l.Until = now + contract.LeaseLifetime
		s.leases[id] = l
		return true, ""
	}
	return false, "no matching publish lease"
}

// OnCloseProxy implements tunnel.Authorizer for frps OpCloseProxy.
func (s *Server) OnCloseProxy(user, token, proxyName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, l := range s.leases {
		if l.FRPUser == user && equal(l.FRPToken, token) && (proxyName == l.FRPUser+"."+l.ProxyName || proxyName == l.ProxyName) {
			l.Online = false
			s.leases[id] = l
			return
		}
	}
}

// AuthorizePing implements tunnel.Authorizer for frps OpPing.
func (s *Server) AuthorizePing(user, token string) (bool, string) {
	return s.touchFRPClient(user, token)
}

// AuthorizeWorkConn implements tunnel.Authorizer for frps OpNewWorkConn.
func (s *Server) AuthorizeWorkConn(user, token string) (bool, string) {
	return s.touchFRPClient(user, token)
}

func (s *Server) touchFRPClient(user, token string) (bool, string) {
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, l := range s.leases {
		if l.FRPUser == user && equal(l.FRPToken, token) && now < l.Until {
			if _, ok := s.sessions[l.Session]; ok {
				l.Until = now + contract.LeaseLifetime
				s.leases[id] = l
				return true, ""
			}
		}
	}
	for gid, vg := range s.visitors {
		if vg.FRPUser == user && equal(vg.FRPToken, token) && now < vg.Until {
			if _, ok := s.sessions[vg.Session]; ok {
				if l, ok := s.leases[vg.ServiceID]; ok && l.Online {
					vg.Until = now + contract.LeaseLifetime
					s.visitors[gid] = vg
					return true, ""
				}
			}
		}
	}
	return false, "tunnel authorization expired"
}
