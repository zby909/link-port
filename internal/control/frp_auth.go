package control

import (
	"fmt"
	"strings"
	"time"

	"linkport/internal/contract"
)

// AuthorizeLogin implements tunnel.Authorizer for frps OpLogin.
// Uses non-secret LeaseID/GrantID as ownerKey and validates explicit timestamps
// without extending lease TTLs (HTTP /api/heartbeat is the sole renewal source).
func (s *Server) AuthorizeLogin(user, token, clientAddr string) (string, bool, string) {
	if user == "" || token == "" || clientAddr == "" {
		return "", false, "missing credentials"
	}
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.leases {
		if l.FRPUser == user && equal(l.FRPToken, token) {
			if s.leaseAliveLocked(l, now) {
				return "lease:" + l.ID, true, ""
			}
			return "", false, "lease or session expired"
		}
	}
	for gid, vg := range s.visitors {
		if vg.FRPUser == user && equal(vg.FRPToken, token) {
			if !s.visitorAliveLocked(vg, now) {
				return "", false, "visitor grant expired"
			}
			l, active := s.leases[vg.ServiceID]
			if !active || !l.Online || !s.leaseAliveLocked(l, now) || l.ID != vg.LeaseID {
				return "", false, "target service offline"
			}
			svc, exists := s.db.Services[vg.ServiceID]
			if !exists || !s.canAccessServiceLocked(vg.User, svc) {
				return "", false, "service access revoked"
			}
			return "visitor:" + gid, true, ""
		}
	}
	return "", false, "invalid or expired tunnel token"
}

// AuthorizeNewProxy implements tunnel.Authorizer for frps OpNewProxy.
func (s *Server) AuthorizeNewProxy(user, token, proxyName, proxyType string, customDomains []string, hostRewrite, secretKey string, allowUsers []string, clientAddr string, supportsProxyError bool) (bool, string) {
	if user == "" || token == "" {
		return false, "missing credentials"
	}
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, l := range s.leases {
		if l.FRPUser != user || !equal(l.FRPToken, token) {
			continue
		}
		if !s.leaseAliveLocked(l, now) {
			return false, "lease or session expired"
		}
		svc, ok := s.db.Services[id]
		if !ok || svc.StopReason != "" {
			return false, "service stopped or removed"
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
			if hostRewrite != "" {
				wantHost := fmt.Sprintf("127.0.0.1:%d", svc.Port)
				if !svc.RewriteLocal || hostRewrite != wantHost {
					return false, "host rewrite policy mismatch"
				}
			}
		case contract.ProtocolTCP:
			if proxyType != "stcp" || !equal(secretKey, l.SecretKey) {
				return false, "tcp tunnel credentials mismatch"
			}
			// Enforce exact 1-element visitor principal list (never wildcard "*" or empty).
			if len(allowUsers) != len(l.AllowUsers) || len(allowUsers) != 1 || allowUsers[0] == "" || allowUsers[0] == "*" || allowUsers[0] != l.AllowUsers[0] {
				return false, "unauthorized allowUsers"
			}
		default:
			return false, "unsupported protocol"
		}
		l.SupportsProxyError = proxyType == contract.ProtocolHTTP && supportsProxyError
		l.Online = true
		l.Updated = now
		l.ConnGen++
		if clientAddr != "" {
			l.ActiveConn = clientAddr
		}
		s.leases[id] = l
		return true, ""
	}
	return false, "no matching publish lease"
}

// OnCloseProxy implements tunnel.Authorizer for frps OpCloseProxy.
func (s *Server) OnCloseProxy(user, token, proxyName, clientAddr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, l := range s.leases {
		if l.FRPUser == user && equal(l.FRPToken, token) && (proxyName == l.FRPUser+"."+l.ProxyName || proxyName == l.ProxyName) {
			if clientAddr != "" && l.ActiveConn != "" && l.ActiveConn != clientAddr {
				return
			}
			l.Online = false
			l.SupportsProxyError = false
			s.leases[id] = l
			return
		}
	}
}

// AuthorizePing implements tunnel.Authorizer for frps OpPing (validation only).
func (s *Server) AuthorizePing(user, token string) (bool, string) {
	return s.validateFRPClient(user, token)
}

// AuthorizeWorkConn implements tunnel.Authorizer for frps OpNewWorkConn (validation only).
func (s *Server) AuthorizeWorkConn(user, token string) (bool, string) {
	return s.validateFRPClient(user, token)
}

// AuthorizeUserConn enforces per-data-connection STCP visitor authorization using
// the gateway-generated transport tag mapped to a verified VisitorGrant.
func (s *Server) AuthorizeUserConn(proxyType, proxyName, remoteAddr string) (bool, string) {
	if proxyType != "stcp" {
		return true, ""
	}
	s.mu.Lock()
	t := s.tunnel
	s.mu.Unlock()
	if t == nil {
		return false, "tunnel unavailable"
	}
	ownerKey, ok := t.OwnerForConn(remoteAddr)
	if !ok || !strings.HasPrefix(ownerKey, "visitor:") {
		return false, "unverified visitor connection"
	}
	gid := strings.TrimPrefix(ownerKey, "visitor:")

	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	vg, exists := s.visitors[gid]
	if !exists || !s.visitorAliveLocked(vg, now) {
		return false, "visitor grant expired"
	}
	svc, ok := s.db.Services[vg.ServiceID]
	if !ok || svc.EffectiveProtocol() != contract.ProtocolTCP || svc.StopReason != "" {
		return false, "target service unavailable"
	}
	if !s.canAccessServiceLocked(vg.User, svc) {
		return false, "member access revoked"
	}
	l, active := s.leases[vg.ServiceID]
	if !active || !l.Online || !s.leaseAliveLocked(l, now) || l.ID != vg.LeaseID {
		return false, "target publish lease inactive"
	}
	expectedProxy := l.FRPUser + "." + l.ProxyName
	if proxyName != expectedProxy && proxyName != l.ProxyName {
		return false, "visitor target mismatch"
	}
	return true, ""
}

func (s *Server) validateFRPClient(user, token string) (bool, string) {
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.leases {
		if l.FRPUser == user && equal(l.FRPToken, token) {
			if s.leaseAliveLocked(l, now) {
				return true, ""
			}
			return false, "publish lease expired"
		}
	}
	for _, vg := range s.visitors {
		if vg.FRPUser == user && equal(vg.FRPToken, token) {
			if !s.visitorAliveLocked(vg, now) {
				return false, "visitor grant expired"
			}
			if l, ok := s.leases[vg.ServiceID]; ok && l.Online && s.leaseAliveLocked(l, now) && l.ID == vg.LeaseID {
				return true, ""
			}
			return false, "target service offline"
		}
	}
	return false, "tunnel authorization expired"
}
