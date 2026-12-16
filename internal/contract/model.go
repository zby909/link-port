// Package contract is shared between the portal server, desktop client, and roster CLI.
package contract

import (
	"fmt"
	"net/mail"
	"regexp"
	"strings"
)

const ControlURL = "https://stack-nest--app-q2-docker-app.zby909.top"

const (
	DefaultDomainPrefix = "lp-"
	MaxMessage          = 32 << 10
	LeaseLifetime       = 90 // seconds without heartbeat before lease expires
	ProtocolHTTP        = "http"
	ProtocolTCP         = "tcp"
)

var (
	aliasPattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,22}[a-z0-9]$`)
	handlePattern = regexp.MustCompile(`^[a-z][a-z0-9]{1,15}$`)
	idPattern     = regexp.MustCompile(`^[0-9a-f]{16}$`)
	dnsLabel      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	domainPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	affixPattern  = regexp.MustCompile(`^[a-z0-9-]{0,16}$`)
)

type Input struct {
	Name          string `json:"name,omitempty"`
	Handle        string `json:"handle,omitempty"`
	Password      string `json:"password,omitempty"`
	Code          string `json:"code,omitempty"`
	Ports         []int  `json:"ports,omitempty"`
	AllowAllPorts bool   `json:"allowAllPorts,omitempty"`
	Alias         string `json:"alias,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	Port          int    `json:"port,omitempty"`
	RewriteLocal  *bool  `json:"rewriteLocal,omitempty"`
	Shared        bool   `json:"shared,omitempty"`
	ID            string `json:"id,omitempty"`
	Lease         string `json:"lease,omitempty"`
	BindPort      int    `json:"bindPort,omitempty"`
}

type User struct {
	Name          string `json:"name"`
	Handle        string `json:"handle,omitempty"`
	Ports         []int  `json:"ports"`
	AllowAllPorts bool   `json:"allowAllPorts,omitempty"`
	Expires       int64  `json:"expires,omitempty"`
}

type Service struct {
	ID           string `json:"id"`
	Owner        string `json:"owner"`
	OwnerHandle  string `json:"ownerHandle,omitempty"`
	Alias        string `json:"alias"`
	Protocol     string `json:"protocol,omitempty"` // "http" or "tcp"
	Port         int    `json:"port"`
	RewriteLocal bool   `json:"rewriteLocal,omitempty"`
	Shared       bool   `json:"shared,omitempty"`
	// Runtime fields computed by control plane (not persisted as active state).
	Domain  string `json:"domain,omitempty"`
	URL     string `json:"url,omitempty"`
	Active  bool   `json:"active,omitempty"`
	Online  bool   `json:"online,omitempty"`
	Updated int64  `json:"updated,omitempty"`
}

func (s Service) EffectiveProtocol() string {
	if s.Protocol == ProtocolTCP {
		return ProtocolTCP
	}
	return ProtocolHTTP
}

func (s Service) Valid() bool {
	proto := s.EffectiveProtocol()
	return aliasPattern.MatchString(s.Alias) &&
		idPattern.MatchString(s.ID) &&
		s.Port >= 1 && s.Port <= 65535 &&
		(proto == ProtocolHTTP || proto == ProtocolTCP)
}

func (s Service) LocalAddress() string {
	return fmt.Sprintf("127.0.0.1:%d", s.Port)
}

func ValidEmail(name string) bool {
	if len(name) == 0 || len(name) > 150 || name != strings.ToLower(strings.TrimSpace(name)) {
		return false
	}
	addr, err := mail.ParseAddress(name)
	return err == nil && addr.Address == name
}

func ValidHandle(h string) bool {
	return handlePattern.MatchString(h)
}

func ValidAlias(a string) bool {
	return aliasPattern.MatchString(a)
}

func ValidDomain(d string) bool {
	return len(d) <= 253 && domainPattern.MatchString(d)
}

func ValidAffix(a string) bool {
	return affixPattern.MatchString(a)
}

// SanitizeHandle derives a DNS-safe handle from an email or label.
func SanitizeHandle(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if local, _, ok := strings.Cut(raw, "@"); ok {
		raw = local
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
		if b.Len() >= 14 {
			break
		}
	}
	s := b.String()
	for len(s) > 0 && (s[0] < 'a' || s[0] > 'z') {
		s = s[1:]
	}
	if len(s) < 2 {
		s = "u" + s
		if len(s) < 2 {
			s = "user"
		}
	}
	if len(s) > 16 {
		s = s[:16]
	}
	return s
}

// BuildDomain formats an independent 1st-level subdomain incorporating both the
// member handle and the service alias to avoid cross-member collisions.
func BuildDomain(prefix, handle, alias, suffix, domainBase string) string {
	if !ValidHandle(handle) || !ValidAlias(alias) || !ValidDomain(domainBase) {
		return ""
	}
	label := prefix + handle + "-" + alias + suffix
	if !dnsLabel.MatchString(label) || strings.HasPrefix(label, "stack-nest-") {
		return ""
	}
	full := label + "." + domainBase
	if len(full) > 253 {
		return ""
	}
	return full
}

type DomainPolicy struct {
	Base   string `json:"base"`
	Prefix string `json:"prefix"`
	Suffix string `json:"suffix"`
}

type Status struct {
	Me       User         `json:"me"`
	Members  []User       `json:"members"`
	Services []Service    `json:"services"`
	History  []string     `json:"history"`
	Domain   DomainPolicy `json:"domain"`
}

// Grant is issued to the publishing desktop client when claiming a service.
type Grant struct {
	Service    Service  `json:"service"`
	Lease      string   `json:"lease"`
	FRPUser    string   `json:"frpUser"`
	FRPToken   string   `json:"frpToken"`
	ProxyName  string   `json:"proxyName"`
	Domain     string   `json:"domain,omitempty"`
	SecretKey  string   `json:"secretKey,omitempty"`
	AllowUsers []string `json:"allowUsers,omitempty"`
}

// VisitorGrant is issued to a remote desktop client connecting to an online TCP service.
type VisitorGrant struct {
	Service    Service `json:"service"`
	GrantID    string  `json:"grantId"`
	FRPUser    string  `json:"frpUser"`
	FRPToken   string  `json:"frpToken"`
	ServerUser string  `json:"serverUser"`
	ServerName string  `json:"serverName"`
	SecretKey  string  `json:"secretKey"`
}
