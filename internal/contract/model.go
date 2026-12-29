// Package contract is shared between the portal server, desktop client, and roster CLI.
package contract

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const ControlURL = "https://stack-nest--app-q2-docker-app.zby909.top"

const (
	DefaultDomainPrefix = "lp-"
	MaxMessage          = 32 << 10
	LeaseLifetime       = 90 // seconds without heartbeat before lease expires
	ProtocolHTTP        = "http"
	ProtocolTCP         = "tcp"
	StopReasonAdmin     = "admin"
	StopReasonUser      = "user"
	SessionInteractive  = "interactive"
	SessionDevice       = "device"
)

// Structured API error codes shared between control plane and desktop supervisor.
const (
	CodeDeskSessionExpired = "DESK_SESSION_EXPIRED"
	CodeSessionExpired     = "SESSION_EXPIRED"
	CodeDeviceRevoked      = "DEVICE_REVOKED"
	CodeDeviceExpired      = "DEVICE_EXPIRED"
	CodeMemberRevoked      = "MEMBER_REVOKED"
	CodeAdminStopped       = "ADMIN_STOPPED"
	CodeUserStopped        = "USER_STOPPED"
	CodeLeaseExpired       = "LEASE_EXPIRED"
	CodeLeaseConflict      = "LEASE_CONFLICT"
	CodeServiceDeleted     = "SERVICE_DELETED"
	// Deprecated: kept for wire compatibility with pre-3.2.1 clients; all loopback ports 1..65535 are allowed.
	CodePortNotAllowed      = "PORT_NOT_ALLOWED"
	CodeConfigChanged       = "CONFIG_CHANGED"
	CodeTxConflict          = "TX_CONFLICT"
	CodeTargetOffline       = "TARGET_OFFLINE"
	CodeTargetUnreachable   = "TARGET_UNREACHABLE"
	CodeTunnelProxyError    = "TUNNEL_PROXY_ERROR"
	CodeReauthRequired      = "REAUTH_REQUIRED"
	CodeStoppedNotPersisted = "STOPPED_NOT_PERSISTED"
	CodeRateLimited         = "RATE_LIMITED"
	CodeInvalidPassword     = "INVALID_PASSWORD"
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
	Name         string `json:"name,omitempty"`
	Handle       string `json:"handle,omitempty"`
	Password     string `json:"password,omitempty"`
	NewPassword  string `json:"newPassword,omitempty"`
	RevokeOthers *bool  `json:"revokeOthers,omitempty"`
	Code         string `json:"code,omitempty"`
	// Deprecated: kept for wire compatibility; ignored on invite/update.
	Ports           []int  `json:"ports,omitempty"`
	AllowAllPorts   bool   `json:"allowAllPorts,omitempty"`
	Alias           string `json:"alias,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	Port            int    `json:"port,omitempty"`
	RewriteLocal    *bool  `json:"rewriteLocal,omitempty"`
	Shared          bool   `json:"shared,omitempty"`
	ID              string `json:"id,omitempty"`
	Lease           string `json:"lease,omitempty"`
	BindPort        int    `json:"bindPort,omitempty"`
	DeviceID        string `json:"deviceId,omitempty"`
	DeviceToken     string `json:"deviceToken,omitempty"`
	DeviceName      string `json:"deviceName,omitempty"`
	RememberDevice  *bool  `json:"rememberDevice,omitempty"`
	Auto            bool   `json:"auto,omitempty"`
	AutoStart       *bool  `json:"autoStart,omitempty"`
	Scope           string `json:"scope,omitempty"` // "pub" or "visitor" for desktop autostart toggle
	ControlRevision uint64 `json:"controlRevision,omitempty"`
	RequestID       string `json:"requestId,omitempty"`
	Ticket          string `json:"ticket,omitempty"`
	LaunchOnStartup *bool  `json:"launchOnStartup,omitempty"`
	ExpectedVersion string `json:"expectedVersion,omitempty"`
	ExpectedSHA256  string `json:"expectedSha256,omitempty"`
}

type User struct {
	Name   string `json:"name"`
	Handle string `json:"handle,omitempty"`
	// Deprecated: kept for wire compatibility; members may use all loopback ports 1..65535.
	Ports         []int `json:"ports"`
	AllowAllPorts bool  `json:"allowAllPorts,omitempty"`
	Expires       int64 `json:"expires,omitempty"`
}

type Device struct {
	ID          string `json:"id"`
	Owner       string `json:"owner,omitempty"`
	Name        string `json:"name"`
	Created     int64  `json:"created"`
	LastUsed    int64  `json:"lastUsed"`
	IdleExpires int64  `json:"idleExpires"`
	Current     bool   `json:"current,omitempty"`
}

type Service struct {
	ID              string `json:"id"`
	Owner           string `json:"owner"`
	OwnerHandle     string `json:"ownerHandle,omitempty"`
	Alias           string `json:"alias"`
	Protocol        string `json:"protocol,omitempty"` // "http" or "tcp"
	Port            int    `json:"port"`
	RewriteLocal    bool   `json:"rewriteLocal,omitempty"`
	Shared          bool   `json:"shared,omitempty"`
	StopReason      string `json:"stopReason,omitempty"`      // "", "admin", "user"
	ControlRevision uint64 `json:"controlRevision,omitempty"` // increments on stop/resume/config change
	// Runtime fields computed by control plane (not persisted as active state).
	PublisherDeviceID   string `json:"publisherDeviceId,omitempty"`
	PublisherDeviceName string `json:"publisherDeviceName,omitempty"`
	Domain              string `json:"domain,omitempty"`
	URL                 string `json:"url,omitempty"`
	Active              bool   `json:"active,omitempty"`
	Online              bool   `json:"online,omitempty"`
	Updated             int64  `json:"updated,omitempty"`
}

func (s Service) EffectiveProtocol() string {
	if s.Protocol == ProtocolTCP {
		return ProtocolTCP
	}
	return ProtocolHTTP
}

func ValidProtocol(proto string) bool {
	return proto == "" || proto == ProtocolHTTP || proto == ProtocolTCP
}

func (s Service) Valid() bool {
	return aliasPattern.MatchString(s.Alias) &&
		idPattern.MatchString(s.ID) &&
		s.Port >= 1 && s.Port <= 65535 &&
		ValidProtocol(s.Protocol)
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

// ValidatePortalURL normalizes and validates a strict portal origin URL.
// When allowHTTP is false, only HTTPS origins without credentials, paths, query,
// or fragments are accepted.
func ValidatePortalURL(raw string, allowHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("控制台地址无效，仅支持纯 Origin（例如 https://example.com）")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (!allowHTTP || scheme != "http") {
		return "", errors.New("控制台地址必须使用 HTTPS")
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("控制台端口无效")
		}
		if (scheme == "https" && n == 443) || (scheme == "http" && n == 80) {
			port = ""
		}
	}
	if port != "" {
		return scheme + "://" + host + ":" + port, nil
	}
	return scheme + "://" + host, nil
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
	InstanceID          string       `json:"instanceId,omitempty"`
	AllowLegacyInstance bool         `json:"allowLegacyInstance,omitempty"`
	PersistWarning      string       `json:"persistWarning,omitempty"`
	Me                  User         `json:"me"`
	Members             []User       `json:"members"`
	Services            []Service    `json:"services"`
	Devices             []Device     `json:"devices,omitempty"`
	History             []string     `json:"history"`
	Domain              DomainPolicy `json:"domain"`
	SessionKind         string       `json:"sessionKind,omitempty"`
	DeviceID            string       `json:"deviceId,omitempty"`
	ElevatedUntil       int64        `json:"elevatedUntil,omitempty"`
}

// Grant is issued to the publishing desktop client when claiming a service.
type Grant struct {
	Service         Service  `json:"service"`
	LeaseID         string   `json:"leaseId,omitempty"`
	Lease           string   `json:"lease"`
	FRPUser         string   `json:"frpUser"`
	FRPToken        string   `json:"frpToken"`
	ProxyName       string   `json:"proxyName"`
	Domain          string   `json:"domain,omitempty"`
	SecretKey       string   `json:"secretKey,omitempty"`
	AllowUsers      []string `json:"allowUsers,omitempty"`
	ControlRevision uint64   `json:"controlRevision,omitempty"`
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
