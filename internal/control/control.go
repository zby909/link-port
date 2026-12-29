package control

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
)

type account struct {
	Profile                contract.User
	Salt, Hash, Invitation string
	PasswordRevision       uint64 `json:",omitempty"`
}

type deviceRecord struct {
	ID            string
	User          string
	Name          string
	TokenHash     string
	CreatedAt     int64
	LastUsedAt    int64
	IdleExpiresAt int64
	AuthEpoch     uint64
}

type state struct {
	InstanceID          string                      `json:",omitempty"`
	AllowLegacyInstance bool                        `json:",omitempty"`
	Accounts            map[string]account          `json:"Accounts"`
	Services            map[string]contract.Service `json:"Services"`
	Devices             map[string]deviceRecord     `json:"Devices"`
	Log                 []string                    `json:"Log"`
}

type session struct {
	User          string
	Kind          string // contract.SessionInteractive or contract.SessionDevice
	DeviceID      string
	AuthEpoch     uint64
	Until         int64
	ElevatedUntil int64
}

type appSession struct {
	User      string
	MainSID   string
	ServiceID string
	Domain    string
	Until     int64
}

type ssoTicket struct {
	MainSID   string
	User      string
	ServiceID string
	Domain    string
	Next      string
	Until     int64
}

type lease struct {
	ID                 string
	Owner              string
	Token              string
	Session            string
	DeviceID           string
	AuthEpoch          uint64
	RequestID          string
	FRPUser            string
	FRPToken           string
	ProxyName          string
	Domain             string
	SecretKey          string
	AllowUsers         []string
	ConnGen            uint64
	ActiveConn         string
	SupportsProxyError bool // HTTP only, negotiated on each FRP connection
	Until              int64
	Updated            int64
	Online             bool
}

type visitorGrant struct {
	GrantID   string
	ServiceID string
	LeaseID   string
	User      string
	Session   string
	DeviceID  string
	AuthEpoch uint64
	FRPUser   string
	FRPToken  string
	Until     int64
}

type activeRequest struct {
	Cancel    context.CancelFunc
	MainSID   string
	AppSID    string
	User      string
	ServiceID string
	LeaseID   string
}

type attempt struct {
	n     int
	until int64
}

type Server struct {
	mu               sync.Mutex
	saveMu           sync.Mutex
	stateVer         uint64
	renamedVer       uint64
	durableVer       uint64
	persistDirty     bool
	persistErr       string
	persistFailures  int
	lastPersistRetry int64
	db               state
	path             string
	adminHash        string
	sessions         map[string]session
	appSessions      map[string]appSession
	tickets          map[string]ssoTicket
	leases           map[string]lease
	visitors         map[string]visitorGrant
	domainIndex      map[string]string
	activeReqs       map[uint64]activeRequest
	nextReqID        uint64
	auth             chan struct{}
	throttle         map[string]attempt
	tunnel           *tunnel.Server
	publicBase       string
	publicHost       string
	publicScheme     string
	secureCookies    bool
	domainBase       string
	domainPrefix     string
	domainSuffix     string
	edgeKey          string
	devicesDirty     bool
	lastDevFlush     int64
	shuttingDown     bool

	// Optional hooks for deterministic disk-failure testing.
	prepareFileFn func(path string, data []byte) (string, error)
	renameFileFn  func(tmp, path string) error
	syncDirFn     func(dir string) error
}

const (
	cookieName         = "__Host-linkport"
	appCookieName      = "__Host-lp-app"
	duration           = 12 * 60 * 60
	deviceIdleLifetime = 30 * 24 * 60 * 60
	elevateLifetime    = 15 * 60
	maxDevicesPerUser  = 8
	maxInteractiveSess = 1024
	maxThrottleEntries = 4096
)

func digest(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func password(s, salt string) string {
	h, err := pbkdf2.Key(sha256.New, s, []byte(salt), 600000, 32)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(h)
}
func random(n int) string    { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }
func equal(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func New(path, adminHash string) (*Server, error) {
	adminHash = strings.ToLower(strings.TrimSpace(adminHash))
	if b, e := hex.DecodeString(adminHash); e != nil || len(b) != 32 {
		return nil, errors.New("set the SHA-256 verifier for the admin account")
	}
	s := &Server{
		path:          path,
		adminHash:     adminHash,
		sessions:      map[string]session{},
		appSessions:   map[string]appSession{},
		tickets:       map[string]ssoTicket{},
		leases:        map[string]lease{},
		visitors:      map[string]visitorGrant{},
		domainIndex:   map[string]string{},
		activeReqs:    map[uint64]activeRequest{},
		auth:          make(chan struct{}, 4),
		throttle:      map[string]attempt{},
		publicBase:    contract.ControlURL,
		publicScheme:  "https",
		secureCookies: true,
		domainPrefix:  contract.DefaultDomainPrefix,
		db: state{
			Accounts: map[string]account{},
			Services: map[string]contract.Service{},
			Devices:  map[string]deviceRecord{},
		},
	}
	if err := s.Configure(contract.ControlURL, "", contract.DefaultDomainPrefix, "", ""); err != nil {
		return nil, err
	}
	if err := ensureDir(path); err != nil {
		return nil, err
	}
	data, err := readStateFile(path)
	if errors.Is(err, errNotExist) {
		// Assign a fresh InstanceID before saving so a brand-new empty instance
		// keeps exactly one "服务初始化" log entry (required by /api/restore) and
		// never trusts legacy desktop approvals lacking an InstanceID.
		s.db.InstanceID = random(8)
		s.db.AllowLegacyInstance = false
		err = s.save(s.db, "服务初始化")
	} else if err == nil {
		err = json.Unmarshal(data, &s.db)
	}
	if err == nil && (s.db.Accounts == nil || s.db.Services == nil) {
		err = errors.New("invalid state")
	}
	if err == nil {
		if s.db.Devices == nil {
			s.db.Devices = map[string]deviceRecord{}
		}
		err = s.migrateLoadedState()
	}
	if err == nil {
		s.rebuildIndexesLocked()
	}
	return s, err
}

func uniqueHandle(base string, used map[string]bool) string {
	if !used[base] && contract.ValidHandle(base) {
		return base
	}
	for i := 2; i < 10000; i++ {
		suffix := fmt.Sprintf("%d", i)
		prefix := base
		if len(prefix)+len(suffix) > 16 {
			prefix = prefix[:16-len(suffix)]
		}
		cand := prefix + suffix
		if !used[cand] && contract.ValidHandle(cand) {
			return cand
		}
	}
	return "u" + random(4)
}

func deriveDomainBase(host string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(host)), ".")
	if len(parts) < 3 {
		return ""
	}
	cand := strings.Join(parts[1:], ".")
	if contract.ValidDomain(cand) {
		return cand
	}
	return ""
}

// Configure sets the public portal origin, dynamic subdomain policy, and optional
// edge proxy key (for Cloudflare Worker fallback). Must be called before serving.
func (s *Server) Configure(base, domainBase, prefix, suffix, edgeKey string) error {
	return s.configure(base, domainBase, prefix, suffix, edgeKey, false)
}

// ConfigureTestHTTP allows local loopback HTTP origins in integration tests.
func (s *Server) ConfigureTestHTTP(base, domainBase, prefix string) error {
	return s.configure(base, domainBase, prefix, "", "", true)
}

func (s *Server) configure(base, domainBase, prefix, suffix, edgeKey string, allowHTTP bool) error {
	if strings.TrimSpace(base) == "" {
		base = contract.ControlURL
	}
	normalizedBase, err := contract.ValidatePortalURL(base, allowHTTP)
	if err != nil {
		return errors.New("invalid LINKPORT_BASE")
	}
	scheme, rest, _ := strings.Cut(normalizedBase, "://")
	hostOnly := hostWithoutPort(rest)

	domainBase = strings.ToLower(strings.TrimSpace(domainBase))
	if domainBase == "" {
		domainBase = deriveDomainBase(hostOnly)
	}
	if domainBase == "" || !contract.ValidDomain(domainBase) {
		return errors.New("invalid LINKPORT_DOMAIN_BASE")
	}
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	suffix = strings.ToLower(strings.TrimSpace(suffix))
	if prefix == "-" {
		prefix = ""
	} else if prefix == "" && suffix == "" {
		prefix = contract.DefaultDomainPrefix
	}
	if !contract.ValidAffix(prefix) || !contract.ValidAffix(suffix) {
		return errors.New("invalid LINKPORT_DOMAIN_PREFIX or LINKPORT_DOMAIN_SUFFIX")
	}
	if edgeKey != "" && len(edgeKey) < 32 {
		return errors.New("LINKPORT_EDGE_KEY must be at least 32 characters")
	}
	s.mu.Lock()
	s.publicBase = normalizedBase
	s.publicHost = hostOnly
	s.publicScheme = scheme
	s.secureCookies = scheme == "https"
	s.domainBase = domainBase
	s.domainPrefix = prefix
	s.domainSuffix = suffix
	s.edgeKey = edgeKey
	s.rebuildIndexesLocked()
	s.mu.Unlock()
	return nil
}

// StartTunnel boots the embedded frps engine bound to this control server.
func (s *Server) StartTunnel() error {
	srv, err := tunnel.StartServer(s)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.tunnel = srv
	s.mu.Unlock()
	return nil
}

// SetShuttingDown marks the portal as draining so /healthz immediately fails readiness.
func (s *Server) SetShuttingDown() {
	s.mu.Lock()
	s.shuttingDown = true
	s.mu.Unlock()
}

func (s *Server) Close() error {
	s.mu.Lock()
	s.shuttingDown = true
	t := s.tunnel
	s.tunnel = nil
	cancels := s.collectCancelsLocked(func(activeRequest) bool { return true })
	var snap state
	var ver uint64
	hasSnap := false
	if s.devicesDirty || s.persistDirty || s.durableVer < s.stateVer {
		snap, ver = s.stageQuietSnapshotLocked()
		hasSnap = true
	}
	s.mu.Unlock()
	cancelAll(cancels)
	var flushErr error
	if hasSnap {
		if err := s.commitSnapshot(snap, ver); err != nil {
			log.Printf("final state flush failed: %v", err)
			flushErr = err
		}
	}
	if t != nil {
		if err := t.Close(); err != nil && flushErr == nil {
			return err
		}
	}
	return flushErr
}

func (s *Server) domainFor(handle, alias string) string {
	return contract.BuildDomain(s.domainPrefix, handle, alias, s.domainSuffix, s.domainBase)
}

func (s *Server) serviceViewLocked(v contract.Service, now int64) contract.Service {
	return s.serviceViewForLocked(v, now, "", false)
}

// Device identity is derived only from a live lease, never from a stored service.
func (s *Server) serviceViewForLocked(v contract.Service, now int64, viewer string, admin bool) contract.Service {
	v.PublisherDeviceID, v.PublisherDeviceName = "", ""
	a := s.db.Accounts[v.Owner]
	v.OwnerHandle = a.Profile.Handle
	v.Protocol = v.EffectiveProtocol()
	if v.Protocol == contract.ProtocolHTTP && a.Profile.Handle != "" {
		v.Domain = s.domainFor(a.Profile.Handle, v.Alias)
		if v.Domain != "" {
			v.URL = s.publicScheme + "://" + v.Domain + "/"
		}
	}
	if current, ok := s.leases[v.ID]; ok && s.leaseAliveLocked(current, now) {
		v.Active = true
		v.Online = current.Online
		v.Updated = current.Updated
		if (admin || viewer == v.Owner) && current.Owner == v.Owner && current.DeviceID != "" {
			v.PublisherDeviceID = current.DeviceID
			v.PublisherDeviceName = s.db.Devices[current.DeviceID].Name
		}
	}
	return v
}
