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
	"io"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
)

type account struct {
	Profile                contract.User
	Salt, Hash, Invitation string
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
	Accounts map[string]account
	Services map[string]contract.Service
	Devices  map[string]deviceRecord
	Log      []string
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
	ID         string
	Owner      string
	Token      string
	Session    string
	DeviceID   string
	AuthEpoch  uint64
	RequestID  string
	FRPUser    string
	FRPToken   string
	ProxyName  string
	Domain     string
	SecretKey  string
	AllowUsers []string
	ConnGen    uint64
	ActiveConn string
	Until      int64
	Updated    int64
	Online     bool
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
	mu            sync.Mutex
	saveMu        sync.Mutex
	stateVer      uint64
	savedVer      uint64
	db            state
	path          string
	adminHash     string
	sessions      map[string]session
	appSessions   map[string]appSession
	tickets       map[string]ssoTicket
	leases        map[string]lease
	visitors      map[string]visitorGrant
	domainIndex   map[string]string
	activeReqs    map[uint64]activeRequest
	nextReqID     uint64
	auth          chan struct{}
	throttle      map[string]attempt
	tunnel        *tunnel.Server
	publicBase    string
	publicHost    string
	publicScheme  string
	secureCookies bool
	domainBase    string
	domainPrefix  string
	domainSuffix  string
	edgeKey       string
	devicesDirty  bool
	lastDevFlush  int64
	shuttingDown  bool
}

const (
	cookieName         = "__Host-linkport"
	appCookieName      = "__Host-lp-app"
	duration           = 12 * 60 * 60
	deviceIdleLifetime = 30 * 24 * 60 * 60
	elevateLifetime    = 15 * 60
	maxDevicesPerUser  = 8
	maxInteractiveSess = 1024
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

// migrateLoadedState backfills missing handles and default protocols for states
// upgraded from LinkPort 2.x.
func (s *Server) migrateLoadedState() error {
	used := map[string]bool{}
	for _, a := range s.db.Accounts {
		if contract.ValidHandle(a.Profile.Handle) {
			used[a.Profile.Handle] = true
		}
	}
	changed := false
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
			changed = true
		}
	}
	for id, svc := range s.db.Services {
		norm, updated := normalizeLegacyService(svc)
		if updated {
			s.db.Services[id] = norm
			changed = true
		}
	}
	if changed {
		return s.save(s.db, "升级至 LinkPort 3.1 数据格式")
	}
	return nil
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
	if s.devicesDirty {
		snap, ver = s.stageQuietSnapshotLocked()
		hasSnap = true
	}
	s.mu.Unlock()
	cancelAll(cancels)
	if hasSnap {
		_ = s.commitSnapshot(snap, ver)
	}
	if t != nil {
		return t.Close()
	}
	return nil
}

func (s *Server) domainFor(handle, alias string) string {
	return contract.BuildDomain(s.domainPrefix, handle, alias, s.domainSuffix, s.domainBase)
}

func (s *Server) serviceViewLocked(v contract.Service, now int64) contract.Service {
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
	}
	return v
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
		Accounts: accts,
		Services: svcs,
		Devices:  devs,
		Log:      slices.Clone(d.Log),
	}
}

func (s *Server) next() state {
	return cloneState(s.db)
}

func withLogEvent(d state, event string) state {
	if d.Devices == nil {
		d.Devices = map[string]deviceRecord{}
	}
	d.Log = append([]string{time.Now().UTC().Format(time.RFC3339) + "  " + event}, d.Log...)
	if len(d.Log) > 80 {
		d.Log = d.Log[:80]
	}
	return d
}

// prepareStateDiskLocked marshals and fsyncs snap to a temporary file without
// replacing s.path yet. Caller MUST hold s.saveMu and MUST NOT hold s.mu.
func (s *Server) prepareStateDiskLocked(snap state) (string, error) {
	if snap.Devices == nil {
		snap.Devices = map[string]deviceRecord{}
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	return prepareAtomicFile(s.path, data)
}

// writeStateDiskLocked marshals and atomically persists snap. Caller MUST hold s.saveMu
// and MUST NOT hold s.mu.
func (s *Server) writeStateDiskLocked(snap state) error {
	if snap.Devices == nil {
		snap.Devices = map[string]deviceRecord{}
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	return atomicWriteFile(s.path, data)
}

// publishStateLocked publishes a disk-committed candidate into s.db while
// preserving any concurrent device LastUsedAt/IdleExpiresAt renewals for
// surviving devices (same DeviceID + AuthEpoch). Caller MUST hold both
// s.saveMu (outer) and s.mu (inner).
func (s *Server) publishStateLocked(d state) {
	if d.Devices == nil {
		d.Devices = map[string]deviceRecord{}
	}
	stillDirty := false
	for devID, liveDev := range s.db.Devices {
		candDev, exists := d.Devices[devID]
		if !exists || candDev.AuthEpoch != liveDev.AuthEpoch {
			continue
		}
		if liveDev.LastUsedAt > candDev.LastUsedAt {
			candDev.LastUsedAt = liveDev.LastUsedAt
			stillDirty = true
		}
		if liveDev.IdleExpiresAt > candDev.IdleExpiresAt {
			candDev.IdleExpiresAt = liveDev.IdleExpiresAt
			stillDirty = true
		}
		d.Devices[devID] = candDev
	}
	s.db = d
	s.devicesDirty = stillDirty
	if !stillDirty {
		s.lastDevFlush = time.Now().Unix()
	}
	s.stateVer++
	s.savedVer = s.stateVer
	s.rebuildIndexesLocked()
}

func (s *Server) stageStateLocked(d state, event string) (state, uint64) {
	d = withLogEvent(d, event)
	s.db = d
	s.devicesDirty = false
	s.lastDevFlush = time.Now().Unix()
	s.stateVer++
	s.rebuildIndexesLocked()
	return cloneState(d), s.stateVer
}

func (s *Server) stageQuietSnapshotLocked() (state, uint64) {
	if s.db.Devices == nil {
		s.db.Devices = map[string]deviceRecord{}
	}
	s.devicesDirty = false
	s.lastDevFlush = time.Now().Unix()
	s.stateVer++
	return cloneState(s.db), s.stateVer
}

// commitSnapshot serializes emergency/quiet disk persistence outside s.mu and uses
// monotonic state versions so an older snapshot can never overwrite a newer state.
func (s *Server) commitSnapshot(snap state, ver uint64) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if ver <= s.savedVer {
		return nil
	}
	if err := s.writeStateDiskLocked(snap); err != nil {
		return err
	}
	s.savedVer = ver
	return nil
}

// save is used only during New() initialization before serving concurrent traffic.
func (s *Server) save(d state, event string) error {
	snap, ver := s.stageStateLocked(d, event)
	return s.commitSnapshot(snap, ver)
}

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

func (s *Server) deviceAliveLocked(deviceID string, authEpoch uint64, owner string, now int64) bool {
	dev, ok := s.db.Devices[deviceID]
	if !ok || dev.AuthEpoch != authEpoch || dev.User != owner || now >= dev.IdleExpiresAt {
		return false
	}
	acct, exists := s.db.Accounts[owner]
	return exists && acct.Profile.Expires == 0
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
			delete(s.sessions, sid)
			oldSID := sid
			cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
				return ar.MainSID == oldSID
			})...)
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

func (s *Server) pruneExpiredAppSessionsLocked(now int64) {
	for k, as := range s.appSessions {
		if sess, ok := s.sessions[as.MainSID]; !ok || now >= sess.Until || now >= as.Until {
			delete(s.appSessions, k)
		}
	}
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
			delete(s.sessions, k)
			expiredSID := k
			cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
				return ar.MainSID == expiredSID
			})...)
		}
	}
	s.pruneExpiredTicketsLocked(now)
	for k, as := range s.appSessions {
		if sess, ok := s.sessions[as.MainSID]; !ok || now >= sess.Until || now >= as.Until {
			delete(s.appSessions, k)
			expiredApp := k
			cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
				return ar.AppSID == expiredApp
			})...)
		}
	}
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
	return keys, cancels
}

// Expire periodically sweeps expired sessions/leases/grants and delegates device
// LastUsedAt persistence to a dedicated non-blocking background flusher so slow
// disk I/O can NEVER stall connection expiration or stream cancellation.
func (s *Server) Expire(ctx context.Context) {
	flushCh := make(chan struct{}, 1)
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		for {
			select {
			case <-ctx.Done():
				return
			case <-flushCh:
				if !s.saveMu.TryLock() {
					continue
				}
				now := time.Now().Unix()
				s.mu.Lock()
				var snap state
				shouldWrite := s.devicesDirty && now-s.lastDevFlush >= 300
				if shouldWrite {
					snap = cloneState(s.db)
					s.devicesDirty = false
					s.lastDevFlush = now
				}
				s.mu.Unlock()
				if shouldWrite {
					if err := s.writeStateDiskLocked(snap); err != nil {
						log.Printf("flush device timestamps: %v", err)
						s.mu.Lock()
						s.devicesDirty = true
						s.mu.Unlock()
					}
				}
				s.saveMu.Unlock()
			}
		}
	}()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			select {
			case <-flushDone:
			case <-time.After(2 * time.Second):
			}
			return
		case nowT := <-ticker.C:
			now := nowT.Unix()
			s.mu.Lock()
			keys, cancels := s.cleanLocked(now)
			needFlush := s.devicesDirty && now-s.lastDevFlush >= 300
			s.mu.Unlock()
			cancelAll(cancels)
			s.disconnectKeys(keys)
			if needFlush {
				select {
				case flushCh <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (s *Server) checkThrottleLocked(key string, now int64) bool {
	entry := s.throttle[key]
	if entry.until != 0 && now >= entry.until {
		delete(s.throttle, key)
		entry = attempt{}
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

func (s *Server) login(w http.ResponseWriter, in contract.Input, now int64) {
	select {
	case s.auth <- struct{}{}:
		defer func() { <-s.auth }()
	default:
		failCode(w, 429, contract.CodeRateLimited, "请稍后登录")
		return
	}
	denied := func() { fail(w, 401, "账号、密码或邀请码无效") }
	if len(in.Password) < 12 || len(in.Password) > 256 {
		denied()
		return
	}
	s.mu.Lock()
	a, exists := s.db.Accounts[in.Name]
	if exists || in.Name == "admin" {
		if !s.checkThrottleLocked(in.Name, now) {
			s.mu.Unlock()
			failCode(w, 429, contract.CodeRateLimited, "尝试次数过多，请稍后重试")
			return
		}
	}
	s.mu.Unlock()

	activate := in.Code != ""
	var salt, hash string
	if in.Name == "admin" {
		if activate || !equal(s.adminHash, digest(in.Password)) {
			denied()
			return
		}
	} else if activate {
		if !exists || a.Profile.Expires <= now || !equal(a.Invitation, digest(in.Code)) {
			denied()
			return
		}
		salt = random(16)
		hash = password(in.Password, salt)
	} else {
		computed := password(in.Password, a.Salt)
		if !exists || a.Profile.Expires != 0 || a.Hash == "" || !equal(a.Hash, computed) {
			denied()
			return
		}
	}

	if activate {
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
	}

	var txCandidate state
	var txBaseVer uint64
	hasTxCandidate := false

	s.mu.Lock()
	if in.Name != "admin" {
		check, ok := s.db.Accounts[in.Name]
		if !ok || check.Hash != a.Hash || check.Invitation != a.Invitation {
			s.mu.Unlock()
			denied()
			return
		}
		if s.countInteractiveSessionsLocked(now) >= maxInteractiveSess {
			s.mu.Unlock()
			fail(w, 429, "在线会话已满")
			return
		}
		if activate {
			a.Invitation = ""
			a.Profile.Expires = 0
			a.Salt = salt
			a.Hash = hash
			d := s.next()
			d.Accounts[in.Name] = a
			txCandidate = withLogEvent(d, "激活成员  "+in.Name)
			txBaseVer = s.stateVer
			hasTxCandidate = true
		}
	}
	if !hasTxCandidate {
		delete(s.throttle, in.Name)
		key := random(32)
		s.sessions[digest(key)] = session{
			User:  in.Name,
			Kind:  contract.SessionInteractive,
			Until: now + duration,
		}
		s.mu.Unlock()
		s.setSessionCookie(w, key, duration)
		send(w, map[string]bool{"ok": true})
		return
	}
	s.mu.Unlock()

	tmpPath, err := s.prepareStateDiskLocked(txCandidate)
	if err != nil {
		log.Printf("save state: %v", err)
		fail(w, 500, "无法写入数据目录")
		return
	}

	s.mu.Lock()
	if s.stateVer != txBaseVer {
		s.mu.Unlock()
		abortAtomicFile(tmpPath)
		failCode(w, 409, contract.CodeTxConflict, "账号状态已变更，请重试")
		return
	}
	if err := commitAtomicFile(tmpPath, s.path); err != nil {
		s.mu.Unlock()
		log.Printf("commit state: %v", err)
		fail(w, 500, "无法写入数据目录")
		return
	}
	s.publishStateLocked(txCandidate)
	delete(s.throttle, in.Name)
	key := random(32)
	s.sessions[digest(key)] = session{
		User:  in.Name,
		Kind:  contract.SessionInteractive,
		Until: now + duration,
	}
	s.mu.Unlock()

	s.setSessionCookie(w, key, duration)
	send(w, map[string]bool{"ok": true})
}

func (s *Server) deviceAuth(w http.ResponseWriter, in contract.Input, now int64) {
	devID := strings.TrimSpace(in.DeviceID)
	devToken := strings.TrimSpace(in.DeviceToken)
	if len(devID) < 8 || len(devID) > 64 || len(devToken) < 32 || len(devToken) > 256 {
		failCode(w, 401, contract.CodeDeviceRevoked, "设备凭证无效")
		return
	}
	tokHash := digest(devToken)

	s.mu.Lock()
	if !s.checkThrottleLocked("dev:"+devID, now) {
		s.mu.Unlock()
		failCode(w, 429, contract.CodeRateLimited, "设备认证过于频繁，请稍后重试")
		return
	}
	dev, exists := s.db.Devices[devID]
	if !exists || !equal(dev.TokenHash, tokHash) {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeDeviceRevoked, "设备授权已被撤销或无效，请重新登录")
		return
	}
	if now >= dev.IdleExpiresAt {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeDeviceExpired, "设备授权已长期未使用而过期，请重新登录")
		return
	}
	acct, ok := s.db.Accounts[dev.User]
	if !ok || acct.Profile.Expires != 0 {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeMemberRevoked, "成员账号已失效")
		return
	}

	// Replace any previous device-kind session for this exact DeviceID without
	// disconnecting leases owned by this DeviceID.
	for oldSID, oldSess := range s.sessions {
		if oldSess.Kind == contract.SessionDevice && oldSess.DeviceID == dev.ID {
			delete(s.sessions, oldSID)
		}
	}
	dev.LastUsedAt = now
	dev.IdleExpiresAt = now + deviceIdleLifetime
	s.db.Devices[devID] = dev
	s.devicesDirty = true
	delete(s.throttle, "dev:"+devID)

	key := random(32)
	expires := now + duration
	s.sessions[digest(key)] = session{
		User:      dev.User,
		Kind:      contract.SessionDevice,
		DeviceID:  dev.ID,
		AuthEpoch: dev.AuthEpoch,
		Until:     expires,
	}
	handle := acct.Profile.Handle
	user := dev.User
	s.mu.Unlock()

	s.setSessionCookie(w, key, duration)
	send(w, map[string]any{
		"ok":       true,
		"user":     user,
		"handle":   handle,
		"deviceId": devID,
		"expires":  expires,
	})
}

func (s *Server) deviceElevate(w http.ResponseWriter, sid string, in contract.Input, now int64) {
	select {
	case s.auth <- struct{}{}:
		defer func() { <-s.auth }()
	default:
		failCode(w, 429, contract.CodeRateLimited, "请稍后重试")
		return
	}
	if len(in.Password) < 12 || len(in.Password) > 256 {
		fail(w, 401, "密码无效")
		return
	}
	s.mu.Lock()
	sess, ok := s.sessions[sid]
	if !ok || now >= sess.Until {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期")
		return
	}
	if sess.User == "admin" {
		s.mu.Unlock()
		send(w, map[string]any{"ok": true, "elevatedUntil": now + elevateLifetime})
		return
	}
	if !s.checkThrottleLocked("elev:"+sess.User, now) {
		s.mu.Unlock()
		failCode(w, 429, contract.CodeRateLimited, "尝试次数过多，请稍后重试")
		return
	}
	acct, exists := s.db.Accounts[sess.User]
	s.mu.Unlock()

	if !exists || acct.Profile.Expires != 0 || !equal(acct.Hash, password(in.Password, acct.Salt)) {
		fail(w, 401, "密码验证失败")
		return
	}

	s.mu.Lock()
	cur, ok := s.sessions[sid]
	if !ok || now >= cur.Until || cur.User != sess.User {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期")
		return
	}
	until := now + elevateLifetime
	cur.ElevatedUntil = until
	s.sessions[sid] = cur
	delete(s.throttle, "elev:"+sess.User)
	s.mu.Unlock()

	send(w, map[string]any{"ok": true, "elevatedUntil": until})
}

func (s *Server) changePassword(w http.ResponseWriter, sid string, in contract.Input, now int64) {
	select {
	case s.auth <- struct{}{}:
		defer func() { <-s.auth }()
	default:
		failCode(w, 429, contract.CodeRateLimited, "请稍后重试")
		return
	}
	if len(in.Password) < 12 || len(in.Password) > 256 {
		failCode(w, 403, contract.CodeInvalidPassword, "当前密码不正确")
		return
	}
	if len(in.NewPassword) < 12 || len(in.NewPassword) > 256 {
		fail(w, 400, "新密码长度需为 12 至 256 位")
		return
	}
	if in.NewPassword == in.Password {
		fail(w, 400, "新密码不能与当前密码相同")
		return
	}

	s.mu.Lock()
	sess, ok := s.sessions[sid]
	if !ok || now >= sess.Until {
		if ok {
			delete(s.sessions, sid)
		}
		s.mu.Unlock()
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期，请重新登录")
		return
	}
	user := sess.User
	if user == "admin" {
		s.mu.Unlock()
		fail(w, 403, "管理员密码由环境变量 LINKPORT_ADMIN_SHA256 控制，请在部署平台修改")
		return
	}
	if !s.checkThrottleLocked("pwd:"+user, now) {
		s.mu.Unlock()
		failCode(w, 429, contract.CodeRateLimited, "尝试次数过多，请稍后重试")
		return
	}
	acct, exists := s.db.Accounts[user]
	if !exists || acct.Profile.Expires != 0 {
		delete(s.sessions, sid)
		s.mu.Unlock()
		failCode(w, 401, contract.CodeMemberRevoked, "成员账号已失效")
		return
	}
	s.mu.Unlock()

	computed := password(in.Password, acct.Salt)
	if acct.Hash == "" || !equal(acct.Hash, computed) {
		failCode(w, 403, contract.CodeInvalidPassword, "当前密码不正确")
		return
	}

	newSalt := random(16)
	newHash := password(in.NewPassword, newSalt)
	revokeOthers := true
	if in.RevokeOthers != nil {
		revokeOthers = *in.RevokeOthers
	}

	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	s.mu.Lock()
	curSess, stillOK := s.sessions[sid]
	if !stillOK || now >= curSess.Until || curSess.User != user {
		s.mu.Unlock()
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期，请重新登录")
		return
	}
	curAcct, stillExists := s.db.Accounts[user]
	if !stillExists || curAcct.Profile.Expires != 0 || curAcct.Hash != acct.Hash {
		s.mu.Unlock()
		failCode(w, 409, contract.CodeTxConflict, "账号状态已变更，请重试")
		return
	}
	keepDev := curSess.DeviceID
	d := s.next()
	curAcct.Salt = newSalt
	curAcct.Hash = newHash
	curAcct.Invitation = ""
	d.Accounts[user] = curAcct
	if revokeOthers {
		for devID, dev := range d.Devices {
			if dev.User == user && (keepDev == "" || devID != keepDev) {
				delete(d.Devices, devID)
			}
		}
	}
	logMsg := "修改密码  " + user
	if revokeOthers {
		logMsg += "（已注销其他会话与设备）"
	}
	txCandidate := withLogEvent(d, logMsg)
	txBaseVer := s.stateVer
	s.mu.Unlock()

	tmpPath, err := s.prepareStateDiskLocked(txCandidate)
	if err != nil {
		log.Printf("save password: %v", err)
		fail(w, 500, "无法写入数据目录")
		return
	}

	commitNow := time.Now().Unix()
	var (
		disconnect []string
		cancels    []context.CancelFunc
		revSess    int
		revDev     int
		newKey     string
		maxAge     int
	)
	s.mu.Lock()
	curSess, stillOK = s.sessions[sid]
	if !stillOK || commitNow >= curSess.Until || curSess.User != user {
		s.mu.Unlock()
		abortAtomicFile(tmpPath)
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期，请重新登录")
		return
	}
	if s.stateVer != txBaseVer {
		s.mu.Unlock()
		abortAtomicFile(tmpPath)
		failCode(w, 409, contract.CodeTxConflict, "并发操作冲突，请重试")
		return
	}
	prevDevices := s.db.Devices
	if err := commitAtomicFile(tmpPath, s.path); err != nil {
		s.mu.Unlock()
		log.Printf("commit password: %v", err)
		fail(w, 500, "无法写入数据目录")
		return
	}
	s.publishStateLocked(txCandidate)
	delete(s.throttle, "pwd:"+user)

	// Rotate the active session cookie and elevate after verifying the current password.
	newKey = random(32)
	newSID := digest(newKey)
	delete(s.sessions, sid)
	curSess.ElevatedUntil = commitNow + elevateLifetime
	s.sessions[newSID] = curSess
	for k, as := range s.appSessions {
		if as.MainSID == sid {
			as.MainSID = newSID
			s.appSessions[k] = as
		}
	}
	for k, tk := range s.tickets {
		if tk.MainSID == sid {
			tk.MainSID = newSID
			s.tickets[k] = tk
		}
	}
	for id, l := range s.leases {
		if l.Session == sid {
			l.Session = newSID
			s.leases[id] = l
		}
	}
	for gid, vg := range s.visitors {
		if vg.Session == sid {
			vg.Session = newSID
			s.visitors[gid] = vg
		}
	}
	for id, ar := range s.activeReqs {
		if ar.MainSID == sid {
			ar.MainSID = newSID
			s.activeReqs[id] = ar
		}
	}

	if revokeOthers {
		keepDev = curSess.DeviceID
		for devID, dev := range prevDevices {
			if dev.User == user && (keepDev == "" || devID != keepDev) {
				revDev++
				k, cn := s.disconnectDeviceLocked(devID)
				disconnect = append(disconnect, k...)
				cancels = append(cancels, cn...)
			}
		}
		for k, other := range s.sessions {
			if other.User != user || k == newSID {
				continue
			}
			if keepDev != "" && other.DeviceID == keepDev {
				continue
			}
			delete(s.sessions, k)
			revSess++
		}
		for k, as := range s.appSessions {
			if as.User != user {
				continue
			}
			if _, alive := s.sessions[as.MainSID]; !alive {
				delete(s.appSessions, k)
			}
		}
		for k, tk := range s.tickets {
			if tk.User != user {
				continue
			}
			if _, alive := s.sessions[tk.MainSID]; !alive {
				delete(s.tickets, k)
			}
		}
		for id, l := range s.leases {
			if l.Owner != user {
				continue
			}
			if l.DeviceID != "" && l.DeviceID == keepDev {
				continue
			}
			if l.DeviceID == "" && l.Session == newSID {
				continue
			}
			k, cn := s.disconnectLeaseLocked(id)
			disconnect = append(disconnect, k...)
			cancels = append(cancels, cn...)
		}
		for gid, vg := range s.visitors {
			if vg.User != user {
				continue
			}
			if vg.DeviceID != "" && vg.DeviceID == keepDev {
				continue
			}
			if vg.DeviceID == "" && vg.Session == newSID {
				continue
			}
			delete(s.visitors, gid)
			disconnect = append(disconnect, "visitor:"+gid)
		}
		cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
			if ar.User != user {
				return false
			}
			_, alive := s.sessions[ar.MainSID]
			return !alive
		})...)
	}
	maxAge = int(curSess.Until - commitNow)
	if maxAge < 60 {
		maxAge = 60
	}
	s.mu.Unlock()

	cancelAll(cancels)
	s.disconnectKeys(disconnect)
	s.setSessionCookie(w, newKey, maxAge)
	send(w, map[string]any{
		"ok":              true,
		"revokedSessions": revSess,
		"revokedDevices":  revDev,
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != "POST" || r.Header.Get("X-LinkPort") != "1" || r.Header.Get("Content-Type") != "application/json" {
		fail(w, 403, "无效的请求")
		return
	}
	// If called from a browser, verify exact portal Origin.
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !strings.EqualFold(origin, s.publicBase) {
		fail(w, 403, "禁止跨来源调用控制台接口")
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/api/")
	if action == "restore" {
		s.restore(w, r)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, contract.MaxMessage))
	decoder.DisallowUnknownFields()
	var in contract.Input
	if decoder.Decode(&in) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		fail(w, 400, "参数错误")
		return
	}
	in.Name = strings.ToLower(strings.TrimSpace(in.Name))
	in.Handle = strings.ToLower(strings.TrimSpace(in.Handle))
	in.Alias = strings.ToLower(strings.TrimSpace(in.Alias))
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	now := time.Now().Unix()

	if action == "login" {
		s.login(w, in, now)
		return
	}
	if action == "device/auth" {
		s.deviceAuth(w, in, now)
		return
	}

	c, err := r.Cookie(cookieName)
	if err != nil {
		failCode(w, 401, contract.CodeSessionExpired, "请先登录")
		return
	}
	sid := digest(c.Value)

	if action == "device/elevate" {
		s.deviceElevate(w, sid, in, now)
		return
	}
	if action == "password" {
		s.changePassword(w, sid, in, now)
		return
	}

	// Non-emergency persisted mutations serialize under s.saveMu (outer lock, BEFORE s.mu)
	// and write disk BEFORE publishing to s.db so a failed write can never leak into memory.
	// Emergency disconnects (stop/delete/revoke/device/revoke) NEVER wait on s.saveMu
	// before severing memory, active WS/SSE streams, and FRP sockets.
	isTxWrite := action == "device/issue" || action == "invite" || action == "create" || action == "update" || action == "resume" || action == "claim"
	if isTxWrite {
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
	}

	var (
		statusCode       = 200
		errCode          string
		errMsg           string
		payload          any
		clearCookie      bool
		disconnect       []string
		cancels          []context.CancelFunc
		emergSnap        state
		emergVer         uint64
		hasEmergSnap     bool
		emergSaveErrCode string
		emergSaveErrMsg  string
		txCandidate      state
		txBaseVer        uint64
		hasTxCandidate   bool
		txCommitHook     func()
	)

	s.mu.Lock()
	sess, ok := s.sessions[sid]
	if !ok || now >= sess.Until {
		if ok {
			delete(s.sessions, sid)
		}
		s.mu.Unlock()
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期，请重新登录")
		return
	}
	name := sess.User
	admin := name == "admin"
	var me contract.User
	if admin {
		me = contract.User{Name: "admin"}
	} else {
		acct, exists := s.db.Accounts[name]
		if !exists || acct.Profile.Expires != 0 {
			delete(s.sessions, sid)
			s.mu.Unlock()
			failCode(w, 401, contract.CodeMemberRevoked, "成员账号已失效")
			return
		}
		me = acct.Profile
		me.Name = name
	}

	if !admin && (action == "invite" || action == "revoke" || action == "reset-password") {
		s.mu.Unlock()
		fail(w, 403, "仅管理员可操作")
		return
	}

	service, found := s.db.Services[in.ID]
	l, hasLease := s.leases[in.ID]
	if hasLease && !s.leaseAliveLocked(l, now) {
		k, cn := s.disconnectLeaseLocked(in.ID)
		disconnect = append(disconnect, k...)
		cancels = append(cancels, cn...)
		l = lease{}
		hasLease = false
	}

	switch action {
	case "logout":
		delete(s.sessions, sid)
		clearCookie = true
		cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
			return ar.MainSID == sid
		})...)
		for k, as := range s.appSessions {
			if as.MainSID == sid {
				delete(s.appSessions, k)
			}
		}
		// Only disconnect session-bound (non-device) leases on logout.
		for id, cur := range s.leases {
			if cur.DeviceID == "" && cur.Session == sid {
				k, cn := s.disconnectLeaseLocked(id)
				disconnect = append(disconnect, k...)
				cancels = append(cancels, cn...)
			}
		}
		for gid, vg := range s.visitors {
			if vg.DeviceID == "" && vg.Session == sid {
				delete(s.visitors, gid)
				disconnect = append(disconnect, "visitor:"+gid)
			}
		}
		payload = map[string]bool{"ok": true}

	case "state":
		st := contract.Status{
			Me:            me,
			Services:      []contract.Service{},
			Members:       []contract.User{},
			Devices:       []contract.Device{},
			SessionKind:   sess.Kind,
			DeviceID:      sess.DeviceID,
			ElevatedUntil: sess.ElevatedUntil,
			Domain: contract.DomainPolicy{
				Base:   s.domainBase,
				Prefix: s.domainPrefix,
				Suffix: s.domainSuffix,
			},
		}
		if admin {
			st.History = slices.Clone(s.db.Log)
			for _, id := range slices.Sorted(maps.Keys(s.db.Accounts)) {
				st.Members = append(st.Members, s.db.Accounts[id].Profile)
			}
		}
		for _, id := range slices.Sorted(maps.Keys(s.db.Services)) {
			v := s.db.Services[id]
			if !admin && v.Owner != name && !v.Shared {
				continue
			}
			st.Services = append(st.Services, s.serviceViewLocked(v, now))
		}
		for _, id := range slices.Sorted(maps.Keys(s.db.Devices)) {
			dev := s.db.Devices[id]
			if !admin && dev.User != name {
				continue
			}
			if now >= dev.IdleExpiresAt {
				continue
			}
			st.Devices = append(st.Devices, contract.Device{
				ID:          dev.ID,
				Owner:       dev.User,
				Name:        dev.Name,
				Created:     dev.CreatedAt,
				LastUsed:    dev.LastUsedAt,
				IdleExpires: dev.IdleExpiresAt,
				Current:     sess.DeviceID != "" && sess.DeviceID == dev.ID,
			})
		}
		payload = st

	case "device/issue":
		if admin || sess.Kind != contract.SessionInteractive {
			statusCode, errCode, errMsg = 403, contract.CodeReauthRequired, "请使用成员交互登录状态绑定本机设备"
			break
		}
		devCount := 0
		for _, dev := range s.db.Devices {
			if dev.User == name && now < dev.IdleExpiresAt {
				devCount++
			}
		}
		if devCount >= maxDevicesPerUser {
			statusCode, errMsg = 409, "该账号绑定设备数量已达上限（8），请先解绑旧设备"
			break
		}
		devName := strings.TrimSpace(in.DeviceName)
		if devName == "" {
			devName = "LinkPort Desktop"
		}
		if len(devName) > 64 {
			devName = devName[:64]
		}
		devID := random(12)
		devToken := random(32)
		rec := deviceRecord{
			ID:            devID,
			User:          name,
			Name:          devName,
			TokenHash:     digest(devToken),
			CreatedAt:     now,
			LastUsedAt:    now,
			IdleExpiresAt: now + deviceIdleLifetime,
			AuthEpoch:     1,
		}
		d := s.next()
		// Prune expired devices for this user while saving.
		for oldID, oldDev := range d.Devices {
			if oldDev.User == name && now >= oldDev.IdleExpiresAt {
				delete(d.Devices, oldID)
			}
		}
		d.Devices[devID] = rec
		txCandidate = withLogEvent(d, "绑定设备  "+name+" / "+devName)
		txBaseVer = s.stateVer
		hasTxCandidate = true
		boundDevID := devID
		boundEpoch := rec.AuthEpoch
		txCommitHook = func() {
			// Bind current interactive session to this new DeviceID so tunnels started
			// right after login survive subsequent 12h device refreshes cleanly AND so
			// revoking this device immediately invalidates this desktop session.
			if curSess, ok := s.sessions[sid]; ok {
				curSess.DeviceID = boundDevID
				curSess.AuthEpoch = boundEpoch
				s.sessions[sid] = curSess
			}
		}
		payload = map[string]any{
			"deviceId":    devID,
			"deviceToken": devToken,
			"deviceName":  devName,
			"idleExpires": rec.IdleExpiresAt,
		}

	case "device/revoke":
		targetID := strings.TrimSpace(in.DeviceID)
		if targetID == "" {
			targetID = strings.TrimSpace(in.ID)
		}
		dev, exists := s.db.Devices[targetID]
		if !exists || (!admin && dev.User != name) {
			statusCode, errMsg = 404, "设备不存在"
			break
		}
		// A device session may only revoke itself; revoking OTHER devices requires elevation.
		if !admin && sess.Kind == contract.SessionDevice && sess.DeviceID != targetID && !canMutateConfig(sess, now) {
			statusCode, errCode, errMsg = 403, contract.CodeReauthRequired, "撤销其他设备需要重新验证密码"
			break
		}
		// Immediately revoke in memory and stage snapshot; unlock BEFORE severing
		// live sockets and persisting to disk so emergency disconnect never waits on disk.
		d := s.next()
		delete(d.Devices, targetID)
		k, cn := s.disconnectDeviceLocked(targetID)
		disconnect = append(disconnect, k...)
		cancels = append(cancels, cn...)
		emergSnap, emergVer = s.stageStateLocked(d, "解绑设备  "+dev.User+" / "+dev.Name)
		hasEmergSnap = true
		emergSaveErrCode = contract.CodeStoppedNotPersisted
		emergSaveErrMsg = "设备已在内存立即切断，但持久化写入失败"
		payload = map[string]bool{"ok": true}

	case "invite":
		if !contract.ValidEmail(in.Name) {
			statusCode, errMsg = 400, "请填写有效的成员邮箱"
			break
		}
		old, exists := s.db.Accounts[in.Name]
		if exists && (old.Profile.Expires == 0 || old.Profile.Expires > now) {
			statusCode, errMsg = 409, "邮箱已激活或有未到期的邀请"
			break
		}
		if !exists && len(s.db.Accounts) >= 300 {
			statusCode, errMsg = 409, "成员名额已满，请先清理过期邀请"
			break
		}
		usedHandles := map[string]bool{}
		for acctName, acct := range s.db.Accounts {
			if acctName != in.Name && acct.Profile.Handle != "" {
				usedHandles[acct.Profile.Handle] = true
			}
		}
		handle := in.Handle
		if handle != "" {
			if !contract.ValidHandle(handle) {
				statusCode, errMsg = 400, "用户名标识需为 2 至 16 位小写字母和数字，且以字母开头"
				break
			}
			if usedHandles[handle] {
				statusCode, errMsg = 409, "该用户名标识已被其他成员使用"
				break
			}
		} else {
			if exists && contract.ValidHandle(old.Profile.Handle) && !usedHandles[old.Profile.Handle] {
				handle = old.Profile.Handle
			} else {
				handle = uniqueHandle(contract.SanitizeHandle(in.Name), usedHandles)
			}
		}
		code := random(24)
		d := s.next()
		d.Accounts[in.Name] = account{
			Profile: contract.User{
				Name:          in.Name,
				Handle:        handle,
				AllowAllPorts: true,
				Expires:       now + 86400,
			},
			Invitation: digest(code),
		}
		txCandidate = withLogEvent(d, "邀请成员  "+in.Name+" (@"+handle+")")
		txBaseVer = s.stateVer
		hasTxCandidate = true
		payload = map[string]string{"code": code, "handle": handle}

	case "reset-password":
		targetAcct, exists := s.db.Accounts[in.Name]
		if !exists {
			statusCode, errMsg = 404, "成员不存在"
			break
		}
		wasActive := targetAcct.Profile.Expires == 0
		code := random(24)
		expires := now + 86400
		d := s.next()
		targetAcct.Profile.AllowAllPorts = true
		targetAcct.Profile.Ports = nil
		targetAcct.Profile.Expires = expires
		targetAcct.Salt = ""
		targetAcct.Hash = ""
		targetAcct.Invitation = digest(code)
		d.Accounts[in.Name] = targetAcct
		for devID, dev := range d.Devices {
			if dev.User == in.Name {
				delete(d.Devices, devID)
			}
		}
		// Immediately sever all active sessions, devices, leases, visitors, and Web connections
		// while preserving all configured services and subdomains.
		k, cn := s.severUserLocked(in.Name)
		disconnect = append(disconnect, k...)
		cancels = append(cancels, cn...)
		label := "重置密码  " + in.Name
		if !wasActive {
			label = "重发邀请  " + in.Name
		}
		emergSnap, emergVer = s.stageStateLocked(d, label)
		hasEmergSnap = true
		emergSaveErrCode = contract.CodeStoppedNotPersisted
		emergSaveErrMsg = "原会话已立即断开，但重置码持久化写入失败，请重试"
		payload = map[string]any{
			"code":    code,
			"handle":  targetAcct.Profile.Handle,
			"expires": expires,
			"reset":   wasActive,
		}

	case "revoke":
		if _, exists := s.db.Accounts[in.Name]; !exists {
			statusCode, errMsg = 404, "成员不存在"
			break
		}
		d := s.next()
		delete(d.Accounts, in.Name)
		for k, v := range d.Services {
			if v.Owner == in.Name {
				delete(d.Services, k)
			}
		}
		for devID, dev := range d.Devices {
			if dev.User == in.Name {
				delete(d.Devices, devID)
			}
		}
		// Immediately sever all active sessions, devices, leases, visitors, and Web connections.
		k, cn := s.severUserLocked(in.Name)
		disconnect = append(disconnect, k...)
		cancels = append(cancels, cn...)
		emergSnap, emergVer = s.stageStateLocked(d, "撤销成员  "+in.Name)
		hasEmergSnap = true
		emergSaveErrCode = contract.CodeStoppedNotPersisted
		emergSaveErrMsg = "成员已在内存立即撤销并断线，但持久化写入失败"
		payload = map[string]bool{"ok": true}

	case "create":
		if admin {
			statusCode, errMsg = 403, "请使用成员账号创建隧道服务"
			break
		}
		if !canMutateConfig(sess, now) {
			statusCode, errCode, errMsg = 403, contract.CodeReauthRequired, "后台设备会话修改配置需要重新验证密码"
			break
		}
		if in.Port < 1 || in.Port > 65535 {
			statusCode, errMsg = 400, "端口应为 1 至 65535"
			break
		}
		proto := in.Protocol
		if proto == "" {
			proto = contract.ProtocolHTTP
		}
		if proto != contract.ProtocolHTTP && proto != contract.ProtocolTCP {
			statusCode, errMsg = 400, "协议仅支持 http 或 tcp"
			break
		}
		rewrite := true
		if in.RewriteLocal != nil {
			rewrite = *in.RewriteLocal
		}
		if proto == contract.ProtocolTCP {
			rewrite = false
		}
		v := contract.Service{
			ID:              random(8),
			Owner:           name,
			Alias:           in.Alias,
			Protocol:        proto,
			Port:            in.Port,
			RewriteLocal:    rewrite,
			Shared:          in.Shared,
			ControlRevision: 1,
		}
		if !v.Valid() {
			statusCode, errMsg = 400, "自定义名称用 2 至 24 位小写字母、数字和连字符，以字母开头，结尾不能为连字符"
			break
		}
		var newDomain string
		if proto == contract.ProtocolHTTP {
			newDomain = s.domainFor(me.Handle, v.Alias)
			if newDomain == "" || newDomain == s.publicHost {
				statusCode, errMsg = 400, "生成的域名无效或与控制台冲突，请换一个自定义名称"
				break
			}
			if _, taken := s.domainIndex[newDomain]; taken {
				statusCode, errMsg = 409, "该域名已被占用，请更换自定义名称"
				break
			}
		}
		count := 0
		dupAlias := false
		for _, other := range s.db.Services {
			if other.Owner == name {
				count++
				if other.Alias == v.Alias {
					dupAlias = true
					break
				}
			}
		}
		if dupAlias {
			statusCode, errMsg = 409, "该自定义名称已使用"
			break
		}
		if count >= 24 {
			statusCode, errMsg = 409, "服务数量已达上限（24）"
			break
		}
		d := s.next()
		d.Services[v.ID] = v
		txCandidate = withLogEvent(d, "添加服务  "+name+" / "+v.Alias+" ("+proto+")")
		txBaseVer = s.stateVer
		hasTxCandidate = true
		payload = s.serviceViewLocked(v, now)

	case "update":
		if !found || service.Owner != name {
			statusCode, errCode, errMsg = 404, contract.CodeServiceDeleted, "服务不存在"
			break
		}
		if !canMutateConfig(sess, now) {
			statusCode, errCode, errMsg = 403, contract.CodeReauthRequired, "后台设备会话修改配置需要重新验证密码"
			break
		}
		if hasLease {
			statusCode, errMsg = 409, "请先停止发布再修改配置"
			break
		}
		if in.ControlRevision == 0 || in.ControlRevision != service.ControlRevision {
			statusCode, errCode, errMsg = 409, contract.CodeConfigChanged, "服务配置或状态已被更新，请刷新后重试"
			break
		}
		if in.Port != 0 {
			if in.Port < 1 || in.Port > 65535 {
				statusCode, errMsg = 400, "端口应为 1 至 65535"
				break
			}
			service.Port = in.Port
		}
		if in.RewriteLocal != nil && service.EffectiveProtocol() == contract.ProtocolHTTP {
			service.RewriteLocal = *in.RewriteLocal
		}
		prevShared := service.Shared
		service.Shared = in.Shared
		service.ControlRevision++
		if !service.Valid() {
			statusCode, errMsg = 400, "参数无效"
			break
		}
		d := s.next()
		d.Services[service.ID] = service
		txCandidate = withLogEvent(d, "更新服务  "+name+" / "+service.Alias)
		txBaseVer = s.stateVer
		hasTxCandidate = true
		if prevShared && !service.Shared {
			owner := service.Owner
			svcID := service.ID
			txCommitHook = func() {
				cancels = append(cancels, s.collectCancelsLocked(func(ar activeRequest) bool {
					return ar.ServiceID == svcID && ar.User != owner
				})...)
			}
		}
		payload = s.serviceViewLocked(service, now)

	case "resume":
		if !found || (!admin && service.Owner != name) {
			statusCode, errCode, errMsg = 404, contract.CodeServiceDeleted, "服务不存在"
			break
		}
		if !canMutateConfig(sess, now) {
			statusCode, errCode, errMsg = 403, contract.CodeReauthRequired, "恢复已暂停的服务需要重新验证密码"
			break
		}
		if in.ControlRevision == 0 || in.ControlRevision != service.ControlRevision {
			statusCode, errCode, errMsg = 409, contract.CodeConfigChanged, "服务状态已变更，请刷新后重新确认"
			break
		}
		service.StopReason = ""
		service.ControlRevision++
		d := s.next()
		d.Services[service.ID] = service
		txCandidate = withLogEvent(d, "恢复服务  "+name+" / "+service.Alias)
		txBaseVer = s.stateVer
		hasTxCandidate = true
		payload = s.serviceViewLocked(service, now)

	case "delete", "stop":
		if !found || (!admin && service.Owner != name) {
			statusCode, errCode, errMsg = 404, contract.CodeServiceDeleted, "服务不存在"
			break
		}
		if action == "delete" && !admin && !canMutateConfig(sess, now) {
			statusCode, errCode, errMsg = 403, contract.CodeReauthRequired, "删除服务需要重新验证密码"
			break
		}
		d := s.next()
		message := "断开服务  "
		if action == "delete" {
			delete(d.Services, in.ID)
			message = "删除服务  "
		} else {
			if admin {
				service.StopReason = contract.StopReasonAdmin
			} else {
				service.StopReason = contract.StopReasonUser
			}
			service.ControlRevision++
			d.Services[service.ID] = service
		}
		// Immediately sever live lease, visitors, and active WebSocket/SSE streams
		// right after unlocking s.mu — BEFORE disk persistence runs!
		k, cn := s.disconnectLeaseLocked(in.ID)
		disconnect = append(disconnect, k...)
		cancels = append(cancels, cn...)
		emergSnap, emergVer = s.stageStateLocked(d, message+name+" / "+service.Alias)
		hasEmergSnap = true
		emergSaveErrCode = contract.CodeStoppedNotPersisted
		emergSaveErrMsg = "服务已在内存立即断开，但持久化写入失败"
		payload = map[string]bool{"ok": true}

	case "claim":
		if !found {
			statusCode, errCode, errMsg = 404, contract.CodeServiceDeleted, "服务不存在或已被删除"
			break
		}
		if service.Owner != name {
			statusCode, errMsg = 403, "服务未授权"
			break
		}
		if in.Port != 0 && in.Port != service.Port {
			statusCode, errCode, errMsg = 409, contract.CodeConfigChanged, "服务端口已变更，请重新确认后再启动"
			break
		}
		if in.ControlRevision == 0 || in.ControlRevision != service.ControlRevision {
			statusCode, errCode, errMsg = 409, contract.CodeConfigChanged, "服务配置或策略已更新，请重新确认"
			break
		}
		if service.StopReason != "" {
			if service.StopReason == contract.StopReasonAdmin {
				statusCode, errCode, errMsg = 403, contract.CodeAdminStopped, "服务已被管理员强制停止，请在控制台手动恢复后再启动"
			} else {
				statusCode, errCode, errMsg = 403, contract.CodeUserStopped, "服务已被手动停止，请在控制台手动恢复后再启动"
			}
			break
		}
		if hasLease {
			// Idempotent retry for the same device + requestId when a prior claim response was lost.
			if sess.DeviceID != "" && l.DeviceID == sess.DeviceID && l.AuthEpoch == sess.AuthEpoch && in.RequestID != "" && l.RequestID == in.RequestID {
				payload = contract.Grant{
					Service:         s.serviceViewLocked(service, now),
					LeaseID:         l.ID,
					Lease:           l.Token,
					FRPUser:         l.FRPUser,
					FRPToken:        l.FRPToken,
					ProxyName:       l.ProxyName,
					Domain:          l.Domain,
					SecretKey:       l.SecretKey,
					AllowUsers:      l.AllowUsers,
					ControlRevision: service.ControlRevision,
				}
				break
			}
			statusCode, errCode, errMsg = 409, contract.CodeLeaseConflict, "该服务已在另一设备发布，请先停止原发布"
			break
		}
		proto := service.EffectiveProtocol()
		domain := ""
		secretKey := ""
		var allowUsers []string
		if proto == contract.ProtocolHTTP {
			domain = s.domainFor(me.Handle, service.Alias)
			if domain == "" {
				statusCode, errMsg = 500, "无法为该服务生成独立域名"
				break
			}
		} else {
			secretKey = random(24)
			if service.Shared {
				allowUsers = []string{"vis-" + service.ID}
			} else {
				allowUsers = []string{"vis-" + service.ID + "-" + me.Handle}
			}
		}
		newLease := lease{
			ID:         random(8),
			Owner:      name,
			Token:      random(24),
			Session:    sid,
			DeviceID:   sess.DeviceID,
			AuthEpoch:  sess.AuthEpoch,
			RequestID:  strings.TrimSpace(in.RequestID),
			FRPUser:    "pub-" + me.Handle,
			FRPToken:   random(24),
			ProxyName:  "svc-" + service.ID,
			Domain:     domain,
			SecretKey:  secretKey,
			AllowUsers: allowUsers,
			Until:      now + contract.LeaseLifetime,
			Updated:    now,
		}
		claimSvcID := service.ID
		txCandidate = withLogEvent(s.next(), "启动隧道  "+name+" / "+service.Alias+" ("+proto+")")
		txBaseVer = s.stateVer
		hasTxCandidate = true
		txCommitHook = func() {
			s.leases[claimSvcID] = newLease
		}
		svcView := s.serviceViewLocked(service, now)
		svcView.Active = true
		svcView.Updated = now
		payload = contract.Grant{
			Service:         svcView,
			LeaseID:         newLease.ID,
			Lease:           newLease.Token,
			FRPUser:         newLease.FRPUser,
			FRPToken:        newLease.FRPToken,
			ProxyName:       newLease.ProxyName,
			Domain:          newLease.Domain,
			SecretKey:       newLease.SecretKey,
			AllowUsers:      newLease.AllowUsers,
			ControlRevision: service.ControlRevision,
		}

	case "heartbeat":
		if !found {
			statusCode, errCode, errMsg = 404, contract.CodeServiceDeleted, "服务已删除"
			break
		}
		if service.StopReason == contract.StopReasonAdmin {
			statusCode, errCode, errMsg = 410, contract.CodeAdminStopped, "服务已被管理员强制停止"
			break
		}
		if service.StopReason == contract.StopReasonUser {
			statusCode, errCode, errMsg = 410, contract.CodeUserStopped, "服务已被停止"
			break
		}
		if !hasLease || !s.ownsLeaseLocked(sess, sid, l) || !equal(l.Token, in.Lease) {
			statusCode, errCode, errMsg = 410, contract.CodeLeaseExpired, "隧道租约已失效"
			break
		}
		l.Until = now + contract.LeaseLifetime
		s.leases[in.ID] = l
		payload = map[string]any{"ok": true, "online": l.Online}

	case "release":
		if !found || !hasLease || !s.ownsLeaseLocked(sess, sid, l) || !equal(l.Token, in.Lease) {
			statusCode, errCode, errMsg = 403, contract.CodeLeaseExpired, "连接已关闭"
			break
		}
		k, cn := s.disconnectLeaseLocked(in.ID)
		disconnect = append(disconnect, k...)
		cancels = append(cancels, cn...)
		payload = map[string]bool{"ok": true}

	case "connect":
		if admin {
			statusCode, errMsg = 403, "请使用成员账号接入远程 TCP 服务"
			break
		}
		if !found || service.EffectiveProtocol() != contract.ProtocolTCP {
			statusCode, errCode, errMsg = 404, contract.CodeServiceDeleted, "未找到该 TCP 服务"
			break
		}
		if !s.canAccessServiceLocked(name, service) {
			statusCode, errMsg = 403, "无权访问该服务"
			break
		}
		if !hasLease || !l.Online || service.StopReason != "" {
			statusCode, errCode, errMsg = 410, contract.CodeTargetOffline, "目标 TCP 服务当前离线"
			break
		}
		if len(s.visitors) >= 256 {
			statusCode, errCode, errMsg = 429, contract.CodeRateLimited, "远程 TCP 接入连接数已满"
			break
		}
		ownerAcct := s.db.Accounts[service.Owner]
		visitorFRPUser := "vis-" + service.ID + "-" + ownerAcct.Profile.Handle
		if service.Shared {
			visitorFRPUser = "vis-" + service.ID
		}
		vg := visitorGrant{
			GrantID:   random(12),
			ServiceID: service.ID,
			LeaseID:   l.ID,
			User:      name,
			Session:   sid,
			DeviceID:  sess.DeviceID,
			AuthEpoch: sess.AuthEpoch,
			FRPUser:   visitorFRPUser,
			FRPToken:  random(24),
			Until:     now + contract.LeaseLifetime,
		}
		s.visitors[vg.GrantID] = vg
		payload = contract.VisitorGrant{
			Service:    s.serviceViewLocked(service, now),
			GrantID:    vg.GrantID,
			FRPUser:    vg.FRPUser,
			FRPToken:   vg.FRPToken,
			ServerUser: l.FRPUser,
			ServerName: l.ProxyName,
			SecretKey:  l.SecretKey,
		}

	case "visitor-heartbeat":
		vg, exists := s.visitors[in.ID]
		if !exists || !s.ownsVisitorLocked(sess, sid, vg) || !equal(vg.FRPToken, in.Lease) || !s.visitorAliveLocked(vg, now) {
			statusCode, errCode, errMsg = 410, contract.CodeLeaseExpired, "远程 TCP 接入已失效"
			break
		}
		targetLease, active := s.leases[vg.ServiceID]
		targetSvc := s.db.Services[vg.ServiceID]
		if !active || !targetLease.Online || !s.leaseAliveLocked(targetLease, now) || targetLease.ID != vg.LeaseID || targetSvc.StopReason != "" {
			delete(s.visitors, in.ID)
			disconnect = append(disconnect, "visitor:"+in.ID)
			statusCode, errCode, errMsg = 410, contract.CodeTargetOffline, "目标 TCP 服务已下线"
			break
		}
		vg.Until = now + contract.LeaseLifetime
		s.visitors[in.ID] = vg
		payload = map[string]bool{"ok": true}

	case "disconnect":
		vg, exists := s.visitors[in.ID]
		if !exists || !s.ownsVisitorLocked(sess, sid, vg) {
			statusCode, errMsg = 404, "未找到该接入会话"
			break
		}
		delete(s.visitors, in.ID)
		disconnect = append(disconnect, "visitor:"+in.ID)
		payload = map[string]bool{"ok": true}

	default:
		statusCode, errMsg = 404, "接口不存在"
	}
	s.mu.Unlock()

	// Execute emergency stream cancellation and FRP socket termination IMMEDIATELY
	// outside s.mu BEFORE touching disk so slow/failing storage can never delay cutoff.
	cancelAll(cancels)
	s.disconnectKeys(disconnect)

	if hasEmergSnap {
		if err := s.commitSnapshot(emergSnap, emergVer); err != nil {
			log.Printf("save %s: %v", action, err)
			statusCode = 500
			errCode = emergSaveErrCode
			errMsg = emergSaveErrMsg
		}
	} else if hasTxCandidate {
		// Two-phase non-emergency commit:
		// 1. Prepare + fsync temp file OUTSIDE s.mu (while holding s.saveMu).
		// 2. Under short s.mu, re-verify stateVer and live session validity BEFORE
		//    atomic os.Rename + publishStateLocked so a 409/401 NEVER leaves
		//    uncommitted data on state.json!
		tmpPath, err := s.prepareStateDiskLocked(txCandidate)
		if err != nil {
			log.Printf("save %s: %v", action, err)
			statusCode = 500
			errMsg = "无法写入数据目录"
		} else {
			var postCancels []context.CancelFunc
			commitNow := time.Now().Unix()
			s.mu.Lock()
			curSess, stillSess := s.sessions[sid]
			sessValid := stillSess && commitNow < curSess.Until && curSess.User == name
			if !sessValid {
				s.mu.Unlock()
				abortAtomicFile(tmpPath)
				statusCode = 401
				errCode = contract.CodeSessionExpired
				errMsg = "登录已过期，请重新登录"
			} else if s.stateVer != txBaseVer {
				s.mu.Unlock()
				abortAtomicFile(tmpPath)
				statusCode = 409
				errCode = contract.CodeTxConflict
				errMsg = "并发操作冲突，请自动或手动重试"
			} else if err := commitAtomicFile(tmpPath, s.path); err != nil {
				s.mu.Unlock()
				log.Printf("commit %s: %v", action, err)
				statusCode = 500
				errMsg = "无法写入数据目录"
			} else {
				s.publishStateLocked(txCandidate)
				if txCommitHook != nil {
					prevLen := len(cancels)
					txCommitHook()
					if len(cancels) > prevLen {
						postCancels = cancels[prevLen:]
					}
				}
				s.mu.Unlock()
				cancelAll(postCancels)
			}
		}
	}

	if clearCookie {
		s.setSessionCookie(w, "", -1)
	}
	if statusCode != 200 {
		failCode(w, statusCode, errCode, errMsg)
		return
	}
	send(w, payload)
}
