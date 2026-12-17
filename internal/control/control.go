package control

import (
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
	"net/url"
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

type state struct {
	Accounts map[string]account
	Services map[string]contract.Service
	Log      []string
}

type session struct {
	User  string
	Until int64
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
	Token      string
	Session    string
	FRPUser    string
	FRPToken   string
	ProxyName  string
	Domain     string
	SecretKey  string
	AllowUsers []string
	Until      int64
	Updated    int64
	Online     bool
}

type visitorGrant struct {
	GrantID   string
	ServiceID string
	User      string
	Session   string
	FRPUser   string
	FRPToken  string
	Until     int64
}

type attempt struct {
	n     int
	until int64
}

type Server struct {
	mu            sync.Mutex
	db            state
	path          string
	adminHash     string
	sessions      map[string]session
	appSessions   map[string]appSession
	tickets       map[string]ssoTicket
	leases        map[string]lease
	visitors      map[string]visitorGrant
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
}

const (
	cookieName    = "__Host-linkport"
	appCookieName = "__Host-lp-app"
	duration      = 12 * 60 * 60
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
		auth:          make(chan struct{}, 4),
		throttle:      map[string]attempt{},
		publicBase:    contract.ControlURL,
		publicScheme:  "https",
		secureCookies: true,
		domainPrefix:  contract.DefaultDomainPrefix,
		db: state{
			Accounts: map[string]account{},
			Services: map[string]contract.Service{},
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
		s.migrateLoadedState()
	}
	return s, err
}

// migrateLoadedState backfills missing handles and default protocols for states
// upgraded from LinkPort 2.x.
func (s *Server) migrateLoadedState() {
	used := map[string]bool{}
	for _, a := range s.db.Accounts {
		if contract.ValidHandle(a.Profile.Handle) {
			used[a.Profile.Handle] = true
		}
	}
	changed := false
	for _, name := range slices.Sorted(maps.Keys(s.db.Accounts)) {
		a := s.db.Accounts[name]
		if !contract.ValidHandle(a.Profile.Handle) {
			a.Profile.Handle = uniqueHandle(contract.SanitizeHandle(name), used)
			used[a.Profile.Handle] = true
			s.db.Accounts[name] = a
			changed = true
		}
	}
	for id, svc := range s.db.Services {
		if svc.Protocol == "" {
			svc.Protocol = contract.ProtocolHTTP
			svc.RewriteLocal = true
			s.db.Services[id] = svc
			changed = true
		}
	}
	if changed {
		_ = s.save(s.db, "升级至 LinkPort 3.0 数据格式")
	}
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

func (s *Server) configure(base, domainBase, prefix, suffix, edgeKey string, allowHTTP bool) error {
	if strings.TrimSpace(base) == "" {
		base = contract.ControlURL
	}
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("invalid LINKPORT_BASE")
	}
	if u.Scheme != "https" && (!allowHTTP || u.Scheme != "http") {
		return errors.New("LINKPORT_BASE must use https")
	}
	domainBase = strings.ToLower(strings.TrimSpace(domainBase))
	if domainBase == "" {
		domainBase = deriveDomainBase(u.Hostname())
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
	s.publicBase = strings.TrimSuffix(u.String(), "/")
	s.publicHost = strings.ToLower(u.Hostname())
	s.publicScheme = u.Scheme
	s.secureCookies = u.Scheme == "https"
	s.domainBase = domainBase
	s.domainPrefix = prefix
	s.domainSuffix = suffix
	s.edgeKey = edgeKey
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

func (s *Server) Close() error {
	s.mu.Lock()
	t := s.tunnel
	s.tunnel = nil
	s.mu.Unlock()
	if t != nil {
		return t.Close()
	}
	return nil
}

func (s *Server) domainFor(handle, alias string) string {
	return contract.BuildDomain(s.domainPrefix, handle, alias, s.domainSuffix, s.domainBase)
}

func (s *Server) serviceViewLocked(v contract.Service) contract.Service {
	a := s.db.Accounts[v.Owner]
	v.OwnerHandle = a.Profile.Handle
	v.Protocol = v.EffectiveProtocol()
	if v.Protocol == contract.ProtocolHTTP && a.Profile.Handle != "" {
		v.Domain = s.domainFor(a.Profile.Handle, v.Alias)
		if v.Domain != "" {
			v.URL = s.publicScheme + "://" + v.Domain + "/"
		}
	}
	if current, ok := s.leases[v.ID]; ok {
		v.Active = true
		v.Online = current.Online
		v.Updated = current.Updated
	}
	return v
}

func (s *Server) next() state {
	return state{maps.Clone(s.db.Accounts), maps.Clone(s.db.Services), slices.Clone(s.db.Log)}
}

func (s *Server) save(d state, event string) error {
	d.Log = append([]string{time.Now().UTC().Format(time.RFC3339) + "  " + event}, d.Log...)
	if len(d.Log) > 80 {
		d.Log = d.Log[:80]
	}
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if err := atomicWriteFile(s.path, data); err != nil {
		return err
	}
	s.db = d
	return nil
}

func (s *Server) persist(w http.ResponseWriter, d state, message string) bool {
	if err := s.save(d, message); err != nil {
		log.Printf("save state: %v", err)
		fail(w, 500, "无法写入数据目录")
		return false
	}
	return true
}

func send(w http.ResponseWriter, value any) { _ = json.NewEncoder(w).Encode(value) }
func fail(w http.ResponseWriter, code int, err string) {
	w.WriteHeader(code)
	send(w, map[string]string{"error": err})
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

func (s *Server) disconnectLeaseLocked(id string) []string {
	var keys []string
	if _, ok := s.leases[id]; ok {
		delete(s.leases, id)
		keys = append(keys, "lease:"+id)
	}
	for gid, vg := range s.visitors {
		if vg.ServiceID == id {
			delete(s.visitors, gid)
			keys = append(keys, "visitor:"+gid)
		}
	}
	return keys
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

func (s *Server) cleanLocked(now int64) []string {
	for key, a := range s.throttle {
		if now >= a.until {
			delete(s.throttle, key)
		}
	}
	for k, sess := range s.sessions {
		if now >= sess.Until {
			delete(s.sessions, k)
		}
	}
	for k, tk := range s.tickets {
		if now >= tk.Until {
			delete(s.tickets, k)
		}
	}
	for k, as := range s.appSessions {
		if _, ok := s.sessions[as.MainSID]; !ok || now >= as.Until {
			delete(s.appSessions, k)
		}
	}
	var toDisconnect []string
	for id, l := range s.leases {
		if _, ok := s.sessions[l.Session]; !ok || now >= l.Until {
			toDisconnect = append(toDisconnect, s.disconnectLeaseLocked(id)...)
		}
	}
	for gid, vg := range s.visitors {
		if _, ok := s.sessions[vg.Session]; !ok || now >= vg.Until {
			delete(s.visitors, gid)
			toDisconnect = append(toDisconnect, "visitor:"+gid)
		}
	}
	return toDisconnect
}

func (s *Server) Expire() {
	for now := range time.Tick(5 * time.Second) {
		s.mu.Lock()
		keys := s.cleanLocked(now.Unix())
		s.mu.Unlock()
		s.disconnectKeys(keys)
	}
}

func (s *Server) login(w http.ResponseWriter, in contract.Input, now int64) {
	select {
	case s.auth <- struct{}{}:
		defer func() { <-s.auth }()
	default:
		fail(w, 429, "请稍后登录")
		return
	}
	denied := func() { fail(w, 401, "账号、密码或邀请码无效") }
	if len(in.Password) < 12 || len(in.Password) > 256 {
		denied()
		return
	}
	s.mu.Lock()
	keys := s.cleanLocked(now)
	a, exists := s.db.Accounts[in.Name]
	if exists || in.Name == "admin" {
		entry := s.throttle[in.Name]
		if entry.n >= 12 {
			s.mu.Unlock()
			s.disconnectKeys(keys)
			fail(w, 429, "尝试次数过多，请稍后重试")
			return
		}
		if entry.until == 0 {
			entry.until = now + 60
		}
		entry.n++
		s.throttle[in.Name] = entry
	}
	s.mu.Unlock()
	s.disconnectKeys(keys)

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
		if !exists || !equal(a.Hash, computed) {
			denied()
			return
		}
	}

	s.mu.Lock()
	keys = s.cleanLocked(now)
	if in.Name != "admin" {
		check, ok := s.db.Accounts[in.Name]
		if !ok || check.Hash != a.Hash || check.Invitation != a.Invitation {
			s.mu.Unlock()
			s.disconnectKeys(keys)
			denied()
			return
		}
		if activate {
			a.Invitation = ""
			a.Profile.Expires = 0
			a.Salt = salt
			a.Hash = hash
			d := s.next()
			d.Accounts[in.Name] = a
			if !s.persist(w, d, "激活成员  "+in.Name) {
				s.mu.Unlock()
				s.disconnectKeys(keys)
				return
			}
		}
	}
	if len(s.sessions) >= 1024 {
		s.mu.Unlock()
		s.disconnectKeys(keys)
		fail(w, 429, "在线会话已满")
		return
	}
	delete(s.throttle, in.Name)
	key := random(32)
	s.sessions[digest(key)] = session{in.Name, now + duration}
	s.mu.Unlock()
	s.disconnectKeys(keys)

	s.setSessionCookie(w, key, duration)
	send(w, map[string]bool{"ok": true})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != "POST" || r.Header.Get("X-LinkPort") != "1" || r.Header.Get("Content-Type") != "application/json" {
		fail(w, 403, "无效的请求")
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
	c, err := r.Cookie(cookieName)
	if err != nil {
		fail(w, 401, "请先登录")
		return
	}
	sid := digest(c.Value)

	var disconnect []string
	defer func() { s.disconnectKeys(disconnect) }()

	s.mu.Lock()
	defer s.mu.Unlock()
	disconnect = append(disconnect, s.cleanLocked(now)...)

	sess, ok := s.sessions[sid]
	if !ok {
		fail(w, 401, "登录已过期，请重新登录")
		return
	}
	name := sess.User
	admin := name == "admin"
	me := s.db.Accounts[name].Profile
	me.Name = name

	if !admin && (action == "invite" || action == "revoke") {
		fail(w, 403, "仅管理员可操作")
		return
	}

	service, found := s.db.Services[in.ID]
	l := s.leases[in.ID]

	switch action {
	case "logout":
		delete(s.sessions, sid)
		disconnect = append(disconnect, s.cleanLocked(now)...)
		s.setSessionCookie(w, "", -1)
	case "state":
		status := contract.Status{
			Me:       me,
			Services: []contract.Service{},
			Members:  []contract.User{},
			Domain: contract.DomainPolicy{
				Base:   s.domainBase,
				Prefix: s.domainPrefix,
				Suffix: s.domainSuffix,
			},
		}
		if admin {
			status.History = s.db.Log
			for _, id := range slices.Sorted(maps.Keys(s.db.Accounts)) {
				status.Members = append(status.Members, s.db.Accounts[id].Profile)
			}
		}
		for _, id := range slices.Sorted(maps.Keys(s.db.Services)) {
			v := s.db.Services[id]
			if !admin && v.Owner != name && !v.Shared {
				continue
			}
			status.Services = append(status.Services, s.serviceViewLocked(v))
		}
		send(w, status)
		return
	case "invite":
		if !contract.ValidEmail(in.Name) {
			fail(w, 400, "请填写有效的成员邮箱")
			return
		}
		if !in.AllowAllPorts && (len(in.Ports) == 0 || len(in.Ports) > 32) {
			fail(w, 400, "请填写 1 至 32 个已批准的本机端口，或勾选允许全部本机端口")
			return
		}
		for _, p := range in.Ports {
			if p < 1 || p > 65535 {
				fail(w, 400, "端口应为 1 至 65535")
				return
			}
		}
		if old, exists := s.db.Accounts[in.Name]; exists && (old.Profile.Expires == 0 || old.Profile.Expires > now) {
			fail(w, 409, "邮箱已激活或有未到期的邀请")
			return
		}
		if len(s.db.Accounts) >= 300 {
			fail(w, 409, "成员名额已满，请先清理过期邀请")
			return
		}
		// Renewing an expired invite must keep ports for existing restored services.
		if !in.AllowAllPorts {
			for _, existing := range s.db.Services {
				if existing.Owner == in.Name && !slices.Contains(in.Ports, existing.Port) {
					fail(w, 409, "请保留已配置服务的端口，或先删除对应服务")
					return
				}
			}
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
				fail(w, 400, "用户名标识需为 2 至 16 位小写字母和数字，且以字母开头")
				return
			}
			if usedHandles[handle] {
				fail(w, 409, "该用户名标识已被其他成员使用")
				return
			}
		} else {
			if old, exists := s.db.Accounts[in.Name]; exists && contract.ValidHandle(old.Profile.Handle) && !usedHandles[old.Profile.Handle] {
				handle = old.Profile.Handle
			} else {
				handle = uniqueHandle(contract.SanitizeHandle(in.Name), usedHandles)
			}
		}
		ports := slices.Clone(in.Ports)
		if in.AllowAllPorts {
			ports = nil
		} else {
			slices.Sort(ports)
			ports = slices.Compact(ports)
		}
		code := random(24)
		d := s.next()
		d.Accounts[in.Name] = account{
			Profile: contract.User{
				Name:          in.Name,
				Handle:        handle,
				Ports:         ports,
				AllowAllPorts: in.AllowAllPorts,
				Expires:       now + 86400,
			},
			Invitation: digest(code),
		}
		if s.persist(w, d, "邀请成员  "+in.Name+" (@"+handle+")") {
			send(w, map[string]string{"code": code, "handle": handle})
		}
		return
	case "revoke":
		if _, exists := s.db.Accounts[in.Name]; !exists {
			fail(w, 404, "成员不存在")
			return
		}
		d := s.next()
		delete(d.Accounts, in.Name)
		for k, v := range d.Services {
			if v.Owner == in.Name {
				delete(d.Services, k)
				disconnect = append(disconnect, s.disconnectLeaseLocked(k)...)
			}
		}
		if !s.persist(w, d, "撤销成员  "+in.Name) {
			return
		}
		for k, v := range s.sessions {
			if v.User == in.Name {
				delete(s.sessions, k)
			}
		}
		disconnect = append(disconnect, s.cleanLocked(now)...)
	case "create":
		if admin {
			fail(w, 403, "请使用成员账号创建隧道服务")
			return
		}
		if !me.AllowAllPorts && !slices.Contains(me.Ports, in.Port) {
			fail(w, 403, "该端口未经授权")
			return
		}
		proto := in.Protocol
		if proto == "" {
			proto = contract.ProtocolHTTP
		}
		if proto != contract.ProtocolHTTP && proto != contract.ProtocolTCP {
			fail(w, 400, "协议仅支持 http 或 tcp")
			return
		}
		rewrite := true
		if in.RewriteLocal != nil {
			rewrite = *in.RewriteLocal
		}
		if proto == contract.ProtocolTCP {
			rewrite = false
		}
		v := contract.Service{
			ID:           random(8),
			Owner:        name,
			Alias:        in.Alias,
			Protocol:     proto,
			Port:         in.Port,
			RewriteLocal: rewrite,
			Shared:       in.Shared,
		}
		if !v.Valid() {
			fail(w, 400, "自定义名称用 2 至 24 位小写字母、数字和连字符，以字母开头，结尾不能为连字符")
			return
		}
		var newDomain string
		if proto == contract.ProtocolHTTP {
			newDomain = s.domainFor(me.Handle, v.Alias)
			if newDomain == "" || newDomain == s.publicHost {
				fail(w, 400, "生成的域名无效或与控制台冲突，请换一个自定义名称")
				return
			}
		}
		count := 0
		for _, other := range s.db.Services {
			if other.Owner == name {
				count++
				if other.Alias == v.Alias {
					fail(w, 409, "该自定义名称已使用")
					return
				}
			}
			if newDomain != "" && other.EffectiveProtocol() == contract.ProtocolHTTP {
				otherAcct := s.db.Accounts[other.Owner]
				if s.domainFor(otherAcct.Profile.Handle, other.Alias) == newDomain {
					fail(w, 409, "该域名已被占用，请更换自定义名称")
					return
				}
			}
		}
		if count >= 24 {
			fail(w, 409, "服务数量已达上限（24）")
			return
		}
		d := s.next()
		d.Services[v.ID] = v
		if s.persist(w, d, "添加服务  "+name+" / "+v.Alias+" ("+proto+")") {
			send(w, s.serviceViewLocked(v))
		}
		return
	case "update":
		if !found || service.Owner != name {
			fail(w, 404, "服务不存在")
			return
		}
		if l.Token != "" {
			fail(w, 409, "请先停止发布再修改配置")
			return
		}
		if in.Port != 0 {
			if !me.AllowAllPorts && !slices.Contains(me.Ports, in.Port) {
				fail(w, 403, "该端口未经授权")
				return
			}
			service.Port = in.Port
		}
		if in.RewriteLocal != nil && service.EffectiveProtocol() == contract.ProtocolHTTP {
			service.RewriteLocal = *in.RewriteLocal
		}
		service.Shared = in.Shared
		if !service.Valid() {
			fail(w, 400, "参数无效")
			return
		}
		d := s.next()
		d.Services[service.ID] = service
		if s.persist(w, d, "更新服务  "+name+" / "+service.Alias) {
			send(w, s.serviceViewLocked(service))
		}
		return
	case "delete", "stop":
		if !found || (!admin && service.Owner != name) {
			fail(w, 404, "服务不存在")
			return
		}
		d := s.next()
		message := "断开服务  "
		if action == "delete" {
			delete(d.Services, in.ID)
			message = "删除服务  "
		}
		if !s.persist(w, d, message+name+" / "+service.Alias) {
			return
		}
		disconnect = append(disconnect, s.disconnectLeaseLocked(in.ID)...)
	case "claim":
		if !found || service.Owner != name || (!me.AllowAllPorts && !slices.Contains(me.Ports, service.Port)) {
			fail(w, 403, "服务未授权或已撤销")
			return
		}
		if in.Port != 0 && in.Port != service.Port {
			fail(w, 400, "服务端口与已注册记录不一致")
			return
		}
		if l.Token != "" {
			fail(w, 409, "该服务已在另一设备发布，请先停止原发布")
			return
		}
		proto := service.EffectiveProtocol()
		domain := ""
		secretKey := ""
		var allowUsers []string
		if proto == contract.ProtocolHTTP {
			domain = s.domainFor(me.Handle, service.Alias)
			if domain == "" {
				fail(w, 500, "无法为该服务生成独立域名")
				return
			}
		} else {
			secretKey = random(24)
			if service.Shared {
				allowUsers = []string{"*"}
			} else {
				allowUsers = []string{me.Handle}
			}
		}
		if !s.persist(w, s.next(), "启动隧道  "+name+" / "+service.Alias+" ("+proto+")") {
			return
		}
		l = lease{
			Token:      random(24),
			Session:    sid,
			FRPUser:    me.Handle,
			FRPToken:   random(24),
			ProxyName:  "svc-" + service.ID,
			Domain:     domain,
			SecretKey:  secretKey,
			AllowUsers: allowUsers,
			Until:      now + contract.LeaseLifetime,
			Updated:    now,
		}
		s.leases[service.ID] = l
		send(w, contract.Grant{
			Service:    s.serviceViewLocked(service),
			Lease:      l.Token,
			FRPUser:    l.FRPUser,
			FRPToken:   l.FRPToken,
			ProxyName:  l.ProxyName,
			Domain:     l.Domain,
			SecretKey:  l.SecretKey,
			AllowUsers: l.AllowUsers,
		})
		return
	case "heartbeat":
		if !found || service.Owner != name || l.Session != sid || !equal(l.Token, in.Lease) {
			fail(w, 410, "隧道租约已失效")
			return
		}
		l.Until = now + contract.LeaseLifetime
		s.leases[in.ID] = l
		send(w, map[string]any{"ok": true, "online": l.Online})
		return
	case "release":
		if !found || service.Owner != name || l.Session != sid || !equal(l.Token, in.Lease) {
			fail(w, 403, "连接已关闭")
			return
		}
		disconnect = append(disconnect, s.disconnectLeaseLocked(in.ID)...)
	case "connect":
		if admin {
			fail(w, 403, "请使用成员账号接入远程 TCP 服务")
			return
		}
		if !found || service.EffectiveProtocol() != contract.ProtocolTCP {
			fail(w, 404, "未找到该 TCP 服务")
			return
		}
		if service.Owner != name && !service.Shared {
			fail(w, 403, "无权访问该服务")
			return
		}
		if l.Token == "" || !l.Online {
			fail(w, 410, "目标 TCP 服务当前离线")
			return
		}
		if len(s.visitors) >= 256 {
			fail(w, 429, "远程 TCP 接入连接数已满")
			return
		}
		ownerAcct := s.db.Accounts[service.Owner]
		vg := visitorGrant{
			GrantID:   random(12),
			ServiceID: service.ID,
			User:      name,
			Session:   sid,
			FRPUser:   me.Handle,
			FRPToken:  random(24),
			Until:     now + contract.LeaseLifetime,
		}
		s.visitors[vg.GrantID] = vg
		send(w, contract.VisitorGrant{
			Service:    s.serviceViewLocked(service),
			GrantID:    vg.GrantID,
			FRPUser:    vg.FRPUser,
			FRPToken:   vg.FRPToken,
			ServerUser: ownerAcct.Profile.Handle,
			ServerName: l.ProxyName,
			SecretKey:  l.SecretKey,
		})
		return
	case "visitor-heartbeat":
		vg, exists := s.visitors[in.ID]
		if !exists || vg.Session != sid || !equal(vg.FRPToken, in.Lease) {
			fail(w, 410, "远程 TCP 接入已失效")
			return
		}
		targetLease := s.leases[vg.ServiceID]
		if targetLease.Token == "" || !targetLease.Online {
			delete(s.visitors, in.ID)
			disconnect = append(disconnect, "visitor:"+in.ID)
			fail(w, 410, "目标 TCP 服务已下线")
			return
		}
		vg.Until = now + contract.LeaseLifetime
		s.visitors[in.ID] = vg
		send(w, map[string]bool{"ok": true})
		return
	case "disconnect":
		vg, exists := s.visitors[in.ID]
		if !exists || vg.Session != sid {
			fail(w, 404, "未找到该接入会话")
			return
		}
		delete(s.visitors, in.ID)
		disconnect = append(disconnect, "visitor:"+in.ID)
	default:
		fail(w, 404, "接口不存在")
		return
	}
	send(w, map[string]bool{"ok": true})
}
