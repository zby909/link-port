package desktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"linkport/internal/contract"
	"linkport/internal/credential"
	"linkport/internal/tunnel"
)

// TrayColor communicates high-level daemon health to the OS taskbar tray.
type TrayColor string

const (
	TrayGray   TrayColor = "gray"   // Not signed in or paused
	TrayGreen  TrayColor = "green"  // Connected and all desired tunnels healthy
	TrayYellow TrayColor = "yellow" // Reconnecting or partial degradation
	TrayRed    TrayColor = "red"    // Needs re-authentication or device revoked
)

// Summary is pushed to the native tray whenever daemon state changes.
type Summary struct {
	Color         TrayColor `json:"color"`
	Tooltip       string    `json:"tooltip"`
	Headline      string    `json:"headline"`
	Authenticated bool      `json:"authenticated"`
	Paused        bool      `json:"paused"`
	OnlinePubs    int       `json:"onlinePubs"`
	TotalPubs     int       `json:"totalPubs"`
	OnlineVis       int       `json:"onlineVisitors"`
	DeviceBound     bool      `json:"deviceBound"`
	NeedsLogin      bool      `json:"needsLogin"`
	UpdateAvailable string    `json:"updateAvailable,omitempty"`
	Updating        bool      `json:"updating,omitempty"`
}

// AutostartController abstracts OS login-startup registration (HKCU Run on Windows).
type AutostartController interface {
	Supported() bool
	Enabled() (bool, error)
	SetEnabled(enabled bool) error
}

type Options struct {
	PortalURL       string
	DataDir         string
	ConsolePort     int
	TrayMode        bool
	CredStore       credential.Store
	Autostart       AutostartController
	OnSummaryChange func(Summary)
	OnQuit          func()
}

type launchTicket struct {
	Until int64
}

type deskSession struct {
	LastUsed int64
}

type pubJob struct {
	service   contract.Service
	gen       uint64
	authGen   uint64
	leaseID   string
	lease     string
	requestID string
	startedAt time.Time
	handle    *tunnel.Handle
	cancel    context.CancelFunc
	stopOnce  sync.Once
}

type visJob struct {
	service   contract.Service
	gen       uint64
	authGen   uint64
	grantID   string
	token     string
	bindPort  int
	bindAddr  string
	startedAt time.Time
	handle    *tunnel.Handle
	cancel    context.CancelFunc
	stopOnce  sync.Once
}

type runtimeNote struct {
	Phase      string `json:"phase"`
	Error      string `json:"error,omitempty"`
	Code       string `json:"code,omitempty"`
	RetryCount int    `json:"retryCount,omitempty"`
	NextRetry  int64  `json:"nextRetry,omitempty"`
	Blocked    bool   `json:"blocked,omitempty"`
	NeedsOK    bool   `json:"needsApproval,omitempty"`
}

type localPubView struct {
	Phase      string `json:"phase"`
	Running    bool   `json:"running"`
	Online     bool   `json:"online"`
	LocalAddr  string `json:"localAddr,omitempty"`
	AutoStart  bool   `json:"autoStart"`
	Blocked    bool   `json:"blocked,omitempty"`
	NeedsOK    bool   `json:"needsApproval,omitempty"`
	RetryCount int    `json:"retryCount,omitempty"`
	NextRetry  int64  `json:"nextRetry,omitempty"`
	Error      string `json:"error,omitempty"`
}

type localVisView struct {
	GrantID   string `json:"grantId,omitempty"`
	Alias     string `json:"alias,omitempty"`
	Owner     string `json:"owner,omitempty"`
	Phase     string `json:"phase"`
	Running   bool   `json:"running"`
	Online    bool   `json:"online"`
	BindAddr  string `json:"bindAddr,omitempty"`
	AutoStart bool   `json:"autoStart"`
	Error     string `json:"error,omitempty"`
}

type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

var backoffSteps = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	5 * time.Second,
	10 * time.Second,
	20 * time.Second,
	30 * time.Second,
	60 * time.Second,
}

type App struct {
	portal    string
	dataDir   string
	cfgPath   string
	trayMode  bool
	credStore credential.Store
	autostart AutostartController
	logger    *RingLogger

	onSummary func(Summary)
	onQuit    func()

	authGroup singleflight.Group

	mu                sync.Mutex
	consolePort       int
	cfg               Config
	authGen           uint64
	pauseGen          uint64
	svcGen            map[string]uint64
	jobSeq            uint64
	user              string
	device            credential.ProtectedDevice
	hasDevice         bool
	hasInteractive    bool
	hasDeviceSess     bool
	deviceSessExpires int64
	paused            bool
	needsLogin        bool
	lastError         string
	shuttingDown      bool
	wgWaiting         bool
	bgCtx             context.Context
	update            UpdateStatus
	pendingUpdate     *PendingUpdate
	exePathFn         func() (string, error)
	platformKey       string

	interactiveClient *http.Client
	deviceClient      *http.Client

	pubs             map[string]*pubJob
	visitors         map[string]*visJob
	startingPubPorts map[string]int // serviceID -> localPort while claiming/starting
	startingVisPorts map[string]int // serviceID -> fixed bindPort while starting
	pubNotes         map[string]runtimeNote
	visNotes         map[string]runtimeNote

	tickets      map[string]launchTicket
	deskSessions map[string]deskSession

	reconcileCh   chan struct{}
	updateCheckCh chan struct{}
	stopBg        context.CancelFunc
	bgDone      chan struct{}
	wg          sync.WaitGroup
}

func newHTTPClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:           jar,
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func NewApp(opts Options) *App {
	dataDir := opts.DataDir
	cfgPath := ""
	logDir := ""
	if dataDir != "" {
		cfgPath = filepath.Join(dataDir, "config.json")
		logDir = filepath.Join(dataDir, "logs")
	}
	store := opts.CredStore
	if store == nil {
		if dataDir != "" {
			store = credential.NewStore(filepath.Join(dataDir, "device.dat"))
		} else {
			store = credential.NewStore("")
		}
	}
	cfg := loadConfig(cfgPath)
	portal := strings.TrimRight(strings.TrimSpace(opts.PortalURL), "/")
	if portal == "" {
		portal = contract.ControlURL
	}
	if cfg.Portal != "" && cfg.Portal != portal {
		// Portal changed explicitly; keep approved services scoped by Portal field.
		cfg.Portal = portal
		_ = saveConfig(cfgPath, cfg)
	} else if cfg.Portal == "" {
		cfg.Portal = portal
	}

	a := &App{
		portal:            portal,
		dataDir:           dataDir,
		cfgPath:           cfgPath,
		trayMode:          opts.TrayMode,
		credStore:         store,
		autostart:         opts.Autostart,
		logger:            NewRingLogger(logDir),
		onSummary:         opts.OnSummaryChange,
		onQuit:            opts.OnQuit,
		consolePort:       opts.ConsolePort,
		cfg:               cfg,
		interactiveClient: newHTTPClient(),
		deviceClient:      newHTTPClient(),
		svcGen:            map[string]uint64{},
		pubs:              map[string]*pubJob{},
		visitors:          map[string]*visJob{},
		startingPubPorts:  map[string]int{},
		startingVisPorts:  map[string]int{},
		pubNotes:          map[string]runtimeNote{},
		visNotes:          map[string]runtimeNote{},
		tickets:           map[string]launchTicket{},
		deskSessions:      map[string]deskSession{},
		reconcileCh:       make(chan struct{}, 1),
		updateCheckCh:     make(chan struct{}, 1),
		bgDone:            make(chan struct{}),
	}
	a.update = a.defaultUpdateStatus()

	// Load DPAPI-protected device identity bound to this exact PortalOrigin.
	if dev, err := store.Load(); err == nil {
		if strings.EqualFold(strings.TrimRight(dev.PortalOrigin, "/"), portal) {
			a.device = dev
			a.hasDevice = true
			a.user = dev.Account
			a.logger.Logf("已加载受保护的本机设备凭据（账号 %s）", dev.Account)
		} else {
			a.logger.Logf("检测到控制台地址变化（原 %s -> 现 %s），忽略旧设备凭据", dev.PortalOrigin, portal)
		}
	}
	return a
}

// SetConsolePort records the local HTTP console port so publishers/visitors can
// never loop back onto the desktop control server.
func (a *App) SetConsolePort(port int) {
	a.mu.Lock()
	a.consolePort = port
	a.mu.Unlock()
}

func (a *App) LogDir() string {
	return a.logger.Dir()
}

func (a *App) PortalURL() string {
	return a.portal
}

// Start launches the background reconciler and triggers initial device restore
// if a DPAPI-protected device credential is available.
func (a *App) Start(ctx context.Context) {
	bgCtx, cancel := context.WithCancel(ctx)
	a.mu.Lock()
	if a.stopBg != nil || a.shuttingDown {
		a.mu.Unlock()
		cancel()
		return
	}
	a.stopBg = cancel
	a.bgCtx = bgCtx
	hasDev := a.hasDevice
	if !a.wgWaiting {
		a.wg.Add(2)
		go func() {
			defer a.wg.Done()
			a.supervisorLoop(bgCtx)
		}()
		go func() {
			defer a.wg.Done()
			a.updateCheckLoop(bgCtx)
		}()
	}
	a.mu.Unlock()

	a.notifySummary()
	if hasDev {
		a.TriggerReconcile()
	}
}

// TriggerReconcile requests a coalesced reconciliation cycle.
func (a *App) TriggerReconcile() {
	select {
	case a.reconcileCh <- struct{}{}:
	default:
	}
}

// OnPowerResume is invoked when Windows wakes from sleep/hibernate.
func (a *App) OnPowerResume() {
	a.logger.Logf("检测到系统休眠唤醒，稍后自动核验隧道并恢复")
	go func() {
		time.Sleep(2500 * time.Millisecond)
		a.TriggerReconcile()
	}()
}

// IssueLaunchTicket mints a 30-second single-use ticket for opening the local
// console in the user's browser without ever embedding a permanent secret.
func (a *App) IssueLaunchTicket() string {
	now := time.Now().Unix()
	raw := randHex(24)
	a.mu.Lock()
	for k, t := range a.tickets {
		if now >= t.Until {
			delete(a.tickets, k)
		}
	}
	if len(a.tickets) >= 16 {
		// Evict all older tickets if flooded.
		clear(a.tickets)
	}
	a.tickets[raw] = launchTicket{Until: now + 30}
	a.mu.Unlock()
	return raw
}

func (a *App) LaunchURL(host string) string {
	return "http://" + host + "/#ticket=" + a.IssueLaunchTicket()
}

func (a *App) Summary() Summary {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.summaryLocked()
}

func (a *App) summaryLocked() Summary {
	authed := a.hasInteractive || a.hasDeviceSess
	onlinePubs := 0
	totalPubs := len(a.pubs)
	degraded := false
	for _, p := range a.pubs {
		if p.handle.Status().Online {
			onlinePubs++
		} else {
			degraded = true
		}
	}
	onlineVis := 0
	for _, v := range a.visitors {
		if v.handle.Status().Online {
			onlineVis++
		} else {
			degraded = true
		}
	}
	for _, note := range a.pubNotes {
		if note.Error != "" || note.RetryCount > 0 || note.Blocked || note.NeedsOK {
			degraded = true
		}
	}
	approvedCount := 0
	for _, ap := range a.cfg.ApprovedPubs {
		if ap.Portal == a.portal && ap.Account == a.user {
			approvedCount++
		}
	}
	if !a.paused && authed && approvedCount > onlinePubs {
		degraded = true
	}

	s := Summary{
		Authenticated: authed,
		Paused:        a.paused,
		OnlinePubs:    onlinePubs,
		TotalPubs:     totalPubs,
		OnlineVis:     onlineVis,
		DeviceBound:   a.hasDevice,
		NeedsLogin:    a.needsLogin,
		Updating:      a.update.State == "downloading" || a.update.State == "restarting",
	}
	if a.update.Available {
		s.UpdateAvailable = a.update.LatestVersion
	}
	ver := "LinkPort " + contract.Version
	switch {
	case a.needsLogin:
		s.Color = TrayRed
		s.Headline = "需要重新登录"
		s.Tooltip = ver + " · 授权失效，请重新登录"
	case !authed && !a.hasDevice:
		s.Color = TrayGray
		s.Headline = "未登录"
		s.Tooltip = ver + " · 未登录（点击打开控制台）"
	case a.paused:
		s.Color = TrayGray
		s.Headline = "已暂停全部隧道"
		s.Tooltip = ver + " · 已暂停"
	case degraded || (!authed && a.hasDevice):
		s.Color = TrayYellow
		s.Headline = fmt.Sprintf("连接/恢复中（%d 在线）", onlinePubs+onlineVis)
		s.Tooltip = fmt.Sprintf("%s · 重连中（%d 项在线）", ver, onlinePubs+onlineVis)
	case onlinePubs+onlineVis > 0:
		s.Color = TrayGreen
		s.Headline = fmt.Sprintf("%d 项发布在线 · %d 项 TCP 映射", onlinePubs, onlineVis)
		s.Tooltip = fmt.Sprintf("%s · %d 发布 / %d TCP 在线", ver, onlinePubs, onlineVis)
	default:
		s.Color = TrayGreen
		s.Headline = "已连接控制台 · 待机中"
		s.Tooltip = ver + " · 已连接（暂无活跃隧道）"
	}
	if s.UpdateAvailable != "" && !s.Updating {
		s.Tooltip += " · 有新版 " + s.UpdateAvailable
	} else if s.Updating {
		s.Tooltip += " · 正在更新"
	}
	return s
}

func (a *App) notifySummary() {
	if a.onSummary == nil {
		return
	}
	s := a.Summary()
	a.onSummary(s)
}

func (a *App) postWithClient(ctx context.Context, client *http.Client, action string, data contract.Input) ([]byte, int) {
	if client == nil {
		return nil, 401
	}
	var payload bytes.Buffer
	enc := json.NewEncoder(&payload)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(data); err != nil {
		return nil, 400
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.portal+"/api/"+action, &payload)
	if err != nil {
		return nil, 500
	}
	req.Header.Set("X-LinkPort", "1")
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, 504
		}
		return nil, 502
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil || !json.Valid(b) {
		if res.StatusCode >= 400 {
			return nil, res.StatusCode
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, 504
		}
		return nil, 502
	}
	return b, res.StatusCode
}

func parseAPIError(body []byte) apiError {
	var e apiError
	_ = json.Unmarshal(body, &e)
	return e
}

func (a *App) activeClientLocked(preferInteractive bool) (*http.Client, uint64) {
	if preferInteractive && a.hasInteractive {
		return a.interactiveClient, a.authGen
	}
	if a.hasDeviceSess {
		return a.deviceClient, a.authGen
	}
	if a.hasInteractive {
		return a.interactiveClient, a.authGen
	}
	return nil, a.authGen
}

// forwardPortal forwards a portal API call cleanly while invalidating stale
// interactive cookies immediately and reusing any active deviceClient (preserving
// its 15-minute password elevation) before refreshing via EnsureAuthenticated.
func (a *App) forwardPortal(ctx context.Context, action string, in contract.Input, preferInteractive bool) ([]byte, int) {
	a.mu.Lock()
	authGen := a.authGen
	hasDev := a.hasDevice
	var client *http.Client
	usedInteractive := false
	if preferInteractive && a.hasInteractive {
		client = a.interactiveClient
		usedInteractive = true
	} else if a.hasDeviceSess {
		client = a.deviceClient
	} else if a.hasInteractive {
		client = a.interactiveClient
		usedInteractive = true
	}
	a.mu.Unlock()

	if client == nil && hasDev {
		if a.EnsureAuthenticated(ctx) == nil {
			a.mu.Lock()
			if a.authGen == authGen && a.hasDeviceSess {
				client = a.deviceClient
			}
			a.mu.Unlock()
		}
	}
	if client == nil {
		return rejectedCode(401, contract.CodeSessionExpired, "请先登录")
	}

	data, code := a.postWithClient(ctx, client, action, in)
	if code != 401 {
		return data, code
	}

	if usedInteractive {
		a.mu.Lock()
		var existingDev *http.Client
		if a.authGen == authGen && a.interactiveClient == client {
			a.hasInteractive = false
			a.interactiveClient = newHTTPClient()
			if a.hasDeviceSess {
				existingDev = a.deviceClient
			}
		}
		a.mu.Unlock()
		if existingDev != nil {
			data, code = a.postWithClient(ctx, existingDev, action, in)
			if code != 401 {
				return data, code
			}
		}
	}

	a.mu.Lock()
	canRefresh := a.authGen == authGen && a.hasDevice
	a.mu.Unlock()
	if !canRefresh {
		return data, code
	}
	if a.EnsureAuthenticated(ctx) != nil {
		return data, code
	}
	a.mu.Lock()
	var freshDev *http.Client
	if a.authGen == authGen && a.hasDeviceSess {
		freshDev = a.deviceClient
	}
	a.mu.Unlock()
	if freshDev == nil {
		return data, code
	}
	return a.postWithClient(ctx, freshDev, action, in)
}

// EnsureAuthenticated coalesces concurrent device re-authentication calls into a
// single in-flight request via singleflight and atomically swaps a fresh CookieJar.
func (a *App) EnsureAuthenticated(ctx context.Context) error {
	_, err, _ := a.authGroup.Do("device-auth", func() (any, error) {
		a.mu.Lock()
		if !a.hasDevice || a.shuttingDown {
			a.mu.Unlock()
			return nil, errors.New("未绑定本机设备")
		}
		dev := a.device
		gen := a.authGen
		a.mu.Unlock()

		candidate := newHTTPClient()
		body, code := a.postWithClient(ctx, candidate, "device/auth", contract.Input{
			DeviceID:    dev.DeviceID,
			DeviceToken: dev.DeviceToken,
		})
		if code != 200 {
			ae := parseAPIError(body)
			if code == 401 && (ae.Code == contract.CodeDeviceRevoked || ae.Code == contract.CodeDeviceExpired || ae.Code == contract.CodeMemberRevoked) {
				var stalePubs []*pubJob
				var staleVis []*visJob
				matched := false
				a.mu.Lock()
				if a.authGen == gen {
					matched = true
					// Revoked/invalid device must invalidate ALL local sessions
					// (including any leftover interactive CookieJar), detach ONLY
					// this generation's active tunnels inside the same lock, and bump
					// authGen so background reconciliation can NEVER fall back.
					a.authGen++
					a.hasDevice = false
					a.hasDeviceSess = false
					a.hasInteractive = false
					a.device = credential.ProtectedDevice{}
					a.deviceSessExpires = 0
					a.deviceClient = newHTTPClient()
					a.interactiveClient = newHTTPClient()
					a.needsLogin = true
					a.lastError = ae.Error
					for id, p := range a.pubs {
						stalePubs = append(stalePubs, p)
						delete(a.pubs, id)
					}
					for id, v := range a.visitors {
						staleVis = append(staleVis, v)
						delete(a.visitors, id)
					}
					_ = a.credStore.Clear()
				}
				a.mu.Unlock()
				if matched {
					a.logger.Logf("设备授权已失效（%s），已清除本地会话并停止全部隧道，请重新登录", ae.Code)
					for _, p := range stalePubs {
						a.stopPubJob(p, nil, false)
					}
					for _, v := range staleVis {
						a.stopVisJob(v, nil, false)
					}
					a.notifySummary()
				}
			} else {
				a.mu.Lock()
				if a.authGen == gen {
					a.lastError = fmt.Sprintf("设备自动认证暂时失败（HTTP %d）", code)
				}
				a.mu.Unlock()
				a.notifySummary()
			}
			if ae.Error != "" {
				return nil, errors.New(ae.Error)
			}
			return nil, fmt.Errorf("设备认证失败（HTTP %d）", code)
		}

		var resp struct {
			User    string `json:"user"`
			Expires int64  `json:"expires"`
		}
		_ = json.Unmarshal(body, &resp)

		a.mu.Lock()
		if a.authGen != gen || a.shuttingDown {
			a.mu.Unlock()
			return nil, errors.New("认证状态已切换")
		}
		a.deviceClient = candidate
		a.hasDeviceSess = true
		a.deviceSessExpires = resp.Expires
		a.needsLogin = false
		a.lastError = ""
		if resp.User != "" {
			a.user = resp.User
		}
		readyUser := a.user
		a.mu.Unlock()

		a.logger.Logf("后台设备会话已就绪（账号 %s）", readyUser)
		a.notifySummary()
		return nil, nil
	})
	return err
}

func (a *App) checkPortConflictLocked(port int, kind string, serviceID string) error {
	if port <= 0 {
		return nil
	}
	if a.consolePort > 0 && port == a.consolePort {
		return fmt.Errorf("禁止使用 LinkPort 本机控制台自身端口 %d", port)
	}
	if kind == "pub" {
		// Cross-kind check NEVER exempts same serviceID (prevents a service's own
		// TCP publisher from dialing its own visitor in a recursive loop).
		for _, v := range a.visitors {
			if v.bindPort == port {
				return fmt.Errorf("端口 %d 正被远程 TCP 映射占用，禁止循环发布", port)
			}
		}
		for _, p := range a.startingVisPorts {
			if p == port {
				return fmt.Errorf("端口 %d 正在建立远程 TCP 映射，禁止循环发布", port)
			}
		}
	} else {
		// Cross-kind check NEVER exempts same serviceID.
		for _, p := range a.pubs {
			if p.service.Port == port {
				return fmt.Errorf("端口 %d 正被本机发布服务占用", port)
			}
		}
		for _, p := range a.startingPubPorts {
			if p == port {
				return fmt.Errorf("端口 %d 正在启动发布服务", port)
			}
		}
		for id, v := range a.visitors {
			if id != serviceID && v.bindPort == port {
				return fmt.Errorf("本地映射端口 %d 已被其他 TCP 映射占用", port)
			}
		}
		for id, p := range a.startingVisPorts {
			if id != serviceID && p == port {
				return fmt.Errorf("本地映射端口 %d 正在被其他 TCP 映射绑定", port)
			}
		}
	}
	return nil
}

func (a *App) stopPubJob(job *pubJob, client *http.Client, notifyServer bool) {
	if job == nil {
		return
	}
	job.stopOnce.Do(func() {
		if job.cancel != nil {
			job.cancel()
		}
		if job.handle != nil {
			job.handle.Stop()
		}
		if notifyServer && job.lease != "" && client != nil {
			a.mu.Lock()
			tracked := !a.wgWaiting
			if tracked {
				a.wg.Add(1)
			}
			a.mu.Unlock()
			go func() {
				if tracked {
					defer a.wg.Done()
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
				defer cancel()
				a.postWithClient(ctx, client, "release", contract.Input{ID: job.service.ID, Lease: job.lease})
			}()
		}
	})
}

func (a *App) stopVisJob(job *visJob, client *http.Client, notifyServer bool) {
	if job == nil {
		return
	}
	job.stopOnce.Do(func() {
		if job.cancel != nil {
			job.cancel()
		}
		if job.handle != nil {
			job.handle.Stop()
		}
		if notifyServer && job.grantID != "" && client != nil {
			a.mu.Lock()
			tracked := !a.wgWaiting
			if tracked {
				a.wg.Add(1)
			}
			a.mu.Unlock()
			go func() {
				if tracked {
					defer a.wg.Done()
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
				defer cancel()
				a.postWithClient(ctx, client, "disconnect", contract.Input{ID: job.grantID})
			}()
		}
	})
}

func (a *App) stopAllActive(notifyServer bool) {
	a.mu.Lock()
	pubs := make([]*pubJob, 0, len(a.pubs))
	for id, p := range a.pubs {
		pubs = append(pubs, p)
		delete(a.pubs, id)
	}
	visitors := make([]*visJob, 0, len(a.visitors))
	for id, v := range a.visitors {
		visitors = append(visitors, v)
		delete(a.visitors, id)
	}
	client, _ := a.activeClientLocked(false)
	a.mu.Unlock()

	for _, p := range pubs {
		a.stopPubJob(p, client, notifyServer)
	}
	for _, v := range visitors {
		a.stopVisJob(v, client, notifyServer)
	}
}

// PauseAll stops all running tunnels and suppresses background auto-reconcile
// until ResumeAll or manual Start is called.
func (a *App) PauseAll() {
	a.mu.Lock()
	a.paused = true
	a.pauseGen++
	a.mu.Unlock()
	a.logger.Logf("已暂停全部隧道")
	a.stopAllActive(true)
	a.notifySummary()
}

// ResumeAll clears the paused flag and triggers immediate reconciliation.
func (a *App) ResumeAll() {
	a.mu.Lock()
	a.paused = false
	for id, n := range a.pubNotes {
		n.RetryCount = 0
		n.NextRetry = 0
		a.pubNotes[id] = n
	}
	a.mu.Unlock()
	a.logger.Logf("已恢复后台自动挂机")
	a.notifySummary()
	a.TriggerReconcile()
}

// ReconnectAll resets backoff timers and immediately reconciles all approved services.
func (a *App) ReconnectAll() {
	a.mu.Lock()
	a.paused = false
	for id, n := range a.pubNotes {
		n.RetryCount = 0
		n.NextRetry = 0
		n.Error = ""
		a.pubNotes[id] = n
	}
	a.mu.Unlock()
	a.logger.Logf("用户触发立即重连全部隧道")
	a.notifySummary()
	a.TriggerReconcile()
}

// revokeRemoteDevice attempts to revoke devID on the portal, preferring the
// valid deviceClient (which is always authorized to self-revoke and stays fresh
// past 12h) and falling back to interactiveClient on 401.
func (a *App) revokeRemoteDevice(ctx context.Context, devID string, devClient *http.Client, hadDevSess bool, intClient *http.Client, hadInt bool) {
	if devID == "" {
		return
	}
	lastCode := 0
	if hadDevSess && devClient != nil {
		rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		_, code := a.postWithClient(rctx, devClient, "device/revoke", contract.Input{DeviceID: devID})
		cancel()
		if code == 200 || code == 404 {
			return
		}
		lastCode = code
	}
	if hadInt && intClient != nil {
		rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		_, code := a.postWithClient(rctx, intClient, "device/revoke", contract.Input{DeviceID: devID})
		cancel()
		if code == 200 || code == 404 {
			return
		}
		lastCode = code
	}
	a.logger.Logf("警告：远端设备 %s 解绑未确认（HTTP %d），如控制台仍可见请在「已绑定设备」中手动解绑", devID, lastCode)
}

// Logout revokes the bound device (if any), clears DPAPI storage, stops all
// tunnels, and invalidates all local console sessions.
func (a *App) Logout(ctx context.Context) {
	a.mu.Lock()
	a.authGen++
	devID := a.device.DeviceID
	hasDev := a.hasDevice
	devClient := a.deviceClient
	intClient := a.interactiveClient
	hadInt := a.hasInteractive
	hadDevSess := a.hasDeviceSess

	a.hasDevice = false
	a.hasDeviceSess = false
	a.hasInteractive = false
	a.device = credential.ProtectedDevice{}
	a.user = ""
	a.needsLogin = false
	a.lastError = ""
	if a.update.State != "downloading" && a.update.State != "restarting" {
		a.update = a.defaultUpdateStatus()
	}
	a.interactiveClient = newHTTPClient()
	a.deviceClient = newHTTPClient()
	clear(a.pubNotes)
	clear(a.visNotes)
	clear(a.deskSessions)

	pubs := make([]*pubJob, 0, len(a.pubs))
	for id, p := range a.pubs {
		pubs = append(pubs, p)
		delete(a.pubs, id)
	}
	visitors := make([]*visJob, 0, len(a.visitors))
	for id, v := range a.visitors {
		visitors = append(visitors, v)
		delete(a.visitors, id)
	}
	_ = a.credStore.Clear()
	a.mu.Unlock()

	releaseClient := devClient
	if !hadDevSess {
		releaseClient = intClient
	}
	for _, p := range pubs {
		a.stopPubJob(p, releaseClient, true)
	}
	for _, v := range visitors {
		a.stopVisJob(v, releaseClient, true)
	}
	if hasDev && devID != "" {
		a.revokeRemoteDevice(ctx, devID, devClient, hadDevSess, intClient, hadInt)
	}
	if hadInt {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		a.postWithClient(rctx, intClient, "logout", contract.Input{})
		cancel()
	}
	if hadDevSess {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		a.postWithClient(rctx, devClient, "logout", contract.Input{})
		cancel()
	}
	a.logger.Logf("已退出登录并清除本机设备凭据")
	a.notifySummary()
}

// Shutdown performs bounded graceful termination (WaitGroup + deadline).
func (a *App) Shutdown() {
	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return
	}
	a.shuttingDown = true
	a.pauseGen++
	stopBg := a.stopBg
	a.mu.Unlock()

	if stopBg != nil {
		stopBg()
	}
	a.logger.Logf("正在优雅退出 LinkPort 桌面端...")
	a.stopAllActive(true)

	a.mu.Lock()
	a.wgWaiting = true
	a.mu.Unlock()

	done := make(chan struct{})
	go func() {
		a.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
	}
	a.logger.Close()
}

func (a *App) supervisorLoop(ctx context.Context) {
	defer close(a.bgDone)
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.reconcileCh:
			a.reconcileOnce(ctx)
		case <-ticker.C:
			a.reconcileOnce(ctx)
		}
	}
}

func jitteredBackoff(retry int) time.Duration {
	if retry < 0 {
		retry = 0
	}
	idx := retry
	if idx >= len(backoffSteps) {
		idx = len(backoffSteps) - 1
	}
	base := backoffSteps[idx]
	// Add up to +25% random jitter to prevent thundering herd after server restarts.
	jitterRange := int64(base / 4)
	if jitterRange > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(jitterRange)); err == nil {
			base += time.Duration(n.Int64())
		}
	}
	return base
}

func (a *App) reconcileOnce(ctx context.Context) {
	a.mu.Lock()
	if a.shuttingDown || a.paused || a.needsLogin {
		a.mu.Unlock()
		return
	}
	hasDev := a.hasDevice
	hasDevSess := a.hasDeviceSess
	exp := a.deviceSessExpires
	authGen := a.authGen
	hasRunning := len(a.pubs) > 0 || len(a.visitors) > 0
	a.mu.Unlock()

	now := time.Now().Unix()
	// Proactively refresh device session 2h before 12h expiry without interrupting tunnels.
	if hasDev && (!hasDevSess || (exp > 0 && exp-now < 2*3600)) {
		if err := a.EnsureAuthenticated(ctx); err != nil {
			return
		}
	}

	a.mu.Lock()
	if a.shuttingDown || a.paused || a.needsLogin || a.authGen != authGen {
		a.mu.Unlock()
		return
	}
	// Background auto-recovery MUST require an active device session and NEVER
	// fall back to an interactive CookieJar (prevents revoked devices from auto-recovering).
	var client *http.Client
	curGen := a.authGen
	canAutoStart := a.hasDevice && a.hasDeviceSess && !a.needsLogin
	if canAutoStart {
		client = a.deviceClient
	} else if hasRunning && a.hasInteractive {
		// Allow reaping server-stopped manual jobs while interactive-only session is active,
		// without auto-starting ApprovedPubs/ApprovedVisitors.
		client = a.interactiveClient
	}
	user := a.user
	if client == nil || user == "" {
		a.mu.Unlock()
		return
	}
	var desiredPubs []ApprovedPub
	desiredPubGen := map[string]uint64{}
	var desiredVis []ApprovedVisitor
	desiredVisGen := map[string]uint64{}
	if canAutoStart {
		for _, ap := range a.cfg.ApprovedPubs {
			if ap.Portal == a.portal && ap.Account == user {
				desiredPubs = append(desiredPubs, ap)
				desiredPubGen[ap.ServiceID] = a.svcGen[ap.ServiceID]
			}
		}
		for _, av := range a.cfg.ApprovedVisitors {
			if av.Portal == a.portal && av.Account == user && av.BindPort > 0 {
				desiredVis = append(desiredVis, av)
				desiredVisGen[av.ServiceID] = a.svcGen[av.ServiceID]
			}
		}
	}
	hasRunning = len(a.pubs) > 0 || len(a.visitors) > 0
	a.mu.Unlock()

	if len(desiredPubs) == 0 && len(desiredVis) == 0 && !hasRunning {
		a.notifySummary()
		return
	}

	stateFetchedAt := time.Now()
	sessionRecovered := false
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	body, code := a.postWithClient(rctx, client, "state", contract.Input{})
	cancel()
	if code == 401 && hasDev {
		if err := a.EnsureAuthenticated(ctx); err != nil {
			return
		}
		sessionRecovered = true
		a.mu.Lock()
		// Keep original authGen immutable: if account switched or device revoked
		// while /state was in flight, discard this entire stale reconcile snapshot!
		if a.authGen != curGen || a.shuttingDown || a.paused || a.needsLogin || !a.hasDevice || !a.hasDeviceSess {
			a.mu.Unlock()
			return
		}
		client = a.deviceClient
		a.mu.Unlock()
		stateFetchedAt = time.Now()
		rctx2, cancel2 := context.WithTimeout(ctx, 10*time.Second)
		body, code = a.postWithClient(rctx2, client, "state", contract.Input{})
		cancel2()
	}
	if code != 200 {
		a.notifySummary()
		return
	}
	var st contract.Status
	if json.Unmarshal(body, &st) != nil {
		return
	}
	svcMap := make(map[string]contract.Service, len(st.Services))
	for _, s := range st.Services {
		svcMap[s.ID] = s
	}

	// Reap stale local jobs whose server-side lease/service is gone (e.g. after a
	// portal restart or admin stop) so dead frpc handles stop retrying old tokens
	// and approved services can immediately re-claim fresh leases.
	var deadPubs []*pubJob
	var deadVis []*visJob
	var checkVis []*visJob
	a.mu.Lock()
	if a.authGen == curGen {
		for id, job := range a.pubs {
			if !job.startedAt.Before(stateFetchedAt) {
				continue
			}
			svc, exists := svcMap[id]
			if !exists || svc.StopReason != "" || !svc.Active {
				delete(a.pubs, id)
				deadPubs = append(deadPubs, job)
				if exists && svc.StopReason != "" {
					msg := "服务已被停止，需手动恢复后再启动"
					errCode := contract.CodeUserStopped
					if svc.StopReason == contract.StopReasonAdmin {
						msg = "服务已被管理员强制停止，需手动恢复"
						errCode = contract.CodeAdminStopped
					}
					a.pubNotes[id] = runtimeNote{Phase: "已暂停", Error: msg, Code: errCode, Blocked: true}
				}
			}
		}
		for id, job := range a.visitors {
			if !job.startedAt.Before(stateFetchedAt) {
				continue
			}
			svc, exists := svcMap[id]
			if !exists || !svc.Online || svc.StopReason != "" {
				delete(a.visitors, id)
				deadVis = append(deadVis, job)
			} else if sessionRecovered {
				checkVis = append(checkVis, job)
			}
		}
	}
	a.mu.Unlock()

	for _, job := range deadPubs {
		a.logger.Logf("检测到隧道 %s 服务端租约已失效或停止，正在清理旧连接", job.service.Alias)
		a.stopPubJob(job, nil, false)
	}
	for _, job := range deadVis {
		a.logger.Logf("检测到远程 TCP 映射 %s 目标已离线或失效，正在清理旧连接", job.service.Alias)
		a.stopVisJob(job, nil, false)
	}
	for _, job := range checkVis {
		hbCtx, hbCancel := context.WithTimeout(ctx, 5*time.Second)
		_, hbCode := a.postWithClient(hbCtx, client, "visitor-heartbeat", contract.Input{ID: job.grantID, Lease: job.token})
		hbCancel()
		if hbCode == 401 || hbCode == 403 || hbCode == 404 || hbCode == 410 {
			a.mu.Lock()
			if a.visitors[job.service.ID] == job {
				delete(a.visitors, job.service.ID)
			}
			a.mu.Unlock()
			a.stopVisJob(job, nil, false)
		}
	}

	for _, ap := range desiredPubs {
		a.reconcileOnePub(ctx, curGen, ap, desiredPubGen[ap.ServiceID], svcMap)
	}
	for _, av := range desiredVis {
		a.reconcileOneVisitor(ctx, curGen, av, desiredVisGen[av.ServiceID], svcMap)
	}
	a.notifySummary()
}

func (a *App) reconcileOnePub(ctx context.Context, authGen uint64, ap ApprovedPub, expectedSvcGen uint64, svcMap map[string]contract.Service) {
	now := time.Now().Unix()
	a.mu.Lock()
	if a.authGen != authGen || a.paused || a.shuttingDown || a.svcGen[ap.ServiceID] != expectedSvcGen {
		a.mu.Unlock()
		return
	}
	if _, stillApproved := a.cfg.ApprovedPubs[ap.ServiceID]; !stillApproved {
		a.mu.Unlock()
		return
	}
	if job := a.pubs[ap.ServiceID]; job != nil && !job.handle.Done() {
		a.mu.Unlock()
		return
	}
	if _, starting := a.startingPubPorts[ap.ServiceID]; starting {
		a.mu.Unlock()
		return
	}
	note := a.pubNotes[ap.ServiceID]
	if note.Blocked || note.NeedsOK || (note.NextRetry > 0 && now < note.NextRetry) {
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()

	svc, exists := svcMap[ap.ServiceID]
	if !exists {
		a.mu.Lock()
		delete(a.cfg.ApprovedPubs, ap.ServiceID)
		delete(a.pubNotes, ap.ServiceID)
		_ = saveConfig(a.cfgPath, a.cfg)
		a.mu.Unlock()
		a.logger.Logf("服务 %s 已删除，已移出自动挂机清单", ap.Alias)
		return
	}
	if svc.StopReason != "" {
		msg := "服务已被停止，需手动恢复后再启动"
		code := contract.CodeUserStopped
		if svc.StopReason == contract.StopReasonAdmin {
			msg = "服务已被管理员强制停止，需手动恢复"
			code = contract.CodeAdminStopped
		}
		a.mu.Lock()
		a.pubNotes[ap.ServiceID] = runtimeNote{Phase: "已暂停", Error: msg, Code: code, Blocked: true}
		a.mu.Unlock()
		return
	}
	if svc.Port != ap.LocalPort || svc.EffectiveProtocol() != ap.Protocol || svc.Shared != ap.Shared || svc.RewriteLocal != ap.RewriteLocal || (ap.ControlRevision != 0 && svc.ControlRevision != 0 && svc.ControlRevision != ap.ControlRevision) {
		a.mu.Lock()
		a.pubNotes[ap.ServiceID] = runtimeNote{
			Phase:   "待重新确认",
			Error:   "服务端配置已变更，请打开控制台核对并手动启动",
			Code:    contract.CodeConfigChanged,
			NeedsOK: true,
		}
		a.mu.Unlock()
		a.logger.Logf("服务 %s 配置已变更，暂停自动拉起等待确认", svc.Alias)
		return
	}

	_, code := a.startPublishWithGen(ctx, contract.Input{
		ID:              ap.ServiceID,
		Port:            ap.LocalPort,
		ControlRevision: ap.ControlRevision,
		Auto:            true,
	}, false, &authGen, &expectedSvcGen)
	if code != 200 {
		a.mu.Lock()
		cur := a.pubNotes[ap.ServiceID]
		if !cur.Blocked && !cur.NeedsOK {
			cur.RetryCount++
			cur.NextRetry = time.Now().Add(jitteredBackoff(cur.RetryCount - 1)).Unix()
			if cur.Phase == "" {
				cur.Phase = "等待重连"
			}
			a.pubNotes[ap.ServiceID] = cur
		}
		a.mu.Unlock()
	}
}

func (a *App) reconcileOneVisitor(ctx context.Context, authGen uint64, av ApprovedVisitor, expectedSvcGen uint64, svcMap map[string]contract.Service) {
	now := time.Now().Unix()
	a.mu.Lock()
	if a.authGen != authGen || a.paused || a.shuttingDown || a.svcGen[av.ServiceID] != expectedSvcGen {
		a.mu.Unlock()
		return
	}
	if _, stillApproved := a.cfg.ApprovedVisitors[av.ServiceID]; !stillApproved {
		a.mu.Unlock()
		return
	}
	if job := a.visitors[av.ServiceID]; job != nil && !job.handle.Done() {
		a.mu.Unlock()
		return
	}
	if _, starting := a.startingVisPorts[av.ServiceID]; starting {
		a.mu.Unlock()
		return
	}
	note := a.visNotes[av.ServiceID]
	if note.Blocked || (note.NextRetry > 0 && now < note.NextRetry) {
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()

	svc, exists := svcMap[av.ServiceID]
	if !exists {
		a.mu.Lock()
		delete(a.cfg.ApprovedVisitors, av.ServiceID)
		delete(a.visNotes, av.ServiceID)
		_ = saveConfig(a.cfgPath, a.cfg)
		a.mu.Unlock()
		return
	}
	if !svc.Online || svc.StopReason != "" {
		a.mu.Lock()
		a.visNotes[av.ServiceID] = runtimeNote{
			Phase:     "等待目标上线",
			NextRetry: time.Now().Add(15 * time.Second).Unix(),
		}
		a.mu.Unlock()
		return
	}

	_, code := a.startVisitorWithGen(ctx, contract.Input{
		ID:       av.ServiceID,
		BindPort: av.BindPort,
		Auto:     true,
	}, false, &authGen, &expectedSvcGen)
	if code != 200 {
		a.mu.Lock()
		cur := a.visNotes[av.ServiceID]
		if !cur.Blocked {
			cur.RetryCount++
			cur.NextRetry = time.Now().Add(jitteredBackoff(cur.RetryCount - 1)).Unix()
			a.visNotes[av.ServiceID] = cur
		}
		a.mu.Unlock()
	}
}

func rejected(message string) ([]byte, int) {
	b, _ := json.Marshal(map[string]string{"error": message})
	return b, 400
}

func rejectedCode(status int, code, message string) ([]byte, int) {
	m := map[string]string{"error": message}
	if code != "" {
		m["code"] = code
	}
	b, _ := json.Marshal(m)
	return b, status
}

// startPublish starts publishing a local loopback service (non-blocking: releases
// mutex during network and FRP operations, verifies generation before commit).
func (a *App) startPublish(ctx context.Context, in contract.Input, userInitiated bool) ([]byte, int) {
	return a.startPublishWithGen(ctx, in, userInitiated, nil, nil)
}

func (a *App) startPublishWithGen(ctx context.Context, in contract.Input, userInitiated bool, expectAuthGen *uint64, expectSvcGen *uint64) ([]byte, int) {
	if in.ID == "" || in.Port < 1 || in.Port > 65535 {
		return rejected("请指定有效的本机服务与端口（仅支持 127.0.0.1）")
	}

	// Phase 1: short lock to check conflicts, reserve port, capture generation & client.
	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return rejected("程序正在退出")
	}
	if expectAuthGen != nil && a.authGen != *expectAuthGen {
		a.mu.Unlock()
		return rejected("账号会话已切换，跳过旧协调任务")
	}
	if err := a.checkPortConflictLocked(in.Port, "pub", in.ID); err != nil {
		a.mu.Unlock()
		return rejected(err.Error())
	}
	if _, busy := a.startingPubPorts[in.ID]; busy {
		a.mu.Unlock()
		return rejectedCode(409, "", "该服务正在启动中，请稍候")
	}
	client, authGen := a.activeClientLocked(false)
	if client == nil {
		a.mu.Unlock()
		return rejectedCode(401, contract.CodeSessionExpired, "请先登录")
	}
	if userInitiated {
		a.paused = false
	} else {
		if a.paused || a.needsLogin || !a.hasDevice || !a.hasDeviceSess {
			a.mu.Unlock()
			return rejected("后台自动恢复已暂停或未绑定设备")
		}
		if expectSvcGen != nil && a.svcGen[in.ID] != *expectSvcGen {
			a.mu.Unlock()
			return rejected("服务已由用户手动停止，跳过旧协调任务")
		}
		ap, ok := a.cfg.ApprovedPubs[in.ID]
		if !ok || ap.Portal != a.portal || ap.Account != a.user || ap.LocalPort != in.Port {
			a.mu.Unlock()
			return rejected("服务已移出当前账号自动挂机清单")
		}
	}
	startPauseGen := a.pauseGen
	startSvcGen := a.svcGen[in.ID]
	a.jobSeq++
	jobGen := a.jobSeq
	a.startingPubPorts[in.ID] = in.Port
	a.pubNotes[in.ID] = runtimeNote{Phase: "正在申请隧道授权"}
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		delete(a.startingPubPorts, in.ID)
		a.mu.Unlock()
	}()

	reqID := randHex(12)
	claimIn := contract.Input{
		ID:              in.ID,
		Port:            in.Port,
		ControlRevision: in.ControlRevision,
		RequestID:       reqID,
		Auto:            in.Auto,
	}

	// Phase 2: network claim OUTSIDE global mutex.
	data, code := a.postWithClient(ctx, client, "claim", claimIn)
	if code == 401 {
		a.mu.Lock()
		canRefresh := a.hasDevice && a.authGen == authGen
		a.mu.Unlock()
		if canRefresh && a.EnsureAuthenticated(ctx) == nil {
			a.mu.Lock()
			if a.authGen != authGen || !a.hasDeviceSess {
				a.mu.Unlock()
				return rejected("会话已变化，启动已取消")
			}
			client = a.deviceClient
			a.mu.Unlock()
			data, code = a.postWithClient(ctx, client, "claim", claimIn)
		}
	}
	if code != 200 {
		ae := parseAPIError(data)
		a.mu.Lock()
		if a.authGen == authGen {
			note := runtimeNote{Phase: "启动失败", Error: ae.Error, Code: ae.Code}
			if ae.Code == contract.CodeAdminStopped || ae.Code == contract.CodeUserStopped || ae.Code == contract.CodePortNotAllowed {
				note.Blocked = true
			} else if ae.Code == contract.CodeConfigChanged {
				note.NeedsOK = true
			}
			a.pubNotes[in.ID] = note
		}
		a.mu.Unlock()
		a.notifySummary()
		return data, code
	}

	var g contract.Grant
	if json.Unmarshal(data, &g) != nil || g.Service.ID != in.ID || !g.Service.Valid() || g.Service.Port != in.Port || g.Lease == "" || g.FRPToken == "" {
		return rejected("服务端返回的隧道授权信息无效")
	}

	// Verify generation/pause state before booting FRP; if stale, release the just-claimed lease!
	a.mu.Lock()
	if a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen {
		a.mu.Unlock()
		go func() {
			rctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
			defer cancel()
			a.postWithClient(rctx, client, "release", contract.Input{ID: g.Service.ID, Lease: g.Lease})
		}()
		return rejected("会话或状态已变化，启动已取消")
	}
	oldJob := a.pubs[in.ID]
	delete(a.pubs, in.ID)
	a.mu.Unlock()
	if oldJob != nil {
		a.stopPubJob(oldJob, client, false)
	}

	hbCtx, hbCancel := context.WithCancel(context.Background())
	job := &pubJob{
		service:   g.Service,
		gen:       jobGen,
		authGen:   authGen,
		leaseID:   g.LeaseID,
		lease:     g.Lease,
		requestID: reqID,
		startedAt: time.Now(),
		cancel:    hbCancel,
	}

	h, err := tunnel.StartPublisher(tunnel.PublishOptions{
		PortalURL:    a.portal,
		ServiceID:    g.Service.ID,
		FRPUser:      g.FRPUser,
		FRPToken:     g.FRPToken,
		ProxyName:    g.ProxyName,
		Protocol:     g.Service.EffectiveProtocol(),
		LocalPort:    g.Service.Port,
		Domain:       g.Domain,
		RewriteLocal: g.Service.RewriteLocal,
		SecretKey:    g.SecretKey,
		AllowUsers:   g.AllowUsers,
		OnStop: func() {
			a.onPubFinished(job, client)
		},
	})
	if err != nil {
		hbCancel()
		go func() {
			rctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
			defer cancel()
			a.postWithClient(rctx, client, "release", contract.Input{ID: g.Service.ID, Lease: g.Lease})
		}()
		a.mu.Lock()
		a.pubNotes[in.ID] = runtimeNote{Phase: "连接失败", Error: err.Error()}
		a.mu.Unlock()
		a.notifySummary()
		return rejected("启动 FRP 隧道失败：" + err.Error())
	}
	// Phase 3: re-acquire lock, verify generation & pause state, commit job & approved auto-start state.
	a.mu.Lock()
	job.handle = h
	if a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen {
		a.mu.Unlock()
		a.stopPubJob(job, client, true)
		return rejected("会话或状态已变化，启动已取消")
	}
	a.pubs[in.ID] = job
	delete(a.pubNotes, in.ID)
	if userInitiated && a.user != "" {
		wantAuto := a.hasDevice
		if in.AutoStart != nil {
			wantAuto = *in.AutoStart
		}
		if wantAuto {
			a.cfg.ApprovedPubs[g.Service.ID] = ApprovedPub{
				ServiceID:       g.Service.ID,
				Alias:           g.Service.Alias,
				Portal:          a.portal,
				Account:         a.user,
				LocalPort:       g.Service.Port,
				Protocol:        g.Service.EffectiveProtocol(),
				Shared:          g.Service.Shared,
				RewriteLocal:    g.Service.RewriteLocal,
				ControlRevision: g.ControlRevision,
			}
			_ = saveConfig(a.cfgPath, a.cfg)
		}
	}
	if !a.wgWaiting {
		a.wg.Add(1)
		go a.keepPubAlive(hbCtx, job)
	}
	a.mu.Unlock()

	st := h.Status()
	a.logger.Logf("隧道 %s（127.0.0.1:%d）已启动，当前阶段：%s", g.Service.Alias, g.Service.Port, st.Phase)
	a.notifySummary()

	out, _ := json.Marshal(map[string]any{
		"ok":     true,
		"online": st.Online,
		"phase":  st.Phase,
		"domain": g.Domain,
		"url":    g.Service.URL,
	})
	return out, 200
}

func (a *App) onPubFinished(job *pubJob, client *http.Client) {
	if job.cancel != nil {
		job.cancel()
	}

	shouldReconcile := false
	a.mu.Lock()
	isCurrent := a.pubs[job.service.ID] == job
	if isCurrent {
		delete(a.pubs, job.service.ID)
		var st tunnel.Status
		if job.handle != nil {
			st = job.handle.Status()
		}
		if !a.shuttingDown && !a.paused && a.authGen == job.authGen {
			if st.Error != "" {
				cur := a.pubNotes[job.service.ID]
				if !cur.Blocked && !cur.NeedsOK {
					cur.Phase = "连接中断"
					cur.Error = st.Error
					a.pubNotes[job.service.ID] = cur
				}
			}
			if _, approved := a.cfg.ApprovedPubs[job.service.ID]; approved && !a.pubNotes[job.service.ID].Blocked && !a.pubNotes[job.service.ID].NeedsOK {
				shouldReconcile = true
			}
		}
	}
	a.mu.Unlock()

	if isCurrent {
		a.stopPubJob(job, client, true)
	}
	a.notifySummary()
	if shouldReconcile {
		go func() {
			time.Sleep(1500 * time.Millisecond)
			a.TriggerReconcile()
		}()
	}
}

func (a *App) keepPubAlive(ctx context.Context, job *pubJob) {
	defer a.wg.Done()
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if job.handle.Done() {
				return
			}
			a.mu.Lock()
			client, curGen := a.activeClientLocked(false)
			hasDev := a.hasDevice
			a.mu.Unlock()
			if curGen != job.authGen || client == nil {
				a.stopPubJob(job, client, false)
				return
			}

			hbCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			body, code := a.postWithClient(hbCtx, client, "heartbeat", contract.Input{ID: job.service.ID, Lease: job.lease})
			cancel()

			if code == 401 && hasDev {
				if err := a.EnsureAuthenticated(ctx); err == nil {
					a.mu.Lock()
					client, _ = a.activeClientLocked(false)
					a.mu.Unlock()
					hbCtx2, cancel2 := context.WithTimeout(ctx, 8*time.Second)
					body, code = a.postWithClient(hbCtx2, client, "heartbeat", contract.Input{ID: job.service.ID, Lease: job.lease})
					cancel2()
				}
			}

			if code == 401 || code == 403 || code == 404 || code == 410 {
				ae := parseAPIError(body)
				a.mu.Lock()
				if a.pubs[job.service.ID] == job {
					delete(a.pubs, job.service.ID)
				}
				switch ae.Code {
				case contract.CodeAdminStopped, contract.CodeUserStopped:
					a.pubNotes[job.service.ID] = runtimeNote{Phase: "已暂停", Error: ae.Error, Code: ae.Code, Blocked: true}
					a.logger.Logf("服务 %s 已被停止（%s），暂停自动重连", job.service.Alias, ae.Code)
				case contract.CodeServiceDeleted:
					delete(a.cfg.ApprovedPubs, job.service.ID)
					delete(a.pubNotes, job.service.ID)
					_ = saveConfig(a.cfgPath, a.cfg)
				default:
					a.pubNotes[job.service.ID] = runtimeNote{Phase: "租约已失效，准备恢复", Error: ae.Error, Code: ae.Code}
				}
				a.mu.Unlock()
				a.stopPubJob(job, client, false)
				a.notifySummary()
				if ae.Code == contract.CodeLeaseExpired || ae.Code == contract.CodeSessionExpired || ae.Code == "" {
					a.TriggerReconcile()
				}
				return
			}
		}
	}
}

func (a *App) startVisitor(ctx context.Context, in contract.Input, userInitiated bool) ([]byte, int) {
	return a.startVisitorWithGen(ctx, in, userInitiated, nil, nil)
}

func (a *App) startVisitorWithGen(ctx context.Context, in contract.Input, userInitiated bool, expectAuthGen *uint64, expectSvcGen *uint64) ([]byte, int) {
	if in.ID == "" {
		return rejected("请选择要接入的在线 TCP 服务")
	}
	if in.BindPort < 0 || in.BindPort > 65535 {
		return rejected("本地映射端口应为 0（自动）或 1 至 65535")
	}

	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return rejected("程序正在退出")
	}
	if expectAuthGen != nil && a.authGen != *expectAuthGen {
		a.mu.Unlock()
		return rejected("账号会话已切换，跳过旧协调任务")
	}
	if err := a.checkPortConflictLocked(in.BindPort, "vis", in.ID); err != nil {
		a.mu.Unlock()
		return rejected(err.Error())
	}
	if _, busy := a.startingVisPorts[in.ID]; busy {
		a.mu.Unlock()
		return rejectedCode(409, "", "该 TCP 映射正在建立中")
	}
	client, authGen := a.activeClientLocked(false)
	if client == nil {
		a.mu.Unlock()
		return rejectedCode(401, contract.CodeSessionExpired, "请先登录")
	}
	if userInitiated {
		a.paused = false
	} else {
		if a.paused || a.needsLogin || !a.hasDevice || !a.hasDeviceSess {
			a.mu.Unlock()
			return rejected("后台自动恢复已暂停或未绑定设备")
		}
		if expectSvcGen != nil && a.svcGen[in.ID] != *expectSvcGen {
			a.mu.Unlock()
			return rejected("远程 TCP 映射已由用户主动断开，跳过旧协调任务")
		}
		av, ok := a.cfg.ApprovedVisitors[in.ID]
		if !ok || av.Portal != a.portal || av.Account != a.user || av.BindPort != in.BindPort {
			a.mu.Unlock()
			return rejected("远程 TCP 映射已移出当前账号自动恢复清单")
		}
	}
	startPauseGen := a.pauseGen
	startSvcGen := a.svcGen[in.ID]
	a.jobSeq++
	jobGen := a.jobSeq
	a.startingVisPorts[in.ID] = in.BindPort
	a.visNotes[in.ID] = runtimeNote{Phase: "正在申请 TCP 接入"}
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		delete(a.startingVisPorts, in.ID)
		a.mu.Unlock()
	}()

	data, code := a.postWithClient(ctx, client, "connect", contract.Input{ID: in.ID})
	if code == 401 {
		a.mu.Lock()
		canRefresh := a.hasDevice && a.authGen == authGen
		a.mu.Unlock()
		if canRefresh && a.EnsureAuthenticated(ctx) == nil {
			a.mu.Lock()
			if a.authGen != authGen || !a.hasDeviceSess {
				a.mu.Unlock()
				return rejected("会话已变化，接入已取消")
			}
			client = a.deviceClient
			a.mu.Unlock()
			data, code = a.postWithClient(ctx, client, "connect", contract.Input{ID: in.ID})
		}
	}
	if code != 200 {
		ae := parseAPIError(data)
		a.mu.Lock()
		a.visNotes[in.ID] = runtimeNote{Phase: "接入失败", Error: ae.Error, Code: ae.Code}
		a.mu.Unlock()
		a.notifySummary()
		return data, code
	}

	var vg contract.VisitorGrant
	if json.Unmarshal(data, &vg) != nil || vg.GrantID == "" || vg.FRPToken == "" || vg.SecretKey == "" {
		return rejected("服务端返回的 TCP 接入授权无效")
	}

	a.mu.Lock()
	if a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen {
		a.mu.Unlock()
		go func() {
			rctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
			defer cancel()
			a.postWithClient(rctx, client, "disconnect", contract.Input{ID: vg.GrantID})
		}()
		return rejected("会话或状态已变化")
	}
	oldVis := a.visitors[in.ID]
	delete(a.visitors, in.ID)
	a.mu.Unlock()
	if oldVis != nil {
		a.stopVisJob(oldVis, client, true)
	}

	hbCtx, hbCancel := context.WithCancel(context.Background())
	job := &visJob{
		service:   vg.Service,
		gen:       jobGen,
		authGen:   authGen,
		grantID:   vg.GrantID,
		token:     vg.FRPToken,
		startedAt: time.Now(),
		cancel:    hbCancel,
	}

	h, err := tunnel.StartVisitor(tunnel.VisitorOptions{
		PortalURL:  a.portal,
		GrantID:    vg.GrantID,
		ServiceID:  vg.Service.ID,
		FRPUser:    vg.FRPUser,
		FRPToken:   vg.FRPToken,
		ServerUser: vg.ServerUser,
		ServerName: vg.ServerName,
		SecretKey:  vg.SecretKey,
		BindPort:   in.BindPort,
		CheckPort: func(actualPort int) error {
			a.mu.Lock()
			defer a.mu.Unlock()
			if err := a.checkPortConflictLocked(actualPort, "vis", in.ID); err != nil {
				return err
			}
			// Distinguish initial startup (startingVisPorts entry owned by our defer)
			// from subsequent FRP internal reconnects on an already-committed job so
			// internal reconnects NEVER leak a stale startingVisPorts reservation!
			if a.visitors[in.ID] == job {
				job.bindPort = actualPort
				return nil
			}
			if _, stillStarting := a.startingVisPorts[in.ID]; stillStarting {
				a.startingVisPorts[in.ID] = actualPort
				return nil
			}
			return errors.New("TCP 映射已取消")
		},
		OnStatusChange: func(st tunnel.Status) {
			a.mu.Lock()
			if a.visitors[in.ID] == job {
				if st.BindAddr != "" {
					job.bindAddr = st.BindAddr
					if _, portStr, ok := strings.Cut(st.BindAddr, ":"); ok {
						fmt.Sscanf(portStr, "%d", &job.bindPort)
					}
				}
			}
			a.mu.Unlock()
			a.notifySummary()
		},
		OnStop: func() {
			a.onVisFinished(job, client)
		},
	})
	if err != nil {
		hbCancel()
		go func() {
			rctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
			defer cancel()
			a.postWithClient(rctx, client, "disconnect", contract.Input{ID: vg.GrantID})
		}()
		a.mu.Lock()
		a.visNotes[in.ID] = runtimeNote{Phase: "映射失败", Error: err.Error()}
		a.mu.Unlock()
		a.notifySummary()
		return rejected("建立本地 TCP 映射失败：" + err.Error())
	}

	st := h.Status()
	a.mu.Lock()
	job.handle = h
	job.bindAddr = st.BindAddr
	if _, portStr, ok := strings.Cut(st.BindAddr, ":"); ok {
		fmt.Sscanf(portStr, "%d", &job.bindPort)
	}
	if a.shuttingDown || a.paused || a.authGen != authGen || a.pauseGen != startPauseGen || a.svcGen[in.ID] != startSvcGen {
		a.mu.Unlock()
		a.stopVisJob(job, client, true)
		return rejected("会话或状态已变化")
	}
	a.visitors[in.ID] = job
	delete(a.visNotes, in.ID)
	// Fixed port visitors can opt in to auto-restore; port=0 ephemeral maps are never auto-restored.
	if userInitiated && in.BindPort > 0 && a.hasDevice && a.user != "" {
		wantAuto := false
		if in.AutoStart != nil {
			wantAuto = *in.AutoStart
		}
		if wantAuto {
			a.cfg.ApprovedVisitors[in.ID] = ApprovedVisitor{
				ServiceID: in.ID,
				Alias:     vg.Service.Alias,
				Portal:    a.portal,
				Account:   a.user,
				BindPort:  in.BindPort,
			}
			_ = saveConfig(a.cfgPath, a.cfg)
		}
	}
	if !a.wgWaiting {
		a.wg.Add(1)
		go a.keepVisitorAlive(hbCtx, job)
	}
	a.mu.Unlock()
	a.logger.Logf("远程 TCP 服务 %s 已映射到本地 %s", vg.Service.Alias, st.BindAddr)
	a.notifySummary()

	out, _ := json.Marshal(map[string]any{
		"ok":       true,
		"grantId":  vg.GrantID,
		"bindAddr": st.BindAddr,
	})
	return out, 200
}

func (a *App) onVisFinished(job *visJob, client *http.Client) {
	if job.cancel != nil {
		job.cancel()
	}
	a.mu.Lock()
	isCurrent := a.visitors[job.service.ID] == job
	if isCurrent {
		delete(a.visitors, job.service.ID)
	}
	a.mu.Unlock()
	if isCurrent {
		a.stopVisJob(job, client, true)
	}
	a.notifySummary()
}

func (a *App) keepVisitorAlive(ctx context.Context, job *visJob) {
	defer a.wg.Done()
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if job.handle.Done() {
				return
			}
			a.mu.Lock()
			client, curGen := a.activeClientLocked(false)
			hasDev := a.hasDevice
			a.mu.Unlock()
			if curGen != job.authGen || client == nil {
				a.stopVisJob(job, client, false)
				return
			}
			hbCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			body, code := a.postWithClient(hbCtx, client, "visitor-heartbeat", contract.Input{ID: job.grantID, Lease: job.token})
			cancel()
			if code == 401 && hasDev {
				if err := a.EnsureAuthenticated(ctx); err == nil {
					a.mu.Lock()
					client, _ = a.activeClientLocked(false)
					a.mu.Unlock()
					hbCtx2, cancel2 := context.WithTimeout(ctx, 8*time.Second)
					body, code = a.postWithClient(hbCtx2, client, "visitor-heartbeat", contract.Input{ID: job.grantID, Lease: job.token})
					cancel2()
				}
			}
			if code == 401 || code == 403 || code == 404 || code == 410 {
				ae := parseAPIError(body)
				a.mu.Lock()
				if a.visitors[job.service.ID] == job {
					delete(a.visitors, job.service.ID)
				}
				a.visNotes[job.service.ID] = runtimeNote{Phase: "映射已断开", Error: ae.Error, Code: ae.Code}
				a.mu.Unlock()
				a.stopVisJob(job, client, false)
				a.notifySummary()
				if ae.Code == contract.CodeLeaseExpired || ae.Code == contract.CodeTargetOffline {
					a.TriggerReconcile()
				}
				return
			}
		}
	}
}

func (a *App) handleLogin(ctx context.Context, in contract.Input) ([]byte, int) {
	if strings.EqualFold(strings.TrimSpace(in.Name), "admin") {
		return rejected("请在公网管理控制台登录管理员账号")
	}
	remember := a.credStore.Supported()
	if in.RememberDevice != nil {
		remember = *in.RememberDevice && a.credStore.Supported()
	}
	loginIn := contract.Input{
		Name:     in.Name,
		Password: in.Password,
		Code:     in.Code,
	}
	// Perform authentication against a fresh candidate CookieJar BEFORE touching
	// any running tunnels so a wrong password never disrupts active services!
	candidate := newHTTPClient()
	data, code := a.postWithClient(ctx, candidate, "login", loginIn)
	if code != 200 {
		return data, code
	}

	accountName := strings.ToLower(strings.TrimSpace(in.Name))
	var issuedDev credential.ProtectedDevice
	var devClient *http.Client
	var devExpires int64
	devBound := false

	if remember {
		hostName, _ := os.Hostname()
		if hostName == "" {
			hostName = "Windows Desktop"
		}
		devBody, devCode := a.postWithClient(ctx, candidate, "device/issue", contract.Input{
			DeviceName: hostName,
		})
		if devCode == 200 {
			var res struct {
				DeviceID    string `json:"deviceId"`
				DeviceToken string `json:"deviceToken"`
			}
			if json.Unmarshal(devBody, &res) == nil && res.DeviceID != "" && res.DeviceToken != "" {
				pd := credential.ProtectedDevice{
					Version:      credential.CurrentVersion,
					PortalOrigin: a.portal,
					Account:      accountName,
					DeviceID:     res.DeviceID,
					DeviceToken:  res.DeviceToken,
				}
				// Authenticate the new deviceCookieJar BEFORE touching local credStore;
				// Save/Clear happens atomically under a.mu alongside authGen++ so an
				// in-flight EnsureAuthenticated from a previous account can never wipe it!
				dc := newHTTPClient()
				authBody, authCode := a.postWithClient(ctx, dc, "device/auth", contract.Input{
					DeviceID:    pd.DeviceID,
					DeviceToken: pd.DeviceToken,
				})
				issuedDev = pd
				devBound = true
				if authCode == 200 {
					var ar struct {
						Expires int64 `json:"expires"`
					}
					_ = json.Unmarshal(authBody, &ar)
					devClient = dc
					devExpires = ar.Expires
				}
			}
		}
	}

	// Atomically install new session; clear previous device state whenever
	// switching accounts or when new login did not bind a device, and release old
	// tunnels using the previous account's HTTP client!
	a.mu.Lock()
	switchingAccount := a.user != "" && a.user != accountName
	oldDevID := a.device.DeviceID
	oldInt := a.interactiveClient
	oldHadInt := a.hasInteractive
	oldDevClient := a.deviceClient
	oldHadDevSess := a.hasDeviceSess
	oldHadDev := a.hasDevice
	var oldPubs []*pubJob
	var oldVisitors []*visJob
	if switchingAccount {
		for id, p := range a.pubs {
			oldPubs = append(oldPubs, p)
			delete(a.pubs, id)
		}
		for id, v := range a.visitors {
			oldVisitors = append(oldVisitors, v)
			delete(a.visitors, id)
		}
		clear(a.pubNotes)
		clear(a.visNotes)
	}
	a.authGen++
	a.user = accountName
	a.interactiveClient = candidate
	a.hasInteractive = true
	a.needsLogin = false
	a.lastError = ""
	if devBound {
		if err := a.credStore.Save(issuedDev); err == nil {
			a.device = issuedDev
			a.hasDevice = true
			if devClient != nil {
				a.deviceClient = devClient
				a.hasDeviceSess = true
				a.deviceSessExpires = devExpires
			} else {
				a.deviceClient = newHTTPClient()
				a.hasDeviceSess = false
				a.deviceSessExpires = 0
			}
		} else {
			devBound = false
			a.device = credential.ProtectedDevice{}
			a.hasDevice = false
			a.deviceClient = newHTTPClient()
			a.hasDeviceSess = false
			a.deviceSessExpires = 0
			_ = a.credStore.Clear()
		}
	} else {
		a.device = credential.ProtectedDevice{}
		a.hasDevice = false
		a.deviceClient = newHTTPClient()
		a.hasDeviceSess = false
		a.deviceSessExpires = 0
		_ = a.credStore.Clear()
	}
	a.mu.Unlock()

	if switchingAccount {
		releaseClient := oldDevClient
		if !oldHadDevSess {
			releaseClient = oldInt
		}
		for _, p := range oldPubs {
			a.stopPubJob(p, releaseClient, true)
		}
		for _, v := range oldVisitors {
			a.stopVisJob(v, releaseClient, true)
		}
		if oldHadDev && oldDevID != "" && oldDevID != issuedDev.DeviceID {
			go a.revokeRemoteDevice(context.Background(), oldDevID, oldDevClient, oldHadDevSess, oldInt, oldHadInt)
		}
	}

	a.logger.Logf("账号 %s 登录成功（设备持久化=%v）", accountName, devBound)
	a.notifySummary()
	a.TriggerReconcile()
	a.triggerUpdateCheck()
	return data, 200
}

func (a *App) validateDeskSession(r *http.Request) bool {
	tok := r.Header.Get("X-Desk")
	if tok == "" {
		return false
	}
	now := time.Now().Unix()
	a.mu.Lock()
	defer a.mu.Unlock()
	ds, ok := a.deskSessions[tok]
	if !ok || now-ds.LastUsed > 24*3600 {
		delete(a.deskSessions, tok)
		return false
	}
	ds.LastUsed = now
	a.deskSessions[tok] = ds
	return true
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origin, site := r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")
	if r.Method != http.MethodPost ||
		(origin != "" && origin != "http://"+r.Host) ||
		(site != "" && site != "same-origin") ||
		r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "request denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	var in contract.Input
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, contract.MaxMessage)).Decode(&in) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/api/")

	// Single bootstrap endpoint exchanging a 30s one-time launch ticket for a tab session.
	if action == "exchange" {
		if r.Header.Get("X-LinkPort") != "1" {
			http.Error(w, "request denied", http.StatusForbidden)
			return
		}
		ticket := strings.TrimSpace(in.Ticket)
		now := time.Now().Unix()
		a.mu.Lock()
		tk, ok := a.tickets[ticket]
		if ok {
			delete(a.tickets, ticket)
		}
		if !ok || now >= tk.Until {
			a.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"控制台启动票据已过期，请重新点击托盘打开"}`))
			return
		}
		if len(a.deskSessions) >= 32 {
			for k, ds := range a.deskSessions {
				if now-ds.LastUsed > 24*3600 {
					delete(a.deskSessions, k)
				}
			}
		}
		deskToken := randHex(32)
		a.deskSessions[deskToken] = deskSession{LastUsed: now}
		a.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"token": deskToken})
		return
	}

	if !a.validateDeskSession(r) {
		http.Error(w, "request denied", http.StatusForbidden)
		return
	}

	var data []byte
	var code int

	switch action {
	case "exit":
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		if a.onQuit != nil {
			time.AfterFunc(150*time.Millisecond, a.onQuit)
		}
		return

	case "local":
		data = a.buildLocalSnapshot()
		code = 200

	case "update/check":
		st := a.CheckUpdate(r.Context(), true)
		data, _ = json.Marshal(st)
		code = 200

	case "update/install":
		st, err := a.StartUpdate(true)
		if err != nil {
			data, code = rejected(err.Error())
			break
		}
		data, _ = json.Marshal(st)
		code = 200

	case "prefs":
		code = 200
		if in.LaunchOnStartup != nil && a.autostart != nil && a.autostart.Supported() {
			if err := a.autostart.SetEnabled(*in.LaunchOnStartup); err != nil {
				data, code = rejected("更新开机自启失败：" + err.Error())
				break
			}
			a.mu.Lock()
			a.cfg.LaunchOnStartup = *in.LaunchOnStartup
			_ = saveConfig(a.cfgPath, a.cfg)
			a.mu.Unlock()
			a.logger.Logf("开机自启已设置为：%v", *in.LaunchOnStartup)
		}
		if in.StartMinimized != nil {
			a.mu.Lock()
			a.cfg.StartMinimized = *in.StartMinimized
			_ = saveConfig(a.cfgPath, a.cfg)
			a.mu.Unlock()
		}
		data = a.buildLocalSnapshot()

	case "pause":
		a.PauseAll()
		data, code = []byte(`{"ok":true}`), 200

	case "reconnect":
		a.ReconnectAll()
		data, code = []byte(`{"ok":true}`), 200

	case "autostart":
		if in.ID == "" || in.AutoStart == nil {
			data, code = rejected("参数不完整")
			break
		}
		a.mu.Lock()
		if !*in.AutoStart {
			delete(a.cfg.ApprovedPubs, in.ID)
			delete(a.cfg.ApprovedVisitors, in.ID)
			_ = saveConfig(a.cfgPath, a.cfg)
		} else if job := a.pubs[in.ID]; job != nil && a.user != "" {
			a.cfg.ApprovedPubs[in.ID] = ApprovedPub{
				ServiceID:       job.service.ID,
				Alias:           job.service.Alias,
				Portal:          a.portal,
				Account:         a.user,
				LocalPort:       job.service.Port,
				Protocol:        job.service.EffectiveProtocol(),
				Shared:          job.service.Shared,
				RewriteLocal:    job.service.RewriteLocal,
				ControlRevision: job.service.ControlRevision,
			}
			_ = saveConfig(a.cfgPath, a.cfg)
		}
		a.mu.Unlock()
		a.notifySummary()
		data, code = []byte(`{"ok":true}`), 200

	case "start":
		data, code = a.startPublish(r.Context(), in, true)

	case "connect":
		data, code = a.startVisitor(r.Context(), in, true)

	case "disconnect":
		a.mu.Lock()
		a.svcGen[in.ID]++
		v := a.visitors[in.ID]
		delete(a.visitors, in.ID)
		delete(a.cfg.ApprovedVisitors, in.ID)
		delete(a.visNotes, in.ID)
		_ = saveConfig(a.cfgPath, a.cfg)
		client, _ := a.activeClientLocked(false)
		a.mu.Unlock()
		if v != nil {
			a.stopVisJob(v, client, true)
		}
		a.notifySummary()
		data, code = []byte(`{"ok":true}`), 200

	case "login":
		data, code = a.handleLogin(r.Context(), in)

	case "logout":
		a.Logout(r.Context())
		data, code = []byte(`{"ok":true}`), 200

	case "device/elevate":
		data, code = a.forwardPortal(r.Context(), "device/elevate", contract.Input{Password: in.Password}, false)

	case "password":
		data, code = a.forwardPortal(r.Context(), "password", contract.Input{
			Password:     in.Password,
			NewPassword:  in.NewPassword,
			RevokeOthers: in.RevokeOthers,
		}, false)

	case "stop":
		a.mu.Lock()
		a.svcGen[in.ID]++
		p := a.pubs[in.ID]
		delete(a.pubs, in.ID)
		v := a.visitors[in.ID]
		delete(a.visitors, in.ID)
		delete(a.cfg.ApprovedPubs, in.ID)
		delete(a.cfg.ApprovedVisitors, in.ID)
		delete(a.pubNotes, in.ID)
		delete(a.visNotes, in.ID)
		_ = saveConfig(a.cfgPath, a.cfg)
		devClient, _ := a.activeClientLocked(false)
		a.mu.Unlock()

		if p != nil {
			a.stopPubJob(p, devClient, false)
		}
		if v != nil {
			a.stopVisJob(v, devClient, true)
		}
		data, code = a.forwardPortal(r.Context(), "stop", contract.Input{ID: in.ID}, false)
		a.notifySummary()

	case "delete":
		// Forward delete to server FIRST so REAUTH_REQUIRED (403), 401, or network
		// failure NEVER kills an active tunnel or removes ApprovedPubs prematurely!
		data, code = a.forwardPortal(r.Context(), "delete", contract.Input{ID: in.ID}, true)
		if code == 200 {
			a.mu.Lock()
			a.svcGen[in.ID]++
			p := a.pubs[in.ID]
			delete(a.pubs, in.ID)
			v := a.visitors[in.ID]
			delete(a.visitors, in.ID)
			delete(a.cfg.ApprovedPubs, in.ID)
			delete(a.cfg.ApprovedVisitors, in.ID)
			delete(a.pubNotes, in.ID)
			delete(a.visNotes, in.ID)
			_ = saveConfig(a.cfgPath, a.cfg)
			devClient, _ := a.activeClientLocked(false)
			a.mu.Unlock()
			if p != nil {
				a.stopPubJob(p, devClient, false)
			}
			if v != nil {
				a.stopVisJob(v, devClient, true)
			}
			a.notifySummary()
		}

	case "state", "create", "update", "resume", "device/revoke":
		preferInt := action != "state"
		cleanIn := in
		cleanIn.Lease = ""
		cleanIn.BindPort = 0
		data, code = a.forwardPortal(r.Context(), action, cleanIn, preferInt)
		if action == "resume" && code == 200 {
			a.mu.Lock()
			delete(a.pubNotes, in.ID)
			a.mu.Unlock()
			a.notifySummary()
		}
		if action == "device/revoke" && code == 200 {
			selfRevoked := false
			a.mu.Lock()
			if a.hasDevice && (in.DeviceID == a.device.DeviceID || in.ID == a.device.DeviceID) {
				selfRevoked = true
				a.authGen++
				a.hasDevice = false
				a.hasDeviceSess = false
				a.hasInteractive = false
				a.device = credential.ProtectedDevice{}
				a.deviceSessExpires = 0
				a.deviceClient = newHTTPClient()
				a.interactiveClient = newHTTPClient()
				a.needsLogin = true
				_ = a.credStore.Clear()
			}
			a.mu.Unlock()
			if selfRevoked {
				a.stopAllActive(false)
			}
			a.notifySummary()
		}

	default:
		code = 404
	}

	if len(data) == 0 {
		data = []byte(`{"error":"控制台不可用或服务正在连接"}`)
	}
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func (a *App) buildLocalSnapshot() []byte {
	autoSupported := a.autostart != nil && a.autostart.Supported()
	autoEnabled := false
	if autoSupported {
		if on, err := a.autostart.Enabled(); err == nil {
			autoEnabled = on
		}
	}

	a.mu.Lock()
	pubs := map[string]localPubView{}
	for id, p := range a.pubs {
		st := p.handle.Status()
		_, auto := a.cfg.ApprovedPubs[id]
		pubs[id] = localPubView{
			Phase:     st.Phase,
			Running:   st.Running,
			Online:    st.Online,
			LocalAddr: st.LocalAddr,
			AutoStart: auto,
			Error:     st.Error,
		}
	}
	for id, note := range a.pubNotes {
		if _, exists := pubs[id]; !exists {
			_, auto := a.cfg.ApprovedPubs[id]
			pubs[id] = localPubView{
				Phase:      note.Phase,
				AutoStart:  auto,
				Blocked:    note.Blocked,
				NeedsOK:    note.NeedsOK,
				RetryCount: note.RetryCount,
				NextRetry:  note.NextRetry,
				Error:      note.Error,
			}
		}
	}
	for id := range a.cfg.ApprovedPubs {
		if _, exists := pubs[id]; !exists {
			pubs[id] = localPubView{
				Phase:     "等待协调",
				AutoStart: true,
			}
		}
	}

	visitors := map[string]localVisView{}
	for id, v := range a.visitors {
		st := v.handle.Status()
		_, auto := a.cfg.ApprovedVisitors[id]
		visitors[id] = localVisView{
			GrantID:   v.grantID,
			Alias:     v.service.Alias,
			Owner:     v.service.Owner,
			Phase:     st.Phase,
			Running:   st.Running,
			Online:    st.Online,
			BindAddr:  st.BindAddr,
			AutoStart: auto,
			Error:     st.Error,
		}
	}
	for id, note := range a.visNotes {
		if _, exists := visitors[id]; !exists {
			_, auto := a.cfg.ApprovedVisitors[id]
			visitors[id] = localVisView{
				Phase:     note.Phase,
				AutoStart: auto,
				Error:     note.Error,
			}
		}
	}

	approvedPubIDs := make([]string, 0, len(a.cfg.ApprovedPubs))
	for id, ap := range a.cfg.ApprovedPubs {
		if ap.Portal == a.portal && (a.user == "" || ap.Account == a.user) {
			approvedPubIDs = append(approvedPubIDs, id)
		}
	}
	slices.Sort(approvedPubIDs)

	snap := map[string]any{
		"version":            contract.Version,
		"update":             a.update,
		"portal":             a.portal,
		"authenticated":      a.hasInteractive || a.hasDeviceSess,
		"user":               a.user,
		"deviceBound":        a.hasDevice,
		"deviceId":           a.device.DeviceID,
		"dpapiSupported":     a.credStore.Supported(),
		"trayMode":           a.trayMode,
		"paused":             a.paused,
		"needsLogin":         a.needsLogin,
		"lastError":          a.lastError,
		"launchOnStartup":    autoEnabled,
		"startMinimized":     a.cfg.StartMinimized,
		"autostartSupported": autoSupported,
		"logDir":             a.logger.Dir(),
		"logs":               a.logger.Recent(40),
		"pubs":               pubs,
		"visitors":           visitors,
		"approvedPubIds":     approvedPubIDs,
		"summary":            a.summaryLocked(),
	}
	a.mu.Unlock()

	b, _ := json.Marshal(snap)
	return b
}
