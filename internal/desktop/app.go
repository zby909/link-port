package desktop

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	Color           TrayColor `json:"color"`
	Tooltip         string    `json:"tooltip"`
	Headline        string    `json:"headline"`
	Authenticated   bool      `json:"authenticated"`
	Paused          bool      `json:"paused"`
	OnlinePubs      int       `json:"onlinePubs"`
	TotalPubs       int       `json:"totalPubs"`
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

type rotationBarrier struct {
	authGen uint64
	count   int
	done    chan struct{}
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

	// cfgMu serializes persisted Config writes (always outer to mu).
	cfgMu sync.Mutex

	mu                  sync.Mutex
	consolePort         int
	cfg                 Config
	instanceID          string
	allowLegacyInstance bool
	authGen             uint64
	nextLoginSeq        uint64
	committedLoginSeq   uint64
	pauseGen            uint64
	svcGen              map[string]uint64
	pubApproveGen       map[string]uint64 // bumped ONLY on approval commits and stop/delete (never on failed/temp starts)
	visApproveGen       map[string]uint64 // bumped ONLY on approval commits and disconnect/stop/delete
	jobSeq              uint64
	user                string
	device              credential.ProtectedDevice
	hasDevice           bool
	hasInteractive      bool
	hasDeviceSess       bool
	deviceSessExpires   int64
	paused              bool
	needsLogin          bool
	lastError           string
	shuttingDown        bool
	wgWaiting           bool
	bgCtx               context.Context

	updateGen       uint64
	update          UpdateStatus
	updateCancel    context.CancelFunc
	updateQuitTimer *time.Timer
	updateDone      chan error
	pendingUpdate   *PendingUpdate
	exePathFn       func() (string, error)
	platformKey     string

	intCookieGen      atomic.Uint64
	devCookieGen      atomic.Uint64
	interactiveClient *http.Client
	deviceClient      *http.Client
	pwdRotating       map[*http.Client]*rotationBarrier

	pubs             map[string]*pubJob
	visitors         map[string]*visJob
	startingPubPorts map[string]int // serviceID -> localPort while claiming/starting
	startingVisPorts map[string]int // serviceID -> fixed bindPort while starting
	pubNotes         map[string]runtimeNote
	visNotes         map[string]runtimeNote
	suppressedPub    map[string]bool // blocks auto-recovery after stop/delete until config removal or manual start
	suppressedVis    map[string]bool // blocks auto-recovery after disconnect until config removal or manual connect

	tickets      map[string]launchTicket
	deskSessions map[string]deskSession

	reconcileCh   chan struct{}
	updateCheckCh chan struct{}
	stopBg        context.CancelFunc
	wg            sync.WaitGroup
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
	logger := NewRingLogger(logDir)
	if cfg.Portal != "" && cfg.Portal != portal {
		// Portal changed explicitly; keep approved services scoped by Portal field.
		cfg.Portal = portal
		if err := saveConfig(cfgPath, cfg); err != nil {
			logger.Logf("警告：保存控制台地址变更失败：%v", err)
		}
	} else if cfg.Portal == "" {
		cfg.Portal = portal
	}

	a := &App{
		portal:           portal,
		dataDir:          dataDir,
		cfgPath:          cfgPath,
		trayMode:         opts.TrayMode,
		credStore:        store,
		autostart:        opts.Autostart,
		logger:           logger,
		onSummary:        opts.OnSummaryChange,
		onQuit:           opts.OnQuit,
		consolePort:      opts.ConsolePort,
		cfg:              cfg,
		svcGen:           map[string]uint64{},
		pubApproveGen:    map[string]uint64{},
		visApproveGen:    map[string]uint64{},
		pubs:             map[string]*pubJob{},
		visitors:         map[string]*visJob{},
		startingPubPorts: map[string]int{},
		startingVisPorts: map[string]int{},
		pubNotes:         map[string]runtimeNote{},
		visNotes:         map[string]runtimeNote{},
		suppressedPub:    map[string]bool{},
		suppressedVis:    map[string]bool{},
		pwdRotating:      map[*http.Client]*rotationBarrier{},
		tickets:          map[string]launchTicket{},
		deskSessions:     map[string]deskSession{},
		reconcileCh:      make(chan struct{}, 1),
		updateCheckCh:    make(chan struct{}, 1),
	}
	a.interactiveClient = newTrackingHTTPClient(&a.intCookieGen)
	a.deviceClient = newTrackingHTTPClient(&a.devCookieGen)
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

// updateConfig atomically mutates a cloned Config, persists it to disk outside
// a.mu (serialized under a.cfgMu), and publishes the new Config only on success.
// Caller MUST NOT hold a.mu.
func (a *App) updateConfig(mutate func(cfg *Config) (changed bool, err error)) error {
	return a.updateConfigWithHook(mutate, nil)
}

// updateConfigWithHook behaves like updateConfig and, when a write succeeds and
// publishes next into a.cfg, runs onPublishedLocked while holding both a.cfgMu
// (outer) and a.mu (inner).
func (a *App) updateConfigWithHook(mutate func(cfg *Config) (changed bool, err error), onPublishedLocked func()) error {
	a.cfgMu.Lock()
	defer a.cfgMu.Unlock()

	a.mu.Lock()
	next := a.cfg.Clone()
	a.mu.Unlock()

	changed, err := mutate(&next)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	if err := saveConfig(a.cfgPath, next); err != nil {
		return err
	}
	a.mu.Lock()
	a.cfg = next
	if onPublishedLocked != nil {
		onPublishedLocked()
	}
	a.mu.Unlock()
	return nil
}

// startBackground registers and runs fn under a.wg unless Shutdown has started
// waiting on a.wg. Caller MUST NOT hold a.mu.
func (a *App) startBackground(fn func()) bool {
	a.mu.Lock()
	if a.wgWaiting {
		a.mu.Unlock()
		return false
	}
	a.wg.Add(1)
	a.mu.Unlock()
	go func() {
		defer a.wg.Done()
		fn()
	}()
	return true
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
	a.mu.Lock()
	bgCtx := a.bgCtx
	a.mu.Unlock()
	if bgCtx == nil {
		bgCtx = context.Background()
	}
	a.startBackground(func() {
		t := time.NewTimer(2500 * time.Millisecond)
		defer t.Stop()
		select {
		case <-bgCtx.Done():
			return
		case <-t.C:
			a.TriggerReconcile()
		}
	})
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
	if a.user != "" {
		for id, ap := range a.cfg.ApprovedPubs {
			if ap.Portal == a.portal && ap.Account == a.user && !a.suppressedPub[id] {
				approvedCount++
			}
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
	a.onSummary(a.Summary())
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
	for id, n := range a.visNotes {
		n.RetryCount = 0
		n.NextRetry = 0
		n.Error = ""
		a.visNotes[id] = n
	}
	a.mu.Unlock()
	a.logger.Logf("用户触发立即重连全部隧道")
	a.notifySummary()
	a.TriggerReconcile()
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
	a.nextLoginSeq++
	a.committedLoginSeq = a.nextLoginSeq
	stopBg := a.stopBg
	updateCancel := a.updateCancel
	a.updateCancel = nil
	if a.updateQuitTimer != nil {
		a.updateQuitTimer.Stop()
		a.updateQuitTimer = nil
	}
	a.mu.Unlock()

	if updateCancel != nil {
		updateCancel()
	}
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
