package desktop

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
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
	service           contract.Service
	gen               uint64
	authGen           uint64
	leaseID           string
	lease             string
	requestID         string
	heartbeat         heartbeatGate
	lastHeartbeatAt   time.Time
	heartbeatOnline   bool
	offlineHeartbeats int
	startedAt         time.Time
	handle            *tunnel.Handle
	cancel            context.CancelFunc
	stopOnce          sync.Once
}

type visJob struct {
	service   contract.Service
	gen       uint64
	authGen   uint64
	grantID   string
	heartbeat heartbeatGate
	token     string
	bindPort  int
	bindAddr  string
	startedAt time.Time
	handle    *tunnel.Handle
	cancel    context.CancelFunc
	stopOnce  sync.Once
}

type runtimeNote struct {
	retryAt    time.Time // Precise internal deadline. NextRetry remains Unix seconds for the console.
	Phase      string    `json:"phase"`
	Error      string    `json:"error,omitempty"`
	Code       string    `json:"code,omitempty"`
	RetryCount int       `json:"retryCount,omitempty"`
	NextRetry  int64     `json:"nextRetry,omitempty"`
	Blocked    bool      `json:"blocked,omitempty"`
	NeedsOK    bool      `json:"needsApproval,omitempty"`
}

type localPubView struct {
	Target            *TargetHealth `json:"target,omitempty"`
	StartedAt         int64         `json:"startedAt,omitempty"`
	LastHeartbeatAt   int64         `json:"lastHeartbeatAt,omitempty"`
	HeartbeatOnline   bool          `json:"heartbeatOnline,omitempty"`
	HeartbeatObserved bool          `json:"heartbeatObserved,omitempty"`
	Phase             string        `json:"phase"`
	Running           bool          `json:"running"`
	Online            bool          `json:"online"`
	LocalAddr         string        `json:"localAddr,omitempty"`
	AutoStart         bool          `json:"autoStart"`
	Blocked           bool          `json:"blocked,omitempty"`
	NeedsOK           bool          `json:"needsApproval,omitempty"`
	RetryCount        int           `json:"retryCount,omitempty"`
	NextRetry         int64         `json:"nextRetry,omitempty"`
	Error             string        `json:"error,omitempty"`
}

type localVisView struct {
	GrantID    string `json:"grantId,omitempty"`
	Alias      string `json:"alias,omitempty"`
	Owner      string `json:"owner,omitempty"`
	Phase      string `json:"phase"`
	Running    bool   `json:"running"`
	Online     bool   `json:"online"`
	BindAddr   string `json:"bindAddr,omitempty"`
	NeedsOK    bool   `json:"needsApproval,omitempty"`
	RetryCount int    `json:"retryCount,omitempty"`
	NextRetry  int64  `json:"nextRetry,omitempty"`
	AutoStart  bool   `json:"autoStart"`
	Error      string `json:"error,omitempty"`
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
	portal        string
	dataDir       string
	cfgPath       string
	credStatePath string
	trayMode      bool
	credStore     credential.Store
	autostart     AutostartController
	logger        *RingLogger

	onSummary func(Summary)
	onQuit    func()

	authGroup singleflight.Group

	// cfgMu serializes persisted Config writes (always outer to mu).
	cfgMu sync.Mutex

	mu                  sync.Mutex
	consolePort         int
	cfg                 Config
	cfgLoadErr          error
	instanceID          string
	allowLegacyInstance bool
	authGen             uint64
	// Serializes OS credential store I/O (DPAPI / macOS Keychain) and
	// cred-state.json strictly outside a.mu. Lock ordering invariant:
	// ALWAYS acquire credMu before mu.
	credMu           sync.Mutex
	credGen          uint64
	credClearPending bool
	credClearStatus  string // "", "retrying", "failed"
	credLoadPending  bool
	credLoadStatus   string // "", "retrying", "failed"

	nextLoginSeq      uint64
	committedLoginSeq uint64
	pauseGen          uint64
	svcGen            map[string]uint64
	pubApproveGen     map[string]uint64 // bumped ONLY on approval commits and stop/delete (never on failed/temp starts)
	visApproveGen     map[string]uint64 // bumped ONLY on approval commits and disconnect/stop/delete
	jobSeq            uint64
	user              string
	device            credential.ProtectedDevice
	hasDevice         bool
	hasInteractive    bool
	hasDeviceSess     bool
	deviceSessExpires int64
	paused            bool
	verifyActive      bool
	verification      verificationBatch
	lastResume        time.Time
	needsLogin        bool
	lastError         string
	bindingWarning    string
	shuttingDown      bool
	wgWaiting         bool
	bgCtx             context.Context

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

	probes             probeEngine
	pendingClaims      map[string]pendingClaim
	pubs               map[string]*pubJob
	visitors           map[string]*visJob
	startingPubPorts   map[string]int // serviceID -> localPort while claiming/starting
	startingVisPorts   map[string]int // serviceID -> fixed bindPort while starting
	startingPubCancels map[string]context.CancelFunc
	startingVisCancels map[string]context.CancelFunc
	pubNotes           map[string]runtimeNote
	visNotes           map[string]runtimeNote
	suppressedPub      map[string]bool // blocks auto-recovery after stop/delete until config removal or manual start
	suppressedVis      map[string]bool // blocks auto-recovery after disconnect until config removal or manual connect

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
	credStatePath := ""
	logDir := ""
	if dataDir != "" {
		cfgPath = filepath.Join(dataDir, "config.json")
		credStatePath = filepath.Join(dataDir, "cred-state.json")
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
	// Only SavePreferredPortal persists an explicit -portal. Keep the runtime
	// origin separate so saving unrelated preferences cannot pin an env override.
	cfg, cfgErr := loadConfigStrict(cfgPath)
	if cfgErr != nil {
		cfg = defaultConfig()
	}
	portal := strings.TrimRight(strings.TrimSpace(opts.PortalURL), "/")
	if portal == "" {
		portal = contract.ControlURL
	}
	logger := NewRingLogger(logDir)
	if cfgErr != nil {
		logger.Logf("配置读取失败，已禁止覆盖 config.json：%v", cfgErr)
	}

	a := &App{
		portal:             portal,
		dataDir:            dataDir,
		cfgPath:            cfgPath,
		credStatePath:      credStatePath,
		trayMode:           opts.TrayMode,
		credStore:          store,
		autostart:          opts.Autostart,
		logger:             logger,
		onSummary:          opts.OnSummaryChange,
		onQuit:             opts.OnQuit,
		consolePort:        opts.ConsolePort,
		cfg:                cfg,
		cfgLoadErr:         cfgErr,
		svcGen:             map[string]uint64{},
		pubApproveGen:      map[string]uint64{},
		visApproveGen:      map[string]uint64{},
		probes:             newProbeEngine(),
		pendingClaims:      map[string]pendingClaim{},
		pubs:               map[string]*pubJob{},
		visitors:           map[string]*visJob{},
		startingPubPorts:   map[string]int{},
		startingVisPorts:   map[string]int{},
		startingPubCancels: map[string]context.CancelFunc{},
		startingVisCancels: map[string]context.CancelFunc{},
		pubNotes:           map[string]runtimeNote{},
		visNotes:           map[string]runtimeNote{},
		suppressedPub:      map[string]bool{},
		suppressedVis:      map[string]bool{},
		pwdRotating:        map[*http.Client]*rotationBarrier{},
		tickets:            map[string]launchTicket{},
		deskSessions:       map[string]deskSession{},
		reconcileCh:        make(chan struct{}, 1),
		updateCheckCh:      make(chan struct{}, 1),
	}
	a.interactiveClient = newTrackingHTTPClient(&a.intCookieGen)
	a.deviceClient = newTrackingHTTPClient(&a.devCookieGen)
	a.update = a.defaultUpdateStatus()

	// Load OS-protected device identity (Windows DPAPI / macOS Keychain) bound
	// to this exact PortalOrigin. Strictly fail-closed: if cred-state.json is
	// unreadable/corrupt, or marks PendingClear / blocks this DeviceID, NEVER
	// auto-restore any device credential.
	blockState, blockErr := loadCredBlockState(a.credStatePath)
	blockForThisPortal := blockState.appliesTo(portal)
	if blockErr != nil {
		a.credClearPending = true
		a.credClearStatus = "failed"
		a.needsLogin = true
		a.lastError = "本机凭据防恢复状态文件异常（" + blockErr.Error() + "），已禁止自动恢复设备登录，请重新登录或检查数据目录"
		a.logger.Logf("警告：读取本机凭据防恢复状态文件失败（%v），已按 fail-closed 策略禁止自动加载设备凭据", blockErr)
	} else if !store.Supported() {
		if credMarkerExists(a.credStatePath) {
			a.credClearPending = true
			a.credClearStatus = "failed"
			a.lastError = "本机加密凭据存储不可用，已保留防恢复标记，请恢复存储后重启清理"
			a.logger.Logf("%s", a.lastError)
		}
	} else if blockState.PendingClear && blockForThisPortal {
		a.credClearPending = true
		a.credClearStatus = "retrying"
		a.lastError = "上次退出或解绑时本机加密凭据清除未确认，正在后台重试清理"
		a.logger.Logf("检测到上次未确认的设备凭据清除意图，已禁止自动恢复并将在后台重试清理")
	} else if dev, err := store.Load(); err == nil {
		if strings.EqualFold(strings.TrimRight(dev.PortalOrigin, "/"), portal) {
			if blockForThisPortal && blockState.isBlocked(dev.DeviceID) {
				if perr := mergeCredBlockState(a.credStatePath, portal, dev.DeviceID, true); perr != nil {
					a.logger.Logf("警告：更新阻断设备待清理标记失败：%v", perr)
				}
				a.credClearPending = true
				a.credClearStatus = "retrying"
				a.lastError = "检测到未提交或已解绑的残留本机设备凭据，已禁止自动恢复并将在后台清理"
				a.logger.Logf("警告：本机凭据存储中发现已阻断的设备（%s），已拒绝加载并安排后台清理", dev.DeviceID)
			} else {
				a.device = dev
				a.hasDevice = true
				a.user = dev.Account
				a.logger.Logf("已加载受保护的本机设备凭据（账号 %s）", dev.Account)
			}
		} else {
			a.logger.Logf("检测到控制台地址变化（原 %s -> 现 %s），忽略旧设备凭据", dev.PortalOrigin, portal)
		}
	} else if store.Supported() && !errors.Is(err, credential.ErrNotFound) {
		a.credLoadPending = true
		a.credLoadStatus = "retrying"
		a.lastError = "等待本机加密凭据解锁（" + err.Error() + "）"
		a.logger.Logf("警告：启动时暂时无法读取本机设备凭据（%v），将在后台自动重试", err)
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
	if a.cfgLoadErr != nil {
		return a.cfgLoadErr
	}
	if err := saveConfig(a.cfgPath, next); err != nil {
		return err
	}
	a.mu.Lock()
	a.cfg = next
	if onPublishedLocked != nil {
		onPublishedLocked()
	}
	a.invalidateChangedProbesLocked()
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
	a.invalidateChangedProbesLocked()
	a.mu.Unlock()
}

func (a *App) LogDir() string {
	return a.logger.Dir()
}

// Logf writes a diagnostic line to the desktop rolling log when configured.
func (a *App) Logf(format string, args ...any) {
	if a == nil || a.logger == nil {
		return
	}
	a.logger.Logf(format, args...)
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
	credLoadPending := a.credLoadPending
	credClearStartupRetry := a.credClearPending && a.credClearStatus == "retrying"
	startCredGen := a.credGen
	if !a.wgWaiting {
		a.startProbeLoopLocked(bgCtx)
		a.wg.Add(3)
		go func() {
			defer a.wg.Done()
			a.resumeLoop(bgCtx, 3*time.Second, time.Now)
		}()
		go func() {
			defer a.wg.Done()
			a.supervisorLoop(bgCtx)
		}()
		go func() {
			defer a.wg.Done()
			a.updateCheckLoop(bgCtx)
		}()
		if credLoadPending {
			a.wg.Add(1)
			go func() {
				defer a.wg.Done()
				a.retryCredLoadLoop(bgCtx)
			}()
		}
		if credClearStartupRetry {
			a.wg.Add(1)
			go func() {
				defer a.wg.Done()
				if err := a.clearCredStoreForGen(startCredGen, ""); err != nil {
					a.logger.Logf("警告：启动时清理上次残留本机设备凭据失败：%v", err)
				}
				a.notifySummary()
			}()
		}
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
		if p.handle != nil && p.handle.Status().Online {
			onlinePubs++
		} else {
			degraded = true
		}
	}
	onlineVis := 0
	for _, v := range a.visitors {
		if v.handle != nil && v.handle.Status().Online {
			onlineVis++
		} else {
			degraded = true
		}
	}
	for _, notes := range []map[string]runtimeNote{a.pubNotes, a.visNotes} {
		for _, note := range notes {
			if note.Error != "" || note.RetryCount > 0 || note.Blocked || note.NeedsOK {
				degraded = true
			}
		}
	}
	// Match by ID and port. An unrelated online task must never mask a
	// missing approved publication or fixed TCP mapping.
	// Historical approvals are dormant during an interactive-only login.
	if !a.paused && authed && a.hasDevice {
		for id, ap := range a.cfg.ApprovedPubs {
			p := a.pubs[id]
			if a.isApprovedPubLocked(id, ap.LocalPort) && (p == nil || p.service.Port != ap.LocalPort) {
				degraded = true
			}
		}
		for id, av := range a.cfg.ApprovedVisitors {
			v := a.visitors[id]
			if av.BindPort > 0 && a.isApprovedVisitorLocked(id, av.BindPort) && (v == nil || v.bindPort != av.BindPort) {
				degraded = true
			}
		}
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
	pubs, visitors := a.detachForPauseLocked()
	client, _ := a.activeClientLocked(false)
	a.mu.Unlock()
	a.logger.Logf("已暂停全部隧道")
	a.stopDetachedJobs(pubs, visitors, client, true)
	a.notifySummary()
}

// ResumeAll clears the paused flag and triggers immediate reconciliation.
func (a *App) ResumeAll() {
	a.mu.Lock()
	a.paused = false
	a.resetRetriesLocked()
	a.mu.Unlock()
	a.logger.Logf("已恢复后台自动挂机")
	a.notifySummary()
	a.TriggerReconcile()
}

// ReconnectAll resets backoff timers and immediately reconciles all approved services.
func (a *App) ReconnectAll() {
	a.mu.Lock()
	a.paused = false
	a.requestVerificationLocked()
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
	if a.probes.stop != nil {
		a.probes.stop()
	}
	a.pauseGen++
	pubs, visitors := a.detachAllJobsLocked()
	client, _ := a.activeClientLocked(false)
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
	a.stopDetachedJobs(pubs, visitors, client, true)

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
