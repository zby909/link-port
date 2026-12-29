package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatedier/frp/client"
	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	visplugin "github.com/fatedier/frp/pkg/plugin/visitor"
)

const loopbackVisitorPluginName = "linkport_loopback"

type visitorEventKind int

const (
	visitorEventStarted visitorEventKind = iota + 1
	visitorEventError
	visitorEventClosed
)

type visitorListenEvent struct {
	kind visitorEventKind
	gen  uint64
	addr string
	port int
	err  error
}

type visitorPluginState struct {
	pinnedPort atomic.Int32
	genSeq     atomic.Uint64
	checkPort  func(port int) error
	eventCh    chan visitorListenEvent
}

type loopbackPluginOptions struct {
	Type     string              `json:"type"`
	BindPort int                 `json:"-"`
	State    *visitorPluginState `json:"-"`
}

func (o *loopbackPluginOptions) Complete() {}

func (o *loopbackPluginOptions) Clone() v1.VisitorPluginOptions {
	if o == nil {
		return nil
	}
	cp := *o
	return &cp
}

type loopbackVisitorPlugin struct {
	pluginCtx visplugin.PluginContext
	ln        net.Listener
	addr      string
	port      int
	gen       uint64
	state     *visitorPluginState
	once      sync.Once
}

func init() {
	visplugin.Register(loopbackVisitorPluginName, newLoopbackVisitorPlugin)
}

func newLoopbackVisitorPlugin(pluginCtx visplugin.PluginContext, options v1.VisitorPluginOptions) (visplugin.Plugin, error) {
	opts, ok := options.(*loopbackPluginOptions)
	if !ok || opts == nil || opts.State == nil {
		return nil, errors.New("invalid loopback visitor plugin options")
	}
	st := opts.State
	gen := st.genSeq.Add(1)
	if opts.BindPort < 0 || opts.BindPort > 65535 {
		err := errors.New("无效的本机映射端口")
		notifyVisitorListen(st.eventCh, visitorListenEvent{kind: visitorEventError, gen: gen, err: err})
		return nil, err
	}
	// If an ephemeral port was already allocated for this visitor task, reuse
	// that exact pinned port across FRP internal reconnects so local clients keep
	// a stable 127.0.0.1:<port> address.
	wantPort := opts.BindPort
	if wantPort == 0 {
		if pinned := int(st.pinnedPort.Load()); pinned > 0 {
			wantPort = pinned
		}
	}
	// Strictly bind 127.0.0.1 only (port 0 lets OS allocate atomically with zero TOCTOU race).
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", wantPort))
	if err != nil {
		wrapped := fmt.Errorf("本机端口 127.0.0.1:%d 监听失败（可能已被占用）: %w", wantPort, err)
		notifyVisitorListen(st.eventCh, visitorListenEvent{kind: visitorEventError, gen: gen, err: wrapped})
		return nil, wrapped
	}
	actualAddr := ln.Addr().String()
	actualPort := ln.Addr().(*net.TCPAddr).Port
	if st.checkPort != nil {
		if cerr := st.checkPort(actualPort); cerr != nil {
			_ = ln.Close()
			notifyVisitorListen(st.eventCh, visitorListenEvent{kind: visitorEventError, gen: gen, err: cerr})
			return nil, cerr
		}
	}
	st.pinnedPort.CompareAndSwap(0, int32(actualPort))
	return &loopbackVisitorPlugin{
		pluginCtx: pluginCtx,
		ln:        ln,
		addr:      actualAddr,
		port:      actualPort,
		gen:       gen,
		state:     st,
	}, nil
}

func notifyVisitorListen(ch chan visitorListenEvent, ev visitorListenEvent) {
	if ch == nil {
		return
	}
	select {
	case ch <- ev:
	default:
	}
}

func (p *loopbackVisitorPlugin) Name() string {
	return loopbackVisitorPluginName
}

func (p *loopbackVisitorPlugin) Start() {
	notifyVisitorListen(p.state.eventCh, visitorListenEvent{
		kind: visitorEventStarted,
		gen:  p.gen,
		addr: p.addr,
		port: p.port,
	})
	go func() {
		for {
			conn, err := p.ln.Accept()
			if err != nil {
				return
			}
			p.pluginCtx.SendConnToVisitor(conn)
		}
	}()
}

func (p *loopbackVisitorPlugin) Close() error {
	var err error
	p.once.Do(func() {
		if p.ln != nil {
			err = p.ln.Close()
		}
		notifyVisitorListen(p.state.eventCh, visitorListenEvent{
			kind: visitorEventClosed,
			gen:  p.gen,
			addr: p.addr,
			port: p.port,
		})
	})
	return err
}

type PublishOptions struct {
	Context      context.Context // Optional lifetime of the tunnel, including registration.
	PortalURL    string
	ServiceID    string
	FRPUser      string
	FRPToken     string
	ProxyName    string
	Protocol     string // "http" or "tcp"
	LocalPort    int
	Domain       string
	RewriteLocal bool
	SecretKey    string
	AllowUsers   []string
	OnStop       func()
}

type VisitorOptions struct {
	Context        context.Context // Optional lifetime of the tunnel, including listener setup.
	PortalURL      string
	GrantID        string
	ServiceID      string
	FRPUser        string
	FRPToken       string
	ServerUser     string
	ServerName     string
	SecretKey      string
	BindPort       int // 0 to auto-allocate atomically on 127.0.0.1
	CheckPort      func(port int) error
	OnStatusChange func(Status)
	OnStop         func()
}

type Status struct {
	Phase     string `json:"phase"`
	Running   bool   `json:"running"`
	Online    bool   `json:"online"`
	BindAddr  string `json:"bindAddr,omitempty"`
	LocalAddr string `json:"localAddr,omitempty"`
	Error     string `json:"error,omitempty"`
}

type Handle struct {
	mu      sync.Mutex
	status  Status
	svc     *client.Service
	cancel  context.CancelFunc
	done    chan struct{}
	stopReq bool
}

func (h *Handle) Status() Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.status
}

func (h *Handle) Stop() {
	h.mu.Lock()
	h.stopReq = true
	cancel := h.cancel
	svc := h.svc
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if svc != nil {
		svc.Close()
	}
}

func (h *Handle) Done() bool {
	select {
	case <-h.done:
		return true
	default:
		return false
	}
}

func (h *Handle) Wait() {
	<-h.done
}

func parsePortalEndpoint(raw string) (host string, port int, useTLS bool, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", 0, false, errors.New("无效的控制台地址")
	}
	switch u.Scheme {
	case "https":
		useTLS = true
		port = 443
	case "http":
		useTLS = false
		port = 80
	default:
		return "", 0, false, errors.New("控制台地址必须为 HTTPS")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, false, errors.New("无效的控制台端口")
		}
		port = n
	}
	return u.Hostname(), port, useTLS, nil
}

func newCommonConfig(portalURL, frpUser, frpToken, clientID string) (*v1.ClientCommonConfig, error) {
	host, port, useTLS, err := parsePortalEndpoint(portalURL)
	if err != nil {
		return nil, err
	}
	common := &v1.ClientCommonConfig{
		User:          frpUser,
		ClientID:      clientID,
		ServerAddr:    host,
		ServerPort:    port,
		LoginFailExit: boolPtr(true),
		Metadatas: map[string]string{
			"token": frpToken,
		},
		Log: v1.LogConfig{
			To:    "console",
			Level: "warn",
		},
		Transport: v1.ClientTransportConfig{
			TCPMux:                  boolPtr(true),
			TCPMuxKeepaliveInterval: 40,
			// Explicit -1 to match server HeartbeatTimeout=-1 under TCPMux.
			HeartbeatInterval: -1,
			HeartbeatTimeout:  -1,
			PoolCount:         1,
			DialServerTimeout: 10,
		},
	}
	if useTLS {
		common.Transport.Protocol = "wss"
		common.Transport.TLS = v1.TLSClientConfig{
			Enable:      boolPtr(true),
			ServerName:  host,
			UseSystemCa: true,
		}
	} else {
		common.Transport.Protocol = "websocket"
		common.Transport.TLS = v1.TLSClientConfig{
			Enable: boolPtr(false),
		}
	}
	if err := common.Complete(); err != nil {
		return nil, err
	}
	// frp's Complete() pulls http_proxy unconditionally without honoring NO_PROXY.
	// Never route loopback endpoints through an external HTTP proxy.
	if host == "127.0.0.1" || host == "localhost" || host == "::1" {
		common.Transport.ProxyURL = ""
	}
	return common, nil
}

func randTag() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func makeConnectorCreator() func(context.Context, *v1.ClientCommonConfig) client.Connector {
	return func(ctx context.Context, cfg *v1.ClientCommonConfig) client.Connector {
		cloned := *cfg
		if cloned.ServerAddr == "127.0.0.1" || cloned.ServerAddr == "localhost" || cloned.ServerAddr == "::1" {
			cloned.Transport.ProxyURL = ""
		}
		if cloned.Transport.TCPMux != nil && *cloned.Transport.TCPMux &&
			(cloned.Transport.Protocol == "wss" || cloned.Transport.Protocol == "websocket") {
			return newTunedMuxConnector(ctx, &cloned)
		}
		return client.NewConnector(ctx, &cloned)
	}
}

// StartPublisher launches an embedded frpc tunnel for a single loopback-only
// (127.0.0.1) HTTP or STCP service.
func StartPublisher(opts PublishOptions) (*Handle, error) {
	if opts.Context == nil {
		opts.Context = context.Background()
	}
	if err := opts.Context.Err(); err != nil {
		return nil, err
	}
	if opts.LocalPort < 1 || opts.LocalPort > 65535 {
		return nil, errors.New("本机端口必须在 1 至 65535 之间")
	}
	if opts.FRPUser == "" || opts.FRPToken == "" || opts.ProxyName == "" {
		return nil, errors.New("缺少隧道授权信息")
	}
	common, err := newCommonConfig(opts.PortalURL, opts.FRPUser, opts.FRPToken, "pub-"+opts.ServiceID+"-"+randTag())
	if err != nil {
		return nil, err
	}

	var pxy v1.ProxyConfigurer
	switch opts.Protocol {
	case "tcp":
		if opts.SecretKey == "" {
			return nil, errors.New("缺少 TCP 隧道密钥")
		}
		if len(opts.AllowUsers) == 0 {
			return nil, errors.New("缺少 STCP 授权访问主体")
		}
		for _, u := range opts.AllowUsers {
			if u == "" || u == "*" {
				return nil, errors.New("不允许通配符或空的 STCP 访问主体")
			}
		}
		p := &v1.STCPProxyConfig{
			ProxyBaseConfig: v1.ProxyBaseConfig{
				Name: opts.ProxyName,
				Type: "stcp",
				Transport: v1.ProxyTransport{
					UseEncryption:  true,
					UseCompression: false,
				},
				ProxyBackend: v1.ProxyBackend{
					// Strictly enforce loopback-only forwarding.
					LocalIP:   "127.0.0.1",
					LocalPort: opts.LocalPort,
				},
			},
			Secretkey:  opts.SecretKey,
			AllowUsers: opts.AllowUsers,
		}
		p.Complete()
		pxy = p
	default:
		if opts.Domain == "" {
			return nil, errors.New("缺少 Web 隧道域名")
		}
		// Pre-warm work connections matching browser parallelism so concurrent
		// JS/CSS/API requests do not stall waiting for ReqWorkConn round trips.
		// Advertise header isolation only for the HTTP plugin. The FRP login
		// metadata is opaque to old Portals and separate from contract.Input.
		common.Metadatas[proxyErrorCapability] = "1"
		common.Transport.PoolCount = httpPublisherPoolCount
		p := &v1.HTTPProxyConfig{
			ProxyBaseConfig: v1.ProxyBaseConfig{
				Name: opts.ProxyName,
				Type: "http",
				ProxyBackend: v1.ProxyBackend{
					// Strictly enforce loopback-only forwarding.
					LocalIP:   "127.0.0.1",
					LocalPort: opts.LocalPort,
					Plugin: v1.TypedClientPluginOptions{
						Type: httpGzipPluginName,
						ClientPluginOptions: &httpGzipPluginOptions{
							Type:      httpGzipPluginName,
							LocalPort: opts.LocalPort,
						},
					},
				},
			},
			DomainConfig: v1.DomainConfig{
				CustomDomains: []string{opts.Domain},
			},
		}
		if opts.RewriteLocal {
			// Host rewrite happens at frpc; conditional Origin rewrite now happens at
			// the gateway AFTER validating the browser's original Origin/Sec-Fetch-Site.
			p.HostHeaderRewrite = fmt.Sprintf("127.0.0.1:%d", opts.LocalPort)
		}
		p.Complete()
		pxy = p
	}

	cfgSrc := source.NewConfigSource()
	if err := cfgSrc.ReplaceAll([]v1.ProxyConfigurer{pxy}, nil); err != nil {
		return nil, fmt.Errorf("配置隧道失败: %w", err)
	}
	svc, err := client.NewService(client.ServiceOptions{
		Common:                 common,
		ConfigSourceAggregator: source.NewAggregator(cfgSrc),
		ConnectorCreator:       makeConnectorCreator(),
	})
	if err != nil {
		return nil, fmt.Errorf("初始化隧道客户端失败: %w", err)
	}

	ctx, cancel := context.WithCancel(opts.Context)
	h := &Handle{
		svc:    svc,
		cancel: cancel,
		done:   make(chan struct{}),
		status: Status{
			Phase:     "正在连接",
			Running:   true,
			LocalAddr: fmt.Sprintf("127.0.0.1:%d", opts.LocalPort),
		},
	}

	fullName := opts.FRPUser + "." + opts.ProxyName
	go func() {
		defer close(h.done)
		defer cancel()
		if opts.OnStop != nil {
			defer opts.OnStop()
		}
		monitorDone := make(chan struct{})
		go func() {
			defer close(monitorDone)
			ticker := time.NewTicker(150 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					ps, ok := svc.StatusExporter().GetProxyStatus(opts.ProxyName)
					if (!ok || ps == nil) && fullName != opts.ProxyName {
						ps, ok = svc.StatusExporter().GetProxyStatus(fullName)
					}
					if !ok || ps == nil {
						continue
					}
					h.mu.Lock()
					switch ps.Phase {
					case "running":
						h.status.Online = true
						h.status.Phase = "在线"
						h.status.Error = ""
					case "start error":
						h.status.Online = false
						h.status.Phase = "注册失败"
						h.status.Error = ps.Err
					default:
						h.status.Online = false
						if ps.Err != "" {
							h.status.Phase = "重连中"
							h.status.Error = ps.Err
						} else {
							h.status.Phase = "正在连接"
						}
					}
					h.mu.Unlock()
				}
			}
		}()

		err := svc.Run(ctx)
		cancel()
		<-monitorDone

		h.mu.Lock()
		h.status.Running = false
		h.status.Online = false
		if h.stopReq {
			h.status.Phase = "已停止"
			h.status.Error = ""
		} else if err != nil {
			h.status.Phase = "连接中断"
			h.status.Error = err.Error()
		} else {
			h.status.Phase = "已停止"
		}
		h.mu.Unlock()
	}()

	// Wait briefly for initial proxy registration or early failure.
	// If still connecting after 4s, keep Phase="正在连接" and Online=false
	// (never falsely report Online=true before frp confirms "running").
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(4 * time.Second)
	defer deadline.Stop()
	for {
		if err := opts.Context.Err(); err != nil {
			h.Stop()
			return nil, err
		}
		st := h.Status()
		if st.Online {
			return h, nil
		}
		if st.Phase == "注册失败" {
			h.Stop()
			msg := st.Error
			if msg == "" {
				msg = "代理注册失败"
			}
			return nil, errors.New(msg)
		}
		if h.Done() {
			msg := st.Error
			if msg == "" {
				msg = "隧道连接已退出"
			}
			return nil, errors.New(msg)
		}
		select {
		case <-opts.Context.Done():
			h.Stop()
			return nil, opts.Context.Err()
		case <-deadline.C:
			if err := opts.Context.Err(); err != nil {
				h.Stop()
				return nil, err
			}
			return h, nil
		case <-h.done:
		case <-ticker.C:
		}
	}
}

// StartVisitor launches an embedded frpc STCP visitor bound strictly to 127.0.0.1
// via the official linkport_loopback Visitor Plugin (zero port-probe race, zero
// false online reporting).
func StartVisitor(opts VisitorOptions) (*Handle, error) {
	if opts.Context == nil {
		opts.Context = context.Background()
	}
	if err := opts.Context.Err(); err != nil {
		return nil, err
	}
	if opts.FRPUser == "" || opts.FRPToken == "" || opts.ServerUser == "" || opts.ServerName == "" || opts.SecretKey == "" {
		return nil, errors.New("缺少 TCP 接入授权信息")
	}
	if opts.BindPort < 0 || opts.BindPort > 65535 {
		return nil, errors.New("无效的本机映射端口")
	}
	common, err := newCommonConfig(opts.PortalURL, opts.FRPUser, opts.FRPToken, "vis-"+opts.GrantID+"-"+randTag())
	if err != nil {
		return nil, err
	}

	pluginState := &visitorPluginState{
		checkPort: opts.CheckPort,
		eventCh:   make(chan visitorListenEvent, 16),
	}
	vis := &v1.STCPVisitorConfig{
		VisitorBaseConfig: v1.VisitorBaseConfig{
			Name:       "vis-" + opts.GrantID,
			Type:       "stcp",
			ServerUser: opts.ServerUser,
			ServerName: opts.ServerName,
			SecretKey:  opts.SecretKey,
			// Negative BindPort disables frp's built-in listener so our official
			// linkport_loopback plugin owns the loopback net.Listener directly.
			BindAddr: "127.0.0.1",
			BindPort: -1,
			Transport: v1.VisitorTransport{
				UseEncryption:  true,
				UseCompression: false,
			},
			Plugin: v1.TypedVisitorPluginOptions{
				Type: loopbackVisitorPluginName,
				VisitorPluginOptions: &loopbackPluginOptions{
					Type:     loopbackVisitorPluginName,
					BindPort: opts.BindPort,
					State:    pluginState,
				},
			},
		},
	}
	vis.Complete()

	cfgSrc := source.NewConfigSource()
	if err := cfgSrc.ReplaceAll(nil, []v1.VisitorConfigurer{vis}); err != nil {
		return nil, fmt.Errorf("配置 TCP 接入失败: %w", err)
	}
	svc, err := client.NewService(client.ServiceOptions{
		Common:                 common,
		ConfigSourceAggregator: source.NewAggregator(cfgSrc),
		ConnectorCreator:       makeConnectorCreator(),
	})
	if err != nil {
		return nil, fmt.Errorf("初始化 TCP 接入客户端失败: %w", err)
	}

	ctx, cancel := context.WithCancel(opts.Context)
	h := &Handle{
		svc:    svc,
		cancel: cancel,
		done:   make(chan struct{}),
		status: Status{
			Phase:   "正在建立本地映射",
			Running: true,
		},
	}

	initialCh := make(chan visitorListenEvent, 1)
	go func() {
		var activeGen uint64
		initialSent := false
		for {
			select {
			case <-h.done:
				return
			case ev := <-pluginState.eventCh:
				if !initialSent {
					initialSent = true
					initialCh <- ev
				}
				var snapshot Status
				changed := false
				h.mu.Lock()
				if !h.status.Running {
					h.mu.Unlock()
					return
				}
				switch ev.kind {
				case visitorEventStarted:
					if ev.gen >= activeGen {
						activeGen = ev.gen
						h.status.BindAddr = ev.addr
						h.status.Online = true
						h.status.Phase = "已映射"
						h.status.Error = ""
						snapshot = h.status
						changed = true
					}
				case visitorEventError:
					if ev.gen >= activeGen {
						activeGen = ev.gen
						h.status.Online = false
						h.status.Phase = "映射异常"
						if ev.err != nil {
							h.status.Error = ev.err.Error()
						}
						snapshot = h.status
						changed = true
					}
				case visitorEventClosed:
					if ev.gen == activeGen && !h.stopReq {
						h.status.Online = false
						h.status.Phase = "重连中"
						snapshot = h.status
						changed = true
					}
				}
				h.mu.Unlock()
				if changed && opts.OnStatusChange != nil {
					opts.OnStatusChange(snapshot)
				}
			}
		}
	}()

	go func() {
		defer close(h.done)
		defer cancel()
		if opts.OnStop != nil {
			defer opts.OnStop()
		}
		err := svc.Run(ctx)
		h.mu.Lock()
		h.status.Running = false
		h.status.Online = false
		if h.stopReq {
			h.status.Phase = "已断开"
			h.status.Error = ""
		} else if err != nil {
			h.status.Phase = "连接中断"
			h.status.Error = err.Error()
		} else {
			h.status.Phase = "已断开"
		}
		h.mu.Unlock()
	}()

	// Wait for deterministic plugin listen confirmation or failure.
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-opts.Context.Done():
		h.Stop()
		return nil, opts.Context.Err()
	case ev := <-initialCh:
		if err := opts.Context.Err(); err != nil {
			h.Stop()
			return nil, err
		}
		if ev.kind != visitorEventStarted || ev.err != nil {
			h.Stop()
			if ev.err != nil {
				return nil, ev.err
			}
			return nil, errors.New("本地映射监听失败")
		}
		h.mu.Lock()
		if h.status.Running && !h.stopReq {
			h.status.BindAddr = ev.addr
			h.status.Online = true
			h.status.Phase = "已映射"
			h.status.Error = ""
		}
		h.mu.Unlock()
		return h, nil
	case <-h.done:
		if err := opts.Context.Err(); err != nil {
			return nil, err
		}
		st := h.Status()
		msg := st.Error
		if msg == "" {
			msg = "远程 TCP 隧道连接失败"
		}
		return nil, errors.New(msg)
	case <-timer.C:
		// Never falsely report Online=true on timeout; abort if port bind unconfirmed.
		h.Stop()
		return nil, errors.New("等待本机 TCP 映射超时，请确认网关可达后重试")
	}
}
