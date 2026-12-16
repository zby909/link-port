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
	"time"

	"github.com/fatedier/frp/client"
	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

type PublishOptions struct {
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
	PortalURL  string
	GrantID    string
	ServiceID  string
	FRPUser    string
	FRPToken   string
	ServerUser string
	ServerName string
	SecretKey  string
	BindPort   int // 0 to auto-allocate on 127.0.0.1
	OnStop     func()
}

type Status struct {
	Phase      string `json:"phase"`
	Running    bool   `json:"running"`
	Online     bool   `json:"online"`
	BindAddr   string `json:"bindAddr,omitempty"`
	LocalAddr  string `json:"localAddr,omitempty"`
	Error      string `json:"error,omitempty"`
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
			TCPMuxKeepaliveInterval: 25,
			PoolCount:               1,
			DialServerTimeout:       10,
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
			// frp's Complete() pulls http_proxy without honoring NO_PROXY;
			// bypass external proxies for loopback endpoints.
			cloned.Transport.ProxyURL = ""
		}
		return client.NewConnector(ctx, &cloned)
	}
}

// StartPublisher launches an embedded frpc tunnel for a single loopback-only
// (127.0.0.1) HTTP or STCP service.
func StartPublisher(opts PublishOptions) (*Handle, error) {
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
		allow := opts.AllowUsers
		if len(allow) == 0 {
			allow = []string{opts.FRPUser}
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
			AllowUsers: allow,
		}
		p.Complete()
		pxy = p
	default:
		if opts.Domain == "" {
			return nil, errors.New("缺少 Web 隧道域名")
		}
		p := &v1.HTTPProxyConfig{
			ProxyBaseConfig: v1.ProxyBaseConfig{
				Name: opts.ProxyName,
				Type: "http",
				ProxyBackend: v1.ProxyBackend{
					// Strictly enforce loopback-only forwarding.
					LocalIP:   "127.0.0.1",
					LocalPort: opts.LocalPort,
				},
			},
			DomainConfig: v1.DomainConfig{
				CustomDomains: []string{opts.Domain},
			},
		}
		if opts.RewriteLocal {
			localHost := fmt.Sprintf("127.0.0.1:%d", opts.LocalPort)
			p.HostHeaderRewrite = localHost
			p.RequestHeaders = v1.HeaderOperations{
				Set: map[string]string{
					"Origin": "http://" + localHost,
				},
			}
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

	ctx, cancel := context.WithCancel(context.Background())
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
			exporter := svc.StatusExporter()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					st, ok := exporter.GetProxyStatus(fullName)
					if !ok {
						st, ok = exporter.GetProxyStatus(opts.ProxyName)
					}
					if !ok || st == nil {
						continue
					}
					h.mu.Lock()
					switch st.Phase {
					case "running":
						h.status.Online = true
						h.status.Phase = "在线"
						h.status.Error = ""
					case "start error":
						h.status.Online = false
						h.status.Phase = "隧道注册失败"
						h.status.Error = st.Err
					case "closed":
						h.status.Online = false
						h.status.Phase = "已断开"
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
			h.status.Phase = "已断开"
		}
		h.mu.Unlock()
	}()

	// Wait briefly to catch immediate login/registration failures cleanly.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		st := h.Status()
		if st.Online {
			return h, nil
		}
		if st.Error != "" || h.Done() {
			msg := st.Error
			if msg == "" {
				msg = "无法连接公网隧道服务端"
			}
			h.Stop()
			h.Wait()
			return nil, errors.New(msg)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return h, nil
}

// StartVisitor launches an embedded frpc STCP visitor bound strictly to
// 127.0.0.1 so remote SSH/DB/RDP tools can connect safely over 443 WSS.
func StartVisitor(opts VisitorOptions) (*Handle, error) {
	if opts.FRPUser == "" || opts.FRPToken == "" || opts.ServerUser == "" || opts.ServerName == "" || opts.SecretKey == "" {
		return nil, errors.New("缺少远程 TCP 连接凭据")
	}
	bindPort := opts.BindPort
	if bindPort == 0 {
		p, err := freeLoopbackPort()
		if err != nil {
			return nil, errors.New("无法分配本机空闲端口")
		}
		bindPort = p
	} else {
		if bindPort < 1 || bindPort > 65535 {
			return nil, errors.New("本机映射端口必须在 1 至 65535 之间")
		}
		probe, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", bindPort))
		if err != nil {
			return nil, fmt.Errorf("本机端口 127.0.0.1:%d 已被占用", bindPort)
		}
		_ = probe.Close()
	}

	common, err := newCommonConfig(opts.PortalURL, opts.FRPUser, opts.FRPToken, "vis-"+opts.GrantID+"-"+randTag())
	if err != nil {
		return nil, err
	}

	vis := &v1.STCPVisitorConfig{
		VisitorBaseConfig: v1.VisitorBaseConfig{
			Name:       "vis-" + opts.GrantID,
			Type:       "stcp",
			SecretKey:  opts.SecretKey,
			ServerUser: opts.ServerUser,
			ServerName: opts.ServerName,
			BindAddr:   "127.0.0.1",
			BindPort:   bindPort,
			Transport: v1.VisitorTransport{
				UseEncryption:  true,
				UseCompression: false,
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

	bindAddr := fmt.Sprintf("127.0.0.1:%d", bindPort)
	ctx, cancel := context.WithCancel(context.Background())
	h := &Handle{
		svc:    svc,
		cancel: cancel,
		done:   make(chan struct{}),
		status: Status{
			Phase:    "正在建立本地映射",
			Running:  true,
			BindAddr: bindAddr,
		},
	}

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

	// Wait until visitor local TCP listener is open or login fails.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if h.Done() {
			st := h.Status()
			msg := st.Error
			if msg == "" {
				msg = "远程 TCP 隧道连接失败"
			}
			return nil, errors.New(msg)
		}
		// Non-intrusive listener probe: once STCPVisitor binds 127.0.0.1:<port>,
		// attempting to bind the same address fails without dialing the remote TCP service.
		if ln, err := net.Listen("tcp4", bindAddr); err != nil {
			h.mu.Lock()
			h.status.Online = true
			h.status.Phase = "已映射"
			h.mu.Unlock()
			return h, nil
		} else {
			_ = ln.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Even if listener probe hasn't flipped yet, verify still running.
	if h.Done() {
		st := h.Status()
		return nil, errors.New(st.Error)
	}
	h.mu.Lock()
	h.status.Online = true
	h.status.Phase = "已映射"
	h.mu.Unlock()
	return h, nil
}
