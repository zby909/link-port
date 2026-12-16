package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
	"linkport/internal/web"
)

var portalURL = contract.ControlURL

type pubJob struct {
	service contract.Service
	lease   string
	handle  *tunnel.Handle
	cancel  context.CancelFunc
}

type visJob struct {
	service contract.Service
	grantID string
	token   string
	handle  *tunnel.Handle
	cancel  context.CancelFunc
}

type localPubView struct {
	Phase     string `json:"phase"`
	Running   bool   `json:"running"`
	Online    bool   `json:"online"`
	LocalAddr string `json:"localAddr,omitempty"`
	Error     string `json:"error,omitempty"`
}

type localVisView struct {
	GrantID  string `json:"grantId"`
	Alias    string `json:"alias"`
	Owner    string `json:"owner"`
	Phase    string `json:"phase"`
	Running  bool   `json:"running"`
	Online   bool   `json:"online"`
	BindAddr string `json:"bindAddr,omitempty"`
	Error    string `json:"error,omitempty"`
}

type desk struct {
	key      string
	portal   string
	http     *http.Client
	mu       sync.Mutex
	pubs     map[string]*pubJob
	visitors map[string]*visJob
	quit     context.CancelFunc
}

func (d *desk) portalBase() string {
	if d.portal != "" {
		return strings.TrimRight(d.portal, "/")
	}
	return strings.TrimRight(portalURL, "/")
}

func (d *desk) post(ctx context.Context, action string, data contract.Input) ([]byte, int) {
	var payload bytes.Buffer
	encoder := json.NewEncoder(&payload)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(data); err != nil {
		return nil, 400
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.portalBase()+"/api/"+action, &payload)
	if err != nil {
		return nil, 500
	}
	req.Header.Set("X-LinkPort", "1")
	req.Header.Set("Content-Type", "application/json")
	res, err := d.http.Do(req)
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

func (d *desk) stopPubLocked(id string, notifyServer bool) {
	p := d.pubs[id]
	if p == nil {
		return
	}
	delete(d.pubs, id)
	p.cancel()
	p.handle.Stop()
	if notifyServer && p.lease != "" {
		lease := p.lease
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			d.post(ctx, "release", contract.Input{ID: id, Lease: lease})
		}()
	}
}

func (d *desk) stopVisitorLocked(serviceID string, notifyServer bool) {
	v := d.visitors[serviceID]
	if v == nil {
		return
	}
	delete(d.visitors, serviceID)
	v.cancel()
	v.handle.Stop()
	if notifyServer && v.grantID != "" {
		gid := v.grantID
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			d.post(ctx, "disconnect", contract.Input{ID: gid})
		}()
	}
}

func (d *desk) closeAllLocked(notifyServer bool) {
	for id := range d.pubs {
		d.stopPubLocked(id, notifyServer)
	}
	for id := range d.visitors {
		d.stopVisitorLocked(id, notifyServer)
	}
}

func rejected(message string) ([]byte, int) {
	b, _ := json.Marshal(map[string]string{"error": message})
	return b, 400
}

func (d *desk) startPublish(ctx context.Context, in contract.Input) ([]byte, int) {
	if in.ID == "" || in.Port < 1 || in.Port > 65535 {
		return rejected("请指定有效的本机服务与端口（仅支持 127.0.0.1）")
	}
	data, code := d.post(ctx, "claim", contract.Input{ID: in.ID, Port: in.Port})
	if code != 200 {
		return data, code
	}
	var g contract.Grant
	if json.Unmarshal(data, &g) != nil || g.Service.ID != in.ID || !g.Service.Valid() || g.Service.Port != in.Port || g.Lease == "" || g.FRPToken == "" {
		return rejected("服务端返回的隧道授权信息无效")
	}

	// Retire any stale local handle after server accepted a fresh claim.
	d.stopPubLocked(in.ID, false)

	hbCtx, hbCancel := context.WithCancel(context.Background())
	releaseOnce := sync.Once{}
	release := func() {
		releaseOnce.Do(func() {
			hbCancel()
			rctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			d.post(rctx, "release", contract.Input{ID: in.ID, Lease: g.Lease})
		})
	}

	h, err := tunnel.StartPublisher(tunnel.PublishOptions{
		PortalURL:    d.portalBase(),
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
		OnStop:       release,
	})
	if err != nil {
		release()
		return rejected("启动 FRP 隧道失败：" + err.Error())
	}

	job := &pubJob{service: g.Service, lease: g.Lease, handle: h, cancel: hbCancel}
	d.pubs[in.ID] = job

	go d.keepPubAlive(hbCtx, in.ID, g.Lease, job)

	out, _ := json.Marshal(map[string]any{
		"ok":     true,
		"domain": g.Domain,
		"url":    g.Service.URL,
	})
	return out, 200
}

func (d *desk) keepPubAlive(ctx context.Context, id, lease string, job *pubJob) {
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
			hbCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			_, code := d.post(hbCtx, "heartbeat", contract.Input{ID: id, Lease: lease})
			cancel()
			if code == 401 || code == 403 || code == 404 || code == 410 {
				d.mu.Lock()
				if d.pubs[id] == job {
					delete(d.pubs, id)
				}
				d.mu.Unlock()
				job.handle.Stop()
				return
			}
		}
	}
}

func (d *desk) startVisitor(ctx context.Context, in contract.Input) ([]byte, int) {
	if in.ID == "" {
		return rejected("请选择要接入的在线 TCP 服务")
	}
	if in.BindPort < 0 || in.BindPort > 65535 {
		return rejected("本地映射端口应为 0（自动）或 1 至 65535")
	}
	data, code := d.post(ctx, "connect", contract.Input{ID: in.ID})
	if code != 200 {
		return data, code
	}
	var vg contract.VisitorGrant
	if json.Unmarshal(data, &vg) != nil || vg.GrantID == "" || vg.FRPToken == "" || vg.SecretKey == "" {
		return rejected("服务端返回的 TCP 接入授权无效")
	}

	d.stopVisitorLocked(in.ID, true)

	hbCtx, hbCancel := context.WithCancel(context.Background())
	releaseOnce := sync.Once{}
	release := func() {
		releaseOnce.Do(func() {
			hbCancel()
			rctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			d.post(rctx, "disconnect", contract.Input{ID: vg.GrantID})
		})
	}

	h, err := tunnel.StartVisitor(tunnel.VisitorOptions{
		PortalURL:  d.portalBase(),
		GrantID:    vg.GrantID,
		ServiceID:  vg.Service.ID,
		FRPUser:    vg.FRPUser,
		FRPToken:   vg.FRPToken,
		ServerUser: vg.ServerUser,
		ServerName: vg.ServerName,
		SecretKey:  vg.SecretKey,
		BindPort:   in.BindPort,
		OnStop:     release,
	})
	if err != nil {
		release()
		return rejected("建立本地 TCP 映射失败：" + err.Error())
	}

	job := &visJob{service: vg.Service, grantID: vg.GrantID, token: vg.FRPToken, handle: h, cancel: hbCancel}
	d.visitors[in.ID] = job

	go d.keepVisitorAlive(hbCtx, in.ID, vg.GrantID, vg.FRPToken, job)

	st := h.Status()
	out, _ := json.Marshal(map[string]any{
		"ok":       true,
		"grantId":  vg.GrantID,
		"bindAddr": st.BindAddr,
	})
	return out, 200
}

func (d *desk) keepVisitorAlive(ctx context.Context, serviceID, grantID, token string, job *visJob) {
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
			hbCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			_, code := d.post(hbCtx, "visitor-heartbeat", contract.Input{ID: grantID, Lease: token})
			cancel()
			if code == 401 || code == 403 || code == 404 || code == 410 {
				d.mu.Lock()
				if d.visitors[serviceID] == job {
					delete(d.visitors, serviceID)
				}
				d.mu.Unlock()
				job.handle.Stop()
				return
			}
		}
	}
}

func (d *desk) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origin, site := r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")
	if r.Method != http.MethodPost || r.Header.Get("X-Desk") != d.key || (origin != "" && origin != "http://"+r.Host) || (site != "" && site != "same-origin") || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "request denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	var in contract.Input
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, contract.MaxMessage)).Decode(&in) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	var data []byte
	var code int
	action := strings.TrimPrefix(r.URL.Path, "/api/")
	switch action {
	case "exit":
		d.closeAllLocked(true)
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		if d.quit != nil {
			time.AfterFunc(300*time.Millisecond, d.quit)
		}
		return
	case "local":
		pubs := map[string]localPubView{}
		for id, p := range d.pubs {
			st := p.handle.Status()
			pubs[id] = localPubView{
				Phase:     st.Phase,
				Running:   st.Running,
				Online:    st.Online,
				LocalAddr: st.LocalAddr,
				Error:     st.Error,
			}
		}
		visitors := map[string]localVisView{}
		for id, v := range d.visitors {
			st := v.handle.Status()
			visitors[id] = localVisView{
				GrantID:  v.grantID,
				Alias:    v.service.Alias,
				Owner:    v.service.Owner,
				Phase:    st.Phase,
				Running:  st.Running,
				Online:   st.Online,
				BindAddr: st.BindAddr,
				Error:    st.Error,
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"portal":   d.portalBase(),
			"pubs":     pubs,
			"visitors": visitors,
		})
		return
	case "start":
		data, code = d.startPublish(r.Context(), in)
	case "connect":
		data, code = d.startVisitor(r.Context(), in)
	case "disconnect":
		if d.visitors[in.ID] != nil {
			d.stopVisitorLocked(in.ID, true)
		}
		data, code = []byte(`{"ok":true}`), 200
	case "logout", "login", "stop", "delete", "state", "create", "update":
		if action == "logout" || action == "login" {
			d.closeAllLocked(true)
		}
		if action == "stop" || action == "delete" {
			d.stopPubLocked(in.ID, false)
			d.stopVisitorLocked(in.ID, true)
		}
		if action == "login" && strings.EqualFold(strings.TrimSpace(in.Name), "admin") {
			data, code = rejected("请在公网管理控制台登录管理员账号")
			break
		}
		in.Lease = ""
		in.BindPort = 0
		data, code = d.post(r.Context(), action, in)
		if code == 401 {
			d.closeAllLocked(false)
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

func main() {
	var customPortal string
	var noOpen bool
	flag.StringVar(&customPortal, "portal", "", "HTTPS portal URL (overrides LINKPORT_PORTAL)")
	flag.BoolVar(&noOpen, "no-open", false, "do not automatically launch browser")
	flag.Parse()

	target := strings.TrimSpace(customPortal)
	if target == "" {
		target = strings.TrimSpace(os.Getenv("LINKPORT_PORTAL"))
	}
	if target == "" {
		target = portalURL
	}
	if !strings.HasPrefix(target, "https://") {
		log.Fatal("portal must use HTTPS")
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	jar, _ := cookiejar.New(nil)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	d := &desk{
		key:      hex.EncodeToString(key),
		portal:   target,
		pubs:     map[string]*pubJob{},
		visitors: map[string]*visJob{},
		quit:     cancel,
		http: &http.Client{
			Jar:           jar,
			Timeout:       12 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}

	host := listener.Addr().String()
	handler := web.Handler(d)
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != host {
				http.Error(w, "invalid host", http.StatusForbidden)
				return
			}
			handler.ServeHTTP(w, r)
		}),
	}
	go func() {
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cancel()
		}
	}()

	localURL := "http://" + host + "/#" + d.key
	fmt.Println("LinkPort 3.0 本机控制台（地址含一次性本机密钥，请勿分享）。按 Ctrl+C 或在网页点击「关闭程序」退出。\n" + localURL)

	if !noOpen {
		var browser *exec.Cmd
		switch runtime.GOOS {
		case "windows":
			browser = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", localURL)
		case "darwin":
			browser = exec.Command("open", localURL)
		default:
			browser = exec.Command("xdg-open", localURL)
		}
		if browser.Start() == nil {
			go browser.Wait()
		}
	}

	<-ctx.Done()
	d.mu.Lock()
	d.closeAllLocked(true)
	d.mu.Unlock()
	time.Sleep(250 * time.Millisecond)
	_ = srv.Close()
}
