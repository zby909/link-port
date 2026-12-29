package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"linkport/internal/contract"
)

const portalSessionCookieName = "__Host-linkport"

// trackingJar wraps a standard cookiejar.Jar and atomically increments gen the
// instant SetCookies updates the portal session cookie (BEFORE Client.Do returns),
// closing the race window where a concurrent stale 401 could wipe a freshly
// rotated session cookie (e.g. after POST /api/password).
type trackingJar struct {
	*cookiejar.Jar
	gen *atomic.Uint64
}

func (j *trackingJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.Jar.SetCookies(u, cookies)
	if j.gen == nil {
		return
	}
	for _, c := range cookies {
		if c != nil && c.Name == portalSessionCookieName {
			j.gen.Add(1)
			return
		}
	}
}

func newTrackingHTTPClient(gen *atomic.Uint64) *http.Client {
	jar, _ := cookiejar.New(nil)
	var wrapped http.CookieJar = jar
	if gen != nil {
		wrapped = &trackingJar{Jar: jar, gen: gen}
	}
	return &http.Client{
		Jar:           wrapped,
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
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

func parseAPIError(body []byte) apiError {
	var e apiError
	_ = json.Unmarshal(body, &e)
	return e
}

func isTerminalAuthCode(code string) bool {
	return code == contract.CodeMemberRevoked ||
		code == contract.CodeDeviceRevoked ||
		code == contract.CodeDeviceExpired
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

type clientSnap struct {
	client          *http.Client
	authGen         uint64
	cookieGen       uint64
	usedInteractive bool
	hasDevice       bool
}

func (a *App) activeClientLocked(preferInteractive bool) (*http.Client, uint64) {
	cs := a.captureClientLocked(preferInteractive)
	return cs.client, cs.authGen
}

func (a *App) captureClientLocked(preferInteractive bool) clientSnap {
	cs := clientSnap{
		authGen:   a.authGen,
		hasDevice: a.hasDevice,
	}
	if preferInteractive && a.hasInteractive {
		cs.client = a.interactiveClient
		cs.usedInteractive = true
		cs.cookieGen = a.intCookieGen.Load()
		return cs
	}
	if a.hasDeviceSess {
		cs.client = a.deviceClient
		cs.cookieGen = a.devCookieGen.Load()
		return cs
	}
	if a.hasInteractive {
		cs.client = a.interactiveClient
		cs.usedInteractive = true
		cs.cookieGen = a.intCookieGen.Load()
		return cs
	}
	return cs
}

func (a *App) rebindClientJar(base *http.Client, gen *atomic.Uint64) *http.Client {
	if base == nil {
		return nil
	}
	var underlying *cookiejar.Jar
	switch j := base.Jar.(type) {
	case *cookiejar.Jar:
		underlying = j
	case *trackingJar:
		underlying = j.Jar
	default:
		underlying, _ = cookiejar.New(nil)
	}
	return &http.Client{
		Jar:           &trackingJar{Jar: underlying, gen: gen},
		Transport:     base.Transport,
		Timeout:       base.Timeout,
		CheckRedirect: base.CheckRedirect,
	}
}

func (a *App) isApprovedPubLocked(id string, port int) bool {
	if a.user == "" || a.suppressedPub[id] {
		return false
	}
	ap, ok := a.cfg.ApprovedPubs[id]
	return ok && ap.Portal == a.portal && ap.Account == a.user && ap.LocalPort == port
}

func (a *App) isApprovedVisitorLocked(id string, bindPort int) bool {
	if a.user == "" || a.suppressedVis[id] {
		return false
	}
	av, ok := a.cfg.ApprovedVisitors[id]
	return ok && av.Portal == a.portal && av.Account == a.user && av.BindPort == bindPort
}

// beginCookieRotation marks an in-flight session-cookie rotation (such as
// POST /api/password) for (authGen, client). The returned release function MUST
// be called immediately once postWithClient returns (BEFORE recoverOn401) so a
// rotating request can never deadlock waiting on itself.
func (a *App) beginCookieRotation(authGen uint64, client *http.Client) func() {
	if client == nil {
		return func() {}
	}
	a.mu.Lock()
	if a.pwdRotating == nil {
		a.pwdRotating = map[*http.Client]*rotationBarrier{}
	}
	rb := a.pwdRotating[client]
	if rb == nil || rb.authGen != authGen {
		rb = &rotationBarrier{authGen: authGen, done: make(chan struct{})}
		a.pwdRotating[client] = rb
	}
	rb.count++
	a.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			if cur := a.pwdRotating[client]; cur == rb {
				rb.count--
				if rb.count == 0 {
					delete(a.pwdRotating, client)
					close(rb.done)
				}
			}
			a.mu.Unlock()
		})
	}
}

// waitCookieRotation waits (without holding a.mu) for any in-flight cookie
// rotation on (authGen, client) to complete, closing the window between server
// deletion of the old SID and delivery of the rotated Set-Cookie header.
func (a *App) waitCookieRotation(ctx context.Context, authGen uint64, client *http.Client) bool {
	if client == nil {
		return false
	}
	a.mu.Lock()
	rb := a.pwdRotating[client]
	var ch chan struct{}
	if rb != nil && rb.authGen == authGen {
		ch = rb.done
	}
	a.mu.Unlock()
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return true
	}
}

func (a *App) waitAndCheckRotatedClient(ctx context.Context, authGen uint64, client *http.Client, usedInteractive bool, cookieGen uint64) (rotated *http.Client, waitedCanceled bool) {
	if a.waitCookieRotation(ctx, authGen, client) && ctx.Err() != nil {
		return nil, true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authGen != authGen {
		return nil, false
	}
	if usedInteractive {
		if a.interactiveClient == client && a.hasInteractive && a.intCookieGen.Load() != cookieGen {
			return a.interactiveClient, false
		}
		return nil, false
	}
	if a.deviceClient == client && a.hasDeviceSess && a.devCookieGen.Load() != cookieGen {
		return a.deviceClient, false
	}
	return nil, false
}

func (a *App) postPortalAction(ctx context.Context, authGen uint64, client *http.Client, action string, data contract.Input) ([]byte, int) {
	if action == "password" && client != nil {
		done := a.beginCookieRotation(authGen, client)
		defer done()
	}
	return a.postWithClient(ctx, client, action, data)
}

// recoverOn401 attempts to classify a 401 response for cs and return a candidate
// client to retry with (or nil if the caller should return the 401 as-is).
// Terminal auth failures immediately revoke cs.authGen without retrying.
func (a *App) recoverOn401(ctx context.Context, cs clientSnap, ae apiError) (nextClient *http.Client, networkErr error) {
	if isTerminalAuthCode(ae.Code) {
		a.revokeLocalAuthGen(cs.authGen, ae.Code, ae.Error)
		return nil, nil
	}
	if ae.Code != "" && ae.Code != contract.CodeSessionExpired {
		return nil, nil
	}

	if a.waitCookieRotation(ctx, cs.authGen, cs.client) && ctx.Err() != nil {
		// Caller context ended while waiting on an in-flight rotation; do not wipe client state.
		return nil, nil
	}

	if cs.usedInteractive {
		a.mu.Lock()
		if a.authGen == cs.authGen && a.interactiveClient == cs.client && a.hasInteractive {
			if a.intCookieGen.Load() != cs.cookieGen {
				// Cookie was rotated concurrently (e.g. password change); retry without wiping.
				c := a.interactiveClient
				a.mu.Unlock()
				return c, nil
			}
			a.hasInteractive = false
			a.bindingWarning = ""
			a.interactiveClient = newTrackingHTTPClient(&a.intCookieGen)
			if a.hasDeviceSess {
				c := a.deviceClient
				a.mu.Unlock()
				return c, nil
			}
		}
		canRefresh := a.authGen == cs.authGen && a.hasDevice
		a.mu.Unlock()
		if !canRefresh {
			return nil, nil
		}
	} else {
		a.mu.Lock()
		if a.authGen == cs.authGen && a.deviceClient == cs.client && a.hasDeviceSess {
			if a.devCookieGen.Load() != cs.cookieGen {
				c := a.deviceClient
				a.mu.Unlock()
				return c, nil
			}
		}
		canRefresh := a.authGen == cs.authGen && a.hasDevice
		a.mu.Unlock()
		if !canRefresh {
			return nil, nil
		}
	}

	if err := a.EnsureAuthenticated(ctx); err != nil {
		if errors.Is(err, errAuthTransient) {
			return nil, err
		}
		return nil, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authGen == cs.authGen && a.hasDeviceSess {
		return a.deviceClient, nil
	}
	return nil, nil
}

// forwardPortal forwards a portal API call cleanly while preserving active
// deviceClient elevation, avoiding false 401 wipes after concurrent cookie
// rotation, never retrying terminal revocations, and preserving network errors.
func (a *App) forwardPortal(ctx context.Context, action string, in contract.Input, preferInteractive bool) ([]byte, int) {
	a.mu.Lock()
	cs := a.captureClientLocked(preferInteractive)
	a.mu.Unlock()

	if cs.client == nil && cs.hasDevice {
		if err := a.EnsureAuthenticated(ctx); err != nil {
			if errors.Is(err, errAuthTransient) {
				return rejectedCode(502, "", "无法连接控制台，请检查网络后重试")
			}
			return rejectedCode(401, contract.CodeSessionExpired, "请先登录")
		}
		a.mu.Lock()
		if a.authGen == cs.authGen && a.hasDeviceSess {
			cs = a.captureClientLocked(false)
		}
		a.mu.Unlock()
	}
	if cs.client == nil {
		return rejectedCode(401, contract.CodeSessionExpired, "请先登录")
	}

	data, code := a.postPortalAction(ctx, cs.authGen, cs.client, action, in)
	if code != 401 {
		return data, code
	}

	ae := parseAPIError(data)
	nextClient, netErr := a.recoverOn401(ctx, cs, ae)
	if netErr != nil {
		return rejectedCode(502, "", "无法连接控制台，请检查网络后重试")
	}
	if nextClient == nil {
		return data, code
	}

	a.mu.Lock()
	nextSnap := a.captureClientLocked(nextClient == a.interactiveClient)
	nextSnap.client = nextClient
	nextSnap.authGen = cs.authGen
	a.mu.Unlock()

	data, code = a.postPortalAction(ctx, cs.authGen, nextClient, action, in)
	if code != 401 {
		return data, code
	}
	// If we fell back from a dead interactive cookie to an existing (also expired)
	// deviceClient, allow one final EnsureAuthenticated refresh on SESSION_EXPIRED.
	ae2 := parseAPIError(data)
	if cs.usedInteractive && !nextSnap.usedInteractive {
		if isTerminalAuthCode(ae2.Code) {
			a.revokeLocalAuthGen(cs.authGen, ae2.Code, ae2.Error)
			return data, code
		}
		if ae2.Code == "" || ae2.Code == contract.CodeSessionExpired {
			a.mu.Lock()
			canRefresh := a.authGen == cs.authGen && a.hasDevice
			a.mu.Unlock()
			if canRefresh {
				if err := a.EnsureAuthenticated(ctx); err != nil {
					if errors.Is(err, errAuthTransient) {
						return rejectedCode(502, "", "无法连接控制台，请检查网络后重试")
					}
					return data, code
				}
				a.mu.Lock()
				var freshDev *http.Client
				if a.authGen == cs.authGen && a.hasDeviceSess {
					freshDev = a.deviceClient
				}
				a.mu.Unlock()
				if freshDev != nil {
					return a.postPortalAction(ctx, cs.authGen, freshDev, action, in)
				}
			}
		}
	} else if isTerminalAuthCode(ae2.Code) {
		a.revokeLocalAuthGen(cs.authGen, ae2.Code, ae2.Error)
	}
	return data, code
}

// fetchPortalGET performs an authenticated GET against the configured portal origin
// with redirects strictly disabled so cookies and downloads never leave the portal.
func (a *App) fetchPortalGET(ctx context.Context, reqPath string, timeout time.Duration) (*http.Response, error) {
	if !strings.HasPrefix(reqPath, "/") {
		return nil, errors.New("invalid portal path")
	}
	doOnce := func(base *http.Client) (*http.Response, error) {
		if base == nil {
			return nil, errors.New("请先登录 LinkPort 后再检查更新")
		}
		c := &http.Client{
			Jar:       base.Jar,
			Transport: base.Transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.portal+reqPath, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Cache-Control", "no-cache")
		return c.Do(req)
	}

	a.mu.Lock()
	cs := a.captureClientLocked(false)
	a.mu.Unlock()

	if cs.client == nil && cs.hasDevice {
		if err := a.EnsureAuthenticated(ctx); err != nil {
			if errors.Is(err, errAuthTransient) {
				return nil, errors.New("无法连接控制台，请检查网络后重试")
			}
			return nil, errors.New("登录状态已失效，请重新登录后再试")
		}
		a.mu.Lock()
		if a.authGen == cs.authGen && a.hasDeviceSess {
			cs = a.captureClientLocked(false)
		}
		a.mu.Unlock()
	}

	resp, err := doOnce(cs.client)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	ae := parseAPIError(raw)

	nextClient, netErr := a.recoverOn401(ctx, cs, ae)
	if netErr != nil {
		return nil, errors.New("无法连接控制台，请检查网络后重试")
	}
	if nextClient == nil {
		return nil, errors.New("登录状态已失效，请重新登录后再试")
	}
	resp, err = doOnce(nextClient)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		raw2, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if ae2 := parseAPIError(raw2); isTerminalAuthCode(ae2.Code) {
			a.revokeLocalAuthGen(cs.authGen, ae2.Code, ae2.Error)
		}
		return nil, errors.New("登录状态已失效，请重新登录后再试")
	}
	return resp, err
}
