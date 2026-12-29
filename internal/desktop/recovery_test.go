package desktop

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"linkport/internal/contract"
	"linkport/internal/control"
)

// Drive the real Portal and embedded frps synchronously, with no background
// supervisor. Only the lost HTTP response and offline observations are injected.
func TestLostClaimAndActiveTunnelRecovery(t *testing.T) {
	runClaimRecovery(t, false)
}

func TestPauseAfterPortalCommitRecoversOriginalClaim(t *testing.T) {
	runClaimRecovery(t, true)
}

func runClaimRecovery(t *testing.T, pause bool) {
	listen := func() *net.TCPListener {
		t.Helper()
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	}
	target := listen()
	port := target.Addr().(*net.TCPAddr).Port
	const adminKey = "recovery-test-admin-123456789"
	sum := sha256.Sum256([]byte(adminKey))
	gate, err := control.New(filepath.Join(t.TempDir(), "state.json"), hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	portal := httptest.NewUnstartedServer(gate.Entries(gate))
	defer portal.Close()
	origin := "http://" + portal.Listener.Addr().String()
	if err := gate.ConfigureTestHTTP(origin, "example.test", "lp-"); err != nil {
		t.Fatal(err)
	}
	if err := gate.StartTunnel(); err != nil {
		t.Fatal(err)
	}
	portal.Start()
	a := NewApp(Options{PortalURL: origin, DataDir: t.TempDir(), CredStore: &memCredStore{}})
	defer a.Shutdown()
	ctx := t.Context()
	admin := newTrackingHTTPClient(nil)
	if _, code := a.postWithClient(ctx, admin, "login", contract.Input{Name: "admin", Password: adminKey}); code != 200 {
		t.Fatalf("admin login %d", code)
	}
	const user = "alice@example.test"
	body, code := a.postWithClient(ctx, admin, "invite", contract.Input{Name: user, Handle: "alice", Ports: []int{port}})
	var invite struct{ Code string }
	if code != 200 || json.Unmarshal(body, &invite) != nil {
		t.Fatalf("invite %d", code)
	}
	on := true
	if _, code := a.handleLogin(ctx, contract.Input{Name: user, Password: "recovery-test-member-1234", Code: invite.Code, RememberDevice: &on}); code != 200 || !a.hasDeviceSess {
		t.Fatalf("device login %d", code)
	}
	body, code = a.forwardPortal(ctx, "create", contract.Input{Alias: "db", Port: port, Protocol: contract.ProtocolTCP}, true)
	var svc contract.Service
	if code != 200 || json.Unmarshal(body, &svc) != nil || !svc.Valid() {
		t.Fatalf("create %d", code)
	}
	a.cfg.ApprovedPubs[svc.ID] = recoveryPub(a, svc)

	committed := make(chan struct{})
	var first contract.Grant
	var firstID string
	var claims, heartbeats, visitorChecks, releases atomic.Int32
	var forceOffline atomic.Bool
	a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/claim":
			if claims.Add(1) == 1 {
				copyBody, err := r.GetBody()
				if err != nil {
					return nil, err
				}
				var input contract.Input
				if err := json.NewDecoder(copyBody).Decode(&input); err != nil {
					t.Error(err)
				}
				_ = copyBody.Close()
				firstID = input.RequestID
				res, err := http.DefaultTransport.RoundTrip(r)
				if err != nil {
					return nil, err
				}
				defer res.Body.Close()
				if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&first) != nil {
					t.Errorf("first claim %d", res.StatusCode)
				}
				// The real Portal has committed a lease. Hold its response inside
				// RoundTrip until PauseAll cancels the exact starter context.
				if pause {
					close(committed)
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return nil, io.ErrUnexpectedEOF
			}
		case "/api/heartbeat":
			heartbeats.Add(1)
			if forceOffline.Load() {
				return recoveryResponse(200, `{"ok":true,"online":false}`), nil
			}
		case "/api/visitor-heartbeat":
			visitorChecks.Add(1)
		case "/api/release":
			releases.Add(1)
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	if pause {
		done := make(chan struct{})
		go func() { defer close(done); a.reconcileOnce(ctx) }()
		select {
		case <-committed:
		case <-done:
			t.Fatal("claim failed before commit")
		case <-time.After(5 * time.Second):
			t.Fatal("Portal did not commit claim")
		}
		a.PauseAll()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("pause did not cancel claim")
		}
		if !a.paused || len(a.startingPubPorts) != 0 || len(a.pubs) != 0 || releases.Load() != 0 || a.pubNotes[svc.ID].RetryCount != 0 {
			t.Fatal("pause started FRP, released the unknown lease or scheduled an error retry")
		}
		a.ResumeAll()
	} else {
		a.reconcileOnce(ctx)
		if a.pubNotes[svc.ID].RetryCount != 1 {
			t.Fatal("lost response did not queue a retry")
		}
		a.ReconnectAll()
	}
	pending := a.pendingClaims[svc.ID]
	if pending.requestID == "" || pending.requestID != firstID || first.LeaseID == "" || a.pubs[svc.ID] != nil {
		t.Fatal("lost first response did not leave one retryable claim")
	}
	a.reconcileOnce(ctx)
	a.mu.Lock()
	pub := a.pubs[svc.ID]
	pendingCount := len(a.pendingClaims)
	a.mu.Unlock()
	if claims.Load() != 2 || pub == nil || pub.leaseID != first.LeaseID || pub.lease != first.Lease || pub.requestID != pending.requestID || !pub.handle.Status().Online || pendingCount != 0 {
		t.Fatal("second claim failed to recover the same live lease and start FRP")
	}

	if pause {
		return
	}
	reservation := listen()
	bindPort := reservation.Addr().(*net.TCPAddr).Port
	_ = reservation.Close()
	token := exchangeTicket(t, a)
	response := postLocalAPI(a, token, "connect", map[string]any{
		"id": svc.ID, "bindPort": bindPort, "autoStart": true,
		"expectedOwner": svc.Owner, "expectedPort": svc.Port,
		"expectedProtocol": svc.Protocol, "expectedControlRevision": svc.ControlRevision,
	})
	if response.Code != 200 {
		t.Fatalf("connect %d", response.Code)
	}
	checkApproval := func() {
		t.Helper()
		av := loadConfig(a.cfgPath).ApprovedVisitors[svc.ID]
		if av.Owner != user || av.TargetPort != port || av.Protocol != contract.ProtocolTCP || av.BindPort != bindPort {
			t.Fatalf("incomplete TCP approval: %+v", av)
		}
	}
	checkApproval()
	for _, enable := range []bool{false, true} {
		resp := postLocalAPI(a, token, "autostart", contract.Input{ID: svc.ID, Scope: "visitor", AutoStart: &enable})
		if resp.Code != 200 {
			t.Fatalf("autostart %v returned %d", enable, resp.Code)
		}
	}
	checkApproval()
	a.mu.Lock()
	vis := a.visitors[svc.ID]
	addr := vis.bindAddr
	a.mu.Unlock()
	conn, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(8 * time.Second)
	_ = conn.SetDeadline(deadline)
	_ = target.SetDeadline(deadline)
	if _, err = conn.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	peer, err := target.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(deadline)
	buf := make([]byte, 1)
	if _, err = io.ReadFull(peer, buf); err != nil || buf[0] != 'a' {
		t.Fatalf("before resume: %v", err)
	}

	// Same one-shot signal used by the debounced wake timer.
	a.mu.Lock()
	a.requestVerificationLocked()
	a.mu.Unlock()
	a.reconcileOnce(ctx)
	a.reconcileOnce(ctx)
	a.mu.Lock()
	kept := a.pubs[svc.ID] == pub && a.visitors[svc.ID] == vis && pub.heartbeatOnline && !pub.lastHeartbeatAt.IsZero() && !a.verifyActive
	a.mu.Unlock()
	if !kept || heartbeats.Load() != 1 || visitorChecks.Load() != 1 || releases.Load() != 0 {
		t.Fatal("healthy jobs replaced or verification repeated")
	}
	if _, err = peer.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(conn, buf); err != nil || buf[0] != 'b' {
		t.Fatalf("healthy stream interrupted on resume: %v", err)
	}
	_ = peer.Close()
	_ = conn.Close()

	// A manual TCP check targets the publication port, never the visitor of
	// the same service. Include the last verified heartbeat in both views.
	snap := probeSnapshot(t, a, svc.ID)
	if snap.Target == nil || snap.Target.State != "unknown" || !snap.Running || !snap.Online || !snap.HeartbeatObserved || !snap.HeartbeatOnline {
		t.Fatal("unexpected publication status before manual diagnosis")
	}
	report := postLocalAPI(a, token, "diagnose", contract.Input{ID: svc.ID})
	var d diagnosis
	if report.Code != 200 || json.Unmarshal(report.Body.Bytes(), &d) != nil || !d.Online || !d.Running || !d.HeartbeatOnline || !d.HeartbeatObserved || d.LastHeartbeatAt != snap.LastHeartbeatAt || d.StartedAt != snap.StartedAt || d.Port != port || d.Target.State != "reachable" {
		t.Fatalf("manual diagnosis of active TCP publication failed: status %d", report.Code)
	}
	if resp := postLocalAPI(a, token, "disconnect", contract.Input{ID: svc.ID}); resp.Code != 200 {
		t.Fatalf("disconnect %d", resp.Code)
	}

	// The local handle is still live while two fresh heartbeats say offline.
	a.mu.Lock()
	pub.startedAt = time.Now().Add(-time.Minute)
	a.mu.Unlock()
	forceOffline.Store(true)
	a.ReconnectAll()
	a.reconcileOnce(ctx)
	forceOffline.Store(false)
	a.mu.Lock()
	replacement := a.pubs[svc.ID]
	a.mu.Unlock()
	if replacement == nil || replacement == pub || replacement.leaseID == pub.leaseID || !replacement.handle.Status().Online || releases.Load() != 1 || claims.Load() != 3 || heartbeats.Load() != 3 {
		t.Fatalf("expected one release and immediate fresh lease: releases=%d claims=%d checks=%d", releases.Load(), claims.Load(), heartbeats.Load())
	}
}
