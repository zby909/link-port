package desktop

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
)

// Register a committed job without starting a network tunnel. The zero Handle
// has an open lifetime; the real FRP lifecycle is tested in recovery_test.go.
func addProbeJob(a *App, id string, port int, protocol string) *pubJob {
	a.jobSeq++
	job := &pubJob{
		service: contract.Service{ID: id, Owner: a.user, Alias: "local", Port: port, Protocol: protocol},
		authGen: a.authGen, gen: a.jobSeq, handle: &tunnel.Handle{}, startedAt: time.Now().Add(-time.Minute),
	}
	a.pubs[id] = job
	return job
}

func probeSnapshot(t *testing.T, a *App, id string) localPubView {
	t.Helper()
	var snap struct {
		Pubs map[string]localPubView `json:"pubs"`
	}
	if err := json.Unmarshal(a.buildLocalSnapshot(), &snap); err != nil {
		t.Fatal(err)
	}
	return snap.Pubs[id]
}

func TestDormantApprovalDiagnosisRequiresVerifiedInstance(t *testing.T) {
	for _, tc := range []struct {
		saved, server   string
		legacy, allowed bool
	}{
		{"", "inst", false, false}, {"", "", true, false}, {"other", "inst", true, false},
		{"", "inst", true, true}, {"inst", "inst", false, true},
	} {
		a := newRecoveryApp(t)
		s := recoveryService()
		ap := recoveryPub(a, s)
		ap.InstanceID = tc.saved
		a.cfg.ApprovedPubs[s.ID] = ap
		a.instanceID, a.allowLegacyInstance = tc.server, tc.legacy
		var calls atomic.Int32
		a.probes.dial = func(context.Context, int) string { calls.Add(1); return "reachable" }
		_, status := a.diagnose(t.Context(), s.ID)
		a.Shutdown()
		if (tc.allowed && (status != 200 || calls.Load() != 1)) || (!tc.allowed && (status != 409 || calls.Load() != 0)) {
			t.Fatalf("instance %+v: status %d, dials %d", tc, status, calls.Load())
		}
	}
}

func TestTemporaryLoginIgnoresDormantAutostart(t *testing.T) {
	a := newRecoveryApp(t)
	defer a.Shutdown()
	s := recoveryService()
	a.cfg.ApprovedPubs[s.ID] = recoveryPub(a, s)
	a.cfg.ApprovedVisitors[s.ID] = a.visitorApprovalLocked(s, 15432)
	a.hasDevice, a.hasDeviceSess, a.hasInteractive = false, false, true
	a.probes.dial = func(context.Context, int) string { return "reachable" }
	for _, bound := range []bool{false, true} {
		a.hasDevice, a.hasDeviceSess = bound, bound
		color, auto := TrayGreen, "关闭"
		if bound {
			color, auto = TrayYellow, "开启"
		}
		if got := a.Summary().Color; got != color {
			t.Fatalf("bound=%v tray %s", bound, got)
		}
		body, status := a.diagnose(t.Context(), s.ID)
		var d diagnosis
		if status != 200 || json.Unmarshal(body, &d) != nil || d.AutoStart != bound || !strings.Contains(d.SummaryText, "自动恢复："+auto) {
			t.Fatalf("bound=%v diagnosis %d %+v", bound, status, d)
		}
	}
	if len(a.cfg.ApprovedPubs) != 1 || len(a.cfg.ApprovedVisitors) != 1 {
		t.Fatal("dormant approvals were erased")
	}
}

func TestProbeRealLoopbackTransitions(t *testing.T) {
	a := newRecoveryApp(t)
	defer a.Shutdown()
	reservation, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := reservation.Addr().String()
	port := reservation.Addr().(*net.TCPAddr).Port
	_ = reservation.Close()
	const id = "0123456789abcdef"
	job := addProbeJob(a, id, port, contract.ProtocolHTTP)
	// Run a due automatic tick with the real dialer. Advance only the deadline,
	// without sleeping through the production 5s/10s/20s periods.
	check := func(want string) {
		t.Helper()
		a.mu.Lock()
		if p := a.probes.entries[id]; p != nil {
			p.next = time.Time{}
		}
		a.scheduleProbesLocked(t.Context(), time.Now())
		p := a.probes.entries[id]
		if p == nil || p.flight == nil {
			a.mu.Unlock()
			t.Fatal("automatic check not scheduled")
		}
		done := p.flight.done
		a.mu.Unlock()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("loopback probe timed out")
		}
		view := probeSnapshot(t, a, id)
		if view.Target == nil || (view.Target.State != want && !(want == "refused" && view.Target.State == "unreachable")) {
			t.Fatalf("got %+v, want %s", view.Target, want)
		}
		if a.pubs[id] != job || job.handle.Done() {
			t.Fatal("port failure disrupted a publisher")
		}
	}
	check("unknown")
	check("refused")
	listener, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	check("reachable")
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := peer.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("expected immediate EOF with no payload: n=%d err=%v", n, err)
	}
	_ = listener.Close()
	check("reachable") // first failure is filtered
	check("refused")
}

func TestProbeDoesNotSendHTTP(t *testing.T) {
	for _, status := range []int{401, 404} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(status) }))
			defer srv.Close()
			resp, err := srv.Client().Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != status {
				t.Fatal("unexpected fixture status")
			}
			port := srv.Listener.Addr().(*net.TCPAddr).Port
			if got := probeLoopback(t.Context(), port); got != "reachable" {
				t.Fatalf("HTTP %d: %s", status, got)
			}
			srv.Close()
			if requests.Load() != 1 {
				t.Fatal("probe sent application traffic")
			}
		})
	}
	for _, err := range []error{syscall.ECONNREFUSED, syscall.Errno(10061)} {
		if state := probeErrorState(&net.OpError{Op: "dial", Net: "tcp4", Err: err}); state != "refused" {
			t.Fatalf("refusal mapped to %q", state)
		}
	}
	for _, err := range []error{context.DeadlineExceeded, io.ErrUnexpectedEOF} {
		if state := probeErrorState(err); state != "unreachable" {
			t.Fatalf("unexpected failure state %q", state)
		}
	}
}

func TestProbeAutomaticScheduleAndManualTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newRecoveryApp(t)
		defer a.Shutdown()
		const web, tcp = "0123456789abcdef", "fedcba9876543210"
		addProbeJob(a, web, 8080, contract.ProtocolHTTP)
		addProbeJob(a, tcp, 5432, contract.ProtocolTCP)
		var webCalls, tcpCalls atomic.Int32
		a.probes.dial = func(_ context.Context, port int) string {
			if port == 5432 {
				tcpCalls.Add(1)
				return "refused"
			}
			if port != 8080 {
				t.Errorf("unexpected port %d", port)
			}
			switch webCalls.Add(1) {
			case 1:
				return "refused"
			case 7:
				return "reachable"
			default:
				return "unreachable"
			}
		}
		a.mu.Lock()
		a.startProbeLoopLocked(t.Context())
		a.mu.Unlock()
		synctest.Wait()
		if webCalls.Load() != 1 || probeSnapshot(t, a, web).Target.State != "unknown" {
			t.Fatal("immediate probe or first failure filtering missing")
		}
		for i, sec := range []int{5, 10, 20, 30, 60, 60, 20} {
			time.Sleep(time.Duration(sec)*time.Second - time.Nanosecond)
			synctest.Wait()
			if webCalls.Load() != int32(i+1) {
				t.Fatalf("early automatic probe at step %d", i)
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			want := "unreachable"
			if i >= 5 {
				want = "reachable"
			}
			if got := probeSnapshot(t, a, web).Target; webCalls.Load() != int32(i+2) || got.State != want || got.CheckedAt == 0 {
				t.Fatalf("step %d got %+v, want %s", i, got, want)
			}
		}
		if tcpCalls.Load() != 0 || probeSnapshot(t, a, tcp).Target.State != "unknown" {
			t.Fatal("TCP publication was probed automatically")
		}
		// A manual click can expose the last raw result without redialing.
		if _, code := a.diagnose(t.Context(), web); code != 200 || webCalls.Load() != 8 || probeSnapshot(t, a, web).Target.State != "unreachable" {
			t.Fatal("manual check hid first failure or redialed")
		}
		if _, code := a.diagnose(t.Context(), tcp); code != 200 || tcpCalls.Load() != 1 || probeSnapshot(t, a, tcp).Target.State != "refused" {
			t.Fatal("manual TCP check not recorded")
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if tcpCalls.Load() != 1 {
			t.Fatal("manual TCP check enabled periodic TCP checks")
		}
	})
}

func TestProbeConflictsAndApprovalScope(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		allowed bool
	}{
		{"console", false}, {"running", false}, {"starting", false}, {"approved", false},
		{"other portal", true}, {"other account", true}, {"suppressed", true},
		{"running suppressed", false}, {"starting other account", false},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			s := recoveryService()
			s.Protocol = contract.ProtocolHTTP
			a.cfg.ApprovedPubs[s.ID] = recoveryPub(a, s)
			const visID = "1234567812345678"
			av := ApprovedVisitor{ServiceID: visID, Account: a.user, Portal: a.portal, BindPort: s.Port}
			switch tc.kind {
			case "console":
				a.consolePort = s.Port
			case "running":
				a.visitors[visID] = &visJob{bindPort: s.Port}
			case "starting":
				a.startingVisPorts[visID] = s.Port
			default:
				switch tc.kind {
				case "other portal":
					av.Portal = "https://old.example.test"
				case "other account", "starting other account":
					av.Account = "old@example.test"
				case "suppressed", "running suppressed":
					a.suppressedVis[visID] = true
				}
				a.cfg.ApprovedVisitors[visID] = av
				if tc.kind == "running suppressed" {
					a.visitors[visID] = &visJob{bindPort: s.Port}
				}
				if tc.kind == "starting other account" {
					a.startingVisPorts[visID] = s.Port
				}
			}
			var dials atomic.Int32
			a.probes.dial = func(context.Context, int) string { dials.Add(1); return "reachable" }
			// Exercise the exact same conflict path with a running Web job.
			addProbeJob(a, s.ID, s.Port, s.Protocol)
			_, code, _ := a.probeTargetLocked(s.ID)
			if (code == 200) != tc.allowed {
				t.Fatalf("running Web target status %d", code)
			}
			delete(a.pubs, s.ID)
			_, code = a.diagnose(t.Context(), s.ID)
			if tc.allowed && (code != 200 || dials.Load() != 1) || !tc.allowed && (code != 409 || dials.Load() != 0) {
				t.Fatalf("inactive approval status=%d dials=%d", code, dials.Load())
			}
		})
	}
}

func TestProbeFourSlotsAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newRecoveryApp(t)
		defer a.Shutdown()
		for n := 0; n < 24; n++ {
			addProbeJob(a, fmt.Sprintf("%016x", n), 10000+n, contract.ProtocolHTTP)
		}
		var running, calls, canceled atomic.Int32
		var seen sync.Map
		a.probes.dial = func(ctx context.Context, port int) string {
			if n := running.Add(1); n > 4 {
				t.Errorf("simultaneous dials %d", n)
			}
			defer running.Add(-1)
			calls.Add(1)
			seen.Store(port, true)
			select {
			case <-ctx.Done():
				canceled.Add(1)
				return "unreachable"
			case <-time.After(100 * time.Millisecond):
				return "reachable"
			}
		}
		a.mu.Lock()
		a.startProbeLoopLocked(t.Context())
		a.mu.Unlock()
		synctest.Wait()
		if running.Load() != 4 {
			t.Fatalf("want 4 active, got %d", running.Load())
		}
		time.Sleep(600 * time.Millisecond)
		synctest.Wait()
		if calls.Load() != 24 || running.Load() != 0 {
			t.Fatalf("calls=%d running=%d", calls.Load(), running.Load())
		}
		for n := 0; n < 24; n++ {
			if _, ok := seen.Load(10000 + n); !ok {
				t.Fatalf("starved service %d", n)
			}
		}
		time.Sleep(19500 * time.Millisecond)
		synctest.Wait()
		if running.Load() != 4 {
			t.Fatal("second round did not start")
		}
		now := time.Now()
		a.Shutdown()
		synctest.Wait()
		if time.Since(now) != 0 || running.Load() != 0 || canceled.Load() != 4 || len(a.probes.active)+len(a.probes.entries) != 0 {
			t.Fatal("shutdown left probes behind or hit grace timeout")
		}
		// synctest also fails if a scheduler or worker goroutine is left blocked.
	})
}

func TestDiagnoseCoalescing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newRecoveryApp(t)
		defer a.Shutdown()
		s := recoveryService()
		addProbeJob(a, s.ID, s.Port, s.Protocol)
		var dials atomic.Int32
		a.probes.dial = func(context.Context, int) string { dials.Add(1); time.Sleep(50 * time.Millisecond); return "reachable" }
		token := exchangeTicket(t, a)
		const clicks = 40
		results := make(chan int, clicks)
		for range clicks {
			go func() { results <- postLocalAPI(a, token, "diagnose", contract.Input{ID: s.ID}).Code }()
		}
		synctest.Wait()
		if dials.Load() != 1 || probeSnapshot(t, a, s.ID).Target.State != "checking" {
			t.Fatal("concurrent checks not coalesced")
		}
		for range clicks {
			if status := <-results; status != 200 {
				t.Fatalf("diagnosis status %d", status)
			}
		}
		if dials.Load() != 1 || probeSnapshot(t, a, s.ID).Target.LatencyMS != 50 {
			t.Fatal("duplicate calls or incorrect latency")
		}
		time.Sleep(time.Second - time.Nanosecond)
		if _, code := a.diagnose(t.Context(), s.ID); code != 200 || dials.Load() != 1 {
			t.Fatal("cooldown did not apply")
		}
		time.Sleep(time.Nanosecond)
		if _, code := a.diagnose(t.Context(), s.ID); code != 200 || dials.Load() != 2 {
			t.Fatal("manual probe not rearmed")
		}
	})
}

func TestDiagnoseStrictInputAndRedaction(t *testing.T) {
	a := newRecoveryApp(t)
	defer a.Shutdown()
	s := recoveryService()
	a.cfg.ApprovedPubs[s.ID] = recoveryPub(a, s)
	a.PauseAll()
	var dials atomic.Int32
	a.probes.dial = func(_ context.Context, port int) string {
		dials.Add(1)
		if port != s.Port {
			t.Errorf("dialed port %d", port)
		}
		return "refused"
	}
	token := exchangeTicket(t, a)
	call := func(body, query, desk string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19010/api/diagnose"+query, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Desk", desk)
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec
	}
	const valid = `{"id":"0123456789abcdef"}`
	for _, body := range []string{``, `null`, `[]`, `{}`, `{"id":null}`, `{"ID":"0123456789abcdef"}`, `{"id":7}`, `{"id":""}`, `{"id":"  "}`, `{"id":"0123456789abcdef","id":"0123456789abcdef"}`, valid + `{}`, valid + ` junk`,
		`{"id":"0123456789abcdef","port":5432}`, `{"ip":"127.0.0.1","id":"0123456789abcdef"}`, `{"id":"0123456789abcdef","host":null}`, `{"id":"0123456789abcdef","url":"http://example.test"}`, `{"id":"0123456789abcdef","auto":false}`} {
		if r := call(body, "", token); r.Code != 400 {
			t.Errorf("input %s got %d", body, r.Code)
		}
	}
	if call(valid, "?port=5432", token).Code != 400 || call(valid, "", "").Code != 403 || call(`{"id":"unapproved"}`, "", token).Code != 404 || dials.Load() != 0 {
		t.Fatal("invalid request allowed to probe")
	}
	const sensitive = "alice@example.test device-a https://private.example.test/secret C:\\private\\path /tmp/linkport raw-OS-error fake-token"
	a.pubNotes[s.ID] = runtimeNote{Phase: sensitive, Error: sensitive}
	a.lastError = sensitive
	a.device.DeviceToken = "fake-token"
	rec := call(valid, "", token)
	var d diagnosis
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &d) != nil || !d.Authenticated || !d.Paused || !d.DeviceBound || !d.AutoStart || d.Running || d.Port != s.Port || d.Target.State != "refused" || d.Advice == "" || dials.Load() != 1 {
		t.Fatalf("unexpected paused check: %d %+v", rec.Code, d)
	}
	want := fmt.Sprintf("LinkPort %s · %s/%s\n设备绑定：是\n服务协议：TCP\n隧道状态：已暂停\n本机端口：5432\n端口检测：端口未监听（%d ms）\n最近心跳：未观测\n自动恢复：开启", contract.Version, runtime.GOOS, runtime.GOARCH, d.Target.LatencyMS)
	if d.SummaryText != want {
		t.Fatalf("unexpected summary %q", d.SummaryText)
	}
	d.Advice, d.Phase, d.Protocol, d.Target.State = sensitive, sensitive, sensitive, sensitive
	for _, secret := range append(strings.Fields(sensitive), s.ID, token, a.portal) {
		if strings.Contains(rec.Body.String(), secret) || strings.Contains(d.summary(), secret) {
			t.Error("diagnostic data escaped the whitelist")
		}
	}
}

func TestProbeInventoryCanVetoButNotChoosePort(t *testing.T) {
	for _, reason := range []string{"deleted", "stopped", "other device", "unknown publisher", "port", "protocol", "owner", "expired"} {
		t.Run(reason, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			s := recoveryService()
			a.cfg.ApprovedPubs[s.ID] = recoveryPub(a, s)
			if reason != "unknown publisher" {
				addProbeJob(a, s.ID, s.Port, s.Protocol)
			}
			var calls atomic.Int32
			a.probes.dial = func(_ context.Context, port int) string {
				if port != s.Port {
					t.Errorf("unexpected dial to port %d", port)
				}
				calls.Add(1)
				return "reachable"
			}
			if _, code := a.diagnose(t.Context(), s.ID); code != 200 {
				t.Fatalf("initial status %d", code)
			}
			s.Active = true
			s.PublisherDeviceID = a.device.DeviceID
			changed := s
			switch reason {
			case "stopped":
				changed.StopReason = contract.StopReasonAdmin
			case "other device":
				changed.PublisherDeviceID = "elsewhere"
			case "unknown publisher":
				changed.PublisherDeviceID = ""
			case "port":
				changed.Port++
			case "protocol":
				changed.Protocol = contract.ProtocolHTTP
			case "owner":
				changed.Owner = "someone@example.test"
			case "expired":
				changed.Active = false
			}
			inventory := map[string]contract.Service{s.ID: changed}
			if reason == "deleted" {
				delete(inventory, s.ID)
			}
			now := time.Now()
			a.mu.Lock()
			a.observeProbeInventoryLocked(inventory, now)
			a.observeProbeInventoryLocked(map[string]contract.Service{s.ID: s}, now.Add(-time.Second))
			p := a.probes.entries[s.ID]
			a.mu.Unlock()
			if _, code := a.diagnose(t.Context(), s.ID); code != 409 || p != nil || calls.Load() != 1 {
				t.Fatalf("unsafe target allowed: status=%d calls=%d", code, calls.Load())
			}
		})
	}
}

func TestProbeInvalidationDiscardsLateResult(t *testing.T) {
	for _, action := range []string{"stop", "delete", "pause", "logout", "switch", "port", "job", "generation"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := newRecoveryApp(t)
				defer a.Shutdown()
				a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) { return recoveryResponse(200, `{"ok":true}`), nil })
				s := recoveryService()
				job := addProbeJob(a, s.ID, s.Port, s.Protocol)
				job.lastHeartbeatAt = time.Now().Add(-time.Second)
				v := probeSnapshot(t, a, s.ID)
				if v.StartedAt != job.startedAt.Unix() || !v.HeartbeatObserved || v.HeartbeatOnline || v.LastHeartbeatAt != job.lastHeartbeatAt.Unix() {
					t.Fatal("missing heartbeat observation")
				}
				unblock := make(chan struct{})
				finish := sync.OnceFunc(func() { close(unblock) })
				defer finish()
				var calls atomic.Int32
				a.probes.dial = func(ctx context.Context, port int) string {
					if calls.Add(1) == 1 {
						<-unblock
						return "refused"
					}
					return "reachable"
				}
				token := exchangeTicket(t, a)
				result := make(chan int, 1)
				go func() { _, code := a.diagnose(t.Context(), s.ID); result <- code }()
				synctest.Wait()
				if calls.Load() != 1 {
					t.Fatal("missing in-flight probe")
				}
				switch action {
				case "stop", "delete":
					if rec := postLocalAPI(a, token, action, contract.Input{ID: s.ID}); rec.Code != 200 {
						t.Fatalf("%s returned %d", action, rec.Code)
					}
				case "pause":
					a.PauseAll()
				case "logout":
					a.Logout(t.Context())
				case "switch":
					a.mu.Lock()
					a.detachAllJobsLocked()
					a.authGen++
					a.user = "bob@example.test"
					a.mu.Unlock()
				case "port":
					a.mu.Lock()
					job.service.Port++
					a.mu.Unlock()
				case "job":
					a.mu.Lock()
					job.gen++
					a.mu.Unlock()
				case "generation":
					a.mu.Lock()
					a.svcGen[s.ID]++
					a.mu.Unlock()
				}
				if action == "stop" || action == "delete" || action == "logout" || action == "pause" || action == "switch" {
					a.mu.Lock()
					cached := a.probes.entries[s.ID]
					a.mu.Unlock()
					if cached != nil {
						t.Fatal("stopped task retained probe cache")
					}
				}
				a.mu.Lock()
				a.paused = false
				a.hasInteractive = true
				a.needsLogin = false
				if a.user == "" {
					a.user = "bob@example.test"
				}
				if a.pubs[s.ID] == nil {
					addProbeJob(a, s.ID, s.Port+1, s.Protocol)
				}
				a.mu.Unlock()
				if _, code := a.diagnose(t.Context(), s.ID); code != 200 {
					t.Fatalf("replacement check failed: %d", code)
				}
				finish()
				synctest.Wait()
				if <-result != 409 || probeSnapshot(t, a, s.ID).Target.State != "reachable" || calls.Load() != 2 {
					t.Fatal("late result contaminated replacement task")
				}
			})
		})
	}
}
