package desktop

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
)

func TestPeriodicOfflineHeartbeatsReleaseAndReconcile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newRecoveryApp(t)
		defer a.Shutdown()
		s := recoveryService()
		a.cfg.ApprovedPubs[s.ID] = recoveryPub(a, s)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p := &pubJob{service: s, lease: "stale", handle: &tunnel.Handle{}, cancel: cancel, startedAt: time.Now()}
		a.pubs[s.ID] = p
		var beats, releases atomic.Int32
		a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/heartbeat":
				switch beats.Add(1) {
				case 2:
					return recoveryResponse(503, `{"online":false}`), nil
				case 4:
					return recoveryResponse(200, `{"ok":true}`), nil
				case 6:
					return nil, context.DeadlineExceeded
				case 8:
					return recoveryResponse(200, `{"online":true}`), nil
				default:
					return recoveryResponse(200, `{"online":false}`), nil
				}
			case "/api/release":
				var in contract.Input
				if r.Context().Err() != nil || json.NewDecoder(r.Body).Decode(&in) != nil || in.ID != s.ID || in.Lease != p.lease {
					t.Error("wrong or cancelled release")
				}
				releases.Add(1)
				return recoveryResponse(200, `{}`), nil
			default:
				t.Errorf("unexpected action %s", r.URL.Path)
				return recoveryResponse(500, `{}`), nil
			}
		})
		a.wg.Add(1)
		go a.keepPubAlive(ctx, p)
		synctest.Wait()
		hasPub := func(want *pubJob) bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			return a.pubs[s.ID] == want
		}
		for i := 1; i <= 10; i++ {
			time.Sleep(25 * time.Second)
			synctest.Wait()
			if beats.Load() != int32(i) {
				t.Fatalf("missing heartbeat %d", i)
			}
			if i < 10 && (ctx.Err() != nil || !hasPub(p) || releases.Load() != 0 || len(a.reconcileCh) != 0) {
				t.Fatalf("retired before two explicit negatives at %d", i)
			}
		}
		if ctx.Err() == nil || !hasPub(nil) || releases.Load() != 1 || len(a.reconcileCh) != 1 {
			t.Fatal("periodic stale detection failed to stop, release and reconcile")
		}
	})
}

func TestTimedOutWakeRechecksUnfinishedGenerations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newRecoveryApp(t)
		defer a.Shutdown()
		var services []contract.Service
		var jobs []*pubJob
		for i := range 7 {
			s := recoveryService()
			s.ID = fmt.Sprintf("%016x", i+1)
			s.Online, s.Active = true, true
			services = append(services, s)
			p := addProbeJob(a, s.ID, s.Port, s.Protocol)
			p.lease = s.ID
			jobs = append(jobs, p)
		}
		v := &visJob{service: services[0], gen: 20, grantID: "expired"}
		a.visitors[services[0].ID] = v
		state, _ := json.Marshal(map[string]any{"me": map[string]string{"name": a.user}, "instanceId": a.instanceID, "services": services})
		var checks, releases, visitorChecks, states atomic.Int32
		var slow atomic.Bool
		slow.Store(true)
		a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
			var in contract.Input
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
			}
			switch r.URL.Path {
			case "/api/state":
				states.Add(1)
				return recoveryResponse(200, string(state)), nil
			case "/api/heartbeat":
				checks.Add(1)
				if in.ID == jobs[0].service.ID {
					if !slow.Load() {
						t.Error("rechecked a completed job")
					}
					return recoveryResponse(200, `{"online":true}`), nil
				}
				if slow.Load() {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				if in.ID == jobs[5].service.ID {
					return recoveryResponse(200, `{"online":false}`), nil
				}
				if in.ID == jobs[6].service.ID {
					t.Error("old check reached a replacement generation")
				}
				return recoveryResponse(200, `{"online":true}`), nil
			case "/api/visitor-heartbeat":
				visitorChecks.Add(1)
				return recoveryResponse(410, `{"code":"LEASE_EXPIRED"}`), nil
			case "/api/release":
				if in.ID != jobs[5].service.ID {
					t.Error("released healthy lease")
				}
				releases.Add(1)
				return recoveryResponse(200, `{}`), nil
			default:
				t.Errorf("unexpected request %s", r.URL.Path)
				return recoveryResponse(500, `{}`), nil
			}
		})
		// One healthy job completes, then four slow jobs consume the budget.
		start := time.Now()
		a.verifyJobs(t.Context(), jobs, []*visJob{v})
		a.mu.Lock()
		verifyActive := a.verifyActive
		pendingLen := len(a.verification.pending)
		var firstPending *pubJob
		if pendingLen > 0 {
			firstPending = a.verification.pending[0].pub
		}
		a.mu.Unlock()
		if time.Since(start) != heartbeatTimeout || checks.Load() != 5 || !verifyActive || pendingLen != 7 || firstPending != jobs[5] {
			t.Fatalf("bad pending batch: checks=%d remaining=%d", checks.Load(), pendingLen)
		}
		if d := a.nextSupervisorDelay(time.Now()); d != time.Second {
			t.Fatalf("unexpected timeout retry delay %v", d)
		}
		a.mu.Lock()
		replacement := addProbeJob(a, services[6].ID, services[6].Port, contract.ProtocolTCP)
		a.mu.Unlock()
		slow.Store(false)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		loopDone := make(chan struct{})
		go func() {
			defer close(loopDone)
			a.supervisorLoop(ctx)
		}()
		synctest.Wait()
		time.Sleep(time.Second - time.Millisecond)
		synctest.Wait()
		if states.Load() != 0 {
			t.Fatal("retried before backoff")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		cancel()
		<-loopDone
		a.mu.Lock()
		verifyActive = a.verifyActive
		pendingLen = len(a.verification.pending)
		surviving5 := a.pubs[services[5].ID]
		surviving6 := a.pubs[services[6].ID]
		pubCount := len(a.pubs)
		visCount := len(a.visitors)
		job0Online := jobs[0].heartbeatOnline
		clear(a.pubs)
		a.mu.Unlock()
		if states.Load() != 1 || checks.Load() != 11 || visitorChecks.Load() != 1 || releases.Load() != 1 || verifyActive || pendingLen != 0 {
			t.Fatalf("incomplete wake retry: states=%d checks=%d visitor=%d releases=%d", states.Load(), checks.Load(), visitorChecks.Load(), releases.Load())
		}
		if surviving5 != nil || visCount != 0 || pubCount != 6 || surviving6 != replacement || !job0Online {
			t.Fatal("incorrect wake survivors")
		}
	})
}

func TestPublisherVerificationEvidence(t *testing.T) {
	for _, tc := range []struct {
		name               string
		responses          []string
		status             int
		grace, wantStopped bool
	}{
		{name: "online", responses: []string{`{"online":true}`}},
		{name: "startup", responses: []string{`{"online":false}`}, grace: true},
		{name: "transient offline", responses: []string{`{"online":false}`, `{"online":true}`}},
		{name: "unknown", responses: []string{`{"online":false}`, `{"ok":true}`}},
		{name: "null", responses: []string{`{"online":null}`}},
		{name: "bad type", responses: []string{`{"online":"false"}`}},
		{name: "network", responses: []string{`{"online":false}`}, status: 503},
		{name: "twice offline", responses: []string{`{"online":false}`, `{"online":false}`}, wantStopped: true},
		{name: "expired", responses: []string{`{"code":"LEASE_EXPIRED"}`}, status: 410, wantStopped: true},
		{name: "admin", responses: []string{`{"code":"ADMIN_STOPPED"}`}, status: 410, wantStopped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			s := recoveryService()
			lifetime, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := &pubJob{service: s, lease: "lease", handle: &tunnel.Handle{}, startedAt: time.Now().Add(-time.Minute), cancel: cancel}
			if tc.grace {
				p.startedAt = time.Now()
			}
			a.pubs[s.ID] = p
			var checks, releases int
			a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/api/release" {
					releases++
					return recoveryResponse(200, `{}`), nil
				}
				if r.URL.Path != "/api/heartbeat" || checks >= len(tc.responses) {
					t.Errorf("unexpected action %s", r.URL.Path)
					return recoveryResponse(500, `{}`), nil
				}
				body := tc.responses[checks]
				checks++
				code := tc.status
				if code == 0 {
					code = 200
				}
				return recoveryResponse(code, body), nil
			})
			a.verifyJobs(t.Context(), []*pubJob{p}, nil)
			if checks != len(tc.responses) || (a.pubs[s.ID] == nil) != tc.wantStopped || (lifetime.Err() != nil) != tc.wantStopped {
				t.Fatalf("unexpected verification: checks=%d stopped=%v", checks, lifetime.Err() != nil)
			}
			if (releases == 1) != (tc.name == "twice offline") {
				t.Fatalf("release calls=%d", releases)
			}
			if tc.name == "admin" && !a.pubNotes[s.ID].Blocked {
				t.Fatal("admin stop not preserved")
			}
			if tc.name == "transient offline" && (!p.heartbeatOnline || p.offlineHeartbeats != 0 || p.lastHeartbeatAt.IsZero()) {
				t.Fatal("recovery not observed")
			}
			delete(a.pubs, s.ID)
		})
	}
}

func TestWakeHeartbeatOverlapAndTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newRecoveryApp(t)
		defer a.Shutdown()
		s := recoveryService()
		p := &pubJob{service: s, lease: "lease", startedAt: time.Now().Add(-time.Minute)}
		a.pubs[s.ID] = p
		var calls atomic.Int32
		unblock := make(chan struct{})
		a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				<-unblock
				return recoveryResponse(200, `{"online":false}`), nil
			case 2:
				return recoveryResponse(200, `{"online":true}`), nil
			default:
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
		})
		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			a.checkPublisherHeartbeat(t.Context(), p, false)
		}()
		synctest.Wait()
		done2 := make(chan struct{})
		go func() {
			defer close(done2)
			a.verifyJobs(t.Context(), []*pubJob{p}, nil)
		}()
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("overlapping requests for the same lease")
		}
		close(unblock)
		<-done1
		<-done2
		a.mu.Lock()
		hbOnline := p.heartbeatOnline
		a.mu.Unlock()
		if calls.Load() != 2 || !hbOnline {
			t.Fatal("wake verification lost during periodic heartbeat")
		}

		v := &visJob{service: s, grantID: "grant", token: "test"}
		a.mu.Lock()
		a.visitors[s.ID] = v
		a.mu.Unlock()
		start := time.Now()
		a.verifyJobs(t.Context(), []*pubJob{p}, []*visJob{v})
		a.mu.Lock()
		keptPub := a.pubs[s.ID] == p
		keptVis := a.visitors[s.ID] == v
		hbOnline = p.heartbeatOnline
		delete(a.pubs, s.ID)
		delete(a.visitors, s.ID)
		a.mu.Unlock()
		if time.Since(start) != heartbeatTimeout || !keptPub || !keptVis || !hbOnline {
			t.Fatal("timeout discarded a job or exceeded the shared deadline")
		}
	})
}

func TestRevokedVisitorAndSupersededHeartbeat(t *testing.T) {
	a := newRecoveryApp(t)
	defer a.Shutdown()
	s := recoveryService()
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	v := &visJob{service: s, grantID: "grant", token: "test", cancel: cancel}
	a.visitors[s.ID] = v
	old := &pubJob{service: s, lease: "old"}
	fresh := &pubJob{service: s, lease: "new"}
	a.pubs[s.ID] = old
	a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/heartbeat" {
			a.mu.Lock()
			a.pubs[s.ID] = fresh
			a.mu.Unlock()
			return recoveryResponse(410, `{"code":"ADMIN_STOPPED"}`), nil
		}
		return recoveryResponse(410, `{"code":"LEASE_EXPIRED"}`), nil
	})
	a.verifyJobs(t.Context(), []*pubJob{old}, []*visJob{v})
	if a.visitors[s.ID] != nil || lifetime.Err() == nil || a.visNotes[s.ID].Code != contract.CodeLeaseExpired {
		t.Fatal("rejected visitor not retired")
	}
	if a.pubs[s.ID] != fresh || len(a.pubNotes) != 0 {
		t.Fatal("old heartbeat changed the new job")
	}
	delete(a.pubs, s.ID)
}
