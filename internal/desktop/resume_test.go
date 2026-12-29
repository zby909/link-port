package desktop

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"linkport/internal/contract"
)

func TestResumeClockAndNativeDebounce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := NewApp(Options{CredStore: &memCredStore{}})
		defer a.Shutdown()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		advance := func(d time.Duration) {
			time.Sleep(d)
			synctest.Wait()
		}
		check := func(want bool) {
			t.Helper()
			select {
			case <-a.reconcileCh:
				a.mu.Lock()
				active := a.verifyActive
				a.verifyActive = false
				a.mu.Unlock()
				if !want || !active {
					t.Fatal("unexpected or unverified reconcile")
				}
			default:
				a.mu.Lock()
				active := a.verifyActive
				a.mu.Unlock()
				if want || active {
					t.Fatal("missing reconcile or stray verification")
				}
			}
		}
		// The injected wall clock catches up with the native clock on resume.
		var offset atomic.Int64
		offset.Store(int64(-15 * time.Second))
		a.startBackground(func() {
			a.resumeLoop(ctx, 3*time.Second, func() time.Time { return time.Now().Add(time.Duration(offset.Load())) })
		})
		synctest.Wait()
		a.mu.Lock()
		a.pubNotes["retry"] = runtimeNote{RetryCount: 2, NextRetry: time.Now().Unix() + 30}
		a.visNotes["approval"] = visitorTargetChanged()
		a.pubNotes["stop"] = runtimeNote{Blocked: true, Error: "stopped"}
		a.mu.Unlock()
		offset.Store(0)
		advance(3 * time.Second)
		a.mu.Lock()
		lastRes := a.lastResume
		a.mu.Unlock()
		if lastRes.IsZero() {
			t.Fatal("missed exact 15s wall clock jump")
		}
		advance(time.Second)
		a.OnPowerResume()
		advance(1499 * time.Millisecond)
		check(false)
		advance(time.Millisecond)
		check(true)
		a.mu.Lock()
		retryNote := a.pubNotes["retry"]
		approvalNote := a.visNotes["approval"]
		stopNote := a.pubNotes["stop"]
		a.mu.Unlock()
		if retryNote.NextRetry != 0 || retryNote.RetryCount != 0 || approvalNote != visitorTargetChanged() || stopNote.Error != "stopped" {
			t.Fatal("resume did not reset only eligible retries")
		}
		a.OnPowerResume()
		advance(7500 * time.Millisecond)
		check(false)
		a.OnPowerResume() // exactly 10s later is a new event
		synctest.Wait()
		advance(2500 * time.Millisecond)
		check(true)

		advance(10 * time.Second)
		offset.Store(int64(-time.Minute))
		advance(6 * time.Second)
		check(false)
		offset.Add(int64(15*time.Second - time.Nanosecond))
		advance(6 * time.Second)
		check(false)
		offset.Add(int64(15 * time.Second))
		advance(6 * time.Second)
		check(true)
		a.OnPowerResume()
		synctest.Wait()
		a.PauseAll() // invalidate an already queued wake check
		offset.Add(int64(time.Minute))
		a.OnPowerResume()
		advance(10 * time.Second)
		check(false)
		a.mu.Lock()
		paused := a.paused
		a.mu.Unlock()
		if !paused {
			t.Fatal("wake resumed a user pause")
		}
	})
}

func TestSupervisorDeadlineBounds(t *testing.T) {
	a := NewApp(Options{CredStore: &memCredStore{}})
	defer a.Shutdown()
	now := time.Unix(1000, 0)
	a.pubNotes["stopped"] = runtimeNote{Blocked: true, NextRetry: 999}
	a.visNotes["confirm"] = runtimeNote{NeedsOK: true, NextRetry: 999}
	a.visNotes["slow"] = runtimeNote{NextRetry: 1016}
	check := func(want time.Duration) {
		t.Helper()
		if got := a.nextSupervisorDelay(now); got != want {
			t.Fatalf("delay = %v, want %v", got, want)
		}
	}
	check(15 * time.Second)
	for _, step := range []int64{10, 5, 2, 1} {
		a.pubNotes["retry"] = runtimeNote{NextRetry: 1000 + step}
		check(time.Duration(step) * time.Second)
	}
	a.visNotes["first"] = runtimeNote{NextRetry: 1000, retryAt: now.Add(456 * time.Millisecond)}
	check(456 * time.Millisecond)
	a.visNotes["first"] = runtimeNote{NextRetry: 990}
	check(250 * time.Millisecond)
	a.PauseAll()
	check(15 * time.Second)
}

func TestSupervisorFiresShortBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newRecoveryApp(t)
		defer a.Shutdown()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		svc := recoveryService()
		a.cfg.ApprovedPubs[svc.ID] = recoveryPub(a, svc)
		var trMu sync.Mutex
		var claims []string
		var states int
		getStats := func() (int, []string) {
			trMu.Lock()
			defer trMu.Unlock()
			return states, append([]string(nil), claims...)
		}
		a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/state":
				trMu.Lock()
				states++
				curStates := states
				trMu.Unlock()
				if curStates > 2 {
					return nil, io.ErrUnexpectedEOF
				}
				body, _ := json.Marshal(map[string]any{"me": map[string]string{"name": a.user}, "instanceId": a.instanceID, "services": []contract.Service{svc}})
				return recoveryResponse(200, string(body)), nil
			case "/api/claim":
				var in contract.Input
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					t.Error(err)
				}
				trMu.Lock()
				claims = append(claims, in.RequestID)
				trMu.Unlock()
				return recoveryResponse(503, `{}`), nil
			default:
				t.Errorf("unexpected path %s", r.URL.Path)
				return nil, io.EOF
			}
		})
		a.startBackground(func() { a.supervisorLoop(ctx) })
		a.TriggerReconcile()
		synctest.Wait()
		for i := 1; i <= 2; i++ {
			a.mu.Lock()
			retryAt := a.pubNotes[svc.ID].retryAt
			a.mu.Unlock()
			delay := time.Until(retryAt)
			_, gotClaims := getStats()
			if len(gotClaims) != i || delay < time.Duration(i)*time.Second || delay > time.Duration(i)*1250*time.Millisecond {
				t.Fatalf("attempt %d: %d calls, retry in %v", i, len(gotClaims), delay)
			}
			time.Sleep(delay - time.Nanosecond)
			synctest.Wait()
			_, gotClaims = getStats()
			if len(gotClaims) != i {
				t.Fatal("retry fired early")
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
		}
		gotStates, gotClaims := getStats()
		if gotStates != 3 || len(gotClaims) != 2 || gotClaims[0] == "" || gotClaims[0] != gotClaims[1] {
			t.Fatal("retry did not wake at deadline with original request id")
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		gotStates, _ = getStats()
		if gotStates != 3 {
			t.Fatal("stale deadline kept polling failed /state")
		}
	})
}

func recoveryResponse(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
