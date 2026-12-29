package desktop

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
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
				if !want || !a.verifyActive {
					t.Fatal("unexpected or unverified reconcile")
				}
				a.verifyActive = false
			default:
				if want || a.verifyActive {
					t.Fatal("missing reconcile or stray verification")
				}
			}
		}
		// The injected wall clock catches up with the native clock on resume.
		offset := -15 * time.Second
		a.startBackground(func() { a.resumeLoop(ctx, 3*time.Second, func() time.Time { return time.Now().Add(offset) }) })
		synctest.Wait()
		a.pubNotes["retry"] = runtimeNote{RetryCount: 2, NextRetry: time.Now().Unix() + 30}
		a.visNotes["approval"] = visitorTargetChanged()
		a.pubNotes["stop"] = runtimeNote{Blocked: true, Error: "stopped"}
		offset = 0
		advance(3 * time.Second)
		if a.lastResume.IsZero() {
			t.Fatal("missed exact 15s wall clock jump")
		}
		advance(time.Second)
		a.OnPowerResume()
		advance(1499 * time.Millisecond)
		check(false)
		advance(time.Millisecond)
		check(true)
		if a.pubNotes["retry"].NextRetry != 0 || a.pubNotes["retry"].RetryCount != 0 || a.visNotes["approval"] != visitorTargetChanged() || a.pubNotes["stop"].Error != "stopped" {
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
		offset = -time.Minute
		advance(6 * time.Second)
		check(false)
		offset += 15*time.Second - time.Nanosecond
		advance(6 * time.Second)
		check(false)
		offset += 15 * time.Second
		advance(6 * time.Second)
		check(true)
		a.OnPowerResume()
		synctest.Wait()
		a.PauseAll() // invalidate an already queued wake check
		offset += time.Minute
		a.OnPowerResume()
		advance(10 * time.Second)
		check(false)
		if !a.paused {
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
		var claims []string
		var states int
		a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/state":
				states++
				if states > 2 {
					return nil, io.ErrUnexpectedEOF
				}
				body, _ := json.Marshal(map[string]any{"me": map[string]string{"name": a.user}, "instanceId": a.instanceID, "services": []contract.Service{svc}})
				return recoveryResponse(200, string(body)), nil
			case "/api/claim":
				var in contract.Input
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					t.Error(err)
				}
				claims = append(claims, in.RequestID)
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
			delay := time.Until(a.pubNotes[svc.ID].retryAt)
			if len(claims) != i || delay < time.Duration(i)*time.Second || delay > time.Duration(i)*1250*time.Millisecond {
				t.Fatalf("attempt %d: %d calls, retry in %v", i, len(claims), delay)
			}
			time.Sleep(delay - time.Nanosecond)
			synctest.Wait()
			if len(claims) != i {
				t.Fatal("retry fired early")
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
		}
		if states != 3 || len(claims) != 2 || claims[0] == "" || claims[0] != claims[1] {
			t.Fatal("retry did not wake at deadline with original request id")
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if states != 3 {
			t.Fatal("stale deadline kept polling failed /state")
		}
	})
}

func recoveryResponse(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
