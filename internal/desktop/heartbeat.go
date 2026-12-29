package desktop

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"linkport/internal/contract"
)

const (
	heartbeatTimeout = 8 * time.Second
	startupGrace     = 10 * time.Second
)

// A wake check can coincide with a regular heartbeat that was due during
// sleep. Serialize their observations without waiting past the check deadline.
type heartbeatGate struct {
	once sync.Once
	slot chan struct{}
}

func (g *heartbeatGate) enter(ctx context.Context) bool {
	g.once.Do(func() { g.slot = make(chan struct{}, 1) })
	select {
	case g.slot <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (g *heartbeatGate) leave() { <-g.slot }

// Periodic and resume checks share the same cookie rotation barrier and
// generation checks. A stale lease must never be sent with a new user's jar.
func (a *App) jobHeartbeat(ctx context.Context, authGen uint64, action string, in contract.Input) ([]byte, int) {
	ctx, cancel := context.WithTimeout(ctx, heartbeatTimeout)
	defer cancel()
	a.mu.Lock()
	cs := a.captureClientLocked(false)
	a.mu.Unlock()
	if cs.authGen != authGen || cs.client == nil {
		return nil, 401
	}
	post := func(client *http.Client) ([]byte, int) {
		body, code := a.postWithClient(ctx, client, action, in)
		if code == 401 {
			ae := parseAPIError(body)
			if isTerminalAuthCode(ae.Code) {
				a.revokeLocalAuthGen(authGen, ae.Code, ae.Error)
			}
		}
		return body, code
	}
	expired := func(body []byte, code int) bool {
		if code != 401 {
			return false
		}
		c := parseAPIError(body).Code
		return c == "" || c == contract.CodeSessionExpired
	}
	body, code := post(cs.client)
	if !expired(body, code) {
		return body, code
	}
	rotated, canceled := a.waitAndCheckRotatedClient(ctx, authGen, cs.client, cs.usedInteractive, cs.cookieGen)
	if canceled {
		return nil, 504
	}
	if rotated != nil {
		body, code = post(rotated)
	}
	if !expired(body, code) || !cs.hasDevice {
		return body, code
	}
	a.mu.Lock()
	current := a.authGen == authGen && a.hasDevice
	a.mu.Unlock()
	if !current || ctx.Err() != nil || a.EnsureAuthenticated(ctx) != nil {
		// A transient refresh failure says nothing about the tunnel.
		return nil, 502
	}
	a.mu.Lock()
	client, gen := a.activeClientLocked(false)
	a.mu.Unlock()
	if gen != authGen || client == nil {
		return nil, 401
	}
	return post(client)
}

func heartbeatRejected(code int) bool {
	return code == 401 || code == 403 || code == 404 || code == 410
}

// A missing online field (old or incomplete response) is not a negative
// observation. Only consecutive explicit negatives can retire an active lease.
func (a *App) observePublisher(job *pubJob, body []byte, code int, now time.Time) (offline, stale bool) {
	var hb struct {
		Online *bool `json:"online"`
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authGen != job.authGen || a.pubs[job.service.ID] != job {
		return false, false
	}
	if code != 200 || json.Unmarshal(body, &hb) != nil || hb.Online == nil {
		job.offlineHeartbeats = 0
		return false, false
	}
	job.lastHeartbeatAt = now
	job.heartbeatOnline = *hb.Online
	if job.heartbeatOnline || now.Round(0).Sub(job.startedAt.Round(0)) < startupGrace {
		job.offlineHeartbeats = 0
		return false, false
	}
	job.offlineHeartbeats++
	return true, job.offlineHeartbeats >= 2
}

// Keep a bounded set of exact job generations, not just service IDs. A retry
// after a restart must never verify the replacement using an old wake signal.
type verificationJob struct {
	pub *pubJob
	vis *visJob
	gen uint64
}

func (j verificationJob) currentLocked(a *App) bool {
	if p := j.pub; p != nil {
		return p.gen == j.gen && p.authGen == a.authGen && a.pubs[p.service.ID] == p
	}
	v := j.vis
	return v.gen == j.gen && v.authGen == a.authGen && a.visitors[v.service.ID] == v
}

type verificationBatch struct {
	epoch   uint64
	pending []verificationJob
	retryAt time.Time
	retries int
}

// A recovered session can add visitor checks to an existing wake batch.
// Queue order matters: after a timeout, untouched jobs must go first so four
// consistently slow calls cannot starve the remaining services.
func (a *App) verifyJobs(ctx context.Context, pubs []*pubJob, visitors []*visJob) {
	a.mu.Lock()
	if a.shuttingDown || a.paused || a.needsLogin {
		a.mu.Unlock()
		return
	}
	b := &a.verification
	if len(pubs)+len(visitors) > 0 {
		seen := make(map[verificationJob]bool, len(b.pending))
		for _, j := range b.pending {
			seen[j] = true
		}
		add := func(j verificationJob) {
			if !seen[j] && j.currentLocked(a) {
				b.pending = append(b.pending, j)
				seen[j] = true
			}
		}
		for _, p := range pubs {
			add(verificationJob{pub: p, gen: p.gen})
		}
		for _, v := range visitors {
			add(verificationJob{vis: v, gen: v.gen})
		}
		a.verifyActive = len(b.pending) > 0
	}
	if !a.verifyActive || b.retryAt.After(time.Now()) {
		a.mu.Unlock()
		return
	}
	epoch, authGen, pauseGen := b.epoch, a.authGen, a.pauseGen
	var checks []verificationJob
	for _, j := range b.pending {
		if j.currentLocked(a) {
			checks = append(checks, j)
		}
	}
	a.mu.Unlock()

	// Bound the whole batch, including contention with periodic heartbeats.
	ctx, cancel := context.WithTimeout(ctx, heartbeatTimeout)
	defer cancel()
	// A request with the same deadline can time out before the batch timer's
	// cancellation callback runs. Do not count that as a completed check.
	deadline, _ := ctx.Deadline()
	expired := func() bool { return ctx.Err() != nil || !time.Now().Before(deadline) }
	const (
		untouched = iota
		inFlight
		complete
	)
	progress := make([]int, len(checks))
	queue := make(chan int, len(checks))
	for i := range checks {
		queue <- i
	}
	close(queue)
	var wg sync.WaitGroup
	for range min(4, len(checks)) {
		wg.Go(func() {
			for i := range queue {
				if expired() {
					return
				}
				j := checks[i]
				progress[i] = inFlight
				if j.pub != nil {
					a.checkPublisherHeartbeat(ctx, j.pub, true)
				} else {
					a.checkVisitorHeartbeat(ctx, j.vis, true)
				}
				if !expired() {
					progress[i] = complete
				}
			}
		})
	}
	wg.Wait()

	a.mu.Lock()
	defer a.mu.Unlock()
	if b.epoch != epoch || a.authGen != authGen || a.pauseGen != pauseGen || a.shuttingDown || a.paused {
		return
	}
	b.pending = nil
	for _, state := range []int{untouched, inFlight} {
		for i, j := range checks {
			if progress[i] == state && j.currentLocked(a) {
				b.pending = append(b.pending, j)
			}
		}
	}
	a.verifyActive = len(b.pending) > 0
	if !a.verifyActive {
		b.retries, b.retryAt = 0, time.Time{}
		return
	}
	b.retryAt = time.Now().Add(min(supervisorInterval, time.Second<<min(b.retries, 4)))
	b.retries++
}
