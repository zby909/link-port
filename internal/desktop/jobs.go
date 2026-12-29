package desktop

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"linkport/internal/contract"
)

func jitteredBackoff(retry int) time.Duration {
	if retry < 0 {
		retry = 0
	}
	idx := retry
	if idx >= len(backoffSteps) {
		idx = len(backoffSteps) - 1
	}
	base := backoffSteps[idx]
	// Add up to +25% random jitter to prevent thundering herd after server restarts.
	jitterRange := int64(base / 4)
	if jitterRange > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(jitterRange)); err == nil {
			base += time.Duration(n.Int64())
		}
	}
	return base
}

func (a *App) checkPortConflictLocked(port int, kind string, serviceID string) error {
	if port <= 0 {
		return nil
	}
	if a.consolePort > 0 && port == a.consolePort {
		return fmt.Errorf("禁止使用 LinkPort 本机控制台自身端口 %d", port)
	}
	if kind == "pub" {
		// Cross-kind check NEVER exempts same serviceID (prevents a service's own
		// TCP publisher from dialing its own visitor in a recursive loop).
		for _, v := range a.visitors {
			if v.bindPort == port {
				return fmt.Errorf("端口 %d 正被远程 TCP 映射占用，禁止循环发布", port)
			}
		}
		for _, p := range a.startingVisPorts {
			if p == port {
				return fmt.Errorf("端口 %d 正在建立远程 TCP 映射，禁止循环发布", port)
			}
		}
	} else {
		// Cross-kind check NEVER exempts same serviceID.
		for _, p := range a.pubs {
			if p.service.Port == port {
				return fmt.Errorf("端口 %d 正被本机发布服务占用", port)
			}
		}
		for _, p := range a.startingPubPorts {
			if p == port {
				return fmt.Errorf("端口 %d 正在启动发布服务", port)
			}
		}
		for _, activePort := range a.probes.active {
			if activePort == port {
				return fmt.Errorf("端口 %d 正在检测中，请稍后重试", port)
			}
		}
		for id, v := range a.visitors {
			if id != serviceID && v.bindPort == port {
				return fmt.Errorf("本地映射端口 %d 已被其他 TCP 映射占用", port)
			}
		}
		for id, p := range a.startingVisPorts {
			if id != serviceID && p == port {
				return fmt.Errorf("本地映射端口 %d 正在被其他 TCP 映射绑定", port)
			}
		}
	}
	return nil
}

// Keep the port reserved until the original starter unwinds. An early delete
// would allow its deferred cleanup to remove a replacement task's reservation.
func (a *App) cancelStartingLocked(id string) {
	a.forgetProbeLocked(id)
	delete(a.pendingClaims, id)
	a.cancelStarterContextsLocked(id)
}

func (a *App) cancelStarterContextsLocked(id string) {
	if cancel := a.startingPubCancels[id]; cancel != nil {
		cancel()
		delete(a.pubNotes, id)
	}
	if cancel := a.startingVisCancels[id]; cancel != nil {
		cancel()
		delete(a.visNotes, id)
	}
}

func (a *App) detachAllJobsLocked() ([]*pubJob, []*visJob) {
	clear(a.pendingClaims)
	return a.detachForPauseLocked()
}

// Pause cancels the transport, but the Portal may already have committed a
// claim. Keep its request ID and service generation for an idempotent resume.
func (a *App) detachForPauseLocked() ([]*pubJob, []*visJob) {
	if a.shuttingDown || a.needsLogin || a.user == "" {
		clear(a.probes.blocked)
	}
	for id := range a.probes.entries {
		a.forgetProbeLocked(id)
	}
	a.verifyActive = false
	a.verification = verificationBatch{}
	a.lastResume = time.Time{}
	for id := range a.startingPubCancels {
		a.cancelStarterContextsLocked(id)
	}
	for id := range a.startingVisCancels {
		a.cancelStarterContextsLocked(id)
	}
	pubs := make([]*pubJob, 0, len(a.pubs))
	for id, p := range a.pubs {
		if p.cancel != nil {
			p.cancel()
		}
		pubs = append(pubs, p)
		delete(a.pubs, id)
	}
	visitors := make([]*visJob, 0, len(a.visitors))
	for id, v := range a.visitors {
		if v.cancel != nil {
			v.cancel()
		}
		visitors = append(visitors, v)
		delete(a.visitors, id)
	}
	return pubs, visitors
}

func (a *App) stopDetachedJobs(pubs []*pubJob, visitors []*visJob, client *http.Client, notifyServer bool) {
	for _, p := range pubs {
		a.stopPubJob(p, client, notifyServer)
	}
	for _, v := range visitors {
		a.stopVisJob(v, client, notifyServer)
	}
}

func (a *App) releaseLeaseAsync(client *http.Client, serviceID, lease string) {
	if client == nil || serviceID == "" || lease == "" {
		return
	}
	a.startBackground(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
		defer cancel()
		a.postWithClient(ctx, client, "release", contract.Input{ID: serviceID, Lease: lease})
	})
}

func (a *App) disconnectVisitorAsync(client *http.Client, grantID string) {
	if client == nil || grantID == "" {
		return
	}
	a.startBackground(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
		defer cancel()
		a.postWithClient(ctx, client, "disconnect", contract.Input{ID: grantID})
	})
}

func (a *App) stopPubJob(job *pubJob, client *http.Client, notifyServer bool) {
	if job == nil {
		return
	}
	job.stopOnce.Do(func() {
		if job.cancel != nil {
			job.cancel()
		}
		if job.handle != nil {
			job.handle.Stop()
		}
		if notifyServer && job.lease != "" && client != nil {
			a.releaseLeaseAsync(client, job.service.ID, job.lease)
		}
	})
}

func (a *App) stopVisJob(job *visJob, client *http.Client, notifyServer bool) {
	if job == nil {
		return
	}
	job.stopOnce.Do(func() {
		if job.cancel != nil {
			job.cancel()
		}
		if job.handle != nil {
			job.handle.Stop()
		}
		if notifyServer && job.grantID != "" && client != nil {
			a.disconnectVisitorAsync(client, job.grantID)
		}
	})
}
