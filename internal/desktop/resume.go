package desktop

import (
	"context"
	"time"
)

const (
	resumeGap      = 15 * time.Second
	resumeDebounce = 10 * time.Second
	resumeSettle   = 2500 * time.Millisecond
)

// Monotonic clocks can stop during suspend. Sample the wall clock on each
// tick (the ticker timestamp itself can predate a long sleep).
func (a *App) resumeLoop(ctx context.Context, interval time.Duration, now func() time.Time) {
	last := now().UnixNano()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			current := now()
			elapsed := time.Duration(current.UnixNano() - last)
			last = current.UnixNano() // a backwards jump just establishes a new baseline
			if elapsed-interval >= resumeGap {
				a.scheduleResume(current)
			}
		}
	}
}

// OnPowerResume merges native Windows notifications with wall-clock gaps.
func (a *App) OnPowerResume() { a.scheduleResume(time.Now()) }

func (a *App) scheduleResume(now time.Time) {
	now = now.Round(0)
	a.mu.Lock()
	gap := now.Sub(a.lastResume)
	if a.shuttingDown || a.paused || (!a.lastResume.IsZero() && gap >= 0 && gap < resumeDebounce) {
		a.mu.Unlock()
		return
	}
	a.lastResume = now
	ctx, authGen, pauseGen := a.bgCtx, a.authGen, a.pauseGen
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	a.logger.Logf("检测到系统唤醒，等待网络稳定后核验隧道")
	a.startBackground(func() {
		timer := time.NewTimer(resumeSettle)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		a.mu.Lock()
		if ctx.Err() != nil || a.shuttingDown || a.paused || a.pauseGen != pauseGen || a.authGen != authGen || !a.lastResume.Equal(now) {
			a.mu.Unlock()
			return
		}
		a.requestVerificationLocked()
		a.mu.Unlock()
		a.TriggerReconcile()
	})
}

// Reset retry delays without lifting a stop or a re-approval requirement.
func (a *App) requestVerificationLocked() {
	// Snapshot the exact jobs when the user or the wake timer requests a
	// check. A new request supersedes an older, possibly in-flight batch.
	a.verification = verificationBatch{epoch: a.verification.epoch + 1}
	for _, p := range a.pubs {
		a.verification.pending = append(a.verification.pending, verificationJob{pub: p, gen: p.gen})
	}
	for _, v := range a.visitors {
		a.verification.pending = append(a.verification.pending, verificationJob{vis: v, gen: v.gen})
	}
	a.verifyActive = true
	a.resetRetriesLocked()
}

func (a *App) resetRetriesLocked() {
	for _, notes := range []map[string]runtimeNote{a.pubNotes, a.visNotes} {
		for id, n := range notes {
			if !n.Blocked && !n.NeedsOK && (n.NextRetry > 0 || n.RetryCount > 0) {
				n.RetryCount, n.NextRetry, n.retryAt, n.Error = 0, 0, time.Time{}, ""
				notes[id] = n
			}
		}
	}
}
