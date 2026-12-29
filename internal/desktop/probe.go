package desktop

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"

	"linkport/internal/contract"
)

const (
	probeTimeout  = 500 * time.Millisecond
	probeInterval = 20 * time.Second
	probeCooldown = time.Second
	probeLimit    = 4
)

var probeBackoff = [...]time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second, 60 * time.Second}

// TargetHealth describes TCP reachability, never application health.
type TargetHealth struct {
	State     string `json:"state"`
	CheckedAt int64  `json:"checkedAt,omitempty"`
	LatencyMS int64  `json:"latencyMs,omitempty"`
}

// All scheduler state is local to one desktop and protected by a.mu.
type probeEngine struct {
	entries     map[string]*targetProbe
	active      map[*probeFlight]int // retain reservations until even cancelled dials have returned
	blocked     map[string]bool      // authoritative inventory says deleted, stopped, changed or published elsewhere
	inventoryAt time.Time            // console refreshes and supervisor polls can finish out of order
	wake        chan struct{}
	stop        context.CancelFunc
	dial        func(context.Context, int) string
}

type probeTarget struct {
	authGen, svcGen, jobGen uint64
	port                    int
	protocol                string
	job                     *pubJob // nil only for an explicit check of an inactive local approval
}

type targetProbe struct {
	target         probeTarget
	health         TargetHealth
	last           TargetHealth // unfiltered result for an overlapping manual request
	finished, next time.Time
	failures       int
	flight         *probeFlight
}

type probeFlight struct {
	done   chan struct{}
	cancel context.CancelFunc // nil while queued
	manual bool
}

func newProbeEngine() probeEngine {
	return probeEngine{
		entries: make(map[string]*targetProbe), active: make(map[*probeFlight]int),
		blocked: make(map[string]bool), wake: make(chan struct{}, 1), dial: probeLoopback,
	}
}

func probeLoopback(ctx context.Context, port int) string {
	d := net.Dialer{Timeout: probeTimeout}
	conn, err := d.DialContext(ctx, "tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err == nil {
		_ = conn.Close()
		return "reachable"
	}
	return probeErrorState(err)
}

func probeErrorState(err error) string {
	// WSAECONNREFUSED on Windows is distinct from Go's portable errno.
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061)) {
		return "refused"
	}
	return "unreachable"
}

func (a *App) wakeProbesLocked() {
	select {
	case a.probes.wake <- struct{}{}:
	default:
	}
}

func (a *App) forgetProbeLocked(id string) {
	if p := a.probes.entries[id]; p != nil {
		delete(a.probes.entries, id)
		if f := p.flight; f != nil {
			if f.cancel != nil {
				f.cancel()
			}
			close(f.done)
		}
	}
}

func (a *App) invalidateChangedProbesLocked() {
	for id, p := range a.probes.entries {
		if target, code, _ := a.probeTargetLocked(id); code != 200 || target != p.target {
			a.forgetProbeLocked(id)
		}
	}
	a.wakeProbesLocked()
}

func (a *App) removePublisherLocked(id string) {
	delete(a.pubs, id)
	a.forgetProbeLocked(id)
}

// Resolve both automatic and explicit checks from trusted local records only.
// Caller must additionally require a running Web job for automatic scheduling.
func (a *App) probeTargetLocked(id string) (probeTarget, int, string) {
	var target probeTarget
	if a.shuttingDown || a.needsLogin || a.user == "" || !(a.hasInteractive || a.hasDeviceSess) {
		return target, 409, "请先登录本机控制台"
	}
	job := a.pubs[id]
	if job != nil {
		s := job.service
		if a.paused || job.authGen != a.authGen || s.ID != id || s.Owner != a.user || s.StopReason != "" ||
			(s.PublisherDeviceID != "" && s.PublisherDeviceID != a.device.DeviceID) || job.handle == nil || job.handle.Done() {
			return target, 409, "本机发布已变更或已停止，请刷新后重试"
		}
		target.job, target.jobGen = job, job.gen
		target.port, target.protocol = s.Port, s.Protocol
	} else {
		ap, ok := a.cfg.ApprovedPubs[id]
		if !ok || ap.ServiceID != id || !a.isApprovedPubLocked(id, ap.LocalPort) {
			return target, 404, "本机没有该服务的发布任务或自启审批"
		}
		n := a.pubNotes[id]
		instOK, _ := checkApprovedInstance(ap.InstanceID, a.instanceID, a.allowLegacyInstance)
		if !instOK || n.Blocked || n.NeedsOK || n.Code == contract.CodeLeaseConflict {
			return target, 409, "发布已暂停、由其他设备接管或配置已变更，请先核对服务"
		}
		target.port, target.protocol = ap.LocalPort, ap.Protocol
	}
	if a.probes.blocked[id] || target.port < 1 || target.port > 65535 || !contract.ValidProtocol(target.protocol) {
		return target, 409, "当前服务不可在本机检测，请先核对发布状态和配置"
	}
	if target.protocol == "" {
		target.protocol = contract.ProtocolHTTP
	}
	if a.checkPortConflictLocked(target.port, "pub", id) != nil {
		return target, 409, "禁止检测控制台或本机 TCP 映射端口"
	}
	// Live and starting listeners above are global. A saved reservation only
	// applies to the current account and Portal while recovery is enabled.
	for visID, av := range a.cfg.ApprovedVisitors {
		if av.BindPort == target.port && a.isApprovedVisitorLocked(visID, target.port) {
			return target, 409, "该端口已批准用于本机 TCP 映射，无法检测"
		}
	}
	target.authGen, target.svcGen = a.authGen, a.svcGen[id]
	return target, 200, ""
}

// The Portal may veto a local target, never supply a port to dial. Ignore a
// snapshot that predates a successful local claim.
func (a *App) observeProbeInventoryLocked(services map[string]contract.Service, fetched time.Time) {
	if fetched.Before(a.probes.inventoryAt) {
		return
	}
	a.probes.inventoryAt = fetched
	check := func(id string, port int, protocol string) {
		job := a.pubs[id]
		if job != nil && !job.startedAt.Before(fetched) {
			return
		}
		s, exists := services[id]
		if protocol == "" {
			protocol = contract.ProtocolHTTP
		}
		remote := (s.PublisherDeviceID != "" && s.PublisherDeviceID != a.device.DeviceID) ||
			(job == nil && (s.Active || s.Online) && s.PublisherDeviceID == "")
		leaseGone := job != nil && !s.Active && !s.Online
		if !exists || s.Owner != a.user || s.Port != port || s.EffectiveProtocol() != protocol || s.StopReason != "" || remote || leaseGone {
			a.probes.blocked[id] = true
			a.forgetProbeLocked(id)
		} else if a.probes.blocked[id] {
			delete(a.probes.blocked, id)
			a.wakeProbesLocked()
		}
	}
	for id, job := range a.pubs {
		check(id, job.service.Port, job.service.Protocol)
	}
	for id, ap := range a.cfg.ApprovedPubs {
		if a.pubs[id] == nil && a.isApprovedPubLocked(id, ap.LocalPort) {
			check(id, ap.LocalPort, ap.Protocol)
		}
	}
}

func (a *App) probeEntryLocked(id string, target probeTarget) *targetProbe {
	p := a.probes.entries[id]
	if p == nil || p.target != target {
		a.forgetProbeLocked(id)
		p = &targetProbe{target: target, health: TargetHealth{State: "unknown"}}
		a.probes.entries[id] = p
	}
	return p
}

func (a *App) targetHealthLocked(id string) *TargetHealth {
	target, code, _ := a.probeTargetLocked(id)
	if code != 200 {
		return nil
	}
	if p := a.probes.entries[id]; p != nil && p.target == target {
		if p.flight != nil {
			return &TargetHealth{State: "checking"}
		}
		copy := p.health
		return &copy
	}
	if target.job != nil {
		return &TargetHealth{State: "unknown"}
	}
	return nil
}

func (p *targetProbe) record(result TargetHealth, now time.Time, manual bool) {
	p.finished, p.last = now, result
	if result.State == "reachable" {
		p.failures = 0
		p.health = result
		p.next = now.Add(probeInterval)
		return
	}
	p.failures = min(p.failures+1, len(probeBackoff))
	p.next = now.Add(probeBackoff[p.failures-1])
	if manual || p.failures >= 2 {
		p.health = result
	}
}

func (a *App) startProbeLoopLocked(ctx context.Context) {
	if a.probes.stop != nil {
		// The HTTP console may have accepted a manual request before App.Start.
		context.AfterFunc(ctx, a.probes.stop)
		return
	}
	if a.shuttingDown {
		return
	}
	ctx, a.probes.stop = context.WithCancel(ctx)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.probeLoop(ctx)
	}()
}

func (a *App) probeLoop(ctx context.Context) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		a.mu.Lock()
		if ctx.Err() != nil || a.shuttingDown {
			for id := range a.probes.entries {
				a.forgetProbeLocked(id)
			}
			a.mu.Unlock()
			return
		}
		next := a.scheduleProbesLocked(ctx, time.Now())
		a.mu.Unlock()
		var tick <-chan time.Time
		if !next.IsZero() {
			timer.Reset(time.Until(next))
			tick = timer.C
		}
		select {
		case <-ctx.Done():
		case <-a.probes.wake:
		case <-tick:
		}
	}
}

// Queue at most one flight per service. User requests take precedence. When
// full, wait for completion to wake the scheduler instead of polling.
func (a *App) scheduleProbesLocked(ctx context.Context, now time.Time) time.Time {
	for id, p := range a.probes.entries {
		if target, code, _ := a.probeTargetLocked(id); code != 200 || target != p.target {
			a.forgetProbeLocked(id)
			continue
		}
		if p.flight != nil && p.flight.cancel == nil && len(a.probes.active) < probeLimit {
			a.launchProbeLocked(ctx, id, p)
		}
	}
	var next time.Time
	for id, job := range a.pubs {
		if len(a.probes.active) >= probeLimit {
			return time.Time{}
		}
		if job.service.EffectiveProtocol() != contract.ProtocolHTTP {
			continue
		}
		target, code, _ := a.probeTargetLocked(id)
		if code != 200 {
			continue
		}
		p := a.probeEntryLocked(id, target)
		if p.flight != nil {
			continue
		}
		if p.next.After(now) {
			if next.IsZero() || p.next.Before(next) {
				next = p.next
			}
			continue
		}
		p.flight = &probeFlight{done: make(chan struct{})}
		a.launchProbeLocked(ctx, id, p)
	}
	return next
}

func (a *App) launchProbeLocked(ctx context.Context, id string, p *targetProbe) {
	f := p.flight
	ctx, f.cancel = context.WithCancel(ctx)
	a.probes.active[f] = p.target.port
	dial := a.probes.dial
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer f.cancel()
		started := time.Now()
		state := "unknown"
		if ctx.Err() == nil {
			state = dial(ctx, p.target.port)
		}
		now := time.Now()
		a.mu.Lock()
		defer a.mu.Unlock()
		delete(a.probes.active, f)
		a.wakeProbesLocked()
		if a.probes.entries[id] != p {
			return
		}
		if target, code, _ := a.probeTargetLocked(id); ctx.Err() != nil || code != 200 || p.target != target {
			a.forgetProbeLocked(id)
			return
		}
		p.record(TargetHealth{State: state, CheckedAt: now.Unix(), LatencyMS: now.Sub(started).Milliseconds()}, now, f.manual)
		p.flight = nil
		close(f.done)
	}()
}
