package desktop

import (
	"encoding/json"
	"runtime"
	"slices"

	"linkport/internal/contract"
)

// Caller holds a.mu so heartbeat fields and the job belong to one generation.
func pubJobView(p *pubJob) localPubView {
	st := p.handle.Status()
	view := localPubView{Phase: st.Phase, Running: st.Running, Online: st.Online, LocalAddr: st.LocalAddr, Error: st.Error}
	if !p.startedAt.IsZero() {
		view.StartedAt = p.startedAt.Unix()
	}
	if !p.lastHeartbeatAt.IsZero() {
		view.HeartbeatObserved = true
		view.HeartbeatOnline = p.heartbeatOnline
		view.LastHeartbeatAt = p.lastHeartbeatAt.Unix()
	}
	return view
}

func (a *App) buildLocalSnapshot() []byte {
	autoSupported := a.autostart != nil && a.autostart.Supported()
	autoEnabled := false
	if autoSupported {
		if on, err := a.autostart.Enabled(); err == nil {
			autoEnabled = on
		}
	}

	a.mu.Lock()
	pubs := map[string]localPubView{}
	isApprovedPub := func(id string) bool {
		if a.user == "" || a.suppressedPub[id] {
			return false
		}
		ap, ok := a.cfg.ApprovedPubs[id]
		return ok && ap.Portal == a.portal && ap.Account == a.user
	}
	isApprovedVis := func(id string) bool {
		if a.user == "" || a.suppressedVis[id] {
			return false
		}
		av, ok := a.cfg.ApprovedVisitors[id]
		return ok && av.Portal == a.portal && av.Account == a.user
	}

	for id, p := range a.pubs {
		view := pubJobView(p)
		view.AutoStart = isApprovedPub(id)
		view.Target = a.targetHealthLocked(id)
		pubs[id] = view
	}
	for id, note := range a.pubNotes {
		if _, exists := pubs[id]; !exists {
			pubs[id] = localPubView{
				Target:     a.targetHealthLocked(id),
				Phase:      note.Phase,
				AutoStart:  isApprovedPub(id),
				Blocked:    note.Blocked,
				NeedsOK:    note.NeedsOK,
				RetryCount: note.RetryCount,
				NextRetry:  note.NextRetry,
				Error:      note.Error,
			}
		}
	}
	if a.user != "" {
		for id, ap := range a.cfg.ApprovedPubs {
			if ap.Portal != a.portal || ap.Account != a.user || a.suppressedPub[id] {
				continue
			}
			if _, exists := pubs[id]; !exists {
				pubs[id] = localPubView{
					Target:    a.targetHealthLocked(id),
					Phase:     "等待协调",
					AutoStart: true,
				}
			}
		}
	}

	visitors := map[string]localVisView{}
	for id, v := range a.visitors {
		st := v.handle.Status()
		visitors[id] = localVisView{
			GrantID:   v.grantID,
			Alias:     v.service.Alias,
			Owner:     v.service.Owner,
			Phase:     st.Phase,
			Running:   st.Running,
			Online:    st.Online,
			BindAddr:  st.BindAddr,
			AutoStart: isApprovedVis(id),
			Error:     st.Error,
		}
	}
	for id, note := range a.visNotes {
		if _, exists := visitors[id]; !exists {
			visitors[id] = localVisView{
				Phase:      note.Phase,
				AutoStart:  isApprovedVis(id),
				NeedsOK:    note.NeedsOK,
				RetryCount: note.RetryCount,
				NextRetry:  note.NextRetry,
				Error:      note.Error,
			}
		}
	}

	approvedPubIDs := make([]string, 0, len(a.cfg.ApprovedPubs))
	if a.user != "" {
		for id, ap := range a.cfg.ApprovedPubs {
			if ap.Portal == a.portal && ap.Account == a.user && !a.suppressedPub[id] {
				approvedPubIDs = append(approvedPubIDs, id)
			}
		}
	}
	slices.Sort(approvedPubIDs)

	snap := map[string]any{
		"version":                       contract.Version,
		"platform":                      runtime.GOOS,
		"update":                        a.update,
		"portal":                        a.portal,
		"authenticated":                 a.hasInteractive || a.hasDeviceSess,
		"user":                          a.user,
		"deviceBound":                   a.hasDevice,
		"bindingWarning":                a.bindingWarning,
		"deviceId":                      a.device.DeviceID,
		"persistentCredentialSupported": a.credStore.Supported(),
		"dpapiSupported":                a.credStore.Supported(),
		"credClearPending":              a.credClearPending,
		"credClearStatus":               a.credClearStatus,
		"credLoadPending":               a.credLoadPending,
		"credLoadStatus":                a.credLoadStatus,
		"trayMode":                      a.trayMode,
		"paused":                        a.paused,
		"needsLogin":                    a.needsLogin,
		"lastError":                     a.lastError,
		"launchOnStartup":               autoEnabled,
		"autostartSupported":            autoSupported,
		"logDir":                        a.logger.Dir(),
		"logs":                          a.logger.Recent(40),
		"pubs":                          pubs,
		"visitors":                      visitors,
		"approvedPubIds":                approvedPubIDs,
		"summary":                       a.summaryLocked(),
	}
	a.mu.Unlock()

	b, _ := json.Marshal(snap)
	return b
}
