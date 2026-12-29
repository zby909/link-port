package desktop

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"linkport/internal/contract"
)

// The diagnostic endpoint has a narrower input than contract.Input. Require
// exactly one lowercase id, with neither duplicate keys nor trailing values.
func decodeDiagnosisID(dec *json.Decoder) (string, bool) {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", false
	}
	if tok, err := dec.Token(); err != nil || tok != "id" {
		return "", false
	}
	var id string
	if dec.Decode(&id) != nil || id == "" || id != strings.TrimSpace(id) {
		return "", false
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return "", false
	}
	_, err := dec.Token()
	return id, err == io.EOF
}

type diagnosis struct {
	Authenticated     bool         `json:"authenticated"`
	DeviceBound       bool         `json:"deviceBound"`
	Paused            bool         `json:"paused"`
	AutoStart         bool         `json:"autoStart"`
	Running           bool         `json:"running"`
	Online            bool         `json:"online"`
	Phase             string       `json:"phase"`
	StartedAt         int64        `json:"startedAt,omitempty"`
	LastHeartbeatAt   int64        `json:"lastHeartbeatAt,omitempty"`
	HeartbeatObserved bool         `json:"heartbeatObserved"`
	HeartbeatOnline   bool         `json:"heartbeatOnline"`
	Port              int          `json:"port"`
	Protocol          string       `json:"protocol"`
	Target            TargetHealth `json:"target"`
	Advice            string       `json:"advice"`
	SummaryText       string       `json:"summaryText"`
}

func (a *App) diagnose(ctx context.Context, id string) ([]byte, int) {
	a.mu.Lock()
	target, code, msg := a.probeTargetLocked(id)
	if code != 200 {
		a.mu.Unlock()
		return rejectedCode(code, "", msg)
	}
	if ctx.Err() != nil || (a.bgCtx != nil && a.bgCtx.Err() != nil) {
		a.mu.Unlock()
		return rejectedCode(409, "", "检测已取消")
	}
	if a.probes.stop == nil {
		a.startProbeLoopLocked(context.Background())
	}
	p := a.probeEntryLocked(id, target)
	if p.flight == nil && time.Since(p.finished) < probeCooldown {
		// Manual checks bypass automatic two-failure smoothing, even on a cache hit.
		p.health = p.last
	} else {
		if p.flight == nil {
			p.flight = &probeFlight{done: make(chan struct{})}
		}
		p.flight.manual = true
		done := p.flight.done
		a.wakeProbesLocked()
		a.mu.Unlock()
		select {
		case <-ctx.Done():
			return rejectedCode(409, "", "检测已取消")
		case <-done:
		}
		a.mu.Lock()
		if current, code, _ := a.probeTargetLocked(id); code != 200 || current != target || a.probes.entries[id] != p {
			a.mu.Unlock()
			return rejectedCode(409, "", "本机发布或登录状态已变化，请刷新后重试")
		}
	}
	d := diagnosis{
		Authenticated: a.hasInteractive || a.hasDeviceSess, DeviceBound: a.hasDevice, Paused: a.paused,
		AutoStart: a.hasDevice && a.isApprovedPubLocked(id, target.port), Phase: "未运行",
		Port: target.port, Protocol: target.protocol, Target: p.last,
	}
	if target.job != nil {
		view := pubJobView(target.job)
		d.Phase, d.Running, d.Online = view.Phase, view.Running, view.Online
		d.StartedAt, d.LastHeartbeatAt = view.StartedAt, view.LastHeartbeatAt
		d.HeartbeatObserved, d.HeartbeatOnline = view.HeartbeatObserved, view.HeartbeatOnline
	} else if d.Paused {
		d.Phase = "已暂停"
	}
	a.mu.Unlock()
	d.Advice, d.SummaryText = d.advice(), d.summary()
	data, _ := json.Marshal(d)
	return data, 200
}

func (d diagnosis) advice() string {
	var hints []string
	switch d.Target.State {
	case "refused":
		hints = append(hints, "请先启动本机应用，确认它正在监听所选端口并允许 IPv4 回环连接。")
	case "unreachable":
		hints = append(hints, "请核对本机监听地址、端口和防火墙设置后重新检测。")
	}
	switch {
	case d.Paused:
		hints = append(hints, "已暂停全部隧道，需要发布时请恢复连接。")
	case !d.Running:
		hints = append(hints, "本机尚未发布，请在服务卡片上启动发布。")
	case !d.Online || (d.HeartbeatObserved && !d.HeartbeatOnline):
		hints = append(hints, "隧道尚未确认在线，请检查网络，必要时点击立即重连。")
	case !d.HeartbeatObserved:
		hints = append(hints, "请等待首次心跳后再核对服务端状态。")
	}
	if len(hints) == 0 {
		return "本机端口可达，隧道在线。若访问仍异常，请检查应用自身的响应和访问权限。"
	}
	return strings.Join(hints, "")
}

// No free-form job, user, error or UI text is eligible for the clipboard.
func (d diagnosis) summary() string {
	bound, auto, protocol := "否", "关闭", "Web"
	if d.DeviceBound {
		bound = "是"
	}
	if d.AutoStart {
		auto = "开启"
	}
	if d.Protocol == contract.ProtocolTCP {
		protocol = "TCP"
	}
	tunnel := "未运行"
	switch {
	case d.Paused:
		tunnel = "已暂停"
	case d.Running && d.Online:
		tunnel = "在线"
	case d.Running:
		tunnel = "离线"
	}
	heartbeat := "未观测"
	if d.HeartbeatObserved {
		heartbeat = "离线"
		if d.HeartbeatOnline {
			heartbeat = "在线"
		}
	}
	state := "未知"
	switch d.Target.State {
	case "reachable":
		state = "端口可达"
	case "refused":
		state = "端口未监听"
	case "unreachable":
		state = "目标暂不可达"
	case "checking":
		state = "检测中"
	}
	return fmt.Sprintf("LinkPort %s · %s/%s\n设备绑定：%s\n服务协议：%s\n隧道状态：%s\n本机端口：%d\n端口检测：%s（%d ms）\n最近心跳：%s\n自动恢复：%s",
		contract.Version, runtime.GOOS, runtime.GOARCH, bound, protocol, tunnel, d.Port, state, d.Target.LatencyMS, heartbeat, auto)
}
