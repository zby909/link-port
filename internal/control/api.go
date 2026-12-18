package control

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"linkport/internal/contract"
)

type actionResult struct {
	statusCode           int
	errCode              string
	errMsg               string
	payload              any
	clearCookie          bool
	disconnect           []string
	cancels              []context.CancelFunc
	emergSnap            state
	emergVer             uint64
	hasEmergSnap         bool
	emergSaveErrCode     string
	emergSaveErrMsg      string
	txCandidate          state
	txBaseVer            uint64
	hasTxCandidate       bool
	txNeedsElevation     bool
	txRequireInteractive bool
	txCommitHook         func(commitNow int64) ([]string, []context.CancelFunc)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != "POST" || r.Header.Get("X-LinkPort") != "1" || r.Header.Get("Content-Type") != "application/json" {
		fail(w, 403, "无效的请求")
		return
	}
	// If called from a browser, verify exact portal Origin.
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !strings.EqualFold(origin, s.publicBase) {
		fail(w, 403, "禁止跨来源调用控制台接口")
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/api/")
	if action == "restore" {
		s.restore(w, r)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, contract.MaxMessage))
	decoder.DisallowUnknownFields()
	var in contract.Input
	if decoder.Decode(&in) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		fail(w, 400, "参数错误")
		return
	}
	in.Name = strings.ToLower(strings.TrimSpace(in.Name))
	in.Handle = strings.ToLower(strings.TrimSpace(in.Handle))
	in.Alias = strings.ToLower(strings.TrimSpace(in.Alias))
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	now := time.Now().Unix()

	switch action {
	case "login":
		s.login(w, in, now)
		return
	case "device/auth":
		s.deviceAuth(w, in, now)
		return
	}

	c, err := r.Cookie(cookieName)
	if err != nil {
		failCode(w, 401, contract.CodeSessionExpired, "请先登录")
		return
	}
	sid := digest(c.Value)

	switch action {
	case "device/elevate":
		s.deviceElevate(w, sid, in, now)
		return
	case "password":
		s.changePassword(w, sid, in, now)
		return
	}

	// Non-emergency persisted mutations serialize under s.saveMu (outer lock, BEFORE s.mu)
	// and write disk BEFORE publishing to s.db so a failed write can never leak into memory.
	// Emergency disconnects (stop/delete/revoke/reset-password/device/revoke) NEVER wait on
	// s.saveMu before severing memory, active WS/SSE streams, and FRP sockets.
	isTxWrite := action == "device/issue" || action == "invite" || action == "create" || action == "update" || action == "resume" || action == "claim"
	if isTxWrite {
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
	}

	res := actionResult{statusCode: 200}

	s.mu.Lock()
	sess, ok := s.sessions[sid]
	if !ok || now >= sess.Until {
		if ok {
			res.disconnect, res.cancels = s.invalidateSessionLocked(sid, true)
		}
		s.mu.Unlock()
		cancelAll(res.cancels)
		s.disconnectKeys(res.disconnect)
		failCode(w, 401, contract.CodeSessionExpired, "登录已过期，请重新登录")
		return
	}
	name := sess.User
	admin := name == "admin"
	var me contract.User
	if admin {
		me = contract.User{Name: "admin"}
	} else {
		acct, exists := s.db.Accounts[name]
		if !exists || acct.Profile.Expires != 0 {
			res.disconnect, res.cancels = s.invalidateSessionLocked(sid, true)
			s.mu.Unlock()
			cancelAll(res.cancels)
			s.disconnectKeys(res.disconnect)
			failCode(w, 401, contract.CodeMemberRevoked, "成员账号已失效")
			return
		}
		if sess.DeviceID != "" && !s.deviceAliveLocked(sess.DeviceID, sess.AuthEpoch, name, now) {
			res.disconnect, res.cancels = s.invalidateSessionLocked(sid, true)
			s.mu.Unlock()
			cancelAll(res.cancels)
			s.disconnectKeys(res.disconnect)
			failCode(w, 401, contract.CodeDeviceRevoked, "设备授权已失效，请重新登录")
			return
		}
		me = acct.Profile
		me.Name = name
	}

	if !admin && (action == "invite" || action == "revoke" || action == "reset-password") {
		s.mu.Unlock()
		fail(w, 403, "仅管理员可操作")
		return
	}

	service, found := s.db.Services[in.ID]
	l, hasLease := s.leases[in.ID]
	if hasLease && !s.leaseAliveLocked(l, now) {
		k, cn := s.disconnectLeaseLocked(in.ID)
		res.disconnect = append(res.disconnect, k...)
		res.cancels = append(res.cancels, cn...)
		l = lease{}
		hasLease = false
	}

	switch action {
	case "logout":
		s.handleLogoutLocked(sid, &res)
	case "state":
		s.handleStateLocked(name, admin, me, sess, now, &res)
	case "device/issue":
		s.handleDeviceIssueLocked(sid, name, admin, sess, in, now, &res)
	case "device/revoke":
		s.handleDeviceRevokeLocked(name, admin, sess, in, now, &res)
	case "invite":
		s.handleInviteLocked(in, now, &res)
	case "reset-password":
		s.handleResetPasswordLocked(in, now, &res)
	case "revoke":
		s.handleRevokeLocked(in, &res)
	case "create":
		s.handleCreateLocked(name, admin, me, sess, in, now, &res)
	case "update":
		s.handleUpdateLocked(name, sess, service, found, hasLease, in, now, &res)
	case "resume":
		s.handleResumeLocked(name, admin, sess, service, found, in, now, &res)
	case "delete", "stop":
		s.handleStopOrDeleteLocked(action, name, admin, sess, service, found, in, now, &res)
	case "claim":
		s.handleClaimLocked(sid, name, me, sess, service, found, l, hasLease, in, now, &res)
	case "heartbeat":
		s.handleHeartbeatLocked(sid, sess, service, found, l, hasLease, in, now, &res)
	case "release":
		s.handleReleaseLocked(sid, sess, found, l, hasLease, in, &res)
	case "connect":
		s.handleConnectLocked(sid, name, admin, sess, service, found, l, hasLease, now, &res)
	case "visitor-heartbeat":
		s.handleVisitorHeartbeatLocked(sid, sess, in, now, &res)
	case "disconnect":
		s.handleDisconnectLocked(sid, sess, in, &res)
	default:
		res.statusCode, res.errMsg = 404, "接口不存在"
	}
	s.mu.Unlock()

	// Execute emergency stream cancellation and FRP socket termination IMMEDIATELY
	// outside s.mu BEFORE touching disk so slow/failing storage can never delay cutoff.
	cancelAll(res.cancels)
	s.disconnectKeys(res.disconnect)

	if res.hasEmergSnap {
		if err := s.commitSnapshot(res.emergSnap, res.emergVer); err != nil {
			log.Printf("save %s: %v", action, err)
			res.statusCode = 500
			res.errCode = res.emergSaveErrCode
			res.errMsg = res.emergSaveErrMsg
		}
	} else if res.hasTxCandidate {
		st, code, msg, committed := s.commitPreparedTx(
			action,
			res.txCandidate,
			res.txBaseVer,
			func(commitNow int64) (int, string, string) {
				curSess, stillValid := s.sessionValidLocked(sid, commitNow)
				if !stillValid || curSess.User != name {
					return 401, contract.CodeSessionExpired, "登录已过期，请重新登录"
				}
				if res.txRequireInteractive && (curSess.Kind != contract.SessionInteractive || curSess.DeviceID != "") {
					return 409, contract.CodeTxConflict, "会话状态已变更，请重试"
				}
				if res.txNeedsElevation && !canMutateConfig(curSess, commitNow) {
					return 403, contract.CodeReauthRequired, "身份验证已过期，请重新验证密码"
				}
				return 0, "", ""
			},
			res.txCommitHook,
		)
		if !committed {
			res.statusCode = st
			res.errCode = code
			if code == "TX_CONFLICT" {
				res.errCode = contract.CodeTxConflict
				res.errMsg = "并发操作冲突，请自动或手动重试"
			} else {
				res.errMsg = msg
			}
		}
	}

	if res.clearCookie {
		s.setSessionCookie(w, "", -1)
	}
	if res.statusCode != 200 {
		failCode(w, res.statusCode, res.errCode, res.errMsg)
		return
	}
	send(w, res.payload)
}
