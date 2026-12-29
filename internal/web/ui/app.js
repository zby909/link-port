"use strict";
const $ = (id) => document.getElementById(id);

const rawHash = location.hash || "";
const isLoopback = location.hostname === "127.0.0.1";
const hasTicket = isLoopback && rawHash.startsWith("#ticket=");
const initialTicket = hasTicket ? rawHash.slice("#ticket=".length) : "";
const desktop = isLoopback && (hasTicket || Boolean(sessionStorage.getItem("lp_desk")));
if (hasTicket) {
  history.replaceState(null, "", "/");
}

const APP_VERSION = "{{VERSION}}";
let deskSecret = desktop ? sessionStorage.getItem("lp_desk") || "" : "";
const query = new URLSearchParams(location.search);
const ssoHost = !desktop ? (query.get("auth_host") || "").trim() : "";
const ssoNext = !desktop ? (query.get("auth_next") || "/").trim() : "/";

let status = null,
  localState = { pubs: {}, visitors: {}, portal: "", logs: [] },
  mode = "mine",
  activate = false,
  notice = null,
  refreshing = false,
  reloadQueued = false,
  editingService = null,
  connectingService = null,
  diagnosis = null,
  qrAddress = "",
  pendingReauthAction = null,
  updatePollTimer = null,
  updatePollActive = false,
  sawRestarting = false,
  authEpoch = 0,
  dialogEpoch = 0,
  disposed = false,
  logoutSecret = null,
  toastIsSecret = false;

const dialog = $("dialog");

if (desktop) {
  document.querySelector(".mode").textContent = "桌面端 · 本机后台客户端";
  $("exit").hidden = false;
  $("buildVersion").textContent = "LinkPort " + APP_VERSION + " 桌面端";
  $("authenticate").textContent = "登录桌面端 ↗";
  $("username").placeholder = "受邀成员邮箱";
  $("loginhelp").textContent =
    "使用受邀邮箱和密码登录。首次使用或忘记密码请点击「接受邀请 / 重置密码」。桌面端只转发本机 127.0.0.1 端口。";
} else if (ssoHost) {
  $("ssoBanner").hidden = false;
  $("ssoBanner").textContent =
    "正在访问独立域名 " + ssoHost + "，请先登录有权限的 LinkPort 成员账号。";
}

function clearToast() {
  clearTimeout(notice);
  notice = null;
  toastIsSecret = false;
  const bar = $("toast");
  if (bar) {
    bar.hidden = true;
    bar.textContent = "";
  }
}

function message(text, isSecret = false) {
  if (disposed) return;
  const bar = $("toast");
  (dialog.open ? dialog : document.querySelector("main")).append(bar);
  bar.hidden = false;
  bar.textContent = text;
  toastIsSecret = Boolean(isSecret);
  clearTimeout(notice);
  notice = setTimeout(() => {
    toastIsSecret = false;
    bar.hidden = true;
    if (isSecret) bar.textContent = "";
  }, 5200);
}

function stopUpdatePoll() {
  updatePollActive = false;
  if (updatePollTimer) {
    clearTimeout(updatePollTimer);
    updatePollTimer = null;
  }
}

function disposeUI(text) {
  if (disposed) return;
  disposed = true;
  status = editingService = pendingReauthAction = null;
  localState = {};
  authEpoch++;
  dialogEpoch++;
  clearInterval(timer);
  stopUpdatePoll();
  clearToast();
  clearServiceViews();
  if (dialog && dialog.open) dialog.close();
  document.body.textContent = text;
}

async function rawFetch(path, body = {}, extraHeaders = {}) {
  const response = await fetch("/api/" + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-LinkPort": "1",
      ...extraHeaders,
    },
    body: JSON.stringify(body),
  });
  const data = await response
    .json()
    .catch(() => ({ error: desktop ? "本地服务未响应，请重新打开 LinkPort 桌面端" : "请求失败" }));
  return { response, data };
}

async function api(path, body = {}) {
  const reqEpoch = authEpoch;
  const reqSecret = deskSecret;
  const { response, data } = await rawFetch(
    path,
    body,
    desktop ? { "X-Desk": reqSecret } : {},
  );
  if (!response.ok) {
    // Logout invalidates the old token before its replacement arrives. A
    // delayed poll from that generation must not close the rotating tab.
    if (
      desktop && !disposed && response.status === 403 &&
      data.code === "DESK_SESSION_EXPIRED" && reqSecret === deskSecret &&
      (reqSecret !== logoutSecret || path === "logout")
    ) {
      deskSecret = "";
      disposeUI("当前控制台标签页会话已失效，请从任务栏托盘或终端重新打开 LinkPort 控制台。");
      sessionStorage.removeItem("lp_desk");
    }
    if (
      !disposed &&
      reqEpoch === authEpoch &&
      response.status === 401 &&
      path !== "login" &&
      path !== "device/elevate" &&
      path !== "local" &&
      path !== "password" &&
      path !== "update/check" &&
      path !== "update/install"
    ) {
      signedOut();
    }
    const fallbackErr =
      desktop && response.status === 403 && !data.code
        ? "当前控制台标签页会话已失效，请从任务栏托盘重新打开控制台（或重启终端链接）"
        : "请求失败";
    throw Object.assign(new Error(data.error || fallbackErr), {
      code: response.status,
      apiCode: data.code || "",
    });
  }
  return data;
}

// Wrap a privileged action so REAUTH_REQUIRED seamlessly prompts for 15-min password
// elevation without disrupting running tunnels, then automatically retries the action.
async function withReauth(fn) {
  try {
    return await fn();
  } catch (err) {
    if (err.apiCode === "REAUTH_REQUIRED") {
      pendingReauthAction = fn;
      $("reauthPassword").value = "";
      modal("reauthForm", "请验证身份");
      return null;
    }
    throw err;
  }
}

function updateDesktopModeLabel() {
  if (!desktop) return;
  const modeEl = document.querySelector(".mode");
  if (!modeEl) return;
  if (localState.trayMode) modeEl.textContent = "桌面端 · 后台托盘客户端";
  else if (localState.platform === "darwin") modeEl.textContent = "桌面端 · macOS 后台客户端";
  else if (localState.platform) modeEl.textContent = "桌面端 · " + localState.platform + " 客户端";
}

function credClearWarningText() {
  if (!localState.credClearPending) return "";
  if (localState.credClearStatus === "failed") {
    return "警告：本机加密设备凭据自动清除重试已失败，请解锁系统钥匙串后再次退出登录，或在控制台确认设备已解绑。";
  }
  return "注意：上次退出或解绑时本机加密设备凭据清除尚未确认，后台正在重试；如系统钥匙串已锁定，请解锁后稍候或再次退出登录。";
}

function credLoadNoticeText() {
  if (localState.credLoadPending) {
    return "正在等待本机加密凭据解锁并自动恢复设备登录...";
  }
  if (localState.credLoadStatus === "failed") {
    return "未能自动解锁本机加密凭据，请手动重新登录。";
  }
  return "";
}

function renderDesktopLoginBanners(resetRememberCheckbox = false) {
  if (!desktop) return;
  updateDesktopModeLabel();
  const portalParts = [];
  if (localState.portal) {
    portalParts.push(
      "目标控制台：" +
        localState.portal +
        "（输入账号密码前请确认该地址属于你的 LinkPort 服务端）",
    );
  }
  const clearWarn = credClearWarningText();
  const loadNote = credLoadNoticeText();
  if (clearWarn) portalParts.push(clearWarn);
  else if (loadNote) portalParts.push(loadNote);
  $("portalBanner").hidden = portalParts.length === 0;
  if (portalParts.length > 0) {
    $("portalBanner").textContent = portalParts.join(" · ");
  }
  const credSupported = Boolean(
    localState.persistentCredentialSupported ?? localState.dpapiSupported,
  );
  $("rememberWrap").hidden = !credSupported;
  if (resetRememberCheckbox) {
    $("rememberDevice").checked = credSupported;
  }
}

function resetPasswordToggles(root = document) {
  for (const btn of root.querySelectorAll(".pwd-toggle")) {
    const id = btn.getAttribute("data-pwd-target");
    const input = id ? $(id) : null;
    if (input) input.type = "password";
    btn.textContent = "显示";
    btn.setAttribute("aria-pressed", "false");
    btn.setAttribute("aria-label", "显示密码");
  }
}

for (const btn of document.querySelectorAll(".pwd-toggle")) {
  btn.onclick = () => {
    const id = btn.getAttribute("data-pwd-target");
    const input = id ? $(id) : null;
    if (!input) return;
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.textContent = show ? "隐藏" : "显示";
    btn.setAttribute("aria-pressed", show ? "true" : "false");
    btn.setAttribute("aria-label", show ? "隐藏密码" : "显示密码");
  };
}

function signedOut() {
  if (disposed) return;
  authEpoch++;
  sawRestarting = false;
  stopUpdatePoll();
  clearServiceViews();
  if (toastIsSecret) clearToast();
  if (dialog.open) dialog.close();
  $("issuedCode").textContent = "";
  $("persistBanner").hidden = true;
  status = null;
  $("who").textContent = "";
  $("changePwd").hidden = true;
  $("logout").hidden = true;
  $("panel").hidden = true;
  $("welcome").hidden = false;
  $("list").replaceChildren();
  $("auth").reset();
  resetPasswordToggles();
  if (desktop) {
    renderDesktopLoginBanners(true);
  }
}

function tabAuth(isNew) {
  activate = isNew;
  $("signup").classList.toggle("on", activate);
  $("signin").classList.toggle("on", !activate);
  $("codelabel").hidden = !activate;
  $("code").required = activate;
  $("passlabel").textContent = activate ? "设置新密码" : "密码";
  $("password").autocomplete = activate ? "new-password" : "current-password";
  resetPasswordToggles($("auth"));
  $("authenticate").textContent = activate
    ? "设置密码并登录 ↗"
    : desktop
      ? "登录桌面端 ↗"
      : "进入控制台 ↗";
}
$("signin").onclick = () => tabAuth(false);
$("signup").onclick = () => tabAuth(true);

function form(id, submit) {
  $(id).onsubmit = async (e) => {
    e.preventDefault();
    const button = $(id).querySelector("button[type=submit], button.primary");
    if (button) button.disabled = true;
    const payload = Object.fromEntries(new FormData($(id)));
    resetPasswordToggles($(id));
    try {
      await submit(payload);
      if (!disposed) $(id).reset();
    } catch (err) {
      message(err.message);
    } finally {
      if (!disposed) resetPasswordToggles($(id));
      if (button) button.disabled = false;
    }
  };
}

form("auth", async (input) => {
  if (!activate) delete input.code;
  if (desktop) {
    if (input.name.trim().toLowerCase() === "admin")
      throw new Error("请在公网管理控制台使用管理员账号");
    input.rememberDevice = $("rememberDevice").checked;
  }
  const epoch = authEpoch;
  const login = await api("login", input);
  if (disposed || epoch !== authEpoch) return;
  if (desktop && login.bindingWarning) message(login.bindingWarning);
  if (ssoHost) {
    location.replace(
      "/auth/bridge?host=" +
        encodeURIComponent(ssoHost) +
        "&next=" +
        encodeURIComponent(ssoNext || "/"),
    );
    return;
  }
  mode = "";
  await reload();
});

form("reauthForm", async (obj) => {
  const aEpoch = authEpoch;
  const dEpoch = dialogEpoch;
  await api("device/elevate", { password: obj.password });
  if (disposed || aEpoch !== authEpoch || dEpoch !== dialogEpoch) return;
  const action = pendingReauthAction;
  pendingReauthAction = null;
  dialog.close();
  message("身份验证成功（15 分钟内免重输）");
  if (action) {
    await action();
    await reload();
  }
});

form("passwordForm", async (obj) => {
  if (obj.newPassword !== obj.confirmPassword) {
    throw new Error("两次输入的新密码不一致");
  }
  if (obj.newPassword === obj.password) {
    throw new Error("新密码不能与当前密码相同");
  }
  const aEpoch = authEpoch;
  const dEpoch = dialogEpoch;
  const res = await api("password", {
    password: obj.password,
    newPassword: obj.newPassword,
    revokeOthers: $("pwdRevokeOthers").checked,
  });
  if (disposed || aEpoch !== authEpoch || dEpoch !== dialogEpoch) return;
  dialog.close();
  const extra = [];
  if (res.revokedSessions) extra.push(`退出其他 ${res.revokedSessions} 个会话`);
  if (res.revokedDevices) extra.push(`解绑其他 ${res.revokedDevices} 台设备`);
  message(extra.length ? `密码已修改（已${extra.join("、")}）` : "密码已修改");
  await reload();
});

$("changePwd").onclick = () => {
  $("passwordForm").reset();
  $("pwdRevokeOthers").checked = true;
  modal("passwordForm", "修改登录密码");
};

$("logout").onclick = async () => {
  if (disposed || logoutSecret !== null) return;
  try {
    if (desktop && localState.deviceBound) {
      if (!confirm("退出登录将停止全部隧道并解绑本机后台挂机设备，确认继续？")) return;
    }
    clearServiceViews(true);
    if (desktop) {
      logoutSecret = deskSecret;
      authEpoch++;
      stopUpdatePoll();
    }
    const res = await api("logout");
    if (desktop && res && res.token) {
      deskSecret = res.token;
      sessionStorage.setItem("lp_desk", deskSecret);
    }
    if (desktop) {
      localState = {};
      try {
        localState = await api("local");
      } catch {
        // ignore
      }
    }
    if (disposed) return;
    signedOut();
    tabAuth(false);
    if (res && res.warning) message(res.warning);
  } catch (e) {
    message(e.message);
  } finally {
    logoutSecret = null;
  }
};

$("exit").onclick = async () => {
  try {
    const bgHint = localState.trayMode
      ? "（如果只是想隐藏到任务栏托盘后台挂机，直接关闭浏览器标签页即可。）"
      : localState.platform === "darwin"
        ? "（如果只是想让程序继续在 macOS 后台运行，直接关闭浏览器标签页即可。）"
        : "（如果只是想关闭当前管理页，直接关闭浏览器标签页即可。）";
    if (!confirm("彻底退出 LinkPort 后台程序？所有正在运行的隧道都会停止。\n" + bgHint)) {
      return;
    }
    await api("exit");
    disposeUI("LinkPort 桌面端已彻底退出，所有隧道已安全释放。可以关闭此窗口。");
  } catch (e) {
    message(e.message);
  }
};

$("btnReconnect").onclick = async () => {
  try {
    await api("reconnect");
    message("已触发全部隧道重连");
    await reload();
  } catch (e) {
    message(e.message);
  }
};

$("btnPause").onclick = async () => {
  try {
    if (localState.paused) {
      await api("reconnect");
      message("已恢复后台自动挂机");
    } else {
      await api("pause");
      message("已暂停全部隧道");
    }
    await reload();
  } catch (e) {
    message(e.message);
  }
};

$("launchOnStartup").onchange = async () => {
  const checked = $("launchOnStartup").checked;
  try {
    localState = await api("prefs", { launchOnStartup: checked });
    const autoOnMsg =
      localState.platform === "darwin"
        ? "已开启 macOS 登录自动启动（LaunchAgent 静默后台运行）"
        : "已开启 Windows 开机自动启动（静默进托盘）";
    message(checked ? autoOnMsg : "已关闭开机自动启动");
  } catch (e) {
    if (!disposed) $("launchOnStartup").checked = !checked;
    message(e.message);
  }
};

function showRestartingNotice(version) {
  sawRestarting = true;
  disposeUI(
    "正在安装 LinkPort " +
      (version || "新版") +
      " 并自动重启，完成后将自动打开新窗口。你可以关闭此页面。",
  );
}

function startUpdatePoll(version) {
  if (updatePollActive || disposed) return;
  updatePollActive = true;
  const epoch = authEpoch;
  const tick = async () => {
    updatePollTimer = null;
    if (!updatePollActive || disposed || epoch !== authEpoch) {
      stopUpdatePoll();
      return;
    }
    try {
      const snap = await api("local");
      if (!updatePollActive || disposed || epoch !== authEpoch) {
        stopUpdatePoll();
        return;
      }
      localState = snap;
      renderDeskBar();
      const u = snap.update || {};
      if (u.state === "restarting") {
        sawRestarting = true;
        showRestartingNotice(u.latestVersion || version);
        return;
      }
      if (u.state === "error") {
        stopUpdatePoll();
        message(u.error || "更新失败，请重试");
        return;
      }
      if (u.state !== "downloading") {
        stopUpdatePoll();
        return;
      }
      updatePollTimer = setTimeout(tick, 1000);
    } catch (e) {
      if (!updatePollActive || disposed || epoch !== authEpoch) {
        stopUpdatePoll();
        return;
      }
      if (sawRestarting) {
        showRestartingNotice(version);
        return;
      }
      if (!e || !e.code) {
        disposeUI(
          "与本机桌面端断开连接；若正在安装更新并重启，新窗口将自动打开，否则请从任务栏托盘重新打开。",
        );
        return;
      }
      stopUpdatePoll();
      message(e.message || "查询更新进度失败，请稍后重试");
    }
  };
  updatePollTimer = setTimeout(tick, 1000);
}

async function beginUpdateInstall(u) {
  if (!u || !u.available) return;
  if (!u.canSelfUpdate) {
    if (u.downloadUrl) {
      window.open(u.downloadUrl, "_blank", "noopener");
    }
    return;
  }
  const btnU = $("btnUpdate");
  if (btnU) btnU.disabled = true;
  const sizeText = u.size ? "，约 " + (u.size / (1024 * 1024)).toFixed(1) + " MB" : "";
  if (
    !confirm(
      "发现新版本 " +
        u.latestVersion +
        "（当前 " +
        u.currentVersion +
        sizeText +
        "）。\n\n是否立即下载、校验 SHA-256 并自动重启更新？更新期间隧道会断开。重启后仅已绑定设备且启用后台自启的隧道会自动恢复，临时登录和临时映射需手动重连。",
    )
  ) {
    renderDeskBar();
    return;
  }
  const epoch = authEpoch;
  if (btnU) {
    btnU.disabled = true;
    btnU.textContent = "准备更新...";
  }
  try {
    const st = await api("update/install", {
      expectedVersion: u.latestVersion || "",
      expectedSha256: u.sha256 || "",
    });
    if (disposed || epoch !== authEpoch) return;
    localState.update = st;
    renderDeskBar();
    if (st.state === "restarting") {
      sawRestarting = true;
      showRestartingNotice(st.latestVersion || u.latestVersion);
    } else {
      message("已开始后台下载 LinkPort " + u.latestVersion + "...");
      startUpdatePoll(u.latestVersion);
    }
  } catch (e) {
    renderDeskBar();
    throw e;
  }
}

$("btnUpdate").onclick = async () => {
  const cur = localState.update || {};
  try {
    if (cur.available && cur.state !== "downloading" && cur.state !== "restarting") {
      await beginUpdateInstall(cur);
      return;
    }
    $("btnUpdate").disabled = true;
    $("btnUpdate").textContent = "检查中...";
    const epoch = authEpoch;
    const st = await api("update/check");
    if (disposed || epoch !== authEpoch) return;
    localState.update = st;
    renderDeskBar();
    if (st.available) {
      await beginUpdateInstall(st);
    } else if (st.state === "up_to_date") {
      message("当前已是最新版本（" + st.currentVersion + "）");
    } else if (st.state === "downloading" || st.state === "restarting") {
      message("更新正在进行中...");
    } else {
      message(st.error || "检查更新失败");
    }
  } catch (e) {
    renderDeskBar();
    message(e.message);
  }
};

function element(tag, text, cls) {
  const e = document.createElement(tag);
  e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function button(parent, name, action, cls = "minor") {
  const b = element("button", name, cls);
  parent.append(b);
  b.onclick = async () => {
    b.disabled = true;
    try {
      const ran = await withReauth(action);
      if (ran !== null) await reload();
    } catch (e) {
      message(e.message);
    } finally {
      b.disabled = false;
    }
  };
  return b;
}

function badgeElement(b) {
  return element("span", b.text, "tag" + (b.cls ? " " + b.cls : ""));
}

function targetBadge(state) {
  switch (state) {
    case "reachable": return { text: "端口可达" };
    case "refused": return { text: "端口未监听", cls: "warn" };
    case "unreachable": return { text: "目标暂不可达", cls: "warn" };
    case "checking": return { text: "检测中", cls: "idle" };
  }
}

function row(parent, title, subtitle, badges) {
  const box = element("div", "", "row"),
    info = element("div", ""),
    head = element("div", "", "row-head"),
    buttons = element("div", "", "actions");
  head.append(element("strong", title));
  for (const b of badges || []) head.append(badgeElement(b));
  info.append(head, element("div", subtitle, "note"));
  box.append(info, buttons);
  parent.append(box);
  return { info, buttons };
}

async function copy(value) {
  try {
    await navigator.clipboard.writeText(value);
    message("已复制：" + value);
  } catch {
    message("请手动复制：" + value);
  }
}

async function copySecret(value) {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    message("一次性码已复制到剪贴板", true);
  } catch {
    message("自动复制失败，请手动选中上方一次性码复制", true);
  }
}

function extLink(parent, label, url) {
  const a = element("a", label, "btn-link");
  a.href = url;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  parent.append(a);
}

function formatTime(unixSec) {
  if (!unixSec) return "-";
  return new Date(unixSec * 1000).toLocaleString("zh-CN", { hour12: false });
}

function renderDiagnosis(d) {
  const steps = element("ol", "");
  function step(title, detail, badge) {
    const item = element("li", "");
    const head = element("div", "", "row-head");
    head.append(element("strong", title));
    if (badge) head.append(badgeElement(badge));
    item.append(head, element("div", detail, "note"));
    steps.append(item);
  }

  step("控制台认证", d.deviceBound ? "已绑定本机设备" : "未绑定本机设备",
    d.authenticated ? { text: "已认证" } : { text: "未认证", cls: "warn" });
  const tunnel = d.paused ? { text: "已暂停", cls: "idle" }
    : !d.running ? { text: "未运行", cls: "idle" }
    : d.online ? { text: "在线" } : { text: "离线", cls: "warn" };
  step("隧道状态", [
    d.phase && "阶段：" + d.phase,
    "后台自启：" + (d.autoStart ? "已开启" : "未开启"),
    "启动时间：" + formatTime(d.startedAt),
  ].filter(Boolean).join(" · "), tunnel);
  step("心跳状态", "最近心跳：" + formatTime(d.lastHeartbeatAt),
    !d.heartbeatObserved ? { text: "尚未收到心跳", cls: "idle" }
      : d.heartbeatOnline ? { text: "在线" } : { text: "离线", cls: "warn" });

  const target = d.target || {};
  const badge = targetBadge(target.state);
  const measured = badge && target.state !== "checking";
  const latency = target.latencyMs ?? (measured ? 0 : null);
  step("本机目标端口",
    `${d.protocol === "tcp" ? "TCP" : "WEB"} · 127.0.0.1:${d.port || "-"}\n` +
    `延迟：${latency == null ? "-" : latency + " ms"} · 检测时间：${formatTime(target.checkedAt)}`,
    badge || { text: "暂无检测结果", cls: "idle" });
  step("排查建议", d.advice || "暂无排查建议");
  $("diagnoseResult").replaceChildren(steps);
}

function openQr(s) {
  if (disposed || logoutSecret !== null || dialog.open || !status?.services?.includes(s)) return;
  let svg;
  try {
    svg = LinkPortQR.svg(s.url);
  } catch {
    return message("暂时无法生成二维码，请复制域名访问。");
  }
  if (!svg) return;
  modal("qrView", "扫码访问");
  qrAddress = s.url;
  $("qrTitle").textContent = s.alias;
  $("qrUrl").textContent = qrAddress;
  $("qrBox").replaceChildren(svg);
  $("copyQrUrl").disabled = false;
}

$("copyQrUrl").onclick = async () => {
  const button = $("copyQrUrl");
  if (!qrAddress || !dialog.open || button.disabled) return;
  const epoch = dialogEpoch;
  button.disabled = true;
  let feedback = "已复制根地址";
  try {
    await navigator.clipboard.writeText(qrAddress);
  } catch {
    feedback = "自动复制失败，请手动复制二维码下方的地址。";
  }
  if (disposed || !qrAddress || !dialog.open || epoch !== dialogEpoch) return;
  button.disabled = false;
  message(feedback);
};

function clearServiceViews(close = false) {
  if (!connectingService && !diagnosis && !qrAddress) return;
  if (connectingService) {
    connectingService = null;
    $("connectSummary").textContent = "";
    $("connectTcp").hidden = true;
  }
  if (diagnosis) {
    diagnosis.summaryText = "";
    diagnosis = null;
    $("diagnoseResult").replaceChildren();
    $("diagnoseView").hidden = true;
    $("diagnoseRetry").disabled = $("diagnoseCopy").disabled = true;
  }
  if (qrAddress) {
    qrAddress = "";
    $("qrBox").replaceChildren();
    $("qrTitle").textContent = $("qrUrl").textContent = "";
    $("copyQrUrl").disabled = true;
    $("qrView").hidden = true;
  }
  $("caption").textContent = "";
  if (close && dialog.open) dialog.close();
}

// Each opening owns its requests, even when reopening the same service.
function currentDiagnosis(view) {
  return view && diagnosis === view && dialog.open && !disposed &&
    view.epoch === authEpoch && view.owner === status?.me.name;
}

function setDiagnosisBusy(view, busy) {
  view.busy = busy;
  $("diagnoseRetry").disabled = busy;
  $("diagnoseCopy").disabled = busy || !view.summaryText;
}

async function runDiagnosis() {
  const view = diagnosis;
  if (!currentDiagnosis(view) || view.busy) return;
  view.summaryText = "";
  setDiagnosisBusy(view, true);
  const result = $("diagnoseResult");
  result.replaceChildren(element("p", "正在检测…", "note"));
  try {
    const data = await api("diagnose", { id: view.id });
    if (!currentDiagnosis(view)) return;
    renderDiagnosis(data);
    if (typeof data.summaryText === "string") view.summaryText = data.summaryText;
  } catch (err) {
    if (currentDiagnosis(view)) {
      const detail = err.code === 404 || err.code === 409 ? err.message : "暂时无法获取诊断结果，请稍后重新检测。";
      result.replaceChildren(element("p", detail, "note"));
    }
  } finally {
    if (currentDiagnosis(view)) setDiagnosisBusy(view, false);
  }
}

function openDiagnosis(s) {
  if (disposed || logoutSecret !== null || dialog.open || status?.me.name !== s.owner) return;
  modal("diagnoseView", "服务诊断 · " + s.alias);
  diagnosis = { id: s.id, owner: s.owner, epoch: authEpoch };
  return runDiagnosis();
}

$("diagnoseRetry").onclick = runDiagnosis;
$("diagnoseCopy").onclick = async () => {
  const view = diagnosis;
  if (!currentDiagnosis(view) || view.busy || !view.summaryText) return;
  setDiagnosisBusy(view, true);
  let feedback = "已复制诊断摘要";
  try {
    await navigator.clipboard.writeText(view.summaryText);
  } catch {
    feedback = "无法复制诊断摘要，请检查剪贴板权限后重试。";
  }
  if (currentDiagnosis(view)) {
    setDiagnosisBusy(view, false);
    message(feedback);
  }
};

function renderTabs(defs) {
  const wrap = $("tabs");
  wrap.replaceChildren();
  wrap.hidden = defs.length <= 1;
  if (!defs.some((d) => d.id === mode)) mode = defs[0].id;
  for (const d of defs) {
    const b = element("button", d.label, "tab" + (d.id === mode ? " on" : ""));
    b.onclick = () => {
      mode = d.id;
      show(status, localState);
    };
    wrap.append(b);
  }
}

function updateDomainPreview() {
  const box = $("domainPreview");
  const proto = $("svcProtocol").value;
  $("svcRewriteWrap").hidden = proto !== "http";
  if (proto === "tcp") {
    box.textContent =
      "纯 TCP 隧道：公网不暴露裸端口，在外网电脑打开 LinkPort 桌面端登录后即可一键映射到本地端口（支持 SSH / MySQL / Redis / RDP）。";
    return;
  }
  const alias = ($("svcAlias").value || "").trim().toLowerCase() || "<名称>";
  const d = status?.domain || { base: "zby909.top", prefix: "lp-", suffix: "" };
  const handle = status?.me?.handle || "user";
  box.textContent =
    "自动分配独立域名：https://" +
    (d.prefix || "") +
    handle +
    "-" +
    alias +
    (d.suffix || "") +
    "." +
    d.base +
    "/";
}

function renderDeskBar() {
  if (disposed) return;
  if (!desktop) {
    $("deskBar").hidden = true;
    return;
  }
  $("deskBar").hidden = false;
  const s = localState.summary || {};
  const u = localState.update || {};
  if (localState.version) {
    $("buildVersion").textContent = "LinkPort " + localState.version + " 桌面端";
  }
  const infoParts = [];
  if (localState.trayMode) {
    infoParts.push("任务栏托盘常驻中（关掉此网页不会中断隧道）");
  } else if (localState.platform === "darwin") {
    infoParts.push("macOS 后台运行中（关掉此网页不会中断隧道，再次运行程序可重开控制台）");
  }
  if (localState.credLoadPending) {
    infoParts.push("等待本机加密凭据解锁...");
  } else if (localState.credLoadStatus === "failed") {
    infoParts.push("本机加密凭据解锁失败，请重新登录");
  }
  if (localState.credClearPending) {
    infoParts.push(
      localState.credClearStatus === "failed"
        ? "警告：旧设备凭据清除重试已失败，请解锁钥匙串后重试"
        : "警告：旧设备凭据清除尚未确认（后台重试中）",
    );
  }
  if (localState.deviceBound) infoParts.push("已绑定本机设备（支持断网/重启自动恢复）");
  if (localState.bindingWarning) infoParts.push(localState.bindingWarning);
  if (s.headline) infoParts.push(s.headline);
  if (u.available && u.latestVersion) infoParts.push("发现新版本 " + u.latestVersion);
  if (localState.lastError) infoParts.push("最近异常：" + localState.lastError);
  $("deskBarInfo").textContent = infoParts.join(" · ");
  $("btnPause").textContent = localState.paused ? "恢复自动挂机" : "暂停全部";
  $("autostartWrap").hidden = !localState.autostartSupported;
  $("launchOnStartup").checked = Boolean(localState.launchOnStartup);

  const btnU = $("btnUpdate");
  if (btnU) {
    if (u.state === "downloading") {
      btnU.className = "minor";
      btnU.disabled = true;
      btnU.textContent = "更新中 " + (u.progress || 0) + "%";
      startUpdatePoll(u.latestVersion);
    } else if (u.state === "restarting") {
      btnU.className = "minor";
      btnU.disabled = true;
      btnU.textContent = "正在重启...";
    } else if (u.state === "checking") {
      btnU.className = "minor";
      btnU.disabled = true;
      btnU.textContent = "检查中...";
    } else if (u.available && u.latestVersion) {
      btnU.className = "primary";
      btnU.disabled = false;
      btnU.textContent = "更新至 " + u.latestVersion;
    } else {
      btnU.className = "minor";
      btnU.disabled = false;
      btnU.textContent = "检查更新";
    }
  }
}

function renderOfflineDesktopPanel(errMsg) {
  $("welcome").hidden = true;
  $("panel").hidden = false;
  $("changePwd").hidden = true;
  $("logout").hidden = !localState.authenticated && !localState.deviceBound;
  $("who").textContent = localState.user || "本机桌面端";
  $("kicker").textContent = "DESKTOP · OFFLINE";
  $("live").textContent = "公网网关暂不可达";
  $("title").textContent = "本机运行状态";
  $("summary").textContent = "正在自动重连 " + (localState.portal || "") + (errMsg ? " · " + errMsg : "");
  $("add").hidden = true;
  $("downloads").hidden = true;
  renderDeskBar();
  renderTabs([{ id: "logs", label: "本机隧道与日志" }]);
  const list = $("list");
  list.replaceChildren();
  const pubs = Object.entries(localState.pubs || {});
  for (const [id, p] of pubs) {
    row(list, p.localAddr || id, `阶段：${p.phase}${p.error ? " · " + p.error : ""}`, [
      { text: p.online ? "在线" : p.phase || "重连中", cls: p.online ? "" : "warn" },
    ]);
  }
  for (const line of localState.logs || []) {
    list.append(element("div", line, "row mono"));
  }
  if (!pubs.length && !(localState.logs || []).length) {
    list.append(element("p", "暂无本地隧道记录，可点击上方「立即重连」重试。", "empty"));
  }
}

function show(data, local) {
  if (status && status.me.name !== data.me.name) {
    authEpoch++;
    clearServiceViews(true);
  }
  status = data;
  localState = local || { pubs: {}, visitors: {}, portal: "", logs: [] };
  const sameAccount = !localState.user || localState.user === data.me.name;
  if (!sameAccount) clearServiceViews(true);
  const admin = data.me.name === "admin";
  if (!admin && ssoHost) {
    location.replace(
      "/auth/bridge?host=" +
        encodeURIComponent(ssoHost) +
        "&next=" +
        encodeURIComponent(ssoNext || "/"),
    );
    return;
  }

  const members = data.members || [];
  const services = data.services || [];
  const devices = data.devices || [];
  const mine = services.filter((s) => s.owner === data.me.name);
  const sharedOthers = services.filter((s) => s.owner !== data.me.name && s.shared);
  const tcpServices = services.filter(
    (s) => s.protocol === "tcp" || (desktop && localState.visitors?.[s.id]?.needsApproval),
  );

  $("who").textContent = admin
    ? "管理员"
    : data.me.name + (data.me.handle ? " (@" + data.me.handle + ")" : "");
  $("changePwd").hidden = admin;
  $("logout").hidden = false;
  $("welcome").hidden = true;
  $("panel").hidden = false;
  $("add").hidden = false;
  updateDesktopModeLabel();
  $("kicker").textContent = admin
    ? "ADMINISTRATION"
    : desktop
      ? localState.trayMode
        ? "DESKTOP · FRP TRAY"
        : "DESKTOP · FRP CLIENT"
      : "WORKSPACE";
  $("live").textContent = desktop
    ? data.sessionKind === "device"
      ? "设备自动在线"
      : "已连接控制台"
    : "控制台在线";
  $("title").textContent = admin ? "FRP 网关管理" : "隧道服务";
  const onlineCount = services.filter((s) => s.online).length;
  $("summary").textContent = admin
    ? `${members.length} 个成员 · ${services.length} 项服务（${onlineCount} 项在线） · ${devices.length} 台设备 · 域名规则 ${data.domain.prefix}<用户名>-<名称>${data.domain.suffix}.${data.domain.base}`
    : `用户名标识 @${data.me.handle || "-"} · 仅转发本机 127.0.0.1 端口（1–65535）`;
  $("add").textContent = admin ? "＋ 邀请成员" : "＋ 添加服务";
  $("downloads").hidden = desktop;
  if (!desktop && $("downloadPortalHint")) {
    $("downloadPortalHint").textContent =
      "自托管启动提示：首次运行通用客户端请携带 -portal " +
      location.origin +
      "（执行一次后会自动保存目标控制台地址，后续直接启动即可）。";
  }
  $("advice").textContent = admin
    ? "邀请有效期 24 小时。管理员强制下线后，桌面端不会自动重连该服务；撤销成员或设备会立即切断活跃 WebSocket/SSE 与 TCP 连接。"
    : desktop
      ? localState.trayMode
        ? "提示：关闭本网页不会关闭隧道，LinkPort 会持续在任务栏托盘安静挂机；下次双击程序或点击右下角托盘图标即可重新打开本页。"
        : localState.platform === "darwin"
          ? "提示：关闭本网页不会中断隧道，LinkPort 会在 macOS 后台持续运行；再次运行程序即可重新打开本页。"
          : "提示：保持 LinkPort 进程运行即可维持隧道在线；网络波动后会自动重连。"
      : "在提供服务的电脑运行 LinkPort 桌面端启动 Web / TCP 隧道（Windows 支持托盘常驻，macOS 支持 Keychain 凭据与后台自启）。Web 独立域名可直接在手机浏览器打开（强制统一账号登录）。";

  const warnParts = [];
  if (data.persistWarning) warnParts.push(data.persistWarning);
  if (desktop && localState.credClearPending) {
    warnParts.push(credClearWarningText());
  }
  $("persistBanner").hidden = warnParts.length === 0;
  if (warnParts.length > 0) {
    $("persistBanner").textContent = warnParts.join(" ｜ ");
  }
  renderDeskBar();

  if (admin) {
    renderTabs([
      { id: "members", label: `成员与邀请 (${members.length})` },
      { id: "services", label: `全部服务 (${services.length})` },
      { id: "devices", label: `已绑定设备 (${devices.length})` },
      { id: "log", label: "操作记录" },
    ]);
  } else {
    const tabDefs = [
      { id: "mine", label: `我的服务 (${mine.length})` },
      {
        id: "tcp",
        label: `远程 TCP 接入 (${tcpServices.filter((s) => s.online).length}/${tcpServices.length})`,
      },
      { id: "shared", label: `团队共享 (${sharedOthers.length})` },
      { id: "devices", label: `已绑定设备 (${devices.length})` },
    ];
    if (desktop) tabDefs.push({ id: "desklog", label: "运行日志" });
    renderTabs(tabDefs);
  }

  const list = $("list");
  list.replaceChildren();

  if (admin && mode === "members") {
    for (const m of members) {
      const isActive = !m.expires;
      const phase = isActive
        ? "已激活"
        : m.expires * 1000 > Date.now()
          ? "待激活"
          : "已过期";
      const svcCount = services.filter((s) => s.owner === m.name).length;
      const { buttons } = row(
        list,
        m.name,
        `短用户名 @${m.handle || "-"} · ${svcCount} 项服务`,
        [{ text: phase, cls: m.expires ? "idle" : "" }],
      );
      button(buttons, isActive ? "重置密码" : "重发邀请码", async () => {
        const tip = isActive
          ? `为 ${m.name} 生成一次性密码重置码？\n\n该成员当前所有会话、已绑定设备和活跃隧道会立即下线，但已配置的服务与独立域名会完整保留。`
          : `为 ${m.name} 重新生成一次性邀请码？（旧邀请码将立即失效）`;
        if (!confirm(tip)) return;
        const aEpoch = authEpoch;
        const res = await api("reset-password", { name: m.name });
        if (disposed || aEpoch !== authEpoch) return;
        $("issuedDesc").textContent = res.reset
          ? "重置码仅显示一次，24 小时内有效。原会话与设备已立即下线，已配置的服务与域名完整保留。请发给对方在登录页「接受邀请 / 重置密码」中重新设置密码。"
          : "邀请码仅显示一次，24 小时内有效。请通过私密渠道发给受邀人，对方在登录页「接受邀请 / 重置密码」中设置密码。";
        $("issuedMeta").textContent = `成员邮箱：${m.name} · 短用户名：@${res.handle || m.handle || "-"}`;
        $("issuedCode").textContent = res.code;
        modal("issued", res.reset ? "一次性重置码已生成" : "一次性邀请码已重新生成");
      });
      button(
        buttons,
        "撤销",
        async () => {
          if (confirm("撤销 " + m.name + " 的所有访问权限、绑定设备、服务和活跃连接？"))
            await api("revoke", { name: m.name });
        },
        "danger",
      );
    }
    if (!members.length)
      list.append(element("p", "还没有成员。点击右上角「邀请成员」创建首位受邀用户。", "empty"));
    return;
  }

  if (mode === "devices") {
    for (const dev of devices) {
      const badges = [];
      if (dev.current) badges.push({ text: "当前设备", cls: "" });
      const subtitle = `${admin ? dev.owner + " · " : ""}绑定于 ${formatTime(dev.created)} · 最近活跃 ${formatTime(dev.lastUsed)}`;
      const { buttons } = row(list, dev.name || dev.id, subtitle, badges);
      button(
        buttons,
        "解绑并断线",
        async () => {
          if (confirm("解绑设备「" + (dev.name || dev.id) + "」并立即切断其全部隧道？"))
            await api("device/revoke", { deviceId: dev.id });
        },
        "danger",
      );
    }
    if (!devices.length)
      list.append(
        element(
          "p",
          "暂无已绑定的后台挂机设备。在 Windows / macOS 桌面端登录时勾选「记住本机设备」即可绑定。",
          "empty",
        ),
      );
    return;
  }

  if (desktop && mode === "desklog") {
    for (const item of localState.logs || []) list.append(element("div", item, "row mono"));
    if (!(localState.logs || []).length)
      list.append(element("p", "暂无本地运行日志。", "empty"));
    return;
  }

  if (admin && mode === "log") {
    for (const item of data.history || []) list.append(element("div", item, "row mono"));
    if (!(data.history || []).length)
      list.append(element("p", "暂无操作记录。", "empty"));
    return;
  }

  if (!admin && mode === "tcp") {
    for (const s of tcpServices) {
      const vis = localState.visitors?.[s.id];
      const badges = [
        { text: "TCP", cls: "proto-tcp" },
        { text: s.online ? "远端在线" : "远端离线", cls: s.online ? "" : "idle" },
      ];
      if (vis?.running) {
        badges.push({
          text: vis.online ? "已映射 " + vis.bindAddr : vis.phase,
          cls: vis.online ? "mapped" : "warn",
        });
      }
      if (vis?.needsApproval) {
        badges.push({ text: "配置变更待确认", cls: "warn" });
      } else if (localState.deviceBound && vis?.autoStart) {
        badges.push({ text: "自动恢复", cls: "idle" });
      }
      const subtitle = `所属 @${s.ownerHandle || s.owner} · 远端目标 127.0.0.1:${s.port}${s.shared ? " · 团队共享" : " · 仅本人"}${vis?.error ? " · " + vis.error : ""}`;
      if (s.protocol !== "tcp") {
        badges[0] = { text: "已改为 WEB", cls: "warn" };
        row(list, s.alias, subtitle, badges);
        continue;
      }
      const { info, buttons } = row(list, s.alias, subtitle, badges);
      if (vis?.bindAddr && vis.running) {
        const line = element("div", "本机连接地址：" + vis.bindAddr, "entryLink");
        info.append(line);
        button(buttons, "复制地址", () => copy(vis.bindAddr));
        button(
          buttons,
          "断开映射",
          async () => {
            const res = await api("disconnect", { id: s.id });
            if (res && res.warning) message(res.warning);
          },
          "danger",
        );
      } else if (desktop && s.online) {
        button(
          buttons,
          vis?.needsApproval ? "核对并重新建立映射" : "建立本地映射",
          async () => {
            // The list may refresh while the user reviews this target.
            const snapshot = Object.freeze({ ...s });
            modal("connectTcp", "接入远程 TCP 服务");
            connectingService = snapshot;
            $("connectSummary").textContent =
              `将远端 @${snapshot.ownerHandle || snapshot.owner} / ${snapshot.alias}（127.0.0.1:${snapshot.port}）安全映射到本机 127.0.0.1。`;
            $("connectBindPort").value = "";
            $("connectAutoStart").checked = false;
            $("connectAutoWrap").hidden = true;
          },
          "primary",
        );
      } else if (!desktop && s.online) {
        info.append(
          element("div", "请在需要访问的电脑上运行 LinkPort 桌面端点击接入。", "note"),
        );
      }
    }
    if (!tcpServices.length)
      list.append(
        element("p", "暂无 TCP 服务。可在「我的服务」中添加 SSH / 数据库 / RDP 等 TCP 隧道。", "empty"),
      );
    return;
  }

  const items = admin ? services : mode === "shared" ? sharedOthers : mine;
  for (const s of items) {
    const isOwner = s.owner === data.me.name;
    const isHTTP = s.protocol !== "tcp";
    const pub = desktop && isOwner ? localState.pubs?.[s.id] : null;
    const remotePublisher = s.publisherDeviceId && s.publisherDeviceId !== localState.deviceId;
    const localPublisher = Boolean(pub?.running && !remotePublisher);
    const publisher = localPublisher
      ? "本机发布"
      : s.publisherDeviceName
        ? `由 ${s.publisherDeviceName} 发布`
        : "其他设备发布";
    const approvedHere = Boolean(pub?.autoStart ?? localState.approvedPubIds?.includes(s.id));
    const autoStart = Boolean(localState.deviceBound && approvedHere);
    const inactive = !s.active && !s.online;
    const canDiagnose = desktop && isOwner && sameAccount && !remotePublisher && !s.stopReason &&
      (localPublisher || (approvedHere && !pub?.blocked && !pub?.needsApproval &&
        (inactive || (s.publisherDeviceId && s.publisherDeviceId === localState.deviceId))));
    const target = canDiagnose && localPublisher && isHTTP ? targetBadge(pub.target?.state) : null;
    const badges = [{ text: isHTTP ? "WEB" : "TCP", cls: isHTTP ? "proto-web" : "proto-tcp" }];

    if (s.online) {
      badges.push({ text: "在线", cls: "" });
    } else if (s.stopReason === "admin") {
      badges.push({ text: "管理员已暂停", cls: "warn" });
    } else if (s.stopReason === "user") {
      badges.push({ text: "已停止", cls: "idle" });
    } else if (s.active || localPublisher) {
      badges.push({ text: (localPublisher && pub.phase) || "连接中", cls: "warn" });
    } else if (pub?.needsApproval) {
      badges.push({ text: "配置变更待确认", cls: "warn" });
    } else if (pub?.error) {
      badges.push({ text: pub.phase || "异常", cls: "warn" });
    } else {
      badges.push({ text: "未发布", cls: "idle" });
    }
    if (s.shared) badges.push({ text: "团队共享", cls: "idle" });
    if ((isOwner || admin) && (s.active || s.online || localPublisher)) {
      badges.push({ text: publisher, cls: localPublisher ? "mapped" : "idle" });
    }
    if (desktop && isOwner && autoStart) badges.push({ text: "本机后台自启", cls: "mapped" });
    if (target) badges.push(target);

    const parts = [`127.0.0.1:${s.port}`];
    if (isHTTP && s.rewriteLocal) parts.push("重写 Host/Origin");
    if (admin || !isOwner) parts.push("成员 @" + (s.ownerHandle || s.owner));
    if (pub?.error) parts.push(pub.error);

    const { info, buttons } = row(list, s.alias, parts.join(" · "), badges);
    if (target?.cls === "warn") {
      info.append(element("div", "请先启动本机应用，LinkPort 将自动重新检测", "note"));
    }
    if (canDiagnose) {
      const diagnose = element("button", "诊断", "minor");
      diagnose.onclick = () => openDiagnosis(s);
      buttons.append(diagnose);
    }

    if (isHTTP && s.url) {
      const a = element("a", s.url, "entryLink");
      a.href = s.url;
      a.target = "_blank";
      a.rel = "noreferrer noopener";
      info.append(a);
      button(buttons, "复制域名", () => copy(s.url));
      if (typeof LinkPortQR !== "undefined" && LinkPortQR.valid(s.url)) {
        const scan = element("button", "扫码", "minor");
        scan.onclick = () => openQr(s);
        buttons.append(scan);
      }
      if (s.online && !admin) extLink(buttons, "打开 ↗", s.url);
    } else if (!isHTTP && !admin && s.online && desktop) {
      button(buttons, "接入 TCP", () => {
        mode = "tcp";
        show(status, localState);
      });
    }

    if (s.active || s.online || localPublisher) {
      if (localPublisher && localState.deviceBound) {
        button(buttons, autoStart ? "取消后台自启" : "加入后台自启", () =>
          api("autostart", { id: s.id, scope: "pub", autoStart: !autoStart }),
        );
      }
      if (admin || isOwner) {
        button(buttons, admin ? "强制下线" : "停止", () => {
          if (!localPublisher && !confirm(`「${s.alias}」${publisher}。停止将中断现有连接，确认继续？`)) return null;
          return api("stop", { id: s.id });
        });
      }
    } else if (desktop && isOwner) {
      let startLabel = s.stopReason ? "恢复并启动" : "启动发布";
      if (localState.deviceBound && !autoStart) startLabel += "（仅本次）";
      button(
        buttons,
        startLabel,
        async () => {
          let rev = s.controlRevision || 0;
          if (s.stopReason) {
            const resumed = await api("resume", { id: s.id, controlRevision: rev });
            rev = resumed.controlRevision || 0;
          }
          const res = await api("start", {
            id: s.id,
            port: s.port,
            controlRevision: rev,
            autoStart,
          });
          if (res.warning) {
            message(res.warning);
          } else if (res.online) {
            message(isHTTP ? "Web 隧道已上线：" + s.url : "TCP 隧道已上线");
          } else {
            message("已发起连接（" + (res.phase || "正在连接") + "）");
          }
        },
        "primary",
      );
      button(buttons, "设置", async () => {
        editingService = s;
        $("editTarget").textContent =
          `${s.alias}（${isHTTP ? s.domain || "Web" : "TCP"}）`;
        $("editPortInput").value = s.port ? String(s.port) : "";
        $("editRewriteWrap").hidden = !isHTTP;
        $("editRewrite").checked = Boolean(s.rewriteLocal);
        $("editShared").checked = Boolean(s.shared);
        modal("editService", "修改服务配置");
      });
    } else if (admin && s.stopReason) {
      button(buttons, "解除暂停", () =>
        api("resume", { id: s.id, controlRevision: s.controlRevision || 0 }),
      );
    }

    if (admin || isOwner) {
      button(
        buttons,
        "删除",
        async () => {
          if (confirm("断开并删除服务 " + s.alias + "？"))
            await api("delete", { id: s.id });
        },
        "danger",
      );
    }
  }

  if (!items.length) {
    const text = admin
      ? "暂无已配置的服务。"
      : mode === "shared"
        ? "暂无其他成员共享的服务。"
        : "还没有服务。点击右上角「添加服务」输入自定义名称和本机端口。";
    list.append(element("p", text, "empty"));
  }
}

async function reload() {
  if (disposed || logoutSecret !== null) return;
  if (refreshing) {
    reloadQueued = true;
    return;
  }
  refreshing = true;
  const epoch = authEpoch;
  try {
    if (desktop) {
      try {
        const snap = await api("local");
        if (disposed || epoch !== authEpoch) return;
        localState = snap;
      } catch {
        if (disposed || logoutSecret !== null || epoch !== authEpoch) return;
      }
    }
    const data = await api("state");
    if (disposed || epoch !== authEpoch) return;
    show(data, localState);
  } catch (e) {
    if (disposed || epoch !== authEpoch) return;
    if (e.code === 401) {
      signedOut();
    } else if (desktop && (localState.authenticated || localState.deviceBound)) {
      renderOfflineDesktopPanel(e.message);
    } else {
      $("live").textContent = "控制台未连接";
      if (!status) signedOut();
      message(e.message);
    }
  } finally {
    refreshing = false;
    if (reloadQueued && !disposed) {
      reloadQueued = false;
      void reload();
    }
  }
}

function modal(id, title) {
  clearServiceViews();
  dialogEpoch++;
  if (toastIsSecret) clearToast();
  else $("toast").hidden = true;
  resetPasswordToggles(dialog);
  for (const n of ["issued", "invite", "service", "editService", "connectTcp", "diagnoseView", "qrView", "reauthForm", "passwordForm"])
    $(n).hidden = n !== id;
  $("caption").textContent = title;
  if (!dialog.open) dialog.showModal();
}

$("add").onclick = () => {
  if (status.me.name === "admin") {
    modal("invite", "邀请成员");
    return;
  }
  $("svcAlias").value = "";
  $("svcProtocol").value = "http";
  $("svcRewrite").checked = true;
  $("svcShared").checked = false;
  $("svcPortInput").value = "";
  updateDomainPreview();
  modal("service", "添加本机隧道服务");
};

$("svcAlias").oninput = updateDomainPreview;
$("svcProtocol").onchange = updateDomainPreview;
$("connectBindPort").oninput = () => {
  const hasFixed = Boolean(($("connectBindPort").value || "").trim());
  $("connectAutoWrap").hidden = !hasFixed || !localState.deviceBound;
  if (!hasFixed) $("connectAutoStart").checked = false;
};

$("close").onclick = () => {
  pendingReauthAction = null;
  clearServiceViews();
  dialog.close();
};
dialog.onclose = () => {
  if (disposed || dialog.open) return;
  clearServiceViews();
  dialogEpoch++;
  pendingReauthAction = null;
  if (toastIsSecret) clearToast();
  $("issuedCode").textContent = "";
  $("issuedMeta").textContent = "";
  resetPasswordToggles(dialog);
  $("invite").reset();
  $("service").reset();
  $("editService").reset();
  $("connectTcp").reset();
  $("reauthForm").reset();
  $("passwordForm").reset();
};

form("invite", async (obj) => {
  const aEpoch = authEpoch;
  const dEpoch = dialogEpoch;
  const payload = {
    name: obj.name,
    handle: (obj.handle || "").trim().toLowerCase(),
  };
  const { code, handle } = await api("invite", payload);
  if (disposed || aEpoch !== authEpoch) return;
  mode = "members";
  if (dEpoch === dialogEpoch && dialog.open) {
    $("issuedDesc").textContent =
      "邀请码仅显示一次，24 小时内有效。请通过私密渠道发给受邀人，对方在登录页「接受邀请 / 重置密码」中设置密码。";
    $("issuedMeta").textContent = `成员邮箱：${obj.name} · 分配短用户名：@${handle}`;
    $("issuedCode").textContent = code;
    modal("issued", "一次性邀请码已生成");
  } else {
    message("邀请已生成，但弹窗已关闭；如需查看一次性码请点击「重发邀请码」");
  }
  await reload();
});

$("copyinvite").onclick = () => copySecret($("issuedCode").textContent);

form("service", async (obj) => {
  const port = Number($("svcPortInput").value);
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw new Error("请填写 1 至 65535 的本机端口");
  const payload = {
    alias: obj.alias,
    protocol: $("svcProtocol").value,
    port,
    rewriteLocal: $("svcRewrite").checked,
    shared: $("svcShared").checked,
  };
  const aEpoch = authEpoch;
  const dEpoch = dialogEpoch;
  const created = await withReauth(() => api("create", payload));
  if (!created || disposed || aEpoch !== authEpoch || dEpoch !== dialogEpoch) return;
  dialog.close();
  message(
    created.url
      ? "服务已创建，分配域名：" + created.url
      : "TCP 服务已创建，可在桌面端启动发布",
  );
  mode = "mine";
  await reload();
});

form("editService", async () => {
  if (!editingService) return;
  const port = Number($("editPortInput").value);
  const payload = {
    id: editingService.id,
    port,
    controlRevision: editingService.controlRevision || 0,
    rewriteLocal: $("editRewrite").checked,
    shared: $("editShared").checked,
  };
  const aEpoch = authEpoch;
  const dEpoch = dialogEpoch;
  const ok = await withReauth(() => api("update", payload));
  if (!ok || disposed || aEpoch !== authEpoch || dEpoch !== dialogEpoch) return;
  dialog.close();
  message("配置已更新");
  await reload();
});

form("connectTcp", async () => {
  const snapshot = connectingService;
  if (!desktop || !snapshot || !dialog.open || $("connectTcp").hidden) return;
  const raw = ($("connectBindPort").value || "").trim();
  const bindPort = raw === "" ? 0 : Number(raw);
  if (!Number.isInteger(bindPort) || bindPort < 0 || bindPort > 65535)
    throw new Error("本机映射端口应为 1 至 65535 或留空");
  const aEpoch = authEpoch;
  const dEpoch = dialogEpoch;
  let feedback;
  try {
    const res = await api("connect", {
      id: snapshot.id,
      bindPort,
      autoStart: bindPort > 0 && $("connectAutoStart").checked,
      expectedOwner: snapshot.owner,
      expectedPort: snapshot.port,
      expectedProtocol: snapshot.protocol,
      expectedControlRevision: snapshot.controlRevision ?? 0,
    });
    feedback = res.warning || "本地 TCP 映射已就绪：" + res.bindAddr;
  } catch (err) {
    if (err.code !== 409 || err.apiCode !== "CONFIG_CHANGED") throw err;
    feedback = "远端服务配置已变更，请在列表刷新后重新确认。";
  }
  if (disposed || aEpoch !== authEpoch || dEpoch !== dialogEpoch || !dialog.open) return;
  clearServiceViews(true);
  message(feedback);
  await reload();
});

async function bootstrap() {
  if (desktop && initialTicket) {
    try {
      const { response, data } = await rawFetch("exchange", { ticket: initialTicket });
      if (!response.ok || !data.token) {
        disposeUI(
          (data.error || "本机控制台票据无效或已过期") +
            "。请重新打开 LinkPort 桌面端（Windows 点击右下角托盘图标，macOS 再次运行程序，Linux 查看终端启动链接）。",
        );
        return;
      }
      deskSecret = data.token;
      sessionStorage.setItem("lp_desk", deskSecret);
    } catch {
      disposeUI(
        "无法连接本机桌面端服务，请重新启动或唤醒 LinkPort 桌面端后再试。",
      );
      return;
    }
  }
  await reload();
}

async function pollDesktopSignedOutState() {
  if (disposed || !desktop || status || refreshing || dialog.open) return;
  if (!localState.credLoadPending && !localState.credClearPending) return;
  const epoch = authEpoch;
  try {
    const snap = await api("local");
    if (disposed || epoch !== authEpoch || status) return;
    localState = snap;
    renderDesktopLoginBanners(false);
    if (localState.authenticated || localState.deviceBound) {
      await reload();
    }
  } catch {
    // ignore transient local polling errors
  }
}

const timer = setInterval(
  () => {
    if (disposed || logoutSecret !== null || dialog.open) return;
    if (status || (desktop && localState.deviceBound)) {
      void reload();
    } else if (desktop && (localState.credLoadPending || localState.credClearPending)) {
      void pollDesktopSignedOutState();
    }
  },
  desktop ? 3000 : 10000,
);
void bootstrap();
