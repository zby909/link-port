"use strict";
const $ = (id) => document.getElementById(id);
const desktop =
  location.hostname === "127.0.0.1" &&
  Boolean(location.hash || sessionStorage.getItem("lp"));
if (desktop && location.hash) {
  sessionStorage.setItem("lp", location.hash.slice(1));
  history.replaceState(null, "", "/");
}
const secret = desktop ? sessionStorage.getItem("lp") : "";
const query = new URLSearchParams(location.search);
const ssoHost = !desktop ? (query.get("auth_host") || "").trim() : "";
const ssoNext = !desktop ? (query.get("auth_next") || "/").trim() : "/";

let status = null,
  localState = { pubs: {}, visitors: {}, portal: "" },
  mode = "mine",
  activate = false,
  notice = null,
  refreshing = false,
  editingService = null,
  connectingService = null;

const dialog = $("dialog");

if (desktop) {
  document.querySelector(".mode").textContent = "桌面端 · FRP 客户端";
  $("exit").hidden = false;
  $("buildVersion").textContent = "LinkPort 3.0 桌面端";
  $("authenticate").textContent = "登录桌面端 ↗";
  $("username").placeholder = "受邀成员邮箱";
  $("loginhelp").textContent =
    "使用受邀邮箱和密码登录。首次使用请点击「接受邀请」。桌面端只转发本机 127.0.0.1 端口。";
} else if (ssoHost) {
  $("ssoBanner").hidden = false;
  $("ssoBanner").textContent =
    "正在访问独立域名 " + ssoHost + "，请先登录有权限的 LinkPort 成员账号。";
}

function message(text) {
  const bar = $("toast");
  (dialog.open ? dialog : document.querySelector("main")).append(bar);
  bar.hidden = false;
  bar.textContent = text;
  clearTimeout(notice);
  notice = setTimeout(() => (bar.hidden = true), 5200);
}

async function api(path, body = {}) {
  const response = await fetch("/api/" + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-LinkPort": "1",
      ...(desktop ? { "X-Desk": secret } : {}),
    },
    body: JSON.stringify(body),
  });
  const data = await response
    .json()
    .catch(() => ({ error: desktop ? "请重新打开桌面程序" : "请求失败" }));
  if (!response.ok) {
    if (response.status === 401 && path !== "login") signedOut();
    throw Object.assign(new Error(data.error || "请求失败"), {
      code: response.status,
    });
  }
  return data;
}

function signedOut() {
  dialog.close();
  $("issuedCode").textContent = "";
  status = null;
  localState = { pubs: {}, visitors: {}, portal: "" };
  $("who").textContent = "";
  $("logout").hidden = true;
  $("panel").hidden = true;
  $("welcome").hidden = false;
  $("list").replaceChildren();
  $("auth").reset();
}

function tabAuth(isNew) {
  activate = isNew;
  $("signup").classList.toggle("on", activate);
  $("signin").classList.toggle("on", !activate);
  $("codelabel").hidden = !activate;
  $("code").required = activate;
  $("passlabel").textContent = activate ? "设置密码" : "密码";
  $("password").autocomplete = activate ? "new-password" : "current-password";
  $("authenticate").textContent = activate
    ? "激活并登录 ↗"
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
    try {
      await submit(Object.fromEntries(new FormData($(id))));
      $(id).reset();
    } catch (err) {
      message(err.message);
    } finally {
      if (button) button.disabled = false;
    }
  };
}

form("auth", async (input) => {
  if (!activate) delete input.code;
  if (desktop && input.name.trim().toLowerCase() === "admin")
    throw new Error("请在公网管理控制台使用管理员账号");
  await api("login", input);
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

$("logout").onclick = async () => {
  try {
    await api("logout");
    signedOut();
    tabAuth(false);
  } catch (e) {
    message(e.message);
  }
};

$("exit").onclick = async () => {
  try {
    await api("exit");
    document.body.textContent = "LinkPort 桌面端已关闭，所有隧道已停止。可以关闭此窗口。";
    clearInterval(timer);
  } catch (e) {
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
      await action();
      await reload();
    } catch (e) {
      message(e.message);
    } finally {
      b.disabled = false;
    }
  };
  return b;
}

function row(parent, title, subtitle, badges) {
  const box = element("div", "", "row"),
    info = element("div", ""),
    head = element("div", "", "row-head"),
    buttons = element("div", "", "actions");
  head.append(element("strong", title));
  for (const b of badges || []) {
    head.append(element("span", b.text, "tag" + (b.cls ? " " + b.cls : "")));
  }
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

function extLink(parent, label, url) {
  const a = element("a", label, "btn-link");
  a.href = url;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  parent.append(a);
}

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

function populatePortControl(selectWrap, inputWrap, selectEl, inputEl, currentPort) {
  const allowAll = Boolean(status?.me?.allowAllPorts);
  selectWrap.hidden = allowAll;
  inputWrap.hidden = !allowAll;
  inputEl.required = allowAll;
  selectEl.required = !allowAll;
  if (allowAll) {
    inputEl.value = currentPort ? String(currentPort) : "";
  } else {
    const ports = status?.me?.ports || [];
    selectEl.replaceChildren(...ports.map((p) => new Option(String(p), String(p))));
    if (currentPort && ports.includes(currentPort)) selectEl.value = String(currentPort);
  }
}

function show(data, local) {
  status = data;
  localState = local || { pubs: {}, visitors: {}, portal: "" };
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
  const mine = services.filter((s) => s.owner === data.me.name);
  const sharedOthers = services.filter((s) => s.owner !== data.me.name && s.shared);
  const tcpServices = services.filter((s) => s.protocol === "tcp");

  $("who").textContent = admin
    ? "管理员"
    : data.me.name + (data.me.handle ? " (@" + data.me.handle + ")" : "");
  $("logout").hidden = false;
  $("welcome").hidden = true;
  $("panel").hidden = false;
  $("kicker").textContent = admin
    ? "ADMINISTRATION"
    : desktop
      ? "DESKTOP · FRP"
      : "WORKSPACE";
  $("live").textContent = desktop ? "已连接控制台" : "控制台在线";
  $("title").textContent = admin ? "FRP 网关管理" : "隧道服务";
  const onlineCount = services.filter((s) => s.online).length;
  $("summary").textContent = admin
    ? `${members.length} 个成员 · ${services.length} 项服务（${onlineCount} 项在线） · 域名规则 ${data.domain.prefix}<用户名>-<名称>${data.domain.suffix}.${data.domain.base}`
    : `用户名标识 @${data.me.handle || "-"} · 允许端口：${data.me.allowAllPorts ? "本机 127.0.0.1 任意端口" : (data.me.ports || []).join("、")}`;
  $("add").textContent = admin ? "＋ 邀请成员" : "＋ 添加服务";
  $("downloads").hidden = desktop;
  $("advice").textContent = admin
    ? "邀请有效期 24 小时。管理员可随时停止在线隧道或撤销成员（立即切断活跃 Web 与 TCP 连接）。"
    : desktop
      ? "桌面端通过 443 WSS 连接公网网关，只转发本机 127.0.0.1 端口。关闭浏览器标签页不会中断已开启的隧道，需停止时请点击「停止」或「关闭程序」。"
      : "在公司电脑运行 LinkPort 3.0 桌面端启动 Web / TCP 隧道。Web 独立域名可直接在手机浏览器打开（强制统一账号登录）；远程 TCP 请在外网电脑运行桌面端接入。";

  if (admin) {
    renderTabs([
      { id: "members", label: `成员与邀请 (${members.length})` },
      { id: "services", label: `全部服务 (${services.length})` },
      { id: "log", label: "操作记录" },
    ]);
  } else {
    renderTabs([
      { id: "mine", label: `我的服务 (${mine.length})` },
      {
        id: "tcp",
        label: `远程 TCP 接入 (${tcpServices.filter((s) => s.online).length}/${tcpServices.length})`,
      },
      { id: "shared", label: `团队共享 (${sharedOthers.length})` },
    ]);
  }

  const list = $("list");
  list.replaceChildren();

  if (admin && mode === "members") {
    for (const m of members) {
      const phase = m.expires
        ? m.expires * 1000 > Date.now()
          ? "待激活"
          : "已过期"
        : "已激活";
      const portText = m.allowAllPorts
        ? "允许本机任意端口 (127.0.0.1)"
        : "允许端口 " + (m.ports || []).join("、");
      const { buttons } = row(list, m.name, `短用户名 @${m.handle || "-"} · ${portText}`, [
        { text: phase, cls: m.expires ? "idle" : "" },
      ]);
      button(
        buttons,
        "撤销",
        async () => {
          if (confirm("撤销 " + m.name + " 的所有访问权限、服务和在线连接？"))
            await api("revoke", { name: m.name });
        },
        "danger",
      );
    }
    if (!members.length)
      list.append(element("p", "还没有成员。点击右上角「邀请成员」创建首位受邀用户。", "empty"));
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
      const subtitle = `所属 @${s.ownerHandle || s.owner} · 远端目标 127.0.0.1:${s.port}${s.shared ? " · 团队共享" : " · 仅本人"}`;
      const { info, buttons } = row(list, s.alias, subtitle, badges);
      if (vis?.bindAddr && vis.running) {
        const line = element("div", "本机连接地址：" + vis.bindAddr, "entryLink");
        info.append(line);
        button(buttons, "复制地址", () => copy(vis.bindAddr));
        button(buttons, "断开映射", () => api("disconnect", { id: s.id }), "danger");
      } else if (desktop && s.online) {
        button(
          buttons,
          "建立本地映射",
          async () => {
            connectingService = s;
            $("connectSummary").textContent =
              `将远端 @${s.ownerHandle || s.owner} / ${s.alias}（127.0.0.1:${s.port}）安全映射到本机 127.0.0.1。`;
            $("connectBindPort").value = "";
            modal("connectTcp", "接入远程 TCP 服务");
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
    const pub = localState.pubs?.[s.id];
    const badges = [
      { text: isHTTP ? "WEB" : "TCP", cls: isHTTP ? "proto-web" : "proto-tcp" },
      {
        text: s.online
          ? "在线"
          : s.active
            ? "连接中"
            : pub?.error
              ? "异常"
              : "未发布",
        cls: s.online ? "" : pub?.error ? "warn" : "idle",
      },
    ];
    if (s.shared) badges.push({ text: "团队共享", cls: "idle" });

    const parts = [`127.0.0.1:${s.port}`];
    if (isHTTP && s.rewriteLocal) parts.push("重写 Host/Origin");
    if (admin || !isOwner) parts.push("成员 @" + (s.ownerHandle || s.owner));
    if (pub?.error) parts.push("错误：" + pub.error);

    const { info, buttons } = row(list, s.alias, parts.join(" · "), badges);

    if (isHTTP && s.url) {
      const a = element("a", s.url, "entryLink");
      a.href = s.url;
      a.target = "_blank";
      a.rel = "noreferrer noopener";
      info.append(a);
      button(buttons, "复制域名", () => copy(s.url));
      if (s.online && !admin) extLink(buttons, "打开 ↗", s.url);
    } else if (!isHTTP && !admin && s.online && desktop) {
      button(buttons, "接入 TCP", () => {
        mode = "tcp";
        show(status, localState);
      });
    }

    if (s.active || pub?.running) {
      if (admin || isOwner) {
        button(buttons, admin ? "强制下线" : "停止", () => api("stop", { id: s.id }));
      }
    } else if (desktop && isOwner) {
      button(
        buttons,
        "启动发布",
        async () => {
          await api("start", { id: s.id, port: s.port });
          message(isHTTP ? "Web 隧道已上线：" + s.url : "TCP 隧道已上线");
        },
        "primary",
      );
      button(buttons, "设置", async () => {
        editingService = s;
        $("editTarget").textContent =
          `${s.alias}（${isHTTP ? s.domain || "Web" : "TCP"}）`;
        populatePortControl(
          $("editPortSelectWrap"),
          $("editPortInputWrap"),
          $("editPortSelect"),
          $("editPortInput"),
          s.port,
        );
        $("editRewriteWrap").hidden = !isHTTP;
        $("editRewrite").checked = Boolean(s.rewriteLocal);
        $("editShared").checked = Boolean(s.shared);
        modal("editService", "修改服务配置");
      });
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
  if (refreshing) return;
  refreshing = true;
  try {
    const data = await api("state");
    const local = desktop ? await api("local") : { pubs: {}, visitors: {} };
    show(data, local);
  } catch (e) {
    if (e.code !== 401) {
      $("live").textContent = "控制台未连接";
      if (!status) signedOut();
      message(e.message);
    }
  } finally {
    refreshing = false;
  }
}

function modal(id, title) {
  $("toast").hidden = true;
  for (const n of ["issued", "invite", "service", "editService", "connectTcp"])
    $(n).hidden = n !== id;
  $("caption").textContent = title;
  if (!dialog.open) dialog.showModal();
}

$("add").onclick = () => {
  if (status.me.name === "admin") {
    $("inviteAllPorts").checked = false;
    $("invitePortsWrap").hidden = false;
    $("invitePorts").required = true;
    modal("invite", "邀请成员");
    return;
  }
  $("svcAlias").value = "";
  $("svcProtocol").value = "http";
  $("svcRewrite").checked = true;
  $("svcShared").checked = false;
  populatePortControl(
    $("svcPortSelectWrap"),
    $("svcPortInputWrap"),
    $("svcPortSelect"),
    $("svcPortInput"),
    0,
  );
  updateDomainPreview();
  modal("service", "添加本机隧道服务");
};

$("inviteAllPorts").onchange = () => {
  const all = $("inviteAllPorts").checked;
  $("invitePortsWrap").hidden = all;
  $("invitePorts").required = !all;
};

$("svcAlias").oninput = updateDomainPreview;
$("svcProtocol").onchange = updateDomainPreview;

$("close").onclick = () => dialog.close();
dialog.onclose = () => {
  $("issuedCode").textContent = "";
  $("issuedMeta").textContent = "";
  $("invite").reset();
  $("service").reset();
  $("editService").reset();
  $("connectTcp").reset();
};

form("invite", async (obj) => {
  const allowAllPorts = $("inviteAllPorts").checked;
  const payload = {
    name: obj.name,
    handle: (obj.handle || "").trim().toLowerCase(),
    allowAllPorts,
  };
  if (!allowAllPorts) {
    const ports = (obj.ports || "")
      .trim()
      .split(/[,，\s]+/)
      .filter(Boolean)
      .map(Number);
    if (!ports.length || !ports.every((p) => Number.isInteger(p) && p > 0 && p <= 65535))
      throw new Error("请填写有效的本机端口（1 至 65535）");
    payload.ports = ports;
  }
  const { code, handle } = await api("invite", payload);
  $("issuedMeta").textContent = `成员邮箱：${obj.name} · 分配短用户名：@${handle}`;
  $("issuedCode").textContent = code;
  modal("issued", "邀请已生成");
  mode = "members";
  await reload();
});

$("copyinvite").onclick = () => copy($("issuedCode").textContent);

form("service", async (obj) => {
  const port = status.me.allowAllPorts
    ? Number($("svcPortInput").value)
    : Number($("svcPortSelect").value);
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw new Error("请填写 1 至 65535 的本机端口");
  const created = await api("create", {
    alias: obj.alias,
    protocol: $("svcProtocol").value,
    port,
    rewriteLocal: $("svcRewrite").checked,
    shared: $("svcShared").checked,
  });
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
  const port = status.me.allowAllPorts
    ? Number($("editPortInput").value)
    : Number($("editPortSelect").value);
  await api("update", {
    id: editingService.id,
    port,
    rewriteLocal: $("editRewrite").checked,
    shared: $("editShared").checked,
  });
  dialog.close();
  message("配置已更新");
  await reload();
});

form("connectTcp", async () => {
  if (!connectingService) return;
  const raw = ($("connectBindPort").value || "").trim();
  const bindPort = raw === "" ? 0 : Number(raw);
  if (!Number.isInteger(bindPort) || bindPort < 0 || bindPort > 65535)
    throw new Error("本机映射端口应为 1 至 65535 或留空");
  const res = await api("connect", { id: connectingService.id, bindPort });
  dialog.close();
  message("本地 TCP 映射已就绪：" + res.bindAddr);
  await reload();
});

const timer = setInterval(
  () => {
    if (status && !dialog.open) reload();
  },
  desktop ? 4000 : 10000,
);
reload();
