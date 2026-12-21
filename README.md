<div align="center">

<img src="assets/banner.svg" alt="LinkPort Banner" width="100%" />

<br />

<h3>自托管零信任内网穿透网关 &amp; 桌面后台挂机客户端</h3>
<p>
  基于内嵌官方 <strong>FRP v0.72.1</strong> 构建的单容器私有隧道平台，只走 <strong>HTTPS 443 主动出站</strong>，强锁 <code>127.0.0.1</code> 隔离，<br />
  让你在手机或外网安全访问局域网电脑上的 Web 服务与私密 TCP 端口。
</p>

<p>
  <a href="https://github.com/zby909/link-port/actions/workflows/deploy-stacknest.yml">
    <img src="https://github.com/zby909/link-port/actions/workflows/deploy-stacknest.yml/badge.svg" alt="CI Status" />
  </a>
  <img src="https://img.shields.io/badge/Version-3.3.0-10b981?style=flat" alt="Version 3.3.0" />
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat&logo=go&logoColor=white" alt="Go 1.27+" />
  <img src="https://img.shields.io/badge/FRP-v0.72.1-0ea5e9?style=flat" alt="FRP v0.72.1" />
  <img src="https://img.shields.io/badge/Docker-scratch%20%7C%20linux%2Famd64-2496ED?style=flat&logo=docker&logoColor=white" alt="Docker scratch" />
  <img src="https://img.shields.io/badge/Desktop-Windows%20Tray%20%7C%20Linux-6366f1?style=flat" alt="Desktop Platforms" />
</p>

<p>
  <a href="#为什么做-linkport">简介</a> ·
  <a href="#核心特性">核心特性</a> ·
  <a href="#工作原理">工作原理</a> ·
  <a href="#与常见方案对比">方案对比</a> ·
  <a href="#快速部署">快速部署</a> ·
  <a href="#桌面端使用指南">桌面端使用</a> ·
  <a href="#安全模型与信任边界">安全模型</a> ·
  <a href="#项目结构与本地开发">开发构建</a>
</p>

</div>

---

## 为什么做 LinkPort？

在日常开发和运维中，经常会遇到这样的需求：下班后想用手机浏览器看一眼公司电脑上跑着的前后端本地项目，或者在外面安全连回内网机器的 SSH / 数据库。

传统做法往往各有痛点：
- **传统 VPN**：手机/临时设备必须装客户端并导入配置，连上后往往把整片公司局域网暴露出去，且极易撞公司防火墙；
- **裸跑开源 FRP**：需要手动维护配置文件、自己搭鉴权层与 TLS，端口一旦暴露极易被公网扫描，也没有顺手的桌面后台管理；
- **第三方免费穿透**：域名随机变化、限速严重、缺少私有成员权限控制与实时熔断能力。

**LinkPort** 把**私有身份控制面 + 内嵌 `frps` + 独立子域名鉴权网关 + 桌面端托盘程序**整合为一个无外部依赖的 `scratch` 容器镜像与单文件桌面客户端：

- **外网访问 Web 零客户端**：手机或任意电脑直接用浏览器打开专属 HTTPS 子域名，登录一次即可访问，同时原生支持 WebSocket 与 SSE 流式输出；
- **只开本机小口，不连累公司内网**：硬性只允许转发 `127.0.0.1:<port>`，绝不成为横向扫描局域网的跳板；
- **纯 443 出站穿透**：全部控制与隧道流量均走标准 HTTPS / WSS，不需要公司公网 IP、无需路由器端口映射。

---

## 核心特性

| 模块 | 能力亮点 |
| --- | --- |
| **独立子域名 HTTP 网关** | 自动按成员短用户名与服务名分配 `https://lp-<handle>-<alias>.example.com/`，避免成员撞名；支持私有/团队共享、SSO 隔离 Cookie、Safari/iOS Vite `crossorigin` 兼容重写 |
| **弱网加速与流式透传** | 客户端内嵌内存 HTTP Gzip 插件与调优 `yamux` 多路复用，显著提升公网链路大体积前端资源加载速度；自动跳过流式 SSE / chunked 响应与上游 `no-store` 敏感文档 |
| **私密 TCP 映射（STCP）** | 基于 `stcp` over `wss`（443 端口），公网**零裸端口暴露**；支持 SSH、RDP、MySQL、PostgreSQL、Redis 等任意 TCP 协议，连接级鉴权（`OpNewUserConn`） |
| **Windows 系统托盘后台挂机** | 无黑框原生 GUI、单实例防重复启动、左键唤起控制台、右键托盘菜单（重连 / 暂停 / 开机自启 / 检查更新 / 退出）、开机静默最小化（`-minimized`）与系统休眠唤醒自动恢复 |
| **DPAPI 设备绑定与跨实例隔离** | Windows 当前用户 DPAPI 加密持久化设备凭证；网络波动、12 小时会话过期及服务端重启后自动恢复已批准的后台隧道；`InstanceID` 机制隔离新实例/恢复实例，防止误挂旧端口 |
| **事务化在线检查更新** | 禁用重定向的受鉴权 HTTPS 拉取构建期只读 `/downloads/manifest.json`，强绑定目标版本与 SHA-256、核验 PE/ELF `amd64` 架构与文件身份；经事务回执 + 启动就绪握手原子替换，异常自动回滚 |
| **精细账号权限与即时熔断** | 邀请制成员管理（所有成员可自由配置 `127.0.0.1` 任意端口 `1–65535`）、成员自助改密（可一键踢掉其他会话与设备）、管理员一次性重置码、高危操作 15 分钟二次提权；停服/删服务/吊销设备**先在内存秒级断流再落盘** |

---

## 工作原理

LinkPort 的核心思想是**将「外网无法直连内网」反转为「内网桌面端主动向外建立常驻 HTTPS 隧道，公网网关鉴权后居中转发」**：

```mermaid
flowchart LR
    subgraph External["外网访问端"]
        Browser["手机 / 外部浏览器 · HTTPS + Cookie 鉴权"]
        Visitor["外网 LinkPort 桌面端 · 127.0.0.1 映射端口"]
    end

    subgraph Cloud["公网服务端（单容器 Portal）"]
        Portal["HTTPS 网关 & 控制面 · 内嵌 frps"]
    end

    subgraph Intranet["受限局域网电脑（无需公网 IP / 端口映射）"]
        Desk["LinkPort 桌面端 · frpc + Gzip + DPAPI"]
        WebApp["本机 Web 服务 · 127.0.0.1:4318"]
        TcpApp["本机 TCP 服务 · 127.0.0.1:5432"]
    end

    Browser -- "HTTPS *.example.com" --> Portal
    Visitor -- "WSS :443 (STCP 加密中继)" --> Portal
    Desk -- "主动出站长连接 WSS :443" --> Portal
    Desk -- "仅限回环转发" --> WebApp
    Desk -- "仅限回环转发" --> TcpApp
```

1. **主动出站建隧道**：局域网电脑上的 LinkPort 桌面端向公网服务端申请短期租约与一次性 FRP 凭证，主动建立常驻 `WSS :443` 多路复用长连接。
2. **HTTP 逐请求鉴权转发**：手机访问 `https://lp-<handle>-<alias>.example.com/` 时，公网网关先校验子域名隔离 Cookie（`__Host-lp-app`）、主会话状态、成员权限与租约有效性，剥离内部 Cookie 后再经该长连接向桌面端取回 `127.0.0.1:<port>` 的响应。
3. **私密 TCP 端到端中继**：访问端桌面端通过短期 `VisitorGrant`（独立 `SecretKey`）对接公网 STCP 中继，把远端 `127.0.0.1` 端口映射为本机回环端口，公网不暴露任何裸 TCP 端口。

---

## 与常见方案对比

| 对比维度 | **LinkPort** | 传统 VPN（OpenVPN / WireGuard） | Mesh VPN（Tailscale / ZeroTier） | 裸跑开源 FRP |
| --- | --- | --- | --- | --- |
| **网络暴露面** | 仅暴露显式启用的 `127.0.0.1` 单端口 | 往往暴露整片内网网段 | 虚拟局域网（需额外配置 ACL） | 易误配暴露内网或公网裸端口 |
| **HTTP 访问门槛** | **浏览器直达，零客户端** | 必须安装并配置 VPN 客户端 | 访问方与被访方均需安装客户端 | 无内置登录门禁，通常公网裸奔 |
| **公司防火墙穿透** | **纯 443 HTTPS 出站，极易穿透** | 常需 UDP / 公网端口，易被拦截 | 强（NAT 打洞 + 中继） | 需自行配 TLS/WS 伪装 |
| **成员管理与秒级断流** | 内置控制台、邀请制、实时掐断活流 | 依赖企业网关 / 证书吊销 | 依赖控制台 ACL | 需手动改配置并重启 |
| **传输路径** | 经自托管公网服务端中转 | 经 VPN 网关中转 | 优先 P2P 直连（低延迟） | 经 `frps` 中转 |

---

## 快速部署

服务端以最小化 `scratch` 容器运行（非 root UID `65532`，镜像内 `/portal` 与 `/downloads` 为 `0:0` 只读），内置配套的 Windows / Linux 桌面端下载包与 `manifest.json`。

### 第一步：准备域名与管理员密钥摘要

1. 将一个泛域名指向你的网关入口（例如 `portal.example.com` 与 `*.example.com` 或 `lp-*.example.com`，并开启 HTTPS）。
2. 生成高熵管理员明文密钥并计算其 **64 位小写 SHA-256 摘要**（服务端仅保存摘要，绝不落盘明文）：

```bash
# Linux / macOS
ADMIN_KEY="$(openssl rand -hex 32)"
echo "管理员明文密钥（妥善保存用于登录）: $ADMIN_KEY"
printf '%s' "$ADMIN_KEY" | sha256sum | awk '{print $1}'
```

```powershell
# Windows PowerShell
$bytes = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$key = ([BitConverter]::ToString($bytes) -replace '-','').ToLower()
Write-Host "管理员明文密钥（妥善保存用于登录）: $key"
([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($key))) -replace '-','').ToLower()
```

### 第二步：启动服务端

#### 方式 A：标准 Docker 部署（搭配 Nginx / Caddy / Cloudflare Tunnel 终结 HTTPS）

```bash
docker run -d \
  --name linkport \
  --restart unless-stopped \
  -p 127.0.0.1:3000:3000 \
  -v linkport-data:/app/data \
  -e LINKPORT_ADMIN_SHA256="<64位小写SHA-256>" \
  -e LINKPORT_BASE="https://portal.example.com" \
  -e LINKPORT_DOMAIN_BASE="example.com" \
  -e LINKPORT_DOMAIN_PREFIX="lp-" \
  ghcr.io/zby909/link-port:latest
```

> [!TIP]
> 反向代理层需将原始 `Host` 头透传给容器的 `3000` 端口，并开启 WebSocket 升级支持（`Upgrade` / `Connection`），同时关闭响应缓冲以确保 SSE / WebSocket 实时流正常透传。

#### 方式 B：StackNest 一键容器部署

| 配置项 | 推荐值 |
| --- | --- |
| 镜像地址 | `ghcr.io/zby909/link-port:latest`（或固定 `@sha256:...` 摘要，国内网络可加代理前缀） |
| 容器端口 | `3000` |
| HTTP 健康检查路径 | `/healthz` |
| 持久化目录 | `/app/data`（UID `65532` 可写，保存 `state.json`） |
| 内存建议 | `256–512 MiB` |
| 域名管理 | 绑定动态前缀 `lp-`（分配 `https://lp-<handle>-<alias>.<domain>/`） |

<details>
<summary>使用 Cloudflare Worker 边缘转发接入（可选兼容方案）</summary>

若反向代理平台不支持动态泛域名前缀，可部署仓库内的 [deploy/cloudflare-worker.mjs](deploy/cloudflare-worker.mjs)，并在 Worker 与容器环境变量中配置一致的 `LINKPORT_EDGE_KEY`（至少 32 字符随机密钥）。

</details>

### 环境变量参考

| 变量 | 必填 | 默认值 | 说明 |
| --- | :---: | --- | --- |
| `LINKPORT_ADMIN_SHA256` | 是 | — | 管理员明文密钥的 64 位小写 SHA-256 摘要 |
| `LINKPORT_BASE` | 推荐 | — | 控制台完整 HTTPS Origin，如 `https://portal.example.com` |
| `LINKPORT_DOMAIN_BASE` | 否 | 从 `LINKPORT_BASE` 推导 | 隧道子域名根域，如 `example.com` |
| `LINKPORT_DOMAIN_PREFIX` | 否 | `lp-` | 动态域名前缀（填 `-` 可置空） |
| `LINKPORT_DOMAIN_SUFFIX` | 否 | 空 | 可选域名后缀 |
| `LINKPORT_EDGE_KEY` | 否 | 空 | 仅 Cloudflare Worker 边缘转发模式必填（≥ 32 字符） |
| `LINKPORT_DATA` | 否 | `/app/data` | 持久化状态文件目录（容器默认 `/app/data`） |
| `PORT` | 否 | `3000` | 容器内 HTTP 监听端口 |

---

## 桌面端使用指南

### 1. 管理员邀请成员
1. 浏览器打开控制台 `LINKPORT_BASE`，使用账号 `admin` 与管理员明文密钥登录。
2. 点击 **「＋ 邀请成员」**，填写成员邮箱与可选短用户名（生成如 `lp-<短用户名>-<服务名>.example.com`），将一次性邀请码私发给成员。
3. 成员在控制台登录页切换至 **「接受邀请 / 重置密码」**，输入邮箱、邀请码并设置 ≥ 12 位密码即可激活；忘记密码时由管理员签发一次性重置码（立即切断原会话与设备，完整保留用户名与服务定义）。

### 2. 下载并后台挂机（Windows / Linux）
1. 登录控制台后，在顶部直接下载内置打包的 **`LinkPort-windows-amd64.zip`** 或 **`LinkPort-linux-amd64.zip`**，解压到固定目录（如 `D:\Tools\LinkPort\`）。
2. **Windows**：双击 `LinkPort-windows-amd64.exe`：
   - 无黑框终端窗口，常驻右下角任务栏托盘，再次双击直接唤起浏览器控制台；
   - 关闭浏览器页面后隧道继续在后台稳定挂机；
   - 右键托盘图标可一键执行：**打开控制台 / 立即重连全部 / 暂停全部隧道 / 开机自动启动 / 检查更新 / 打开日志目录 / 退出登录 / 退出**。
3. 登录时保持勾选 **「记住本机设备」**，新建服务后开启 **「后台自启」** 并点击 **「启动发布」**，后续重连、休眠唤醒与服务端重启均自动恢复。

<details>
<summary>桌面端命令行参数与环境变量</summary>

| 参数 / 环境变量 | 说明 |
| --- | --- |
| `-portal https://portal.example.com` | 指定控制台 HTTPS 地址（优先级高于 `LINKPORT_PORTAL` 环境变量） |
| `-minimized` | 静默启动至系统托盘，不自动弹出浏览器（Windows 开机自启默认携带） |
| `-no-open` | 启动时不自动拉起浏览器（Linux 端会在终端输出 30 秒内有效的一次性启动链接） |

</details>

### 3. 外网访问服务
- **Web 应用**：手机或任意电脑浏览器直接打开服务专属子域名，完成控制台登录后即可访问。
- **纯 TCP 服务（SSH / 数据库 / RDP）**：在外网电脑运行同一个 LinkPort 桌面端 → 切换至 **「远程 TCP 接入」** → 点击 **「建立本地映射」** → 客户端直连 `127.0.0.1:<映射端口>`。

---

## 安全模型与信任边界

### 内置安全防线
- **最小暴露面**：桌面端硬性限制只能转发 `127.0.0.1`，不提供局域网网段路由；公网不开放裸 TCP 端口。
- **强认证与会话隔离**：成员密码采用 PBKDF2-SHA256（60 万次迭代）；Cookie 强制 `__Host-` + `HttpOnly` + `Secure` + `SameSite`，且转发给本机业务前会剥离所有 LinkPort 内部 Cookie；敏感管理变更触发 15 分钟二次密码提权（`REAUTH_REQUIRED`）。
- **本机控制台防护**：桌面端本地 HTTP 控制台仅监听 `127.0.0.1` 随机端口，采用 30 秒一次性启动票据换取 `X-Desk` 会话令牌（32 上限 LRU），校验 `Host` / `Origin` / `Sec-Fetch-Site`，防御跨站 CSRF 与 DNS Rebinding；前端 CSP 严格禁止 `style-src 'unsafe-inline'` 与内联脚本。
- **优先断流的持久化架构**：管理员停服、成员删服务、吊销设备或改密踢其他设备时，先在内存立即取消活跃请求上下文并断开 FRP 连接，再原子落盘与目录 `fsync`（磁盘故障时通过退避重试与管理员持久化告警兜底）。
- **事务化安全更新**：目标级文件锁 + 非继承 `runner.lock` + 解压二进制独立 SHA-256 与文件身份校验 + `staged → swapping → applied → committed` 状态机 + 失败自动回滚，绝不误删用户自建 `.old` / `.failed` 文件。

> [!NOTE]
> **信任边界说明**
> 1. **自托管服务端即信任根**：HTTP 流量在公网服务端解密鉴权后转发，在线自更新依赖「HTTPS 传输安全 + 只读容器镜像内构建期 SHA-256 清单」（当前未启用离线 Ed25519 私钥签名）。
> 2. **应用层安全由目标服务负责**：通过网关鉴权的已授权成员可直接访问对应 `127.0.0.1:<port>`，暴露高危调试服务时请谨慎开启「团队共享」。
> 3. **首次从 `3.2.x` 升级至 `3.3.0`**：该次替换由旧版更新器执行，可能遗留无回执的 `.old` 文件，新版不会自动猜测删除，确认正常运行后手动删除即可。

---

## 项目结构与本地开发

```text
link-port/
├── cmd/
│   ├── portal/          # 公网单容器服务端入口（HTTP 网关 + 控制面 + 内嵌 frps）
│   ├── desk/            # 跨平台桌面端入口（Windows 原生系统托盘 / Linux CLI）
│   └── roster/          # 管理员加密备份与恢复 CLI（LPB1 格式）
├── internal/
│   ├── contract/        # 前后端共享数据模型、错误码、版本号与严格 SemVer 校验
│   ├── control/         # 控制面（鉴权、租约、设备、持久化状态机、子域网关、恢复）
│   ├── credential/      # Windows DPAPI 设备凭证加密存储
│   ├── desktop/         # 桌面后台协调器、本地控制台 API、事务化自更新器
│   ├── tunnel/          # 内嵌 FRP 服务端/客户端封装、客户端 Gzip 插件、yamux 调优
│   └── web/             # 内嵌零依赖原生 Web 控制台（HTML / CSS / JS）
├── deploy/              # Cloudflare Worker 兼容转发脚本
├── Dockerfile           # 多阶段构建（scratch 运行镜像 + 桌面包与只读 manifest.json）
└── .github/workflows/   # Ubuntu (-race) + Windows 双平台验证与 GHCR 自动构建
```

<details>
<summary>本地测试、跨平台构建与配置备份恢复命令</summary>

```bash
# 格式化、语法检查、静态分析与全量测试
gofmt -l cmd internal
node --check internal/web/ui/app.js
go vet ./...
go test -v -count=1 ./...

# 构建服务端与桌面端
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w"              -o portal                     ./cmd/portal
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o LinkPort-windows-amd64.exe ./cmd/desk
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w"              -o LinkPort-linux-amd64       ./cmd/desk

# 构建 Docker 镜像
docker build --platform linux/amd64 -t linkport:3.3.0 .

# 管理员加密配置备份与恢复（导出成员、服务定义、策略与日志，不含密码与设备凭证）
go run ./cmd/roster -url https://portal.example.com -key-file ADMIN_KEY -archive backup.lpb save
go run ./cmd/roster -url https://portal.example.com -key-file ADMIN_KEY -archive backup.lpb -out invites.txt restore
```

</details>
