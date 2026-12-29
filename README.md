<div align="center">

<img src="assets/banner.svg" alt="LinkPort Banner" width="100%" />

<br />

<h3>自托管零信任内网穿透网关 &amp; 跨平台后台桌面端</h3>
<p>
  基于内嵌官方 <strong>FRP v0.72.1</strong> 构建的单容器私有隧道平台，只走 <strong>HTTPS 443 主动出站</strong>，强锁 <code>127.0.0.1</code> 隔离，<br />
  让你在手机或外网安全访问局域网电脑上的 Web 服务与私密 TCP 端口。
</p>

<p>
  <a href="https://github.com/zby909/link-port/actions/workflows/deploy-stacknest.yml">
    <img src="https://github.com/zby909/link-port/actions/workflows/deploy-stacknest.yml/badge.svg" alt="CI Status" />
  </a>
  <img src="https://img.shields.io/badge/Version-3.5.0-10b981?style=flat" alt="Version 3.5.0" />
  <img src="https://img.shields.io/badge/Go-1.27.4+-00ADD8?style=flat&logo=go&logoColor=white" alt="Go 1.27.4+" />
  <img src="https://img.shields.io/badge/FRP-v0.72.1-0ea5e9?style=flat" alt="FRP v0.72.1" />
  <img src="https://img.shields.io/badge/Docker-scratch%20%7C%20linux%2Famd64-2496ED?style=flat&logo=docker&logoColor=white" alt="Docker scratch" />
  <img src="https://img.shields.io/badge/Desktop-Windows%20%7C%20macOS%20%7C%20Linux-6366f1?style=flat" alt="Desktop Platforms" />
</p>

<p>
  <a href="#核心特性">核心特性</a> ·
  <a href="#工作原理">工作原理</a> ·
  <a href="#方案对比">方案对比</a> ·
  <a href="#快速部署">快速部署</a> ·
  <a href="#桌面端使用">桌面端使用</a> ·
  <a href="#安全模型">安全模型</a> ·
  <a href="#开发与构建">开发与构建</a>
</p>

</div>

---

## 为什么做 LinkPort？

想在手机或外网访问公司内网电脑上的本地 Web 项目或 SSH / 数据库时，传统 VPN 要装客户端且容易暴露整片内网网段，裸跑 FRP 缺少统一登录与熔断，免费穿透又域名随机且限速。

**LinkPort** 将**邀请制控制台 + 内嵌 `frps` + 子域名鉴权网关 + 跨平台桌面端**整合为一个零外部依赖的 `scratch` 镜像与单文件客户端：
- **访问 Web 零客户端**：浏览器直达专属 HTTPS 子域名，登录一次即可访问，完整支持 API、WebSocket 与 SSE；
- **硬锁 `127.0.0.1` 隔离**：仅转发明确启用的本机回环端口，绝不暴露局域网其他主机；
- **纯 443 出站**：控制面与隧道全走标准 HTTPS / WSS，无需公网 IP 或路由器端口映射。

---

## 核心特性

| 模块 | 能力亮点 |
| --- | --- |
| **独立子域网关 & 手机即用** | 按成员短用户名自动分配 `https://lp-<handle>-<alias>.example.com/` 防撞名；支持私有/共享访问、SSO 隔离 Cookie、Safari/iOS `crossorigin` 兼容重写、纯本地零依赖 SVG 扫码直达、统一严格 CSP 移动端错误页（`502`/`503` 自动区分浏览器与 API，保留本地应用原始错误）；客户端内嵌内存 Gzip + 调优 `yamux` 多路复用 |
| **私密 TCP 映射（STCP）** | 基于 `stcp` over `wss`（443），公网**零裸端口暴露**；连接级鉴权（`OpNewUserConn`），支持 SSH、RDP、数据库等任意 TCP 协议；固定端口自动恢复绑定远端目标所有者与端口，目标变更需重新确认 |
| **跨平台后台桌面端** | **Windows**：原生任务栏托盘、DPAPI 加密凭据、HKCU 开机静默自启；**macOS（Apple Silicon & Intel）**：Keychain 凭据存储、`LaunchAgent` 登录后台自启、单实例唤醒控制台；**Linux**：单文件 CLI（内存凭据）。全平台支持休眠唤醒检测、`RequestID` 租约幂等恢复、发布设备来源识别 |
| **本机端口探活 & 一键诊断** | 桌面端轻量回环探测 `127.0.0.1:<port>`（Web 自动低频探活，TCP 按需手动诊断），区分「隧道在线 · 端口可达」与「端口未监听」；内置连接诊断面板与白名单脱敏摘要一键复制 |
| **事务化在线自更新** | 受鉴权无重定向拉取构建期只读 `/downloads/manifest.json`，校验目标版本、SHA-256 与 PE / ELF / Mach-O 64 位必要结构；经事务回执、目标锁、备份及启动就绪握手原子替换，确认归属的替换异常或新版启动失败时尝试自动回滚 |
| **精细权限与秒级熔断** | 邀请制成员管理（成员可自由配置 `127.0.0.1` 任意端口 `1–65535`）、自助改密、一次性重置码、高危操作 15 分钟二次提权；停服/删服务/吊销设备**先在内存秒级掐断活流再落盘** |

---

## 工作原理

将「外网无法直连内网」反转为**内网桌面端主动向外建立常驻 WSS 长连接，公网网关逐请求鉴权后转发**：

```mermaid
flowchart LR
    subgraph External["外网访问端"]
        Browser["手机 / 浏览器 · HTTPS + Cookie"]
        Visitor["外网桌面端 · 127.0.0.1 映射端口"]
    end

    subgraph Cloud["公网服务端（单容器 Portal）"]
        Portal["HTTPS 网关 & 控制面 · 内嵌 frps"]
    end

    subgraph Intranet["局域网电脑（纯 443 出站）"]
        Desk["LinkPort 桌面端 · frpc + 本机凭据隔离"]
        WebApp["本机 Web · 127.0.0.1:4318"]
        TcpApp["本机 TCP · 127.0.0.1:5432"]
    end

    Browser -- "HTTPS *.example.com" --> Portal
    Visitor -- "WSS :443 (STCP)" --> Portal
    Desk -- "主动出站长连接 WSS :443" --> Portal
    Desk -- "仅限回环" --> WebApp
    Desk -- "仅限回环" --> TcpApp
```

1. **主动出站建隧道**：局域网桌面端申请短期租约与一次性 FRP 凭据，建立常驻 `WSS :443` 长连接。
2. **HTTP 逐请求鉴权**：外网浏览器访问专属子域时，网关校验子域 Cookie（`__Host-lp-app`）、会话、权限与租约，剥离内部 Cookie 后再经长连接向桌面端请求本机响应。
3. **私密 TCP 中继**：外网桌面端凭短期 `VisitorGrant` 经 STCP 将远端 `127.0.0.1` 端口映射为本机回环端口，公网零裸端口。

---

## 方案对比

| 维度 | **LinkPort** | 传统 VPN | Mesh VPN（Tailscale 等） | 裸跑开源 FRP |
| --- | --- | --- | --- | --- |
| **暴露面** | 仅显式启用的 `127.0.0.1` 单端口 | 常暴露整片内网网段 | 虚拟局域网（需配 ACL） | 易误配暴露内网或公网裸端口 |
| **访问 Web 门槛** | **浏览器直达，零客户端** | 需安装并配置客户端 | 访问方与被访方均需客户端 | 无内置门禁，默认裸奔 |
| **防火墙穿透** | **纯 443 HTTPS 出站** | 常需 UDP / 公网端口 | NAT 打洞 + 中继 | 需自行伪装 TLS / WS |
| **管理与断流** | 内置控制台、邀请制、秒级掐断活流 | 依赖网关 / 证书吊销 | 依赖控制台 ACL | 手动改配置并重启 |

---

## 快速部署

镜像基于 `scratch`（非 root UID `65532`，`/portal` 与 `/downloads` 只读），内置 Windows / macOS（Apple Silicon & Intel）/ Linux 客户端压缩包与只读 `manifest.json`。

### 1. 准备泛域名与管理员密钥摘要

将 `portal.example.com` 及泛域名 `*.example.com`（若使用 StackNest 等支持前缀路由的反向代理平台，可按平台规则绑定 `lp-` 动态前缀）指向反向代理并启用 HTTPS，然后生成管理员密钥及其 **64 位小写 SHA-256 摘要**（服务端只存摘要）：

```bash
ADMIN_KEY="$(openssl rand -hex 32)"
echo "登录密钥: $ADMIN_KEY"
# Linux:
printf '%s' "$ADMIN_KEY" | sha256sum | awk '{print $1}'
# macOS:
printf '%s' "$ADMIN_KEY" | shasum -a 256 | awk '{print $1}'
```

<details>
<summary>Windows PowerShell 生成命令</summary>

```powershell
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$key = ([BitConverter]::ToString($b) -replace '-','').ToLower()
Write-Host "登录密钥: $key"
([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($key))) -replace '-','').ToLower()
```

</details>

### 2. 启动服务端

**Docker 部署**（搭配 Nginx / Caddy / Cloudflare Tunnel 终结 HTTPS，需透传 `Host` 与 WebSocket `Upgrade` 并关闭响应缓冲）：

```bash
docker run -d --name linkport --restart unless-stopped \
  -p 127.0.0.1:3000:3000 \
  -v linkport-data:/app/data \
  -e LINKPORT_ADMIN_SHA256="<64位小写SHA-256>" \
  -e LINKPORT_BASE="https://portal.example.com" \
  -e LINKPORT_DOMAIN_BASE="example.com" \
  -e LINKPORT_DOMAIN_PREFIX="lp-" \
  ghcr.io/zby909/link-port:latest
```

**StackNest 部署**：镜像填 `ghcr.io/zby909/link-port:latest`（或固定 `@sha256:...`，国内可加代理前缀），端口 `3000`，健康检查 `/healthz`，持久化 `/app/data`，建议内存 `256–512 MiB`，域名管理绑定动态前缀 `lp-`。

<details>
<summary>环境变量参考 &amp; Cloudflare Worker 边缘转发方案</summary>

| 变量 | 必填 | 默认值 | 说明 |
| --- | :---: | --- | --- |
| `LINKPORT_ADMIN_SHA256` | 是 | — | 管理员密钥的 64 位小写 SHA-256 摘要 |
| `LINKPORT_BASE` | 推荐 | — | 控制台 HTTPS Origin，如 `https://portal.example.com` |
| `LINKPORT_DOMAIN_BASE` | 否 | 推导自 `LINKPORT_BASE` | 隧道子域名根域，如 `example.com` |
| `LINKPORT_DOMAIN_PREFIX` | 否 | `lp-` | 动态子域前缀（填 `-` 置空） |
| `LINKPORT_DOMAIN_SUFFIX` | 否 | 空 | 可选域名后缀 |
| `LINKPORT_EDGE_KEY` | 否 | 空 | 仅 Cloudflare Worker 转发模式必填（≥ 32 字符） |
| `LINKPORT_DATA` | 否 | `/app/data` | 状态文件持久化目录 |
| `PORT` | 否 | `3000` | 容器内 HTTP 监听端口 |

若反向代理平台不支持动态泛域名前缀，可部署 [deploy/cloudflare-worker.mjs](deploy/cloudflare-worker.mjs) 并配置一致的 `LINKPORT_EDGE_KEY`。

</details>

---

## 桌面端使用

> [!IMPORTANT]
> **自托管用户必读（指定目标控制台）**：
> 预构建的通用客户端内置默认控制台地址。使用**自行部署的 LinkPort 服务端**时，首次运行请务必通过 `-portal https://portal.example.com`（或 `LINKPORT_PORTAL` 环境变量）指向你自己的实例，并在桌面端登录页顶部核对「目标控制台」地址无误后再输入账号密码。使用 `-portal` 启动一次后，目标地址会自动保存到本地 `config.json`，后续直接双击启动或开机自启均会继续连接你的实例。

1. **邀请成员**：管理员用 `admin` + 明文密钥登录控制台，点击 **「＋ 邀请成员」** 生成一次性邀请码；成员在登录页切换至 **「接受邀请 / 重置密码」** 设置 ≥ 12 位密码即可激活。
2. **下载并启动客户端**：登录控制台后在页面底部下载对应平台压缩包并解压到用户私有固定目录（切勿放在 `/tmp` 等全局可写目录）：
   - **Windows x64**（`LinkPort-windows-amd64.zip`）：双击即无黑框常驻任务栏托盘，支持右键菜单、DPAPI 设备绑定、开机静默自启与在线自更新。
   - **macOS Apple Silicon / Intel**（`LinkPort-darwin-arm64.zip` / `LinkPort-darwin-amd64.zip`，纯 Go 独立未公证可执行文件）：
     - 首次经浏览器下载若遇系统未公证提示，在解压目录执行一次解除隔离属性：
       ```bash
       xattr -dr com.apple.quarantine ./LinkPort-darwin-arm64 && chmod +x ./LinkPort-darwin-arm64
       ```
       （Intel 机型将文件名替换为 `LinkPort-darwin-amd64`。）
     - 登录勾选 **「记住本机设备」** 即写入 macOS **Keychain**；开启 **「开机自启」** 自动维护 `~/Library/LaunchAgents/top.linkport.desk.plist` 登录后静默后台挂机；后台运行期间再次运行程序会自动唤起浏览器控制台，并支持在线检查更新。
   - **Linux x64**（`LinkPort-linux-amd64.zip`）：解压后直接运行，凭据仅保存在当前进程内存（活跃隧道断网时由内嵌 FRP 重连，租约失效或进程重启后需重新登录），支持命令行参数与在线自更新。
3. **发布、诊断与访问**：在需要暴露服务的电脑添加服务并启动（桌面端自动检测本机 Web 端口是否监听，点击 **「诊断」** 可查看链路状态并复制脱敏摘要）。外网访问 **Web 应用**可直接点击 **「扫码」** 用手机扫描纯本地生成的二维码或打开专属子域（仍需统一登录鉴权）；访问 **纯 TCP 服务**在外网电脑运行桌面端 → **「远程 TCP 接入」** → 连接 `127.0.0.1:<映射端口>`。

<details>
<summary>桌面端命令行参数</summary>

| 参数 | 说明 |
| --- | --- |
| `-portal https://portal.example.com` | 指定控制台 HTTPS 地址（优先于 `LINKPORT_PORTAL` 环境变量，并自动持久化到 `config.json`） |
| `-minimized` | 静默后台启动，不弹出浏览器（Windows / macOS 开机自启默认携带） |
| `-no-open` | 启动时不自动打开浏览器 |

</details>

---

## 安全模型

- **最小暴露面**：硬性仅转发 `127.0.0.1:<port>`，公网不开放裸 TCP 端口。
- **强认证与隔离**：PBKDF2-SHA256（60 万次迭代）密码哈希；`__Host-` + `HttpOnly` + `Secure` + `SameSite` 隔离 Cookie 且转发前剥离内部 Cookie；敏感管理操作需 15 分钟二次密码提权（`REAUTH_REQUIRED`）。
- **本机凭据保护与控制台防护**：Windows 使用当前用户 DPAPI，macOS 通过系统 Keychain 保存设备凭据，Linux 仅使用进程内存。macOS 凭据经 `/usr/bin/security -i` 标准输入写入，不通过命令行参数传递；登出或解绑时先持久化防恢复意图并立即断开隧道再清理凭据，即使持久后端临时不可用也绝不误删防恢复标记，清除失败将后台重试并在界面持续告警。本地控制台仅监听 `127.0.0.1` 随机端口，采用 30 秒一次性启动票据、`X-Desk` 会话令牌与严格 CSP / `Origin` / `Sec-Fetch-Site` 校验；本机端口探测严格只拨号已授权回环目标并拒绝探测控制台与 TCP 映射端口；二维码仅编码正式 HTTPS 根地址，绝不含票据或凭据。
- **先断流后落盘**：停服、删服务、吊销设备或改密踢人时先在内存秒级断连再原子落盘，搭配 `InstanceID` 防止实例重建误挂旧端口。
- **事务化在线自更新**：通过 HTTPS 获取受鉴权的构建期只读清单，校验版本、SHA-256 与目标平台二进制必要结构（PE / ELF / Mach-O 64 位头、入口指令及 Apple Silicon 签名段范围），并拒绝在全局可写目录执行替换。更新采用独立事务回执、目标锁、非继承 `runner.lock`、备份及启动就绪握手；检测到可确认归属的替换异常或新版启动失败时尝试自动回滚（POSIX 采用无空窗先备份后替换；Windows 若在替换瞬间断电导致主程序缺失，可直接运行同目录 `.linkport-tx-*-backup.exe` 自动校验并恢复原程序）；文件状态不明时保留备份供人工恢复。

> [!NOTE]
> **信任边界**：
> 1. **服务端即信任根**：HTTP 流量在自托管服务端鉴权后转发；在线自更新基于 HTTPS 传输 + 只读容器镜像内构建期 SHA-256 清单（桌面端为未公证独立可执行文件，当前未启用离线私钥签名，Mach-O 检查属于必要结构校验而非 Apple 公证签名校验）。
> 2. **本地操作系统用户边界**：Windows DPAPI 与 macOS Keychain（CLI 方案）均以**当前操作系统用户**为信任边界；同用户进程在登录态解锁期间仍可能调用系统接口或修改用户私有目录文件。若设备解绑或本地凭据清除失败，请根据页面提示解锁钥匙串并在控制台确认设备状态。
> 3. **应用层边界**：通过网关鉴权的授权成员可直接访问对应 `127.0.0.1:<port>`，应用自身权限由目标服务负责。

---

## 开发与构建

```text
link-port/
├── cmd/
│   ├── portal/          # 单容器服务端入口（HTTP 网关 + 控制面 + 内嵌 frps）
│   ├── desk/            # 跨平台桌面端（Windows 托盘 / macOS LaunchAgent & 单实例 / Linux CLI）
│   └── roster/          # 管理员加密备份与恢复 CLI（LPB1 格式）
├── internal/
│   ├── contract/        # 共享模型、错误码、版本号与严格 SemVer 校验
│   ├── control/         # 控制面、子域网关、状态持久化与备份恢复
│   ├── credential/      # Windows DPAPI / macOS Keychain 本机加密凭据存储
│   ├── desktop/         # 桌面后台协调器、端口探活诊断、唤醒恢复与自更新器
│   ├── tunnel/          # 内嵌 FRP 封装、客户端 Gzip 插件、yamux 调优
│   └── web/             # 内嵌零依赖原生 Web 控制台、本地 SVG 二维码与严格 CSP 网关错误页
├── deploy/              # Cloudflare Worker 兼容转发脚本
├── Dockerfile           # 多阶段 scratch 构建（内置四端下载包、横幅校验与 manifest.json）
└── .github/workflows/   # Ubuntu (-race) + Windows + macOS 15 (arm64/intel) CI 与 GHCR 发布
```

<details>
<summary>本地测试、四端交叉编译（支持自定义默认 Portal）与备份恢复命令</summary>

```bash
# 格式化、语法检查、静态分析与全量测试
gofmt -l cmd internal
node --check internal/web/ui/qr.js && node --check internal/web/ui/app.js
go vet ./...
go test -v -count=1 ./...

# 交叉编译服务端与四平台桌面端（自托管可将 -X main.portalURL=... 改为你的控制台地址）
PORTAL_URL="https://portal.example.com"
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w"                                    -o portal                     ./cmd/portal
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui -X main.portalURL=$PORTAL_URL" -o LinkPort-windows-amd64.exe ./cmd/desk
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.portalURL=$PORTAL_URL"      -o LinkPort-darwin-arm64      ./cmd/desk
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.portalURL=$PORTAL_URL"      -o LinkPort-darwin-amd64      ./cmd/desk
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.portalURL=$PORTAL_URL"      -o LinkPort-linux-amd64       ./cmd/desk

# 构建 Docker 镜像
docker build --platform linux/amd64 -t linkport:3.5.0 .

# 管理员加密备份与恢复（导出成员、服务、策略与日志，不含密码与设备凭据）
go run ./cmd/roster -url https://portal.example.com -key-file ADMIN_KEY -archive backup.lpb save
go run ./cmd/roster -url https://portal.example.com -key-file ADMIN_KEY -archive backup.lpb -out invites.txt restore
```

</details>
