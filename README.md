<div align="center">

<img src="assets/banner.svg" alt="LinkPort Banner" width="100%" />

<br />

<h3>自托管零信任内网穿透网关 &amp; 跨平台后台桌面端</h3>
<p>
  基于内嵌官方 <strong>FRP v0.72.1</strong> 构建的单容器私有隧道平台，只走 <strong>HTTPS 443 主动出站</strong>，强锁 <code>127.0.0.1</code> 隔离。<br />
  让你在手机或外网浏览器零客户端直达局域网 Web 服务，并安全接入私密 TCP 端口。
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
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-f59e0b?style=flat" alt="MIT License" />
  </a>
</p>

<p>
  <a href="#界面预览">界面预览</a> ·
  <a href="#核心特性">核心特性</a> ·
  <a href="#跨平台支持">跨平台支持</a> ·
  <a href="#工作原理">工作原理</a> ·
  <a href="#方案对比">方案对比</a> ·
  <a href="#快速部署">快速部署</a> ·
  <a href="#桌面端上手">桌面端上手</a> ·
  <a href="#安全模型">安全模型</a> ·
  <a href="#开发与构建">开发与构建</a>
</p>

</div>

---

## 为什么做 LinkPort？

想在手机或外网访问公司内网电脑上的本地 Web 项目、SSH 或数据库时，传统 VPN 往往要装客户端且容易暴露整片内网网段，裸跑 FRP 缺少统一登录与断流熔断，第三方免费穿透又域名随机且限速。

**LinkPort** 将**邀请制控制台 + 内嵌 `frps` + 子域名鉴权网关 + 跨平台桌面端**收拢为一个零外部依赖的 `scratch` 镜像与单文件客户端：

- **Web 访问零客户端**：手机或电脑浏览器直达专属 HTTPS 子域名，登录一次即可访问，完整支持 API、WebSocket 与 SSE；
- **硬锁 `127.0.0.1` 隔离**：仅转发明确启用的本机回环端口，绝不暴露局域网其他主机；
- **纯 443 出站**：控制面与隧道全走标准 HTTPS / WSS，无需公网 IP 或路由器端口映射。

---

## 界面预览

<p align="center">
  <img src="assets/preview.svg" alt="LinkPort 3.5.0 桌面端控制台、端口实时探活、一键诊断与手机扫码访问预览" width="100%" />
</p>

- **端口实时探活**：区分「隧道在线 · 端口可达」与「端口未监听」，本机服务没启动时一眼看出原因；
- **纯本地扫码直达**：点击「扫码」在本地零依赖生成 SVG 二维码，手机扫一扫跳转专属子域（仍走统一登录鉴权）；
- **一键连接诊断**：逐项核验控制台认证、FRP 心跳与回环端口耗时，支持复制严格白名单脱敏的排障摘要。

---

## 核心特性

| 能力 | 要点 |
| --- | --- |
| **独立子域网关 & 手机即用** | 自动分配 `https://lp-<handle>-<alias>.example.com/` 防撞名；支持私有/共享访问、SSO 隔离 Cookie、Safari/iOS 兼容重写、客户端内嵌 Gzip 与 `yamux` 调优；统一严格 CSP 移动端错误页（`502`/`503` 区分浏览器与 API） |
| **私密 TCP 映射（STCP）** | 基于 `stcp` over `wss`（443），公网**零裸端口暴露**；连接级鉴权（`OpNewUserConn`），支持 SSH / RDP / 数据库等任意 TCP 协议；固定端口自动恢复校验远端目标所有者与端口 |
| **本机探活 & 一键诊断** | Web 服务自动低频探活 `127.0.0.1:<port>`，TCP 服务按需手动诊断；内置连接体检面板与脱敏摘要复制，并标明每项服务的发布设备来源 |
| **休眠唤醒 & 幂等恢复** | 自动感知系统休眠唤醒与断网重连，结合 `RequestID` 租约幂等恢复，避免电脑合盖醒来后隧道假在线 |
| **事务化在线自更新** | 鉴权拉取构建期只读 `manifest.json`，校验版本、SHA-256 与 PE / ELF / Mach-O 64 位结构；带事务回执、目标锁、备份与启动就绪握手，异常时自动回滚 |
| **邀请制管理 & 秒级熔断** | 成员自助配置 `127.0.0.1:1–65535` 端口、自助改密与一次性重置码；高危操作需 15 分钟二次提权；停服、删服务或吊销设备**先秒级掐断活流再落盘** |

---

## 跨平台支持

| 维度 | Windows x64 | macOS (Apple Silicon & Intel) | Linux x64 |
| --- | --- | --- | --- |
| **运行形态** | 无黑框原生任务栏托盘常驻 | 后台进程 + 二次启动单实例唤醒控制台 | 单文件 CLI 进程 |
| **本机凭据保护** | 当前用户 DPAPI 加密存储 | 系统 Keychain（`security -i` stdin 写入） | 仅驻留进程内存 |
| **开机静默自启** | `HKCU\...\Run` 开关一键管理 | `~/Library/LaunchAgents` 一键管理 | 手动或自行配 systemd |
| **探活 / 诊断 / 扫码 / 唤醒恢复** | 支持 | 支持 | 支持 |
| **事务化在线自更新** | 支持（PE64 校验 + 备份回滚） | 支持（Mach-O 64 校验 + 无空窗回滚） | 支持（ELF64 校验 + 无空窗回滚） |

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
2. **HTTP 逐请求鉴权**：外网浏览器访问专属子域时，网关校验子域 Cookie（`__Host-lp-app`）、会话、权限与租约，剥离内部 Cookie 后再经长连接转发至本机服务。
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

镜像基于 `scratch`（非 root UID `65532`，`/portal` 与 `/downloads` 只读），内置四平台客户端压缩包与只读 `manifest.json`。

### 1. 准备泛域名与管理员密钥摘要

将 `portal.example.com` 及泛域名 `*.example.com`（若使用 StackNest 等前缀路由平台，绑定 `lp-` 动态前缀即可）指向反向代理并启用 HTTPS，然后生成管理员密钥及其 **64 位小写 SHA-256 摘要**（服务端只存摘要）：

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

**Docker 部署**（前置 Nginx / Caddy / Cloudflare Tunnel 终结 HTTPS，需透传 `Host` 与 WebSocket `Upgrade` 并关闭响应缓冲）：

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

**StackNest 部署**：镜像填 `ghcr.io/zby909/link-port:latest`（或固定 `@sha256:...`），容器端口 `3000`，健康检查 `/healthz`，持久化 `/app/data`，建议内存 `256–512 MiB`，域名管理绑定动态前缀 `lp-`。

<details>
<summary>完整环境变量参考 &amp; Cloudflare Worker 边缘转发方案</summary>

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

## 桌面端上手

> [!IMPORTANT]
> **自托管用户首次启动请指定目标控制台**：
> 预构建客户端内置默认控制台地址。连接**自建服务端**时，首次运行请携带 `-portal https://portal.example.com`（或设置 `LINKPORT_PORTAL` 环境变量），并在登录页顶部核对「目标控制台」无误后再输入账号密码。首次传入后会自动写入本地 `config.json`，后续双击或开机自启均会沿用你的实例。

1. **邀请成员**：管理员用 `admin` + 明文密钥登录控制台，点击 **「＋ 邀请成员」** 生成一次性邀请码；成员在登录页切换至 **「接受邀请 / 重置密码」** 设置 ≥ 12 位密码即可激活。
2. **下载并启动客户端**：登录控制台后在页面底部下载对应平台压缩包，解压到**用户私有固定目录**（切勿放在 `/tmp` 等全局可写目录）：
   - **Windows x64**（`LinkPort-windows-amd64.zip`）：双击无黑框常驻托盘，支持右键菜单、DPAPI 设备绑定、开机自启与在线更新。
   - **macOS Apple Silicon / Intel**（`LinkPort-darwin-arm64.zip` / `LinkPort-darwin-amd64.zip`，未公证独立可执行文件）：
     首次浏览器下载若遇系统拦截，在解压目录执行一次解除隔离属性：
     ```bash
     xattr -dr com.apple.quarantine ./LinkPort-darwin-arm64 && chmod +x ./LinkPort-darwin-arm64
     ```
     （Intel 机型将文件名替换为 `LinkPort-darwin-amd64`。）勾选 **「记住本机设备」** 写入系统 Keychain，开启 **「开机自启」** 自动维护 LaunchAgent 后台挂机。
   - **Linux x64**（`LinkPort-linux-amd64.zip`）：解压后直接运行，凭据仅保存于进程内存，支持 CLI 参数与在线自更新。
3. **发布、诊断与访问**：添加本机 `127.0.0.1:<port>` 服务并启动即可自动探活，异常时点击 **「诊断」** 一键排障。外网访问 **Web 应用**可点 **「扫码」** 用手机直达或直接打开专属子域；访问 **纯 TCP 服务**在外网电脑打开桌面端 → **「远程 TCP 接入」** → 连接 `127.0.0.1:<映射端口>`。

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

- **最小暴露面**：硬性仅转发 `127.0.0.1:<port>`，公网零裸 TCP 端口。
- **强认证与隔离**：PBKDF2-SHA256（60 万次迭代）密码哈希；`__Host-` + `HttpOnly` + `Secure` + `SameSite` 隔离 Cookie 并在转发前剥离；高危管理操作需 15 分钟二次密码提权（`REAUTH_REQUIRED`）。
- **本机凭据与控制台防护**：Windows DPAPI / macOS Keychain / Linux 进程内存隔离；本地控制台仅监听 `127.0.0.1` 随机端口，采用 30 秒一次性启动票据、`X-Desk` 会话令牌与严格 CSP / `Origin` / `Sec-Fetch-Site` 校验；二维码仅编码正式 HTTPS 根地址，绝不含票据或凭据。
- **先断流后落盘**：停服、删服务、吊销设备或改密踢人时先在内存秒级掐断活流再原子落盘，配合 `InstanceID` 防止实例重建误挂旧端口。
- **事务化在线自更新**：基于 HTTPS + 构建期只读清单校验版本、SHA-256 与目标平台 64 位二进制结构，通过事务回执、目标锁与启动就绪握手实现安全替换与自动回滚。

<details>
<summary>深入：凭据清理机制、事务化自更新细节与信任边界</summary>

- **Fail-Closed 凭据清理**：macOS 凭据经 `/usr/bin/security -i` 标准输入写入（不经命令行参数传递）；登出或解绑时先持久化防恢复意图并立即断开隧道再清理凭据，即使持久后端临时不可用也绝不误删防恢复标记，清理失败将后台重试并在界面持续告警。
- **回环探活边界**：本机端口探测严格只拨号已授权回环目标，拒绝探测桌面控制台与远程 TCP 映射端口。
- **自更新回滚细节**：校验 PE / ELF / Mach-O 64 位头、入口指令及 Apple Silicon 签名段范围，并拒绝在全局可写目录执行替换；采用独立事务回执、目标锁与非继承 `runner.lock`。POSIX 先备份后原子替换；Windows 若在替换瞬间断电导致主程序缺失，直接运行同目录 `.linkport-tx-*-backup.exe` 即可自动校验并恢复原程序；文件状态不明时保留备份供人工恢复。
- **信任边界**：
  1. **服务端即信任根**：HTTP 流量在自托管服务端鉴权后转发；在线自更新依赖 HTTPS 传输与只读镜像内构建期 SHA-256 清单（桌面端为未公证独立可执行文件，当前未启用离线私钥签名，Mach-O 检查属于必要结构校验而非 Apple 公证签名校验）。
  2. **本地 OS 用户边界**：Windows DPAPI 与 macOS Keychain（CLI 方案）均以当前操作系统用户为边界；同用户进程在登录态解锁期间仍可能访问系统接口或用户目录文件。
  3. **应用层边界**：通过网关鉴权的授权成员可直接访问目标 `127.0.0.1:<port>`，应用内部权限由目标服务自身负责。

</details>

---

## 开发与构建

```text
link-port/
├── assets/              # README 矢量横幅与界面预览图（SVG）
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
├── Dockerfile           # 多阶段 scratch 构建（内置四端下载包、SVG 资源校验与 manifest.json）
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

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源；构建产物中内嵌的 Go 标准库与 [frp](https://github.com/fatedier/frp) 遵循其各自开源协议（发行压缩包 `notices/` 目录内随附原始许可声明）。

