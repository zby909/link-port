# LinkPort 3.1 · 私有 FRP 隧道网关与系统托盘桌面端

LinkPort 3.1 基于 **内嵌官方 FRP（v0.72.1）** 构建单容器私有隧道网关（直接部署于 StackNest），并配套 **Windows 系统托盘后台挂机桌面端**，支持：

- **Windows 任务栏系统托盘后台挂机**：无黑框命令行窗口，单实例防重复启动（再次双击直接唤起浏览器控制台）；支持左键一键打开控制台、右键托盘菜单（打开控制台 / 立即重连 / 暂停全部 / 开机自启 / 退出）、系统休眠唤醒自动重连与开机静默最小化到托盘（`-minimized`）。
- **DPAPI 持久设备绑定与自动恢复**：登录时勾选「记住此设备」后，设备凭证经 Windows 当前用户 DPAPI 加密保存；网络波动、电脑休眠、12 小时会话过期乃至**服务端重启**后，已开启「后台自启」的隧道会自动无缝恢复，同时严格区分「管理员强制下线」与「本机暂停」，绝不绕过管理员下线策略。
- **高危操作短期提权保护**：设备会话仅用于隧道保活与查看状态，不能直接签发浏览器子域名 SSO；修改服务/恢复发布/撤销设备等操作自动触发 15 分钟密码提权确认（`REAUTH_REQUIRED`），可在控制台「已绑定设备」页一键吊销任意设备。
- **Web 应用独立域名与安全隔离**：仅允许穿透 `127.0.0.1` 端口，自动分配 `https://lp-<用户名>-<名称>.zby909.top/` 独立域名；全栈支持 `GET/POST/PUT/PATCH/DELETE`、WebSocket、SSE；内置严格跨站 CSRF/WebSocket `Origin` 校验、`Cache-Control: private, no-store`、`Set-Cookie` 隔离以及移动端 Safari Vite `crossorigin="use-credentials"` 兼容重写；成员撤销或下线时**即时掐断**活跃 WebSocket/SSE 与 STCP 连接。
- **纯 TCP 转发（SSH / 数据库 / RDP 等）**：基于 FRP `stcp` over `wss`（443 端口），采用独立主体隔离与连接级鉴权（`OpNewUserConn`）以及官方 Visitor Plugin 直管本机 `127.0.0.1` 监听，公网不暴露裸 TCP 端口，支持多成员隔离与即时断连。

---

## 一、StackNest 部署配置

### 1. 应用表单与挂载

| 项 | 建议配置 |
| --- | --- |
| 容器端口 | `3000` |
| 健康检查路径 | `/healthz` |
| 持久化目录 | `/app/data`（UID `65532` 可写，保存 `state.json`） |
| 内存建议 | `256 MiB` 以上（支持并发隧道时建议 `256–512 MiB`） |

### 2. 环境变量

| 变量 | 必填 | 说明 |
| --- | :---: | --- |
| `LINKPORT_ADMIN_SHA256` | 是 | 管理员高熵密钥（建议 64 位随机十六进制串）的小写 SHA-256 摘要 |
| `LINKPORT_BASE` | 推荐 | 控制台完整 HTTPS 地址，如 `https://stack-nest--app-q2-docker-app.zby909.top` |
| `LINKPORT_DOMAIN_BASE` | 否 | 分配给隧道的根域名，如 `zby909.top`（留空自动从 `LINKPORT_BASE` 推导） |
| `LINKPORT_DOMAIN_PREFIX` | 否 | 动态域名前缀，默认 `lp-`（填 `-` 可置空） |
| `LINKPORT_DOMAIN_SUFFIX` | 否 | 可选后缀，默认空 |
| `LINKPORT_EDGE_KEY` | 否 | 仅使用 Cloudflare Worker 边缘转发时必填（≥32 字符共享密钥） |

### 3. 域名接入方式

1. **StackNest 原生动态域名前缀（推荐）**：在应用详情「域名管理」中绑定动态前缀 **`lp-`**，成员新建服务即可直接使用 `https://lp-<用户名>-<名称>.zby909.top/`。
2. **Cloudflare Worker 兼容方案**：部署 [deploy/cloudflare-worker.mjs](deploy/cloudflare-worker.mjs) 并配置一致的 `LINKPORT_EDGE_KEY`。

---

## 二、日常使用流程

### 管理员初始化
1. 打开控制台 `LINKPORT_BASE`，账号填 `admin`，密码填管理员明文密钥。
2. 点击 **「＋ 邀请成员」**：填写成员邮箱、短用户名（可选）、允许的本机端口或放开 `127.0.0.1` 全端口，将一次性邀请码私密发给成员。

### Windows 桌面端后台挂机（推荐）
1. 在控制台登录后，下载最新的 **`LinkPort-windows-amd64.zip`** 并解压到固定目录（如 `D:\Tools\LinkPort\`），双击 `LinkPort-windows-amd64.exe`：
   - 不会弹出黑框命令行窗口，图标常驻任务栏右下角系统托盘；
   - 首次启动自动打开浏览器控制台，关闭浏览器标签页后隧道依然在后台稳定运行；
   - 再次双击程序或左键点击托盘图标即可重新打开控制台，右键可一键**立即重连 / 暂停全部 / 开机自启 / 退出**。
2. 登录时保持勾选 **「记住此设备（后台自动重连）」**，并为需要常驻的服务勾选 **「后台自启」** 后点击 **「启动发布」**。
3. 如需手动指定控制台入口或静默启动，支持命令行参数：
   - `-portal https://你的控制台域名`（或环境变量 `LINKPORT_PORTAL`）
   - `-minimized`（静默启动到系统托盘，开机自启默认附带此参数）
   - `-no-open`（启动时不自动拉起浏览器）

### 外网访问
- **Web 应用**：手机或任意电脑浏览器访问 `https://lp-<用户名>-<名称>.zby909.top/`，经控制台登录态验证后直达本机服务。
- **纯 TCP 服务（SSH / MySQL / Redis / RDP）**：在外网电脑运行同一个 LinkPort 桌面端 → 切换到 **「远程 TCP 接入」** → 点击 **「建立本地映射」** → 直连 `127.0.0.1:<映射端口>`。

---

## 三、备份恢复与构建测试

```sh
# 管理员配置备份与恢复（仅导出成员、端口权限、服务定义与日志，不含密码与设备凭证）
go run ./cmd/roster -key-file ADMIN_KEY -archive backup.lpb save
go run ./cmd/roster -key-file ADMIN_KEY -archive backup.lpb -out invite.txt restore

# 本地校验、测试与构建
go vet ./...
go test -v -count=1 ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o LinkPort-windows-amd64.exe ./cmd/desk
docker build --platform linux/amd64 -t linkport:3.1 .
```
