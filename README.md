# LinkPort 3.3.0 · 私有 FRP 隧道网关与系统托盘桌面端

LinkPort 基于 **内嵌官方 FRP（v0.72.1）** 构建单容器私有隧道网关（直接部署于 StackNest），并配套 **Windows 系统托盘后台挂机桌面端**，支持：

- **Windows 任务栏系统托盘后台挂机**：无黑框命令行窗口，单实例防重复启动（再次双击直接唤起浏览器控制台）；支持左键一键打开控制台、右键托盘菜单（打开控制台 / 立即重连 / 暂停全部 / 开机自启 / 检查更新 / 退出）、系统休眠唤醒自动重连与开机静默最小化到托盘（`-minimized`）。
- **DPAPI 持久设备绑定与实例隔离恢复**：登录时勾选「记住本机设备」后，设备凭证经 Windows 当前用户 DPAPI 加密保存；网络波动、电脑休眠、12 小时会话过期乃至**服务端重启**后，已开启「后台自启」的隧道会自动无缝恢复。`3.3.0` 起引入 `InstanceID` 绑定，原地升级平滑迁移，新建实例或备份恢复实例则强制重新确认，绝不绕过管理员下线策略。
- **事务化在线检查更新与自动重启**：桌面端内置「检查更新」，通过受鉴权且禁用重定向的 HTTPS 请求拉取构建期只读 `/downloads/manifest.json`，强绑定用户确认的目标版本与 SHA-256，校验 PE/ELF `amd64` 架构后经事务回执（`staged → swapping → applied → committed`）原子替换并在新进程就绪握手后才清理本次事务创建的备份文件（绝不触碰用户自建 `.old`/`.failed` 文件）。
  > 信任边界说明：当前自托管模型依赖控制台 HTTPS 传输安全与只读镜像内构建期 SHA-256 清单（暂未启用离线 Ed25519 发布签名）。首次从 `3.2.x` 升级到 `3.3.0` 时，替换由旧版更新器执行，可能遗留无回执的 `.old` 备份文件，新版不会自动猜测删除，确认运行正常后可手动清理。
- **账号与密码自助管理**：管理员邀请成员时无需预先设置端口白名单（所有受邀成员均可自由配置本机 `127.0.0.1` 任意端口 `1–65535`）；成员可自助修改密码（支持同时注销其他浏览器与设备），管理员可为忘记密码的成员签发一次性重置码（立即切断原会话与设备，完整保留短用户名与所有服务配置）。
- **高危操作短期提权保护**：设备会话仅用于隧道保活与查看状态，不能直接签发浏览器子域名 SSO；修改服务/恢复发布/撤销设备等操作自动触发 15 分钟密码提权确认（`REAUTH_REQUIRED`），可在控制台「已绑定设备」页一键吊销任意设备。
- **Web 应用独立域名、弱网 gzip 与安全隔离**：仅允许穿透 `127.0.0.1` 端口，自动分配 `https://lp-<用户名>-<名称>.zby909.top/` 独立域名；客户端内嵌内存 HTTP gzip 插件与调优 `yamux` 多路复用（显著改善跨公网代理链路大体积前端资源加载，同时自动跳过流式 SSE / chunked 响应与上游 `no-store` 敏感文档）；内置严格跨站 CSRF/WebSocket `Origin` 校验、`private, no-cache`（仅限带 `ETag`/`Last-Modified` 的静态资源，附带 `Vary: Cookie`）/ `private, no-store`、`Set-Cookie` 隔离以及 Safari/iOS Vite `crossorigin="use-credentials"` 兼容重写；成员撤销或下线时**即时掐断**活跃 WebSocket/SSE 与 STCP 连接。
- **纯 TCP 转发（SSH / 数据库 / RDP 等）**：基于 FRP `stcp` over `wss`（443 端口），采用独立主体隔离与连接级鉴权（`OpNewUserConn`）以及官方 Visitor Plugin 直管本机 `127.0.0.1` 监听，公网不暴露裸 TCP 端口，支持多成员隔离与即时断连。

---

## 一、StackNest 部署配置

### 1. 应用表单与挂载

| 项 | 建议配置 |
| --- | --- |
| 容器端口 | `3000` |
| 健康检查路径 | `/healthz` |
| 持久化目录 | `/app/data`（UID `65532` 可写，保存 `state.json`；镜像内 `/portal` 与 `/downloads` 为 `0:0` 只读） |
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
2. 点击 **「＋ 邀请成员」**：填写成员邮箱与可选短用户名，将一次性邀请码私密发给成员（成员可在登录页「接受邀请 / 重置密码」中设置密码）。
3. 若成员忘记密码，可在成员列表点击 **「重置密码」** 生成一次性重置码。

### Windows 桌面端后台挂机（推荐）
1. 在控制台登录后，下载最新的 **`LinkPort-windows-amd64.zip`** 并解压到固定目录（如 `D:\Tools\LinkPort\`），双击 `LinkPort-windows-amd64.exe`：
   - 不会弹出黑框命令行窗口，图标常驻任务栏右下角系统托盘；
   - 首次启动自动打开浏览器控制台，关闭浏览器标签页后隧道依然在后台稳定运行；
   - 再次双击程序或左键点击托盘图标即可重新打开控制台，右键可一键**立即重连 / 暂停全部 / 开机自启 / 检查更新 / 退出**。
2. 登录时保持勾选 **「记住本机设备」**，并为需要常驻的服务开启 **「后台自启」** 后点击 **「启动发布」**。
3. 如需手动指定控制台入口或静默启动，支持命令行参数：
   - `-portal https://你的控制台域名`（或环境变量 `LINKPORT_PORTAL`）
   - `-minimized`（静默启动到系统托盘，开机自启默认附带此参数）
   - `-no-open`（启动时不自动拉起浏览器；Linux 端会在终端打印一次性启动链接，30 秒内有效）

### 外网访问
- **Web 应用**：手机或任意电脑浏览器访问 `https://lp-<用户名>-<名称>.zby909.top/`，经控制台登录态验证后直达本机服务。
- **纯 TCP 服务（SSH / MySQL / Redis / RDP）**：在外网电脑运行同一个 LinkPort 桌面端 → 切换到 **「远程 TCP 接入」** → 点击 **「建立本地映射」** → 直连 `127.0.0.1:<映射端口>`。

---

## 三、备份恢复与构建测试

```sh
# 管理员配置备份与恢复（仅导出成员、服务定义、暂停策略与日志，不含密码与设备凭证）
go run ./cmd/roster -key-file ADMIN_KEY -archive backup.lpb save
go run ./cmd/roster -key-file ADMIN_KEY -archive backup.lpb -out invite.txt restore

# 本地校验、测试与构建
gofmt -l cmd internal
node --check internal/web/ui/app.js
go vet ./...
go test -v -count=1 ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o LinkPort-windows-amd64.exe ./cmd/desk
docker build --platform linux/amd64 -t linkport:3.3.0 .
```
