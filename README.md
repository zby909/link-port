# LinkPort 3.0 · 私有 FRP 隧道网关

LinkPort 3.0 将原来的 HTTP 沙箱重写架构全面升级为 **内嵌官方 FRP（v0.72.1）的私有隧道平台**，单容器直接部署在 StackNest 上，支持：

- **邀请制管理后台**：管理员邀请成员并分配 DNS 安全短用户名（防撞名）、配置端口白名单或放开本机全部端口、实时查看在线隧道、一键强制下线或撤销成员。
- **Web 应用独立域名自动分配**：用户在桌面端登录后输入自定义名称和本机端口（仅允许 `127.0.0.1`），自动分配独立子域名（默认规则 `https://lp-<用户名>-<名称>.zby909.top/`）。原生完整支持全栈项目（`GET/POST/PUT/PATCH/DELETE`、WebSocket、SSE、`localStorage`、图片视频、大上传），内置「自动重写本机 `Host`/`Origin`」开关，零改造兼容 `codeup-auto`、Vite 等带本机防 CSRF 校验的应用。
- **全部强制统一账号登录隔离**：访问任何独立 Web 子域名都必须经过主控制台 SSO 一次性 Ticket 校验，并按子域名签发独立的 `__Host-lp-app` Cookie（转发给业务应用前自动剥离）。默认**仅所属成员本人**可访问，可按服务勾选「允许其他已激活成员登录后访问」。
- **纯 TCP 转发（SSH / 数据库 / RDP 等）**：基于 FRP `stcp` over `wss`（443 端口），公网不暴露任何裸 TCP 端口。外网电脑打开同一个 LinkPort 桌面端登录后，即可将远端在线 TCP 服务一键映射到本地 `127.0.0.1:<端口>`。
- **单文件跨平台桌面端**：内嵌 `frpc`，无需额外下载或手写配置文件，登录后即可发布本机服务与接入远程 TCP。

---

## 一、StackNest 部署配置

### 1. 应用表单与挂载

| 项 | 建议配置 |
| --- | --- |
| 容器端口 | `3000` |
| 健康检查路径 | `/healthz` |
| 持久化目录 | `/app/data`（需对 UID `65532` 可写，保存 `state.json`） |
| 内存建议 | `256 MiB` 以上（支持并发隧道时建议 `256–512 MiB`） |

### 2. 环境变量

| 变量 | 必填 | 说明 |
| --- | :---: | --- |
| `LINKPORT_ADMIN_SHA256` | 是 | 管理员高熵密钥（建议 64 位随机十六进制串）的小写 SHA-256 摘要 |
| `LINKPORT_BASE` | 推荐 | 控制台完整 HTTPS 地址，如 `https://stack-nest--app-linkport.zby909.top` |
| `LINKPORT_DOMAIN_BASE` | 否 | 分配给隧道的根域名，如 `zby909.top`（留空自动从 `LINKPORT_BASE` 推导） |
| `LINKPORT_DOMAIN_PREFIX` | 否 | 动态域名前缀，默认 `lp-`（填 `-` 可置空） |
| `LINKPORT_DOMAIN_SUFFIX` | 否 | 可选后缀，默认空（若用后缀模式如 `-dev` 可配置） |
| `LINKPORT_EDGE_KEY` | 否 | 仅当使用 Cloudflare Worker 边缘转发时必填（≥32 字符共享密钥） |

### 3. 域名接入方式（二选一，服务端原生同时兼容）

1. **StackNest 原生动态域名前缀（推荐，无需 CF Worker）**：
   - 在支持多租户动态域名前缀的 StackNest 应用详情「域名管理」中，给本应用绑定动态前缀 **`lp-`**（对应 `lp-*.zby909.top` 保留原始 `Host` 直接转发到容器 `:3000`）。
   - 环境变量无需设置 `LINKPORT_EDGE_KEY`，成员新建服务后会立刻获得 `https://lp-<用户名>-<自定义名>.zby909.top/`。
2. **旧版 StackNest + Cloudflare Worker 兼容方案**：
   - 如果平台尚未开启原生动态域名前缀，可在 Cloudflare Workers 部署 [deploy/cloudflare-worker.mjs](deploy/cloudflare-worker.mjs)，配置相同 `LINKPORT_EDGE_KEY` 与路由 `lp-*.zby909.top/*`。

---

## 二、日常使用流程

### 管理员初始化
1. 访问控制台 `LINKPORT_BASE`，账号填 `admin`，密码填你生成的管理员明文密钥。
2. 点击 **「＋ 邀请成员」**：填写成员邮箱、短用户名（可选，留空自动从邮箱生成）、允许的本机端口（或勾选允许本机任意 `127.0.0.1` 端口），把生成的一次性邀请码私密发给成员。

### 公司电脑（发布本机服务）
1. 在控制台登录后下载对应平台的桌面客户端压缩包并解压运行（如需连接自定义入口，支持 `LinkPort-windows-amd64.exe -portal https://你的控制台域名` 或环境变量 `LINKPORT_PORTAL`）。
2. 使用受邀邮箱和密码登录（首次点「接受邀请」设置 ≥12 位密码）。
3. 点击 **「＋ 添加服务」**：
   - 输入自定义名称（如 `codeup`），实时预览将分配的独立域名 `https://lp-baoyi-codeup.zby909.top/`；
   - 选择 **Web 应用** 或 **纯 TCP 服务**，填写本机 `127.0.0.1` 端口；
   - 发布 `codeup-auto` / Vite 等应用时保持勾选「自动重写 Host / Origin 为 127.0.0.1」。
4. 点击 **「启动发布」**，隧道即经 443 WSS 上线。

### 外网访问
- **Web 应用**：手机或任意电脑浏览器打开 `https://lp-<用户名>-<名称>.zby909.top/`，会自动经控制台验证登录态后直达本机应用。
- **纯 TCP 服务（SSH / MySQL / Redis / RDP）**：在外网电脑运行同一个 LinkPort 桌面端登录同一账号 → 切换到 **「远程 TCP 接入」** → 点击 **「建立本地映射」** → 用 SSH/数据库客户端/远程桌面直连 `127.0.0.1:<映射端口>`。

---

## 三、备份恢复与构建测试

### 管理员配置备份与恢复
与 2.1.1 完全兼容（仅导出成员、端口权限、服务定义与日志，不含密码与在线会话）：

```sh
go run ./cmd/roster -key-file ADMIN_KEY -archive backup.lpb save
go run ./cmd/roster -key-file ADMIN_KEY -archive backup.lpb -out invite.txt restore
```

### 构建与测试

```sh
go test ./...
go vet ./...
docker build --platform linux/amd64 -t linkport:3.0 .
```

自建部署时，如需修改内置默认控制台地址，修改 `internal/contract/model.go` 中的 `ControlURL`（或在构建桌面端时通过 `-ldflags="-s -w -X main.portalURL=https://你的地址"` 覆盖）。
