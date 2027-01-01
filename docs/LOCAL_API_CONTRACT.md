# 本地 API 契约（Qt 界面 ↔ Go 核心）

核心只监听 `127.0.0.1` 随机端口（启动行 `WCD_READY api=http://127.0.0.1:<port> ...`），
界面与核心同机通信。本文件是接口的单一事实来源：改接口先改这里，再改两端。

## 鉴权与浏览器防护（fail-closed）

每条请求依次过四道门，任一不过直接拒绝、不执行处理函数：

1. **Host**：必须是回环（`localhost` 或回环 IP，可带端口）。其它 Host（含解析到本机的
   域名）→ `403 FORBIDDEN_HOST`。这是 DNS rebinding 防线。
2. **Origin**：Qt 是原生进程、不发 `Origin`；浏览器写请求必发。所以**任何带
   `Origin` 的非 GET 请求一律拒绝** → `403 FORBIDDEN_ORIGIN`（哪怕 token 正确、
   哪怕 Origin 是回环）；`Sec-Fetch-Site: cross-site` 所有方法拒绝；GET 只容忍
   回环 Origin 或无 Origin。网页永远驱动不了捕获/下载/关机。
3. **Token**：每请求带 `X-Token` 头（界面经 stdin 交给核心，不进 argv/环境/日志），
   常量时间比较。核心无 token 时对所有人 `403 CORE_NOT_CONFIGURED`（绝不 fail-open）；
   token 不对 → `401 UNAUTHORIZED`。
4. **方法与并发**：方法不对 → `405 METHOD_NOT_ALLOWED`（带 `Allow` 头）。
   并发处理上限 64（`/api/health` 豁免，保证界面探活），超限立即
   `503 CONCURRENCY_LIMIT` + `Retry-After: 1`，不排队堆积。

请求体：JSON、上限 64KiB、未知字段拒绝（界面/核心漂移要响亮失败）、
`Content-Type` 须为 `application/json`（空体除外）。

## 统一信封（双写兼容）

**每个**响应都是 JSON 对象，同时含统一信封与旧字段，旧界面零改动可读：

```json
{
  "ok": true,
  "code": "OK",
  "message": "",
  "data": { "...": "载荷（与顶层旧字段相同内容）" },
  "request_id": "req-0123456789abcdef",
  "version": "0.1.0",
  "...": "旧字段原样保留在顶层（error/message/items/tasks/proxy_addr 等）"
}
```

- `ok`：成功/失败布尔。旧响应没有 `ok` 的（如 detect 结构体）由信封按状态码补。
- `code`：稳定机器码，见下表。**码义永不复用**；新失败加新码。
- `message`：人类可读说明；失败时与旧 `error` 字段同文。
- `data`：载荷副本（旧顶层字段的集合，不含信封键）。新代码读 `data`，
  旧代码继续读顶层，两者同源同值。
- `request_id`：每请求唯一，同时回在 `X-Request-Id` 响应头，报障时报这个号。
- `error`（旧）：失败时的人类可读原因，保留不删。
- `version`（旧）：核心版本，保留不删。

### 错误码表

| HTTP | code | 含义 |
|---|---|---|
| 200 | `OK` | 成功 |
| 400 | `INVALID_ARGUMENT` | 参数/请求体不合法（端口、mode、清晰度、保存目录、repo 形式等） |
| 401 | `UNAUTHORIZED` | token 不对 |
| 403 | `FORBIDDEN_HOST` | Host 非回环 |
| 403 | `FORBIDDEN_ORIGIN` | 浏览器 Origin / cross-site 写请求 |
| 403 | `CORE_NOT_CONFIGURED` | 核心未配置 token（fail-closed） |
| 404 | `NOT_FOUND` | capture_id 不存在 |
| 405 | `METHOD_NOT_ALLOWED` | 方法不对 |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | Content-Type 非 JSON |
| 500 | `STATE_ERROR` | 捕获状态操作部分失败（证书/系统代理/卸载/退出），响应带部分状态快照 |
| 500 | `INTERNAL` | 其它内部错误 |
| 502 | `UPSTREAM_ERROR` | 检查更新等上游请求失败（**不是**“已是最新”） |
| 503 | `CONCURRENCY_LIMIT` | 并发已达上限，稍后重试 |

## 端点

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | 版本/build、ffmpeg 可用性、代理是否在跑。并发豁免 |
| GET | `/api/detect` | 环境检测报告（微信/渲染路径/CA 存在与信任分开报）+ 实时捕获状态 |
| GET | `/api/captures` | 已捕获列表（`items` 与 `captures` 双写同值） |
| GET | `/api/tasks` | 下载任务列表（`items` 与 `tasks` 双写同值）；含 author/cover_url/downloaded_bytes/total_bytes/warning，status 含 paused/cancelled；历史持久化在数据目录 `task-history-*.json`（0600，含续传所需地址/key，诊断不含） |
| POST | `/api/download` | `{capture_id, mode, video_dir, audio_dir, image_dir, save_dir?, quality, name_template?, audio_format?(m4a/mp3/wav/flac), write_metadata?, connections?(0-16)}` 入队下载；三类路径各自独立，缺省回退 save_dir；模板占位符 `{title}{author}{date}{quality}` |
| POST | `/api/tasks/{id}/{pause\|resume\|cancel\|retry}` | 任务中心操作（0.1.5）；状态不允许时 409；暂停/取消保留 .part 与分片状态，继续/重试同 id 续传 |
| DELETE | `/api/tasks/{id}` | 删除任务记录（进行中 409，先暂停/取消）；不删已下载文件 |
| DELETE | `/api/captures/{id}` | 删除捕获记录 |
| POST | `/api/proxy/start` | `{port?, install_trust?, set_system_proxy?}` 开始捕获（事务，见下） |
| POST | `/api/proxy/stop` | 还原系统代理（验证后）再停代理 |
| POST | `/api/diag` | 导出脱敏诊断报告，返回路径与报告本体 |
| POST | `/api/cert/uninstall` | 先还原网络，再按指纹撤信任、删 CA 文件 |
| GET | `/api/update/check?repo=&prerelease=` | 查更新（含 beta 默认开）；失败 502 不冒充最新 |
| POST | `/api/update/download` | 下载最新版安装包（多连接分片+断点续传+镜像兜底，GitHub SHA256SUMS 校验）；同步长耗时，返回 path/version/asset_name/size；已最新 409、无本机资产 404 |
| POST | `/api/update/install` | `{path}` 须在更新下载目录内；先还原网络再脱离启动安装向导（不静默） |
| POST | `/api/repair/compat` | 切换兼容模式 handleFinder=false（自动备份+校验+回滚）；重启微信生效 |
| POST | `/api/repair/restore` | 按记录还原 engineConfig（逐字节、校验后替换） |
| POST | `/api/shutdown` | 还原网络成功才退出；还原失败核心保持运行并报错 |

捕获状态快照（start/stop/uninstall/shutdown 及 `STATE_ERROR` 响应）统一字段：
`proxy_running/proxy_addr/system_proxy_set/ca_exists/cert_trusted/cert_trust_known/
capturing/runtime_phase/runtime_residue`。`ca_exists` 只说文件在，**不等于**已信任；
`cert_trust_known=false` 时 `cert_trusted` 缺席，界面不得猜。

## 代理/证书事务状态机（runtime-state.json）

开始捕获会改三处系统状态：系统代理、CA 信任、（兼容模式时）engineConfig。
系统代理改动走持久化事务，数据目录下 `runtime-state.json`（0600，原子写）：

```
CLEAN ──▶ PREPARING ──▶ ACTIVE ──▶ RESTORING ──▶ CLEAN
              │             │           │
              └─────────────┴────▶ FAILED_MANUAL ──▶ RESTORING（重试）
```

- `PREPARING`：改系统前先落盘，含改前原始状态快照（Win 三值存在性/值、
  Mac web+secure 双份、所选网络服务）、代理地址、证书指纹/信任、engineConfig 路径。
- `ACTIVE`：系统代理已指向捕获代理。旧版 `sysproxy-backup.json` 同步保留兼容。
- `RESTORING`：还原前先落盘；还原后**读回系统设置逐字段验证**，
  验证通过才删备份与快照、写 `CLEAN`。验证不过快照保留。
- `FAILED_MANUAL`：任一步失败且回滚/验证未过。快照不丢，可重试；
  界面据 `runtime_phase/runtime_residue` 提示用户。
- 崩溃残留：核心启动时检测非 `CLEAN`（或旧版备份残留）先自动还原验证，
  失败保留快照并提示独立恢复入口。残留未清时拒绝新的开始捕获，
  绝不把自家代理记成“原始状态”。同地址重复 start 幂等。
- 状态文件损坏：fail-closed 不猜；有旧版备份时按备份恢复并验证；
  两者皆无时报错请手动检查，绝不盲清用户代理。

独立恢复入口（不依赖界面/核心在跑，崩溃后手动跑）：

```
wcd repair --restore-all [--data-dir DIR]
```

依次还原系统代理事务（验证后才删快照）、按指纹撤 CA 信任、还原 engineConfig；
幂等，无残留时不动用户设置；任一步该做而失败则非零退出并保留快照。
NSIS 卸载钩子 `wcd cleanup --uninstall` 走同一序列。

## 出站 HTTP 与并发上限（核心内部契约）

所有出站请求经 `internal/safehttp` 单一工厂，禁止各包自建
`http.Transport`/`http.DefaultClient`：SSRF 安全拨号（解析 IP 校验后直拨，
防 DNS rebinding）、`Proxy: nil`（不走环境/系统代理）、握手/响应头/空闲超时、
有限连接池与每主机并发上限；更新类流量另有 https 公网重定向策略
（≤5 跳、拒私网/回环/带凭据/本地名）。并发上限总览：API 处理 64、
捕获代理连接 128（检查缓冲 4）、下载任务运行 4/排队+运行 64、
每主机连接：下载 8、更新/FFmpeg 4、MITM 上游 32（按主机池化）。

## 兼容规则

- 新增字段只加不改名；删字段须先双写一版并在本文标注。
- `ok=false` 必须带非空 `error`/`message` 与非 `OK` 的 `code`。
- 部分成功绝不报成功：状态操作失败回 `STATE_ERROR` + 真实部分状态。
- 检查更新失败回 502，绝不回“已是最新”。
