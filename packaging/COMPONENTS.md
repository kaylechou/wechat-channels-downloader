# 组件包与工具内更新设计

用户定（2026-12-17 方案 + Seal 式组件包更新页）：FFmpeg 等组件用官方
原版、工具内部内置更新安装，含后台检查更新与自动更新类型；下载加速
等下载工具所需一切一并考虑。本文是落地设计，代码在
`core/internal/update/`（清单/选线/安装器）、
`core/internal/ffmpeg/component_update.go`、`tools/fetch_components.py`、
`packaging/components.lock.json`。

## 组件清单：哪些真需要，哪些不引入

| 组件 | 需要？ | 随包 | 工具内更新 | 默认策略 | 说明 |
|---|---|---|---|---|---|
| 应用本体 (app) | 是 | — | 查版+下载安装包，用户确认安装 | notify | GitHub Releases 权威；Enzonic（只留最新）/pluwen 镜像只搬运字节 |
| FFmpeg + FFprobe | 是 | 是 | 是 | notify | 提取音频/probe。官方构建源原版，见下 |
| Aria2 (aria2c) | 可选 | 可选（Win 已钉住） | 是 | notify | 多连接分片/断点续传加速大文件与组件下载；核心原生下载可用，不装也能用。官方 GitHub Release 原版 1.37.0 |
| 捕获规则 (rules) | 是 | 是 | 热更新 | auto | Ed25519 签名，跟随微信大版本优先推规则不发新包 |
| Qt 运行时 | 是 | 是 | 否（随应用） | off | DLL 与界面版本强绑定，单独更新必崩；组件页只展示透明度 |
| VC++ 运行时 | 是（Win） | 是（app-local） | 否（随应用） | off | windeployqt --compiler-runtime 随包 DLL，per-user 安装不需管理员装 vcredist |
| Python | **不引入** | — | — | — | 本工具捕获/解密全原生 Go；Seal 需 Python 是因 yt-dlp，我们没有 yt-dlp。塞 Python = 数十 MB + 巨大攻击面，无收益 |
| Node.js / Deno | **不引入** | — | — | — | 无 JS 提取器/挑战脚本需求（Seal 的 yt-dlp EJS 场景不存在） |
| yt-dlp | **不引入** | — | — | — | 定位是自己账号已能播放内容的个人备份，捕获走本机代理；不做站点解析器 |
| OpenSSL | 不引入 | — | — | — | Qt 只连 loopback HTTP，TLS 在 Go 核心（系统根证书） |
| CA 证书包 | 不引入 | — | — | — | Go 用系统信任库 |

结论：组件页五项（应用/FFmpeg/Aria2c/规则/Qt 运行时），与 Seal 的
形态一致但只装真需要的。以后若真出现 JS/Python 依赖场景，再按同一
清单机制加，不预埋无用运行时。

## FFmpeg 官方原版来源（钉住清单）

FFmpeg 官方只发布源码；二进制取 ffmpeg.org/download.html 链接的官方
构建源原版，不改内部文件。钉住信息在 `components.lock.json`：

| 平台 | 构建源 | 版本 | 状态 |
|---|---|---|---|
| Windows amd64 | gyan.dev essentials（官方下载页链接源） | 9.1 | **pinned**，sha256 `b9bbbb3a…d658fd`，2027-01-01 与 gyan.dev 官方 .sha256 端点核对一致 |
| macOS amd64 | evermeet.cx（官方下载页链接源，Intel 静态） | 9.1 | **pinned**，ffmpeg `9962f7b3…20598a` / ffprobe `fe81b028…73918`，2027-01-01 本机下载核对（大小与哈希前缀与独立公开记录一致） |
| macOS arm64 | Martin Riedl（ffmpeg.martin-riedl.de，arm64 原生 GPL 构建） | 9.1 | **pinned**，ffmpeg `1f66e9a6…61ae1` / ffprobe `6ef2df5f…dbd`，2027-01-01 与发布者 .sha256 sidecar 逐字一致；原定 osxexperts.net 本机不可达（空回复）改源，evermeet 无 arm64 原生 |

Mac FFmpeg 的 ffmpeg/ffprobe 是两个独立 zip（清单 `extra_assets`，
各带钉住哈希，核心安装器逐归档校验后解压到同一组件目录）；zip
内只有单个二进制、无 LICENSE，GPLv3 全文取 FFmpeg 官方
COPYING.GPLv3（n9.1）存 `packaging/macos/FFmpeg-LICENSE-GPLv3.txt`，
构建脚本复制为随包 `ffmpeg/LICENSE`，verify_staging 必需项把关。
pending-pin 条目 fail-closed：打包脚本与自动更新都拒绝，不用
Intel 版冒充原生。Aria2c Windows 1.37.0 已
钉住（官方 ZIP，sha256 `67d01530…9b288`）；Mac 版官方包未核实前
不提供自动安装，核心原生分片兜底。

许可证（M-07 合规整合，2027-01-01）：

- 本软件本体：专有、保留所有权利，见仓库根 `LICENSE`（开源许可证
  未由版权所有者选定，不得擅自按 MIT/GPL 授权本项目）。
- FFmpeg：gyan essentials 含 libx264 等 GPL 组件，整体
  GPL-3.0-or-later；随包附 `ffmpeg/LICENSE`（GPL 全文）与
  `components-provenance.json`（来源/版本/哈希）。对应源码：
  ffmpeg.org 官方源码 + gyan.dev 构建源（Mac amd64 为
  evermeet.cx、arm64 为 Martin Riedl），链接汇总在根目录
  `NOTICE` 与
  `THIRD_PARTY_NOTICES.md`。FFmpeg 以独立进程调用，不链接进
  核心；分发二进制时必须同时提供许可证文本与源码获取方式
  （NOTICE + THIRD_PARTY_NOTICES.md + ffmpeg/LICENSE 随包，
  构建脚本已复制）。GPL 分发方案 A（现行：独立进程+随包
  履约）/B（长期：按需下载或 LGPL 替代）与对应源码履约
  未尽事项见 THIRD_PARTY_NOTICES.md，公开发布前须确认。
- aria2c：GPL-2.0-or-later，官方 Release 原版，源码
  github.com/aria2/aria2，见 NOTICE / THIRD_PARTY_NOTICES.md。
- Qt 6 运行时：LGPL-3.0-or-later，动态链接、未修改，随包部署运行库。
- 构建脚本（build-windows.ps1 / build-macos.sh）把根目录 `LICENSE`、
  `NOTICE` 与 `THIRD_PARTY_NOTICES.md` 一并复制进 staging/.app；
  漏带即为合规缺陷，不得发版。

## 信任锚（修审计 P1：同源哈希）

旧流程的 sha256 与二进制同源下载，证明不了任何事。新模型：

1. **随包组件**：哈希钉在仓库 `components.lock.json`，人工核对后提交；
   打包时 `fetch_components.py` 先验哈希再解压，不符即拒。
2. **工具内更新**：哈希在组件清单 `components-manifest.json` 里，
   清单来自 GitHub Release（权威源）。镜像（Enzonic/pluwen）只搬运
   字节，哈希决定接受与否，镜像被篡改只会校验失败换下一源。
3. **清单签名**：预留 Ed25519（`update.PinnedManifestPubKey`）。
   签名密钥须离线生成、私钥不进仓库，公钥钉进代码后清单强制验签。
   密钥未生成前：清单只从 GitHub HTTPS 取，可执行组件默认 notify
   （用户确认）不静默自动装。**这是发版前待办，不是已完成项。**

## 工具内更新流程（update.InstallComponent）

查版（清单比版本，数值分段比较，beta.10 > beta.2）→ 按选线
GitHub→Enzonic→pluwen 下载（https only、大小上限、.part 临时文件）→
sha256 校验（清单信任锚）→ 白名单安全解压（防路径穿越/符号链接/
zip 炸弹，未列成员不落地）→ 冒烟（`-version` 且版本串匹配；校验
之后、替换之前才执行新二进制）→ 目录级原子替换 → 旧版留 `.bak`
可回滚（`RollbackComponent`），下次成功更新才清。任一步失败旧版
原样保留。后台检查：启动后+每 24h 查清单，按每组件策略
off/notify/auto 执行（UI 层调度，核心提供清单解析与安装原语）。

## 更新选线

`update.MirrorConfig`：GitHub（权威，Releases API）→ Enzonic 镜像
（只留最新）→ pluwen（手动上传）。镜像基址是配置不是代码常量——
Enzonic/pluwen 的具体路径发版时才定，代码不猜 URL；未配置的源跳过。
下载失败/哈希不符自动换下一源，全部失败才报错，绝不装坏字节。
