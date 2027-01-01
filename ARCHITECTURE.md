# 架构

Qt 界面 (app/) ──loopback HTTP + X-Token──> Go 核心 (core/)
核心模块：detect 环境检测 / cert 本地CA / proxy 白名单MITM+系统代理 /
capture 详情解析 / download 续传下载 / decrypt ISAAC64还原 /
ffmpeg 音频提取与工具内更新 / repair engineConfig兼容模式 /
rules 规则热更新(Ed25519) / diag 脱敏诊断 / update 发布检查 / api 接口层。

随包布局 canonical：界面与核心 wcd[.exe] 同目录、ffmpeg/ 在旁
（app 兼容 core/wcd 开发兜底）；便携标记 portable.txt 使数据进同目录 data/。
数据格式带 version；规则与应用解耦，微信改版优先更新 rules/channels-rules.json
（发布公钥未钉前 fail-closed 用内置规则）。
捕获双路径：网页路径直捕详情；LiteApp 捕获不到时 repair 自动备份并切换
handleFinder=false 兼容模式，一键还原。key 与媒体地址必须同一次响应配对。

核心为 Go 标准库零外部依赖；FFmpeg/aria2c 为独立进程调用的官方
原版组件（见 THIRD_PARTY_NOTICES.md），Qt 动态链接。

## 第二份架构建议整合状态（2027-01-01，C 路：CI/供应链/合规）

第一份 22 项审计已修（未推送、未发版、真机未验）。第二份报告是
演进蓝图，按 P0→P3 分阶段；下表是当前真实状态，未做项如实标注，
不把路线图写成已完成。

| 阶段 | 目标 | 状态 | 退出门禁（未达标前不算完成） |
|---|---|---|---|
| P0 阻断修复 | CA 指纹卸载闭环、验签/鉴权 fail-closed、SafeHttpClient+流式解压限额、CI 注入消除、NameConstraints | 第一份审计修复已覆盖（核心路）；CI 注入与权限收敛见下 | 卸载后无系统信任残留（真机/冒烟 job 验证）；无高危缺陷 |
| P1 可靠性与合规 | 代理/证书事务化状态机+崩溃自恢复、分阶段退出、跨平台一致性、LICENSE/合规文档 | 合规文档已补（LICENSE 专有/NOTICE/THIRD_PARTY_NOTICES.md/SECURITY.md/README 提示）；事务化状态机与崩溃自恢复**未做**（现为备份文件+cleanup 钩子）；分阶段退出已部分落地（Qt 路） | Win/Mac 异常退出与卸载后网络 100% 恢复（冒烟+真机）；合规声明齐全且 GPL 履约方式确认 |
| P2 解耦与性能 | Qt 单文件拆分、Go 接口化、本地通信契约+错误码、增量刷新、解压权限最小化 | **未做**：app/src/main.cpp 仍为单文件，Go 接口层（CertStore/SysProxyManager/AssetStore/Updater）与契约文档未建；增量刷新部分落地（Qt 路） | 前端逻辑可独立单测；长时运行内存/连接平稳 |
| P3 工程化与供应链 | -race/CLI/前端测试、静态门禁、Actions 钉 SHA、Mac 组件哈希、可复现构建与签名发布 | 本轮已加：Linux `-race`、govulncheck/ruff 静态门禁、workflow 不变量检查、Dependabot、安装/卸载冒烟 job 骨架；Actions 此前已钉 40 位 SHA。**未做**：Mac FFmpeg 哈希 pending-pin（fail-closed）、Authenticode/公证（无证书）、清单/规则签名公钥未钉、可复现构建、golangci-lint/clang-format/cppcheck（见下延期理由）、Qt 前端测试 | CI 全平台全绿（含冒烟 job 真跑）；发布包完整哈希+签名验证链 |

## CI / 供应链门禁（.github/）

- 权限最小化：ci.yml 与 release.yml 顶层均为
  `permissions: contents: read`；`contents: write` 只在
  release.yml 的独立 release job（不跑构建代码，只下载构建
  产物、验 SHA256SUMS、建草稿 Release）。
- Actions 全部固定 40 位 commit SHA（注释保留版本）；
  `.github/dependabot.yml` 每周检查 github-actions 与 gomod
  （core 现零依赖，预置覆盖首个未来依赖；tools/ 为标准库
  Python、无 pip 清单，故无 pip 条目）。
- 输入防注入（H-05）：workflow 输入一律经 env: 传入+严格
  semver 校验，不内联插值进 run: 脚本。
- 静态门禁（ci.yml `static` job，失败阻断）：workflow 不变量
  检查（`.github/scripts/check_workflows.py`：顶层 read、write
  仅 release job、uses 全钉 SHA、run: 无 inputs/event 插值、
  Dependabot 覆盖）、govulncheck v1.11.0（钉版，当前 stable
  Go 工具链扫描——用钉住的 1.23 构建工具链扫会因上游早已修复
  的标准库 CVE 永久红；构建工具链升级是 P3 待决项）、
  ruff 0.17.8（钉版，`--select E9,F63,F7,F82` 严重子集）。
  gofmt/go vet 与 Linux `go test -race` 在 core job。
  延期项（不加注定红的门禁）：全量 ruff + `ruff format --check`
  待 tools/ 清理既有 F401/格式问题后开启；golangci-lint 待
  配置与基线评审后开启；clang-format/cppcheck 待 P2 前端拆分
  时连同 `.clang-format` 基线一起开启。
- 安装/卸载冒烟（ci.yml，手动触发/tag 时跑，**尚未真跑、
  真机未验**）：Windows 静默安装→断言随包文件→植入捕获状态
  （系统代理+备份+CA 入用户 Root）→静默卸载→断言代理恢复
  快照、CA 指纹清除、安装目录删除；macOS 用开发包（无
  FFmpeg，pending-pin）验安装→`wcd cleanup --uninstall`→
  移除的代理/信任恢复，不验可发布性。
- 签名门禁（文档化，不造假）：无 Authenticode 证书、无 Apple
  Developer ID/公证、无 Ed25519 发布公钥前，release.yml 只出
  未签名草稿，发布须过草稿内人工清单（真机冒烟、GPL 履约、
  公钥钉住与清单签名、镜像同步）；Mac 包在 FFmpeg 哈希钉住
  前 fail-closed 禁止发布。不得编造公钥/哈希/签名。

## 目标架构（P1/P2，未实施部分）

- 代理/证书事务化五态状态机（CLEAN/PREPARING/ACTIVE/
  RESTORING/FAILED_MANUAL）+ 持久化 runtime-state.json，
  崩溃后下次启动按快照幂等恢复；RESTORING 须 Verify() 确认
  代理已恢复、信任已撤销后才删快照与 ca.crt。
- Go 接口化：CertStore（指纹主键）、SysProxyManager
  （Snapshot/Apply/Restore/Verify）、AssetStore/Downloader、
  Updater（验签 fail-closed 的不可跳过流水线）。
- Qt 拆分：CoreProcessManager / LocalApiClient /
  AppStateStore / SettingsStore / MainWindow 子组件；
  本地通信契约文档（回环绑定、随机令牌、Host/Origin 校验、
  统一响应信封与错误码）随拆分一并落地。
- 独立紧急修复入口（wcd repair --restore-all 类）在状态机
  落地时评估；现有 `wcd cleanup --uninstall` 与
  `wcd ca uninstall` 是当前恢复路径（见 README/SECURITY）。
