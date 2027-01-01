# 微信视频号下载助手（WCD）

个人备份工具：只下载自己账号在微信里能正常观看的视频号视频/音频/封面。
不绕过付费、私密与权限限制，不做批量搬运与商业采集。

> **⚠️ 合规与风险（使用前必读）**
> - 只下载您自己账号能正常观看、且您有权保存的内容；下载内容受创作者
>   版权保护，未经授权不得传播、商用或批量搬运。
> - 本工具的捕获方式（本地证书 + 系统代理）可能与微信/腾讯平台条款
>   冲突，存在账号受限风险，**风险由使用者自负**；请自行确认使用方式
>   符合所在地法律与平台条款。
> - 本软件为专有软件、保留所有权利（见 LICENSE），仓库公开不等于
>   开源授权；随包 FFmpeg（GPL-3.0-or-later）/aria2c（GPL-2.0-or-later）
>   等第三方组件的许可证与源码获取见 NOTICE 与
>   THIRD_PARTY_NOTICES.md（GPL 方案 A/B 与未尽事项在后者）。
> - 本地根证书与系统代理会影响浏览器信任链与全机联网；不建议在
>   企业受管设备或高安全敏感环境启用。工具不收集、不上传流量
>   与凭证；卸载/恢复方法见下「合规与风险」。
> - 安全问题报告见 SECURITY.md。界面首次启动会弹出同样的使用须知。

## 当前版本
0.1.5（未发版，借鉴 res-downloader 可用项：任务中心暂停/继续/取消/
重试+持久历史、封面缩略图+详情、搜索/多选、媒体多连接分片、文件名
模板、音频格式 m4a/mp3/wav/flac、元数据写入；插件/多站点/HLS 不做。
待用户确认后打包发布）／0.1.4（已发版，真机验收中）：Go 核心 + Qt6 界面已贯通（界面 QProcess 拉起
随包核心、token 经 stdin、状态灯字段对齐、捕获时装信任+设系统代理、
停/关窗/卸载还原）。2027-01-01 全套审计的 P0/P1 已分三路修复：核心安全
（代理/下载 SSRF 防护、规则签名 fail-closed、解密/续传/repair 防毁文件、
超时与并发）、Qt 贯通、打包与 FFmpeg 官方组件（见 CHANGELOG.md）。
组件用官方构建原版、工具内可更新（FFmpeg/Aria2c/规则/应用，清单哈希
信任锚、校验后冒烟、原子替换、失败回滚，见 packaging/COMPONENTS.md）。
Mac 包已同步（FFmpeg 9.1 双架构哈希钉住：amd64 evermeet.cx、
arm64 Martin Riedl，GPL 全文随包；未签名未公证，首次右键打开或
xattr -cr；Mac aria2c 保持 pending-pin 不随包）。未验：Windows/Mac
真机（Gatekeeper/微信捕获）、微信 4.2 网页/LiteApp 双路径真实捕获、
NSIS 真打包安装卸载；规则/清单发布公钥未钉（fail-closed，外置规则
暂拒绝、用内置规则）。详见 DECISIONS.md 发版前待办。

第二份架构建议（P0→P3 路线图）整合中：P0 阻断修复已随第一份
22 项审计落地；P1 合规文档已补、事务化状态机/崩溃自恢复未做；
P2 Qt 拆分/Go 接口化/通信契约未做；P3 本轮补 CI 供应链门禁
（workflow 顶层只读权限、release 独立 job 才写、Dependabot、
govulncheck/ruff 静态门禁、Linux -race、Win/Mac 安装卸载冒烟
job），但冒烟 job 真跑结果以 CI 为准，Authenticode/公证（无
证书）、可复现构建仍未做。逐项状态与退出门禁见
ARCHITECTURE.md，不把路线图当已完成。

## 原理
微信播放视频时，详情接口返回媒体地址与 decodeKey；媒体文件前 128KB
经 ISAAC64 密钥流 XOR 混淆。本工具在本机生成根证书、仅对视频号域名
做 MITM 捕获详情（其余流量直通不解密），下载后原生 ISAAC64 还原为
标准 MP4，音频用随包 FFmpeg 提取。微信 4.2 灰度切到 LiteApp 后捕获
不到时，自动备份 engineConfig.json 并切换兼容模式（handleFinder=false），
可一键还原。

## 安装与下载路径
Windows 安装包（NSIS，当前用户安装、无需管理员）：安装向导有路径
选择页，默认 `%LOCALAPPDATA%\Programs\WeChatChannelsDownloader`，
可浏览改到其它盘/文件夹，升级记住上次路径；桌面与开始菜单快捷
方式带应用图标。便携版解压即用。macOS 按芯片选包（arm64 为
Apple Silicon、amd64 为 Intel），拖 .app 到「应用程序」；未签名
未公证，首次打开须右键→打开，或先
`xattr -cr /Applications/微信视频号下载助手.app`。
下载路径在界面「下载路径设置」里分三行各自设置：视频下载路径、
音频下载路径、图片（封面）下载路径（各带「浏览…」），自动保存；
默认分别为 `~/Videos/视频号`、`~/Music/视频号`、
`~/Pictures/视频号`，老版本单一保存目录会自动继承到三类。

## 快速开始（核心 CLI）
```
wcd detect                                  # 环境检测
wcd ca ensure                               # 生成本地根证书（按提示安装信任）
wcd serve                                   # 启动捕获代理 + API，打印代理地址
# 把系统代理设为打印的地址，在微信里播放视频，捕获后经界面/API 下载
wcd download -url <媒体地址> -key <decodeKey> [-audio]
wcd decrypt -key <decodeKey> -in enc.mp4 -out out.mp4
wcd repair patch                            # 兼容模式（自动备份）
wcd repair restore -backup <备份路径>        # 一键还原
```

## 随包布局（canonical，全链路统一）
```
<程序目录>/WeChatChannelsDownloader[.exe]   Qt 界面（Mac 在 .app/Contents/MacOS/）
<程序目录>/wcd[.exe]                        Go 核心（与界面同目录）
<程序目录>/ffmpeg/ffmpeg[.exe]、ffprobe、LICENSE
<程序目录>/rules/channels-rules.json
<程序目录>/components-provenance.json
```
界面找核心以同目录 `wcd[.exe]` 为准，`core/wcd` 仅开发构建兜底；
packaging/NSIS/verify_staging/CMake 全按上表。便携版另有 `portable.txt`
标记，界面据此把数据放同目录 `data/`（安装版数据在 `~/.wcd`）。

## 结构
- core/ Go 核心（detect/cert/proxy/capture/download/decrypt/ffmpeg/repair/rules/diag/update/api）
- app/ Qt6 界面（拉起随包核心，调 loopback API）
- rules/ 捕获规则（Ed25519 签名热更新；发布公钥未钉前 fail-closed 用内置规则）
- packaging/ NSIS/便携/Mac 打包与组件钉住清单（packaging/README.md、COMPONENTS.md）
- tools/ 组件抓取（哈希钉住）、staging 校验、便携包、组件清单生成
- .github/ CI/Release 工作流（Actions 钉 SHA、最小权限）、Dependabot、静态门禁与安装卸载冒烟
- files/ 开发方案原文

## 合规与风险
见文首提示。补充：证书私钥与日志只在本机；诊断包脱敏；停止捕获/
退出/卸载会自动还原系统代理与证书信任（还原失败会明确报错，不假装
成功）。许可证：本软件专有、保留所有权利（LICENSE，开源许可证待
版权所有者决定）；第三方组件见 NOTICE、THIRD_PARTY_NOTICES.md
与 packaging/COMPONENTS.md。
手动恢复（自动还原失败时）：先运行 `wcd cleanup --uninstall`
（还原代理+按指纹撤信任+还原兼容模式，幂等）；仍失败则
`wcd ca uninstall` 按磁盘 ca.crt 指纹撤信任，并在系统设置里
确认代理已关闭/恢复原值（Windows：设置→网络和 Internet→
代理；macOS：系统设置→网络→代理），证书管理器（当前用户→
受信任的根证书颁发机构 / 钥匙串访问）中核对并删除
WCD Local CA（如仍存在）。卸载：Windows 用卸载程序（先自动
还原再删文件）；macOS 先在应用内清理或跑 cleanup，再拖 .app
进废纸篓，可选删 `~/.wcd`。
