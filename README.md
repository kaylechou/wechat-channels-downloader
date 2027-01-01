# 微信视频号下载器（WCD）

个人备份工具：只下载自己账号在微信里能正常观看的视频号视频/音频/封面。
不绕过付费、私密与权限限制，不做批量搬运与商业采集。

## 当前版本
0.1.0（未发版，真机未验）：Go 核心 + Qt6 界面已贯通（界面 QProcess 拉起
随包核心、token 经 stdin、状态灯字段对齐、捕获时装信任+设系统代理、
停/关窗/卸载还原）。2027-01-01 全套审计的 P0/P1 已分三路修复：核心安全
（代理/下载 SSRF 防护、规则签名 fail-closed、解密/续传/repair 防毁文件、
超时与并发）、Qt 贯通、打包与 FFmpeg 官方组件（见 CHANGELOG.md）。
组件用官方构建原版、工具内可更新（FFmpeg/Aria2c/规则/应用，清单哈希
信任锚、校验后冒烟、原子替换、失败回滚，见 packaging/COMPONENTS.md）。
未验：Windows/Mac 真机、微信 4.2 网页/LiteApp 双路径真实捕获、NSIS
真打包安装卸载、Qt Win/Mac 构建运行；规则/清单发布公钥未钉（fail-closed，
外置规则暂拒绝、用内置规则）、Mac FFmpeg 哈希 pending-pin（Mac 包
fail-closed 禁止发布）。详见 DECISIONS.md 发版前待办。

## 原理
微信播放视频时，详情接口返回媒体地址与 decodeKey；媒体文件前 128KB
经 ISAAC64 密钥流 XOR 混淆。本工具在本机生成根证书、仅对视频号域名
做 MITM 捕获详情（其余流量直通不解密），下载后原生 ISAAC64 还原为
标准 MP4，音频用随包 FFmpeg 提取。微信 4.2 灰度切到 LiteApp 后捕获
不到时，自动备份 engineConfig.json 并切换兼容模式（handleFinder=false），
可一键还原。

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
- files/ 开发方案原文

## 合规
尊重创作者版权；账号风险不为零；证书私钥与日志只在本机；诊断包脱敏。
