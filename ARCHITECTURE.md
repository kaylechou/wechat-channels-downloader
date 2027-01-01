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
