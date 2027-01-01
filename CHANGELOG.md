# Changelog

## 0.1.0（2027-01-01，未发版、真机未验）
审计 P0/P1 三路修复 + 最终整合：
- [core 安全] 代理/下载/封面 SSRF 防护（解析后 IP 校验再拨号）、媒体域名
  校验、MITM 流式不全量缓冲、decrypt 防原地毁输入、续传验
  Content-Range/总长、repair 备份不覆盖/还原校验、规则签名 fail-closed
  （发布公钥未钉时拒绝外置规则、用内置规则，规则不得扩 MITM 域名）、
  全链路超时、API 鉴权/限长/竞态修复、token 不进 argv/环境/日志。
- [app Qt 贯通] 界面 QProcess 拉起随包核心（canonical 同目录 wcd[.exe]，
  core/ 仅开发兜底）、token 经 stdin、状态灯字段与核心对齐、开始捕获装
  信任+设系统代理、停/关窗还原、便携标记 portable.txt 接线（数据进
  同目录 data/）、更新/诊断/证书卸载失败如实报错不假成功。
- [packaging/组件] 统一随包布局（界面+核心同目录、ffmpeg/、rules/）；
  NSIS per-user 安装、卸载先调 `wcd cleanup --uninstall` 还原代理/信任/
  engineConfig（核心已实现该钩子）；FFmpeg/Aria2c 官方构建原版、哈希钉
  在 components.lock.json（Win 已钉，Mac pending-pin fail-closed）、
  工具内更新走组件清单（哈希信任锚、白名单解压、冒烟、原子替换、回滚）；
  verify_staging/make_portable 支持核心便携包（无 Qt/FFmpeg，如实标注，
  不得冒充完整安装包）。
- [build] 版本统一 0.1.0（核心 api.Version / Qt / CMake），构建标识经
  -ldflags 注入 api.BuildID，`wcd version` 与 WCD_READY 行同时报版本+构建。
未验：Windows/Mac 真机、微信 4.2 网页/LiteApp 双路径真实捕获、NSIS
真打包安装卸载、Qt Win/Mac 构建运行、CI 在 GitHub 真跑；规则/组件清单
发布公钥未钉（fail-closed）、Mac FFmpeg pending-pin。见 DECISIONS.md。

## 0.1.0-prototype（2027-01-01，审计前原型）
- [decrypt] 原生 ISAAC64 解密（seed[0]=decodeKey、倒序消费、BE64 输出），
  公开向量逐字节验证通过（key=2136343393 头/跨块/尾 + key=0/1）。
- [capture] 规则化 JSON 递归解析：媒体地址/decodeKey/清晰度/标题/作者/封面，
  网页与 LiteApp 两种响应形态共用。
- [proxy] 本地白名单 MITM（仅视频号域名解密，其余 CONNECT 直通），
  系统代理设置/备份/还原（Windows 注册表、macOS networksetup）。
- [cert] 本机生成 ECDSA 根 CA（3 年），信任安装/删除（certutil/security）。
- [download] Range 断点续传、解密还原、ftyp 校验、封面下载、重名编号。
- [ffmpeg] 提取音频 m4a、probe；工具内更新：清单检查、sha256 校验、
  原子替换、失败回滚（2026-12-17 用户定）。
- [repair] engineConfig.json 自动备份、只改 handleFinder、一键字节还原。
- [rules] 捕获规则 JSON + Ed25519 签名校验，可独立热更新跟随微信改版。
- [api] loopback HTTP API（令牌鉴权）供 Qt 界面调用；CLI 同核心。
- [app] Qt6 界面骨架（状态/捕获/任务/设置/日志/诊断/更新）。
- [ci] GitHub Actions：go vet/test + Win/Mac 交叉构建。
（原型期记录；未验项以 0.1.0 条与 DECISIONS.md 为准。）
