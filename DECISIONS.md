# 定案与待定

## 已定
- Go 核心 + Qt6 界面 + FFmpeg 随包且工具内可更新（查版/确认/sha256/回滚），
  2026-12-17 方案、2027-01-01 用户批准按方案开发。
- 实时跟随微信大版本：规则热更新（域名/接口/字段）+ 双路径（网页直捕 /
  LiteApp 兼容模式自动切换）+ 脱敏诊断快速定位；微信改版优先推规则不发新包。
- 个人备份定位：不绕付费/私密/权限、不批量搬运、不模拟登录、不存凭据。
- 证书本机生成、仅白名单域名 MITM、其余直通；配置改动先备份可一键还原。
- 未签名分发（与 Pro 工具一致）；GitHub Releases 为更新权威源，
  Enzonic 镜像只留最新，TG 只 push 一份。
- 随包布局 canonical（2027-01-01 整合定案）：核心 `wcd[.exe]` 与界面
  同目录、`ffmpeg/` 在旁（Mac 为 .app/Contents/MacOS/ 下同理）。
  理由：NSIS 卸载钩子、verify_staging、Win/Mac 构建脚本、组件清单
  原已全在此口径，改 packaging 去对齐 app 的 `core/wcd` 触点更多、
  风险更高；改为 app 同目录优先、`core/wcd` 与 `../core/wcd` 仅开发
  兜底，CMake 随包复制同步改同目录。正式包不得只放 core/。
- 组件官方原版 + 工具内更新（2026-12-17 用户定）：FFmpeg/Aria2c 取
  官方构建源原版、哈希钉在 packaging/components.lock.json；工具内
  更新经组件清单（GitHub 权威、镜像只搬运字节、哈希决定接受与否），
  校验→白名单解压→冒烟→原子替换→失败回滚。可执行组件默认 notify
  （用户确认）不静默自动装，规则 auto 热更新。见 packaging/COMPONENTS.md。
- 发布公钥未钉 = fail-closed（不编造密钥）：规则签名公钥
  （rules.PinnedPublicKey）与组件清单公钥（update.PinnedManifestPubKey）
  均为空，须离线生成、私钥不进仓库、公钥钉入代码后才启用外置规则
  热更新与清单强制验签；此前外置规则一律拒绝、用内置规则。
- Mac FFmpeg 双架构哈希已钉住（2027-01-01）：amd64 evermeet.cx、
  arm64 Martin Riedl（原定 osxexperts.net 不可达改源），不用 Intel
  版冒充原生；Mac aria2c 保持 pending-pin = fail-closed 不随包，
  核心原生分片下载兜底。Mac 包未签名未公证，先问再发。
- 许可证口径（2027-01-01 docx 审计整合，M-07）：本项目暂定专有/
  保留所有权利（根目录 LICENSE），**开源许可证待用户确认**——用户
  未决定前不得擅自 MIT/GPL 授权本项目；如需改开源由用户定后再换
  LICENSE。第三方组件按各自许可证：FFmpeg GPL-3.0-or-later、
  aria2c GPL-2.0-or-later、Qt LGPL-3.0-or-later，许可证文本与源码
  获取汇总于 NOTICE，随包分发（构建脚本复制 LICENSE/NOTICE，
  FFmpeg GPL 全文在 ffmpeg/LICENSE）。合规提示三处一致：README
  文首、界面首次启动一次性弹窗、SECURITY.md 报告渠道（GitHub
  私密漏洞报告/Issues，不公布个人邮箱）。
- CI 供应链（2027-01-01，H-05/L-05）：workflow 输入一律经 env
  传入 + 严格校验，不内联插值进脚本；Actions 固定 40 位 commit
  SHA（GitHub API 核实，注释保留大版本），升级时重新核实 SHA。

## 原型结论（本机已验）
- ISAAC64 原生解密与公开向量一致；下载→解密→提取音频端到端通（构造样本）。
- MITM 捕获链路单测通（构造上游）；捕获解析双形态单测通。
- Win/Mac/Linux 核心交叉编译通。

## 发版前待办 / 待真机验证
1. Windows 真机：Qt 构建运行、NSIS 真打包安装/卸载（含 cleanup 钩子
   还原代理/信任/engineConfig）、系统代理+证书信任弹窗与杀毒反应。
2. 微信 4.2 真实捕获：当前账号网页还是 LiteApp 路径、网页路径能否
   稳定捕获详情；LiteApp 域名/结构/证书绑定，不通验兼容模式全流程。
3. Mac 真机：双架构包在对应芯片启动（右键打开/Gatekeeper）、
   证书/代理 macOS 路径、微信捕获（哈希已钉，CI 真构建验证）。
4. 离线生成规则/组件清单签名密钥，公钥钉入代码并签发首份规则与清单；
   未钉前保持 fail-closed，不得用测试密钥冒充发布密钥。
5. 仓库建远程后 CI/Release 工作流在 GitHub 真跑一遍（此前从未真跑）；
   更新选线 Enzonic/pluwen 镜像基址发版时配置（代码不猜 URL）。

## 待定
- 仓库已建（2027-01-01 用户授权自定）：公开仓库
  kaylechou/wechat-channels-downloader，main 首推 57 个源码文件
  （hidden_files/、files/、构建产物与证书私钥不进仓库，见 .gitignore）。
  parse_sph 分享链接解析是否纳入（元宝 cookie 路线
  涉及第三方登录态，默认不做，除非用户明确要）。
- Mac 版排期（核心已可交叉编译，证书/代理已写 macOS 路径，未真机验）。
