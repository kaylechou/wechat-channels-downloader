# Changelog

## 0.1.5（2027-01-02 发布，含 Mac 双架构包；借鉴 res-downloader 可用项）
- [task] 任务中心：暂停/继续/取消/重试/删除记录，持久历史
  （数据目录 task-history-*.json，0600；中断任务重启后为已暂停
  可续传；历史含续传所需媒体地址/decodeKey，诊断不含）。
- [download] 媒体多连接 Range 分片（连接数可选 1/4/8，不支持
  Range/小文件自动回退单连接，分片状态落盘可续传）；
  文件名模板 {title}{author}{date}{quality}。
- [media] 音频格式 m4a/mp3/wav/flac 可选；可选把标题/作者/封面
  写入输出元数据（失败只警告不丢媒体）。
- [ui] 捕获封面缩略图+详情面板、搜索、多选下载、删除捕获；
  任务行操作与菜单同步；模板/格式/元数据/连接数设置持久化。
- 不借鉴：插件/多站点/HLS 直播/分享链接解析（与个人备份定位
  冲突）；体积瘦身（与 FFmpeg 官方原版随包定案冲突）。
- [packaging/macOS] Mac 包同步完成并随 0.1.5 发布：FFmpeg 9.1
  双架构哈希钉入 components.lock.json（amd64 evermeet.cx、arm64
  改 Martin Riedl 原生 GPL 构建——osxexperts.net 不可达；aria2c
  Mac 保持 pending-pin 不随包，核心原生分片兜底）；Mac zip 无
  LICENSE，官方 COPYING.GPLv3 随包补齐 ffmpeg/LICENSE；
  build-macos.sh 部署目标 12.0 + lipo 架构断言；release.yml 加
  macos 双架构 matrix + manifest 合并 job（SHA256SUMS 覆盖全部
  资产）；ci.yml macos 改双架构真构建、冒烟用
  arm64 真包断言 ffmpeg/ffprobe/LICENSE；组件清单/核心安装器
  支持 extra_assets 双归档（逐归档验哈希）。未签名未公证，
  首次右键打开或 xattr -cr；真机 Gatekeeper/微信捕获未验。

## 0.1.4（2027-01-01 发布）
- [四绿] 微信版本灯：弃 PowerShell $args 探针（参数根本传不进去、
  版本恒未知），改纯 Go 解析 PE 版本资源 + 注册表 DisplayVersion
  兜底；渲染路径灯：engineConfig 搜索扩到 Weixin 4.x 数据树
  （xwechat_files 等，限深递归取最近修改），菜单「设置→切换
  兼容模式」一键 handleFinder=false（自动备份/可还原），重启
  微信后网页路径变绿。证书警告时黄灯不假绿。
- [update] 检查更新可下载并安装：多连接 Range 分片（8 连接）+
  断点续传（跨镜像补缺失）+ GitHub SHA256SUMS 校验 + 镜像兜底
  （Enzonic/pluwen 环境配置）；安装前还原网络、启动安装向导
  （不静默，可选路径）。含预览版。
- [ui] 新增菜单栏：文件/捕获/下载/设置/帮助，全部接真实功能
  （打开三类下载文件夹、清晰度子菜单、兼容模式切换、检查
  更新、使用说明/关于），状态与按钮同步，带快捷键。
  真机复验待用户装 0.1.4：四灯、菜单、更新下载安装、捕获。

## 0.1.3（2027-01-01 发布）
- [packaging] 版本号显示修复（用户真机截图：0.1.2 包安装后标题与
  核心自报 0.1.0）：核心 api.Version、Qt 界面、CMake 三处写死
  0.1.0，发版版本号此前只进文件名/NSIS/清单。现单一来源注入——
  打包脚本把同一 $Version 经 -ldflags -X 注入核心、-DWCD_VERSION
  注入界面、/DVERSION 注入安装程序；打包时实查核心自报版本与
  界面二进制版本串，不符即构建失败；NSIS 缺 /DVERSION 改报错
  不再静默用旧默认；test_packaging_tools.py 加注入回归守卫。
  附带修复更新检查因自报旧版永远提示有新版。真机复验待用户
  装 0.1.3 看标题/日志版本。

## 0.1.2（2027-01-01 发布）
- [ui] 所有弹窗空白修复（用户真机截图）：QSS 浅字级联进
  QMessageBox/QFileDialog 但背景未覆盖、白底白字。GlassStyle
  补 QDialog/QMessageBox/QFileDialog 等弹窗深蓝底+浅字及弹窗内
  控件/按钮/菜单配色，test_packaging_tools.py 加亮度回归守卫。
- [detect] 微信未检测到修复（诊断 wechat_found=false）：running
  独立检测，另经运行进程路径与注册表 App Paths/Uninstall 找
  自定义安装路径（不再只查 ProgramFiles）。
- [update] FFmpeg 更新源默认配置：指向本项目 Release 的
  components-manifest.json（env 可覆盖），CheckUpdate 兼容
  components 清单格式；不再报「未配置更新清单源」。
  真机复验待用户装 0.1.2。

## 0.1.0（2027-01-01 发布）
- Windows 安装版 + 便携版正式发布（GitHub Release v0.1.0，用户决定
  先发、自行真机验证）；下载说明 txt 发 TG（只 push 一份）。
  真机微信双路径捕获、安装/卸载还原仍待用户实测；Mac 版未出。

## 0.1.1（2027-01-01 发布）
- [packaging] 安装程序中文乱码修复（2027-01-01，用户真机截图）：
  wcd.nsi 为无 BOM 的 UTF-8 且 makensis 未加 /INPUTCHARSET UTF8，
  英文 runner 按 ANSI 解析中文字面量致安装页乱码（MUI 语言包
  文案正常、脚本内文案乱码）。现 wcd.nsi 加 UTF-8 BOM、
  build-windows.ps1 加 /INPUTCHARSET UTF8 双层修复，
  test_packaging_tools.py 加回归守卫。已重新打包发布 v0.1.1
  （CI/release 全绿，安装包内 UTF-16 中文名实查正确），
  下载说明 txt 发 TG 只 push 一份；安装页真机复验待用户。

## 未发布
- [detect/repair] 四盏状态灯不能全绿修复（2027-01-01，用户真机
  截图：微信版本黄「已安装（版本未知）」、渲染路径灰「未知」）：
  微信版本根源为 PowerShell `-Command "...$args[0]..." <path>`
  的 $args 拿不到尾随参数、版本恒为空；改纯 Go 解析 PE 资源
  VS_VERSION_INFO（FileVersion/ProductVersion/固定版本，合成 PE
  单测 + 真实 NSIS 安装包 0.1.3/0.1.1 实解析），读不到再兜底
  注册表 Uninstall DisplayVersion（按 exe 名排序、DisplayName
  须为微信），mac 补 CFBundleVersion 兜底。渲染路径：
  FindEngineConfig 扩大到 APPDATA/LOCALAPPDATA 下
  Tencent\{WeChat,Weixin,xwechat}、Documents\{WeChat Files,
  xwechat_files,Weixin Files}（含 OneDrive 重定向 Documents）与
  Mac 容器，各根 ≤3 层 BFS 递归找 engineConfig.json（目录数
  上限、跳符号链接与缓存树），多个取最近修改者；
  handleFinder 未设置不假报 LiteApp（灰度由服务端决定，配置
  本身定不了），保持未知但 hint 给可操作指引（实际捕获为准/
  菜单切换兼容模式后重启再检测），读取失败与未找到分别说明。
  顺带核假阴性：ca_exists 改按 ca.crt 存在判定（损坏/不可读
  不再报未生成，信任未知+警告）、ca.key 缺失与 CA 未生效
  （系统时间）加警告且不绿、certutil 无法执行时信任未知
  而非未信任。验证：go vet 全包 + Windows/macOS 交叉 vet、
  go test ./... 14 包全过（本机 go1.22 副本降 go.mod 版本跑，
  CI go1.23 待真跑）；真机微信版本/渲染路径变绿待用户装新包
  复验，切换兼容模式入口由界面菜单路做。
- [ui] 菜单栏 + 更新下载安装（2027-01-01，用户问「为什么没有
  菜单栏」）：主窗口加文件/捕获/下载/设置/帮助五菜单，每项接现有
  按钮同一槽函数（打开三类下载文件夹、导出诊断、退出、开始/停止
  捕获、一键检测、卸载证书、下载选中/仅音频、三类路径浏览、清晰度
  子菜单、仅音频开关、切换兼容模式/还原 engineConfig、检查更新、
  使用说明、关于），快捷键 Ctrl+Q/F5/Ctrl+U/Ctrl+D 等，启用/禁用
  与勾选随核心就绪/捕获/忙碌统一同步；GlassStyle 补 QMenuBar 深蓝
  样式。检查更新有新版时弹窗显示当前/最新/发布说明，可「下载并
  安装」：进度弹窗（不确定进度+已用时）调 /api/update/download
  （多连接+续传+sha256，10 分钟超时），校验通过后确认立即安装
  （先停捕获并还原网络）调 /api/update/install 启动安装程序；
  asset_name 为空时如实说明并可打开发布页手动下载；FFmpeg 有更新
  只提示（签名门禁）。设置菜单兼容模式调 /api/repair/compat、
  还原调 /api/repair/restore，LiteApp 时一键切网页路径。核心接口
  由核心路贯通；本机无 Qt 未编译，待 CI windows-package 真编与
  真机验证。
- [packaging] 名字/图标/路径随包（2027-01-01，用户定名）：软件名
  定为「微信视频号下载助手（WeChat Channels Downloader）」，图标
  定版（微信绿双气泡+播放三角+金色下载徽章）入 app/assets，
  进 Windows exe 资源、NSIS 安装/卸载程序与快捷方式、Mac .app
  与界面窗口图标；NSIS 安装路径页明示默认 per-user 路径可浏览
  更改、升级记住上次路径；下载路径拆三类独立设置（界面三行
  视频/音频/图片路径各带浏览，核心 API video_dir/audio_dir/
  image_dir，封面进图片路径、音频进音频路径，save_dir 兼容回退，
  老设置自动继承）。打包走 CI windows-package/release 构建。
- [ci] 推送后 CI Windows 剩余 2 失败修复（2027-01-01）：保存目录
  敏感判定补盘符根下 Unix 系统树（C:\etc 等，$HOME/../../etc
  不再放行）；资产名解析在所有 OS 拒绝以 / 开头的绝对路径
  （Windows 上 /etc/passwd 此前不被 IsAbs 识别）。待 CI 重跑确认。
- [ci/合规] 第二份 docx 架构建议整合 C 路（2027-01-01，CI/供应链/
  合规文档）：ci.yml/release.yml 顶层权限收敛为 contents: read，
  release 拆为只读构建 job + 独立 release job（唯一 contents:
  write，不跑构建代码，验 SHA256SUMS 后建草稿；删重复 type 键）；
  新增 .github/dependabot.yml（github-actions+gomod 每周，tools/
  标准库无 pip 条目）；静态门禁 job（workflow 不变量检查脚本、
  govulncheck v1.11.0 钉版 stable 工具链扫描、ruff 0.17.8 钉版
  E9/F63/F7/F82 子集，失败阻断）+ core Linux `go test -race`；
  全量 ruff/format、golangci-lint、clang-format/cppcheck 因既有
  基线缺失延期并在 ARCHITECTURE.md 标注理由（不加注定红门禁）；
  Win/Mac 安装卸载冒烟 job 骨架（静默安装/植入代理+CA 信任/
  卸载断言代理恢复与 CA 指纹清除，Mac 用无 FFmpeg 开发包，
  手动/tag 触发，尚未真跑、真机未验）；windeployqt 布尔参数
  语法复核（无值开关，注释写明）；新增 THIRD_PARTY_NOTICES.md
  （组件版本/来源/许可证/源码、GPL 方案 A 现行与 B 长期方向、
  对应源码履约未尽事项为发版门禁），NOTICE/LICENSE/README/
  SECURITY/ARCHITECTURE/packaging 文档同步，构建脚本随包复制
  THIRD_PARTY_NOTICES.md；P0–P3 路线图与退出门禁写入
  ARCHITECTURE.md，未做项（事务化状态机、Qt 拆分、Mac 哈希
  pending-pin、Authenticode/公证无证书、公钥未钉、可复现
  构建）如实标注。验证：YAML 语法+不变量检查本地过、ruff
  子集本地过；未推送 GitHub、未发 TG、未打包，CI 新 job 待
  推送后真跑确认。
- [audit] 外部 docx 审计整合（2027-01-01，核心三路）：C-01 证书卸载
  按磁盘 ca.crt 指纹撤系统信任（零值 RemoveTrust 假成功根除，NSIS
  回退改 ca uninstall 查退出码）；H-04 新根 CA 加 NameConstraints
  最小域名集（旧 CA 提示轮换不擅自删，Win 私钥 ACL 未做如实标注）；
  H-01 组件清单未钉公钥 fail-closed（仅 WCD_ALLOW_UNSIGNED_MANIFEST=1
  开发放行）；H-02/H-03 更新下载专用安全 client（SafeDial/拒降级
  重定向）+ 解压流式实际字节计数（Go/Python 两处）；M-01 冒烟按
  可执行名定位不再选 LICENSE；M-03 API 空 token fail-closed+Host
  回环校验；M-04 保存目录变量白名单+敏感目录拒绝；M-05 系统代理
  三值完整备份还原+WinINet 刷新、mac 活跃服务识别；M-06 信任检测
  按指纹、存在≠信任；L-01 decrypt 溢出、L-02 代理 Transport 池化/
  并发上限、L-03 taskMeta/keyLock/order 清理、L-04 token 长度/
  O_EXCL/退出清理、L-05 diag 脱敏大小写不敏感、I-03 解压权限、
  I-04 WaitDelay。整合验证：go vet+go test ./... 13 包全过、打包
  工具自测过、Win/Mac 交叉编译过。未推送 GitHub、真机未验；
  详见 hidden_files/audit-2027-01-01/整合docx审计-修复报告.md。
- [audit] 外部 docx 审计整合（2027-01-01，Qt/CI/合规路）：release.yml
  版本输入改经 env 传入 + 严格 semver 正则校验（H-05，消除
  PowerShell 内联 `${{ inputs.version }}` 注入；ci.yml 同类插值
  逐一核查，tag 派生版本同样校验）；关窗 shutdown 与强杀协调
  （M-02：30 秒还原请求回执到达前不强杀，看门狗 35 秒弹窗由用户
  决定，校验回执 system_proxy_set/proxy_running 均为 false）；
  新增 LICENSE（专有/保留所有权利，开源许可证待用户确认，如需改
  开源再定）/NOTICE（FFmpeg GPL-3.0-or-later、aria2c
  GPL-2.0-or-later、Qt LGPL 许可证与源码获取）/SECURITY.md，
  README 文首合规与平台条款风险提示、界面首次启动一次性合规提示
  （M-07）；WCD_CORE_PATH 校验（L-04：同目录核心优先，环境路径须
  存在/文件名 wcd[.exe]/位于应用目录内，目录外须 WCD_DEV_MODE=1）；
  Actions 全部固定 40 位 commit SHA（L-05，GitHub API 核实真实
  SHA，注释保留大版本），windeployqt `--no-translations:$false`
  无效传参修正（省略该布尔开关，部署 Qt 翻译）；捕获/任务列表
  增量更新保留选中与滚动、防闪烁，WCD_PORT 校验 1-65535
  （I-01/I-02/I-04 Qt 部分，未大拆单文件）。构建脚本随包复制
  LICENSE/NOTICE 并校验版本串。未验：Qt 编译/真机、CI 真跑
  （本机无 Qt，静态核查 + YAML 语法校验）。
- [ci] GitHub CI 首跑（2027-01-01，run 53132931370，commit 5d4b6b6）：
  ubuntu/macos core 与 packaging-tools 通过，windows core 在 vet+test
  失败——4 个测试带 Unix 假设（cert/diag/repair 断言 0600/0640 模式位，
  Windows 无此语义、报 0666；update 冒烟夹具是无后缀的 sh 脚本
  ffmpeg，Windows 无法执行）。本地已修：权限断言按平台期望值
  （生产代码仍请求 0600 不变），update 夹具改用测试二进制自身冒充
  ffmpeg（Windows 带 .exe），冒烟/回滚断言不变。修复尚未推送，
  Windows CI 重跑全绿待推送后确认；windows-package/macos-qt 两个
  job 只在手动触发/打 tag 时跑，尚未真跑。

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
真打包安装卸载、Qt Win/Mac 构建运行、CI windows 修复后重跑（见未发布
节）；规则/组件清单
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
