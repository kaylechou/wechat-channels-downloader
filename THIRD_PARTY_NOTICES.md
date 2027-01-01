# 第三方组件声明（THIRD_PARTY_NOTICES）

本文件是随包/按需下载第三方组件的详细清单：名称、版本、来源、
许可证与源码获取。根目录 `NOTICE` 是随包的简版汇总，`LICENSE`
是本软件本体的专有声明；三者口径一致，如有出入以本文件与
`packaging/components.lock.json`（版本/来源/哈希钉住的信任锚）
为准。组件的实际随包版本与哈希以随包
`components-provenance.json` 为准。

本软件本体为专有软件、保留所有权利（见 LICENSE），仓库公开
不构成开源授权；开源许可证尚未由版权所有者选定。下列组件
不受该声明约束，分别遵循其各自许可证。

## 组件清单

| 组件 | 版本（钉住） | 形式 | 许可证 | 官方来源 | 源码获取 |
|---|---|---|---|---|---|
| FFmpeg / FFprobe（Windows） | 9.1 essentials | 官方构建原版二进制，独立进程调用，不链接、不修改 | GPL-3.0-or-later（含 libx264 等 GPL 组件，整体按 GPL 分发） | gyan.dev（ffmpeg.org 下载页链接的 Windows 构建源） | https://ffmpeg.org/download.html ；构建源 https://www.gyan.dev/ffmpeg/builds/ |
| FFmpeg / FFprobe（macOS amd64） | 9.1，哈希已钉住（见 components.lock.json） | 官方构建原版二进制，独立进程调用，不链接、不修改；zip 无 LICENSE，GPLv3 全文由 packaging/macos/FFmpeg-LICENSE-GPLv3.txt 随包补齐 | GPL-3.0-or-later | evermeet.cx（ffmpeg.org 下载页链接源） | https://ffmpeg.org/download.html ；https://evermeet.cx/ffmpeg/ |
| FFmpeg / FFprobe（macOS arm64） | 9.1，哈希已钉住（见 components.lock.json） | 同上（arm64 原生 GPL 构建，含 libmp3lame） | GPL-3.0-or-later | Martin Riedl FFmpeg Builds（原定 osxexperts.net 不可达改源） | https://ffmpeg.org/download.html ；https://ffmpeg.martin-riedl.de/ |
| aria2（aria2c，可选） | 1.37.0（Windows 已钉；macOS pending-pin 不提供） | 官方 Release 原版二进制，独立进程调用 | GPL-2.0-or-later | aria2 官方 GitHub Release | https://github.com/aria2/aria2 |
| Qt 6（Widgets / Network 运行时） | 6.8.*（CI 构建）；随包版本以 provenance 为准 | 动态链接，随包部署运行库 DLL/框架，未修改 Qt 本身 | LGPL-3.0-or-later | Qt 官方开源发行 | https://www.qt.io/download-open-source |
| Go 标准库 | go.mod 声明 1.23（构建工具链以 CI 为准） | 编译进核心二进制；核心零外部 Go 依赖 | BSD-3-Clause | Go 官方 | https://go.dev/ |
| Microsoft VC++ 运行时 DLL（Windows） | 随 windeployqt `--compiler-runtime` 部署 | app-local DLL，未修改 | Microsoft Visual C++ Redistributable 条款（随 Visual Studio 分发许可） | Microsoft | 不适用（专有运行时，按其再分发条款随包） |

构建期工具（CMake、NSIS、GitHub Actions、Python 打包脚本的
标准库）只在构建机运行、不随包分发，不在本清单内；NSIS 生成的
安装器 stub 按 NSIS 自身许可证（zlib/libpng 风格）分发。

许可证文本随包位置：FFmpeg GPL 全文在 `ffmpeg/LICENSE`；
本文件、`NOTICE`、`LICENSE` 由构建脚本复制进安装包/便携包/
.app 根目录，漏带不得发版（见 packaging/README.md）。

## GPL 组件分发方案（A / B）

FFmpeg（GPL-3.0-or-later）与 aria2c（GPL-2.0-or-later）是强
copyleft 组件。两种合规分发方案评估如下（第二份架构建议
§7.2）：

- **方案 A：独立进程调用 + 完整随包履约（当前采用）**。与主
  程序保持完全独立的进程边界：不静态/动态链接、不修改 GPL
  组件代码、原版二进制原样分发；随包附 GPL 许可证全文
  （`ffmpeg/LICENSE`）、本声明与组件来源/哈希
  （`components-provenance.json`），并提供对应源码获取途径
  （上表链接：FFmpeg 官方源码 + 各构建源的构建脚本/源码）。
  优点是离线开箱即用；义务是每次分发都必须同步履约。
  **未尽事项（如实标注）**：GPL 要求对应源码的提供方式满足
  其条款（如随包提供源码、或至少三年有效的书面要约）。目前
  本项目只提供上游链接，尚未建立自有源码镜像、也未发布书面
  要约文本；**公开发布安装包前须由版权所有者确认履约方式**
  （镜像确切版本的对应源码+构建脚本，或发布书面要约），
  未确认前不得把「已完全履约」写进发版说明。本条是发版门禁，
  不是已完成项。
- **方案 B：按需外部下载 / LGPL 替代（长期方向，未实施）**。
  主安装包不捆绑 GPL 二进制，改由用户显式同意后从官方/镜像
  源按锁定 SHA-256 与签名清单独立下载（工具内组件更新机制
  已具备哈希校验/回滚，但当前仍随包分发 FFmpeg）；或评估
  LGPL 构建的 FFmpeg（禁用 GPL-only 编解码器）+ Go 原生
  下载器替代 aria2c。优点是主包法律边界最清晰、体积显著
  变小；代价是首次使用需联网、离线体验下降。是否切换由
  版权所有者决定，未决定前按方案 A 履约。

Qt 按 LGPL-3.0-or-later 动态链接分发：未修改 Qt、运行库以
独立 DLL/框架随包，使用者可按 LGPL 条款替换 Qt 运行库；
本软件本体不因此获得或让渡任何开源授权。

## 源码获取与反馈

- 上表「源码获取」列即各组件对应源码的官方入口；确切版本与
  构建来源见 `packaging/components.lock.json` 与随包
  `components-provenance.json`。
- 如发现许可证文本、源码链接缺失/失效，或对应源码无法取得，
  请按 SECURITY.md 或仓库 Issues 反馈，以便补齐；在补齐前
  相关组件的随包分发应暂停。
