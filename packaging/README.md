# 打包说明

## 统一布局（canonical，2027-01-01 整合定案）

核心 `wcd[.exe]` 与界面**同目录**、`ffmpeg/` 在旁；Qt 界面按同目录
优先找核心，`core/wcd` 仅开发构建兜底，正式包不得只放 `core/`。
（原 app 期望 `core/wcd`、packaging 为根目录布局；NSIS 卸载钩子、
verify_staging、构建脚本、组件清单原已全在根目录口径，故统一到
packaging 口径、改 app/CMake 对齐，触点最少。）

| 文件 | 来源 |
|---|---|
| `WeChatChannelsDownloader.exe` / `.app` | Qt 界面，`app/CMakeLists.txt` OUTPUT_NAME |
| `wcd.exe` / `wcd` | Go 核心 `core/cmd/wcd`，与界面同目录（Mac 在 Contents/MacOS/） |
| `Qt6*.dll`、`platforms/qwindows.dll`、`styles/`、`imageformats/`、`translations/`、VC 运行时 DLL | `windeployqt --release --compiler-runtime`（Win）；Mac 为 `macdeployqt` 嵌入框架 |
| `ffmpeg/ffmpeg[.exe]`、`ffmpeg/ffprobe[.exe]`、`ffmpeg/LICENSE` | 官方构建原版，`tools/fetch_components.py` 按 `components.lock.json` 钉住哈希抓取；Mac zip 无 LICENSE，GPLv3 全文由 `packaging/macos/FFmpeg-LICENSE-GPLv3.txt` 复制补齐 |
| `aria2/aria2c.exe`（可选） | aria2 官方 Release，同上 |
| `rules/channels-rules.json` | 捕获规则 |
| `components-provenance.json` | 组件来源/版本/哈希记录（抓取脚本生成） |
| `LICENSE`、`NOTICE`、`THIRD_PARTY_NOTICES.md` | 本软件专有声明 + 第三方组件（FFmpeg GPL-3.0-or-later / aria2c GPL-2.0-or-later / Qt LGPL）许可证、源码获取与 GPL 方案 A/B，构建脚本复制，漏带不得发版 |

`tools/verify_staging.py` 在打包前断言以上必需文件齐全、无私钥/备份/
`.part` 混入，并输出 staging 的 SHA256 清单。

## Windows

```powershell
.\packaging\windows\build-windows.ps1 -Version 0.2.0 -QtDir C:\Qt\6.8.0\msvc2022_64 -WithAria2
```

产物：`dist/WCD-Setup-<版本>.exe`（NSIS，**per-user 安装**到
`%LOCALAPPDATA%\Programs\WeChatChannelsDownloader`，`RequestExecutionLevel user`，不用
管理员、不进 Program Files——应用改的系统代理/信任库本就是当前用户
级）与 `dist/WCD-portable-<版本>.zip`（便携版，数据在同目录 `data/`，
`portable.txt` 标记）。未签名，SmartScreen 可能拦截，属已知口径。

卸载：NSIS 先调核心钩子 `wcd.exe cleanup --uninstall` 还原系统代理
（仅当本应用设置过）、删除用户信任库中的本地 CA、还原 engineConfig
兼容模式，成功后才删文件；钩子失败则弹窗给出手动检查路径，绝不盲
清用户代理。用户数据 `~\.wcd` 默认保留，卸载时询问是否删除；
已下载视频不受影响。

**钩子契约（核心已实现）**：`wcd cleanup --uninstall` 幂等，还原
系统代理+删信任+还原 engineConfig，全部成功或本就无需还原时退出码
0，否则非 0；NSIS 失败时降级 `ca remove` 并弹窗给手动检查路径。
NSIS 真打包/安装/卸载尚未在 Windows 真机验证（本机无 makensis/Qt）。

## macOS

```bash
./packaging/macos/build-macos.sh 0.2.0 arm64
```

产物 `dist/WCD-<版本>-macos-<arch>.zip`（.app，ad-hoc 签名，未
签名未公证，首次右键打开或 `xattr -cr`）。FFmpeg 9.1 双架构已
钉住（amd64 evermeet.cx、arm64 Martin Riedl；aria2c Mac 保持
pending-pin 不随包）；部署目标 macOS 12.0，构建后 lipo 断言
核心/界面/ffmpeg/ffprobe 架构与目标一致。`--skip-ffmpeg-dev`
只出无 FFmpeg 开发包，禁止发布。卸载：先在应用内清理
（还原代理/信任），再拖 .app 进废纸篓，可选删 `~/.wcd`。

## CI / Release

- `.github/workflows/ci.yml`：core 三平台 gofmt/vet/test（Linux
  `-race`）/build + 打包工具自测 + 静态门禁（workflow 不变量、
  govulncheck、ruff 子集）；Windows Qt+NSIS、Mac 双架构真构建
  （含钉住 FFmpeg，amd64 在 arm64 runner 交叉构建）与 Win/Mac
  安装卸载冒烟（Mac 用 arm64 真包，断言 ffmpeg/ffprobe/LICENSE
  与代理恢复/CA 指纹清除）在手动触发/tag 时跑。真机未验。
- `.github/workflows/release.yml`：tag `v*` 只读构建 job 出
  Windows 安装包+便携版与 Mac 双架构 zip，manifest 合并 job 出
  组件清单+SHA256SUMS（覆盖全部资产），独立 release job（唯一
  `contents: write`）验校验和后建草稿 Release；人工过草稿内
  门禁清单后发布，再同步 Enzonic（只留最新）/pluwen，TG 只
  push 一份。无 Authenticode/公证证书、清单公钥未钉均为发版
  门禁，不造假签名（见 ARCHITECTURE.md）。
- 两个 workflow 顶层均为 `contents: read`，Actions 钉 40 位
  SHA，Dependabot 每周检查 actions/gomod。CI 首跑与后续状态
  见 CHANGELOG.md；新门禁/冒烟 job 待推送后真跑确认。组件
  设计与信任模型见 `COMPONENTS.md`。

## 核心便携包（无 Qt/FFmpeg 时的诚实产物）

`verify_staging.py --core-only` + `make_portable.py --core-only` 出
`WCD-core-portable-<版本>-<平台>.zip`：只有核心 CLI + 规则 + 说明，
**不是完整应用、不是安装包**，包内 README 明示无界面/无 FFmpeg。
完整便携版/安装包须含 Qt 界面与官方 FFmpeg，在 Win/Mac 真机按上文
构建。规则/组件清单发布公钥未钉（fail-closed）等未验项见根目录
DECISIONS.md。
