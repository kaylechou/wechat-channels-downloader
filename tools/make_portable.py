#!/usr/bin/env python3
"""Make the portable zip from a verified staging tree.

Full portable layout = staging contents + portable.txt marker + README.
The marker tells the Qt launcher to set WCD_DATA_DIR=.\\data next to the
exe instead of ~\\.wcd. No installer, no registry, no admin; uninstall =
run in-app cleanup (restore proxy/trust) then delete the folder.

--core-only makes a CORE portable zip (wcd[.exe] + rules + README only:
no Qt UI, no FFmpeg). It is a CLI core package for verification/dev, not
the full app and not an installer; the README inside says so plainly.
"""
import argparse
import os
import sys
import zipfile

README = """微信视频号下载助手（便携版）
========================
直接运行 WeChatChannelsDownloader.exe，无需安装，不写注册表。
数据保存在同目录 data 文件夹（portable.txt 标记）。
视频/音频/图片下载路径在软件「下载路径设置」里分别设置。
卸载/删除前：先在软件内执行清理（还原系统代理、删除本地证书信任），
再删除整个文件夹；否则系统代理可能指向已不存在的本地端口导致断网。
FFmpeg 为官方构建原版，许可证见 ffmpeg/LICENSE，来源见
components-provenance.json。
"""

CORE_README = """微信视频号下载助手 —— 核心便携包（不是完整应用、不是安装包）
============================================================
本包只含 Go 核心 CLI（wcd）与捕获规则，不含 Qt 界面、不含 FFmpeg：
- 没有图形界面；捕获/下载经核心 CLI/API 操作（见 wcd 无参数时的用法）。
- 没有随包 FFmpeg：提取音频需自备 ffmpeg（设 WCD_FFMPEG_PATH 或放 PATH）。
- 数据默认在 ~/.wcd；要改位置设环境变量 WCD_DATA_DIR。
- 规则发布公钥尚未钉入本构建：外置规则文件会被 fail-closed 拒绝，
  核心使用内置规则（见仓库 DECISIONS.md 发版前待办）。
版本 {version}，构建标识 {build_id}，平台 {platform}。
完整应用（Qt 界面 + 官方 FFmpeg + NSIS 安装包）须在 Windows/Mac
真机按 packaging/README.md 构建，本包不得冒充。
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--staging", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--core-only", action="store_true",
                    help="core portable zip (no Qt UI, no FFmpeg); honest labelling")
    ap.add_argument("--platform", default="",
                    help="platform label for core-only README, e.g. windows-amd64")
    ap.add_argument("--build-id", default="dev",
                    help="build identifier recorded in core-only README")
    args = ap.parse_args()
    if not os.path.isdir(args.staging):
        print(f"staging not found: {args.staging}", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    count = 0
    top = "WCD-core-portable" if args.core_only else "WCD-portable"
    with zipfile.ZipFile(args.out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for dirpath, dirs, files in os.walk(args.staging):
            for d in dirs:
                if os.path.islink(os.path.join(dirpath, d)):
                    print(f"symlink in staging, refusing: {d}", file=sys.stderr)
                    return 1
            for name in sorted(files):
                path = os.path.join(dirpath, name)
                if os.path.islink(path):
                    print(f"symlink in staging, refusing: {path}", file=sys.stderr)
                    return 1
                rel = os.path.relpath(path, args.staging).replace(os.sep, "/")
                arc = f"{top}/{rel}"  # zip names always use forward slashes
                # Preserve executable bit for the core binary on Unix.
                info = zipfile.ZipInfo(arc)
                info.external_attr = (os.stat(path).st_mode & 0xFFFF) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                with open(path, "rb") as f, zf.open(info, "w") as out:
                    while True:  # stream; never load whole binaries
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
                count += 1
        if args.core_only:
            zf.writestr(f"{top}/README-core-portable.txt", CORE_README.format(
                version=args.version, build_id=args.build_id,
                platform=args.platform or "unknown"))
        else:
            zf.writestr(f"{top}/portable.txt",
                        f"version={args.version}\ndata_dir=data\n")
            zf.writestr(f"{top}/README-portable.txt", README)
    kind = "core portable" if args.core_only else "portable"
    print(f"{kind} zip: {args.out} ({count} files + readme)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
