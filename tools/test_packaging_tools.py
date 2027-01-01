#!/usr/bin/env python3
"""Self-tests for packaging tools (no network): lockfile validation,
allowlist extraction, staging verification, portable zip, manifest."""
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import fetch_components as fc  # noqa: E402


def run(*args):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True)


def main():
    # Lockfile shipped in repo must validate; pending-pin is allowed there
    # but a pinned entry without hash must be caught.
    lock = fc.load_lock(fc.DEFAULT_LOCK)
    assert fc.check_lock(lock) == [], fc.check_lock(lock)
    bad = json.loads(json.dumps(lock))
    bad["components"][0]["assets"][0]["sha256"] = ""
    assert fc.check_lock(bad), "pinned without sha256 must fail"

    with tempfile.TemporaryDirectory() as td:
        # Allowlist extraction: listed member lands, traversal rejected.
        archive = os.path.join(td, "a.zip")
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("bin/ffmpeg.exe", b"fake-ffmpeg")
            zf.writestr("evil.exe", b"evil")
        stage = os.path.join(td, "stage")
        fc.extract_allowlist(archive, stage, {"bin/ffmpeg.exe": "ffmpeg/ffmpeg.exe"})
        assert os.path.exists(os.path.join(stage, "ffmpeg", "ffmpeg.exe"))
        assert not os.path.exists(os.path.join(stage, "evil.exe"))
        try:
            fc.extract_allowlist(archive, stage, {"bin/ffmpeg.exe": "../escape.exe"})
            raise AssertionError("traversal must be rejected")
        except SystemExit:
            pass
        try:
            fc.extract_allowlist(archive, stage, {"missing.exe": "x.exe"})
            raise AssertionError("missing member must be rejected")
        except SystemExit:
            pass

        # H-03/I-03: actual-byte streaming limits + permissions.
        big = os.path.join(td, "big.zip")
        with zipfile.ZipFile(big, "w") as zf:
            zf.writestr("ffmpeg", b"x" * 100)
            zf.writestr("LICENSE", b"gpl")
        old_file, old_total, old_entries = (fc.MAX_EXTRACT_FILE_BYTES,
                                            fc.MAX_EXTRACT_BYTES, fc.MAX_ENTRIES)
        try:
            fc.MAX_EXTRACT_FILE_BYTES, fc.MAX_EXTRACT_BYTES = 10, 1 << 20
            stage2 = os.path.join(td, "stage2")
            try:
                fc.extract_allowlist(big, stage2, {"ffmpeg": "ffmpeg"})
                raise AssertionError("per-file oversize must be rejected")
            except SystemExit:
                pass
            assert not os.path.exists(os.path.join(stage2, "ffmpeg")), \
                "partial oversize file must be cleaned up"
            fc.MAX_EXTRACT_FILE_BYTES, fc.MAX_EXTRACT_BYTES = 1 << 20, 50
            try:
                fc.extract_allowlist(big, stage2,
                                     {"ffmpeg": "ffmpeg", "LICENSE": "LICENSE"})
                raise AssertionError("total oversize must be rejected")
            except SystemExit:
                pass
            fc.MAX_EXTRACT_BYTES, fc.MAX_ENTRIES = 1 << 20, 1
            try:
                fc.extract_allowlist(big, stage2, {"ffmpeg": "ffmpeg"})
                raise AssertionError("entry-count cap must be enforced")
            except SystemExit:
                pass
        finally:
            (fc.MAX_EXTRACT_FILE_BYTES, fc.MAX_EXTRACT_BYTES,
             fc.MAX_ENTRIES) = old_file, old_total, old_entries
        stage3 = os.path.join(td, "stage3")
        fc.extract_allowlist(big, stage3,
                             {"ffmpeg": "ffmpeg", "LICENSE": "LICENSE"})
        if os.name != "nt":
            assert oct(os.stat(os.path.join(stage3, "ffmpeg")).st_mode)[-3:] == "755"
            assert oct(os.stat(os.path.join(stage3, "LICENSE")).st_mode)[-3:] == "644"

        # Staging verification: build a minimal windows staging tree.
        win = os.path.join(td, "win")
        for rel in ["WeChatChannelsDownloader.exe", "wcd.exe", "Qt6Core.dll",
                    "Qt6Gui.dll", "Qt6Widgets.dll", "Qt6Network.dll",
                    "platforms/qwindows.dll", "ffmpeg/ffmpeg.exe",
                    "ffmpeg/ffprobe.exe", "ffmpeg/LICENSE",
                    "rules/channels-rules.json", "components-provenance.json", "icon.ico"]:
            path = os.path.join(win, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(b"x")
        r = run(os.path.join(ROOT, "tools", "verify_staging.py"),
                "--platform", "windows", "--staging", win)
        assert r.returncode == 0, r.stderr
        # Forbidden file (private key) must fail verification.
        with open(os.path.join(win, "ca-key.pem"), "wb") as f:
            f.write(b"secret")
        r = run(os.path.join(ROOT, "tools", "verify_staging.py"),
                "--platform", "windows", "--staging", win)
        assert r.returncode == 1, "private key in staging must fail"
        os.remove(os.path.join(win, "ca-key.pem"))
        # Symlink payload must fail verification (and portable packing).
        if os.name != "nt":
            os.symlink("/etc/hostname", os.path.join(win, "evil-link"))
            r = run(os.path.join(ROOT, "tools", "verify_staging.py"),
                    "--platform", "windows", "--staging", win)
            assert r.returncode == 1, "symlink in staging must fail"
            r = run(os.path.join(ROOT, "tools", "make_portable.py"),
                    "--staging", win, "--out", os.path.join(td, "evil.zip"),
                    "--version", "9.9.9")
            assert r.returncode == 1, "portable packer must refuse symlinks"
            os.remove(os.path.join(win, "evil-link"))

        # Portable zip carries marker + payload.
        out = os.path.join(td, "portable.zip")
        r = run(os.path.join(ROOT, "tools", "make_portable.py"),
                "--staging", win, "--out", out, "--version", "9.9.9")
        assert r.returncode == 0, r.stderr
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
        assert "WCD-portable/portable.txt" in names
        assert "WCD-portable/ffmpeg/ffmpeg.exe" in names

        # Manifest: only pinned assets advertised, hashes present.
        manifest = os.path.join(td, "manifest.json")
        r = run(os.path.join(ROOT, "tools", "make_manifest.py"),
                "--app-version", "9.9.9", "--out", manifest)
        assert r.returncode == 0, r.stderr
        m = json.load(open(manifest, encoding="utf-8"))
        by_id = {c["id"]: c for c in m["components"]}
        assert set(by_id) == {"app", "ffmpeg", "aria2c", "rules", "qt-runtime"}
        assert by_id["qt-runtime"]["bundled_with_app"] is True
        for comp in by_id.values():
            for asset in comp["assets"]:
                assert fc.is_sha256(asset["sha256"]), comp["id"]
                assert all(u.startswith("https://") for u in asset["urls"])
        # FFmpeg is pinned for windows + darwin (both arches) and must
        # be advertised with complete hashes; Mac ffmpeg/ffprobe are
        # separate zips, so darwin assets carry extra_assets whose
        # hashes must be present too (never silently dropped).
        ff_assets = {(a["platform"], a["arch"]): a
                     for a in by_id["ffmpeg"]["assets"]}
        assert set(ff_assets) == {("windows", "amd64"),
                                  ("darwin", "amd64"),
                                  ("darwin", "arm64")}, ff_assets.keys()
        for arch in ("amd64", "arm64"):
            extras = ff_assets[("darwin", arch)].get("extra_assets", [])
            assert len(extras) == 1, (arch, extras)
            assert fc.is_sha256(extras[0]["sha256"])
            assert extras[0]["extract"] == {"ffprobe": "ffprobe"}
        # Mac aria2c stays pending-pin: must NOT be advertised.
        assert all(a["platform"] == "windows"
                   for a in by_id["aria2c"]["assets"])
        # Lockfile download cap is carried into the manifest.
        assert by_id["ffmpeg"]["assets"][0]["max_bytes"] == 268435456
        # URL-smuggling inputs are refused.
        r = run(os.path.join(ROOT, "tools", "make_manifest.py"),
                "--app-version", "9.9.9", "--github-repo", "a/b/../../evil",
                "--out", os.path.join(td, "m2.json"))
        assert r.returncode != 0
        r = run(os.path.join(ROOT, "tools", "make_manifest.py"),
                "--app-version", "9.9.9", "--enzonic-base", "http://mirror.example",
                "--out", os.path.join(td, "m3.json"))
        assert r.returncode != 0

        # Core-only staging + core portable zip (honest labelling).
        core_stage = os.path.join(td, "core-stage")
        os.makedirs(os.path.join(core_stage, "rules"))
        with open(os.path.join(core_stage, "wcd.exe"), "wb") as f:
            f.write(b"fake-core")
        with open(os.path.join(core_stage, "rules", "channels-rules.json"), "w") as f:
            f.write("{}")
        r = run(os.path.join(ROOT, "tools", "verify_staging.py"),
                "--platform", "windows", "--staging", core_stage, "--core-only")
        assert r.returncode == 0, r.stderr
        # Full verification must still fail on the same tree (no Qt/FFmpeg).
        r = run(os.path.join(ROOT, "tools", "verify_staging.py"),
                "--platform", "windows", "--staging", core_stage)
        assert r.returncode == 1, "core-only tree must not pass full verification"
        core_out = os.path.join(td, "core-portable.zip")
        r = run(os.path.join(ROOT, "tools", "make_portable.py"),
                "--staging", core_stage, "--out", core_out, "--version", "9.9.9",
                "--core-only", "--platform", "windows-amd64", "--build-id", "test")
        assert r.returncode == 0, r.stderr
        with zipfile.ZipFile(core_out) as zf:
            names = zf.namelist()
            readme = zf.read("WCD-core-portable/README-core-portable.txt").decode()
        assert "WCD-core-portable/wcd.exe" in names
        assert "WCD-core-portable/portable.txt" not in names
        assert "不是完整应用" in readme and "不含 FFmpeg" in readme

    # Installer mojibake regression (0.1.0, user screenshot): wcd.nsi
    # Chinese literals need UTF-8 BOM in the script AND makensis
    # /INPUTCHARSET UTF8, else a non-Chinese runner parses them as ANSI.
    nsi = open(os.path.join(ROOT, "packaging", "windows", "wcd.nsi"), "rb").read()
    assert nsi.startswith(b"\xef\xbb\xbf"), "wcd.nsi must keep its UTF-8 BOM"
    assert "微信视频号下载助手" in nsi.decode("utf-8-sig")
    ps1 = open(os.path.join(ROOT, "packaging", "windows",
                            "build-windows.ps1"), encoding="ascii").read()
    assert "/INPUTCHARSET UTF8" in ps1, "makensis must get /INPUTCHARSET UTF8"
    # VIProductVersion is numeric-only: prerelease versions (0.0.0-ci)
    # must reach NSIS as VERSION_NUMERIC or makensis aborts.
    assert "VERSION_NUMERIC" in ps1
    assert 'VIProductVersion "${VERSION_NUMERIC}.0"' in \
        open(os.path.join(ROOT, "packaging", "windows", "wcd.nsi"),
             encoding="utf-8-sig").read()

    # Dialog white-on-white regression (user device): the glass QSS is
    # set on MainWindow and cascades into parented QMessageBox/
    # QFileDialog, so light QLabel/PushButton text reaches dialogs
    # whose background was the default white. Every dialog class must
    # carry an explicit dark background + light text, and the inner
    # controls that default to white (detailed-text QTextEdit, file
    # views, combo popup, line edits, buttons) must be covered too.
    glass = open(os.path.join(ROOT, "app", "src", "ui", "GlassStyle.cpp"),
                 encoding="utf-8").read()
    m = re.search(r'R"QSS\((.*)\)QSS"', glass, re.S)
    assert m, "glassStyleSheet raw QSS not found"
    qss = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
    rules = {}
    for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", qss):
        for sel in selectors.split(","):
            rules.setdefault(sel.strip(), []).append(body)

    def decl(selector, prop):
        for body in rules.get(selector, []):
            hit = re.search(r"(?:^|;)\s*" + prop + r"\s*:\s*([^;]+);", body)
            if hit:
                return hit.group(1).strip()
        return None

    def luminance(value):
        hexes = re.findall(r"#([0-9a-fA-F]{6})\b", value or "")
        assert hexes, f"expected hex colour in {value!r}"
        out = []
        for h in hexes:
            r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
            out.append((0.2126 * r + 0.7152 * g + 0.0722 * b) / 255)
        return out

    for dialog in ("QDialog", "QMessageBox", "QFileDialog",
                   "QInputDialog", "QProgressDialog"):
        bg, fg = decl(dialog, "background"), decl(dialog, "color")
        assert bg and fg, f"{dialog} must set background and color"
        assert all(v < 0.40 for v in luminance(bg)), \
            f"{dialog} background must stay dark, got {bg}"
        assert all(v > 0.70 for v in luminance(fg)), \
            f"{dialog} text must stay light, got {fg}"
    # Inner controls: light text is only readable on a covered dark bg.
    for selector in ("QMessageBox QLabel", "QDialog QLabel",
                     "QMessageBox QTextEdit", "QDialog QTextEdit",
                     "QMessageBox QPushButton", "QDialogButtonBox QPushButton",
                     "QFileDialog QAbstractItemView",
                     "QFileDialog QListView", "QFileDialog QTreeView",
                     "QFileDialog QToolButton",
                     "QDialog QLineEdit", "QFileDialog QLineEdit",
                     "QDialog QComboBox",
                     "QComboBox QAbstractItemView",
                     "QComboBox QAbstractItemView::item:selected",
                     "QMenu", "QMenu::item:selected"):
        assert decl(selector, "background") or decl(selector, "color"), \
            f"{selector} must be styled for dialogs"
    for selector in ("QMessageBox QPushButton", "QDialogButtonBox QPushButton",
                     "QComboBox QAbstractItemView", "QMenu"):
        bg = decl(selector, "background")
        assert bg, f"{selector} must set a background"
        if "#" in bg:
            assert all(v < 0.55 for v in luminance(bg)), \
                f"{selector} background too light for white text: {bg}"

    # Version-injection regression (0.1.2 package showed 0.1.0 on
    # device): core/UI/CMake had the version hardcoded and the release
    # version only reached file names. The packaging scripts must
    # inject the same $Version into core (-ldflags -X api.Version),
    # UI (CMake -DWCD_VERSION) and NSIS (/DVERSION), verify the built
    # binaries self-report it, and no source may hardcode a version
    # that disagrees with the others' dev fallback.
    def read(rel):
        return open(os.path.join(ROOT, rel), encoding="utf-8").read()

    ps1 = read("packaging/windows/build-windows.ps1")
    assert "-X wcd/internal/api.Version=$Version" in ps1
    assert '"-DWCD_VERSION=$Version"' in ps1
    assert "core version mismatch" in ps1
    assert "UI version string" in ps1
    sh = read("packaging/macos/build-macos.sh")
    assert "-X wcd/internal/api.Version=$VERSION" in sh
    assert '-DWCD_VERSION="$VERSION"' in sh
    assert "core version mismatch" in sh
    api_go = read("core/internal/api/api.go")
    assert "var Version =" in api_go, "api.Version must be ldflags-injectable"
    main_cpp = read("app/src/main.cpp")
    assert "WCD_VERSION" in main_cpp
    cmake = read("app/CMakeLists.txt")
    assert "WCD_VERSION" in cmake and "VERSION 0.1." not in cmake
    nsi_text = nsi.decode("utf-8-sig")
    assert '!define VERSION "0.1.' not in nsi_text, \
        "NSIS must not silently default to a stale version"
    fallbacks = set()
    for src in (api_go, main_cpp, cmake):
        fallbacks.update(re.findall(r'"(0\.\d+\.\d+)"', src))
    assert len(fallbacks) == 1, \
        f"dev fallback versions disagree: {fallbacks}"

    # macOS packaging guards (0.1.5): both Mac FFmpeg arches pinned in
    # the lockfile, GPL text shipped into the bundle, deployment
    # target + arch assertions in the build script, dual-arch jobs in
    # CI/release, and the release draft covering the Mac assets.
    ff_lock = [c for c in lock["components"] if c["id"] == "ffmpeg"][0]
    for asset in ff_lock["assets"]:
        assert asset["status"] == "pinned", asset
        assert fc.is_sha256(asset["sha256"]), asset
        for extra in asset.get("extra_assets", []):
            assert fc.is_sha256(extra["sha256"]), extra
    aria_lock = [c for c in lock["components"] if c["id"] == "aria2c"][0]
    assert all(a["status"] == "pending-pin" for a in aria_lock["assets"]
               if a["platform"] == "darwin"), \
        "Mac aria2c must stay pending-pin until verified"
    gpl = read("packaging/macos/FFmpeg-LICENSE-GPLv3.txt")
    assert "GNU GENERAL PUBLIC LICENSE" in gpl and "Version 3" in gpl
    assert "FFmpeg-LICENSE-GPLv3.txt" in sh
    assert 'ffmpeg/LICENSE' in sh
    assert "CMAKE_OSX_DEPLOYMENT_TARGET=12.0" in sh
    assert "MACOSX_DEPLOYMENT_TARGET=12.0" in sh
    assert "lipo -archs" in sh and "arch mismatch" in sh
    assert "framework AGL" in sh, "Xcode 26 AGL workaround must stay"
    assert "pending-pin" not in sh, "stale pending-pin comment in build script"
    verify = read("tools/verify_staging.py")
    assert '"ffmpeg/ffmpeg", "ffmpeg/ffprobe", "ffmpeg/LICENSE"' in verify
    release_yml = read(".github/workflows/release.yml")
    assert "arch: [arm64, amd64]" in release_yml
    assert "runs-on: macos-latest" in release_yml
    assert "WCD-*-macos-*.zip" in release_yml
    assert "needs: [windows, manifest]" in release_yml
    assert "draft: true" in release_yml
    assert "xattr -cr" in release_yml
    ci_yml = read(".github/workflows/ci.yml")
    assert "arch: [arm64, amd64]" in ci_yml
    assert "--skip-ffmpeg-dev" not in ci_yml, \
        "CI macos job must build the real bundle, not the dev bundle"
    assert "wcd-macos-package-arm64" in ci_yml
    assert "ffmpeg/LICENSE" in ci_yml

    nsi = read("packaging/windows/wcd.nsi")
    for line in nsi.splitlines():
        if "MessageBox" in line and not line.strip().startswith(";"):
            assert "/SD " in line, \
                f"MessageBox without /SD hangs silent uninstall: {line.strip()}"
    print("packaging tools self-tests OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
