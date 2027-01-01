#!/usr/bin/env python3
"""Self-tests for packaging tools (no network): lockfile validation,
allowlist extraction, staging verification, portable zip, manifest."""
import hashlib
import io
import json
import os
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

        # Staging verification: build a minimal windows staging tree.
        win = os.path.join(td, "win")
        for rel in ["WeChatChannelsDownloader.exe", "wcd.exe", "Qt6Core.dll",
                    "Qt6Gui.dll", "Qt6Widgets.dll", "Qt6Network.dll",
                    "platforms/qwindows.dll", "ffmpeg/ffmpeg.exe",
                    "ffmpeg/ffprobe.exe", "ffmpeg/LICENSE",
                    "rules/channels-rules.json", "components-provenance.json"]:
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
        # Mac ffmpeg is pending-pin: must NOT be advertised.
        assert all(a["platform"] == "windows" for a in by_id["ffmpeg"]["assets"])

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

    print("packaging tools self-tests OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
