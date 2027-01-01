#!/usr/bin/env python3
"""Verify a packaging staging tree before NSIS/portable/Mac packaging.

Fails (exit 1) if required files are missing/empty, forbidden files are
present (private keys, backups, .part downloads), or the FFmpeg LICENSE /
provenance is absent. Prints a SHA256SUMS-style manifest of the tree.

Canonical staging layout (Windows):
  WeChatChannelsDownloader.exe   Qt UI (CMake OUTPUT_NAME)
  wcd.exe                        Go core
  Qt6Core.dll Qt6Gui.dll Qt6Widgets.dll Qt6Network.dll (+ windeployqt tree:
  platforms/qwindows.dll, styles/, imageformats/, translations/, VC runtime)
  ffmpeg/ffmpeg.exe ffmpeg/ffprobe.exe ffmpeg/LICENSE
  rules/channels-rules.json
  components-provenance.json
  [aria2/aria2c.exe]             optional
macOS staging is the .app bundle; pass --platform darwin --staging X.app
and the same payload is checked under Contents/MacOS/.

Canonical layout: core (wcd[.exe]) sits NEXT TO the UI executable, never
only under core/ (the Qt launcher treats core/ as a dev fallback only).

--core-only verifies a core portable staging (core + rules only, no Qt
UI, no FFmpeg). Such a package must be labelled a core portable package,
never a full installer/portable app.
"""
import argparse
import hashlib
import os
import sys

REQUIRED = {
    "windows": [
        "WeChatChannelsDownloader.exe", "wcd.exe",
        "Qt6Core.dll", "Qt6Gui.dll", "Qt6Widgets.dll", "Qt6Network.dll",
        "platforms/qwindows.dll",
        "ffmpeg/ffmpeg.exe", "ffmpeg/ffprobe.exe", "ffmpeg/LICENSE",
        "rules/channels-rules.json", "components-provenance.json", "icon.ico",
    ],
    "darwin": [
        "WeChatChannelsDownloader", "wcd",
        "ffmpeg/ffmpeg", "ffmpeg/ffprobe", "ffmpeg/LICENSE",
        "rules/channels-rules.json", "components-provenance.json",
    ],
    "linux": [
        "wcd", "ffmpeg/ffmpeg", "ffmpeg/ffprobe",
        "rules/channels-rules.json", "components-provenance.json",
    ],
}
FORBIDDEN_SUFFIXES = (".pem", ".key", ".bak", ".part", ".new", ".broken")
FORBIDDEN_NAMES = {"ca-key.pem", "id_rsa", ".env"}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--platform", required=True, choices=list(REQUIRED))
    ap.add_argument("--staging", required=True)
    ap.add_argument("--allow-missing-qt", action="store_true",
                    help="core+ffmpeg staging (CI skeleton); Qt files not required")
    ap.add_argument("--core-only", action="store_true",
                    help="core portable staging: only wcd[.exe] + rules required "
                         "(no Qt UI, no FFmpeg); label the package accordingly")
    args = ap.parse_args()

    base = args.staging
    if args.platform == "darwin" and base.endswith(".app"):
        base = os.path.join(base, "Contents", "MacOS")
    if not os.path.isdir(base):
        print(f"staging dir not found: {base}", file=sys.stderr)
        return 1

    required = REQUIRED[args.platform]
    if args.core_only:
        core_name = "wcd.exe" if args.platform == "windows" else "wcd"
        required = [core_name, "rules/channels-rules.json"]
    problems = []
    for rel in required:
        if args.allow_missing_qt and (rel.startswith("Qt6") or rel.startswith("platforms/")
                                      or rel.startswith("WeChatChannelsDownloader")):
            continue
        path = os.path.join(base, rel)
        if not os.path.isfile(path):
            problems.append(f"missing: {rel}")
        elif os.path.getsize(path) == 0:
            problems.append(f"empty: {rel}")

    manifest = []
    for dirpath, dirs, files in os.walk(base):
        for d in dirs:
            if os.path.islink(os.path.join(dirpath, d)):
                problems.append(f"symlink in staging: "
                                f"{os.path.relpath(os.path.join(dirpath, d), base)}")
        for name in sorted(files):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, base)
            if os.path.islink(path):
                problems.append(f"symlink in staging: {rel}")
                continue
            if name.lower() in FORBIDDEN_NAMES or \
                    name.lower().endswith(FORBIDDEN_SUFFIXES):
                problems.append(f"forbidden file in staging: {rel}")
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            manifest.append(f"{h.hexdigest()}  {rel}")

    for line in manifest:
        print(line)
    if problems:
        for p in problems:
            print("STAGING PROBLEM:", p, file=sys.stderr)
        return 1
    print(f"staging OK: {len(manifest)} files", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
