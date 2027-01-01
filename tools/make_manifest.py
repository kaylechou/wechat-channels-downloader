#!/usr/bin/env python3
"""Generate the component update manifest (components-manifest.json) that
ships with a GitHub Release and drives the in-app component page.

Sources of truth:
  - app version/assets: --app-version + --asset-dir (files already built;
    sha256/size computed here from the actual release files)
  - ffmpeg/aria2c: packaging/components.lock.json pinned entries only.
    pending-pin entries are omitted, never advertised for auto-install.
  - rules: version read from rules/channels-rules.json.

Mirror URLs (Enzonic/pluwen) are transport only and appended after the
GitHub URL when --enzonic-base/--pluwen-base are given; the sha256 in this
manifest is the trust anchor regardless of which mirror serves the bytes.
Signing: if WCD_MANIFEST_SIGNING_KEY (base64 Ed25519 seed, from CI secret)
is present the manifest is signed; otherwise it is emitted unsigned and
the app REFUSES it (fail-closed while no release public key is pinned;
only explicit developer mode WCD_ALLOW_UNSIGNED_MANIFEST=1 accepts an
unsigned manifest). Never fabricate a signing key here.
"""
import argparse
import base64
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def asset_entry(platform, arch, urls, sha, size, archive, extract, smoke=None,
                max_bytes=0):
    e = {"platform": platform, "arch": arch, "urls": urls, "sha256": sha,
         "size_bytes": size, "archive": archive, "extract": extract}
    if max_bytes:
        e["max_bytes"] = max_bytes
    if smoke:
        e["smoke_args"] = smoke
    return e


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--app-version", required=True)
    ap.add_argument("--asset-dir", help="dir with built release assets")
    ap.add_argument("--github-repo", default="kaylechou/wechat-channels-downloader")
    ap.add_argument("--enzonic-base", default="")
    ap.add_argument("--pluwen-base", default="")
    ap.add_argument("--out", default="components-manifest.json")
    args = ap.parse_args()
    # Values interpolated into URLs must not smuggle paths/queries.
    import re
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.github_repo):
        ap.error("--github-repo must be owner/repo")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+-]*", args.app_version):
        ap.error("--app-version contains illegal characters")
    for flag, base_url in (("--enzonic-base", args.enzonic_base),
                           ("--pluwen-base", args.pluwen_base)):
        if base_url and not base_url.startswith("https://"):
            ap.error(f"{flag} must be https")

    with open(os.path.join(ROOT, "packaging", "components.lock.json"), encoding="utf-8") as f:
        lock = json.load(f)
    with open(os.path.join(ROOT, "rules", "channels-rules.json"), encoding="utf-8") as f:
        rules_version = str(json.load(f).get("version", 1))

    def urls_for(name):
        urls = [f"https://github.com/{args.github_repo}/releases/download/"
                f"v{args.app_version}/{name}"]
        for base in (args.enzonic_base, args.pluwen_base):
            if base:
                urls.append(base.rstrip("/") + "/" + name)
        return urls

    components = []

    # --- app itself -----------------------------------------------------
    app_assets = []
    if args.asset_dir:
        mapping = [("windows", "amd64", f"WCD-Setup-{args.app_version}.exe"),
                   ("windows", "amd64", f"WCD-portable-{args.app_version}.zip"),
                   ("darwin", "arm64", f"WCD-{args.app_version}-macos-arm64.zip"),
                   ("darwin", "amd64", f"WCD-{args.app_version}-macos-amd64.zip")]
        for platform, arch, name in mapping:
            path = os.path.join(args.asset_dir, name)
            if os.path.isfile(path):
                app_assets.append(asset_entry(
                    platform, arch, urls_for(name), sha256_file(path),
                    os.path.getsize(path), "raw", {name: name}))
    components.append({
        "id": "app", "name": "微信视频号下载助手", "version": args.app_version,
        "default_policy": "notify", "assets": app_assets})

    # --- pinned third-party components ----------------------------------
    # Extract dest is relative to the component install dir
    # (<data>/components/<id>/), so strip the staging prefix from the lock.
    for comp in lock["components"]:
        assets = []
        for a in comp["assets"]:
            if a.get("status") != "pinned":
                continue  # pending-pin (incl. Mac FFmpeg): never advertised
            if a.get("extra_assets"):
                # The manifest asset model carries one archive; silently
                # dropping extra archives would advertise an incomplete
                # component. Fail loudly until the model supports them.
                print(f"{comp['id']} {a['platform']}/{a['arch']}: pinned asset "
                      "has extra_assets the manifest cannot represent yet",
                      file=sys.stderr)
                return 1
            extract = {}
            for member, dest in a["extract"].items():
                # staging dest is <component-dir>/<file>; component install
                # dir already is that directory, so strip the first segment.
                extract[member] = dest.split("/", 1)[1] if "/" in dest else dest
            smoke = ["-version"] if comp["id"] in ("ffmpeg", "aria2c") else None
            if comp["id"] == "aria2c":
                smoke = ["--version"]
            assets.append(asset_entry(
                a["platform"], a["arch"], [a["url"]], a["sha256"].lower(),
                a.get("size_bytes_approx", 0), a.get("archive", "zip"),
                extract, smoke, a.get("max_download_bytes", 0)))
        components.append({
            "id": comp["id"], "name": comp["name"], "version": comp["version"],
            "license": comp.get("license"), "homepage": comp.get("homepage"),
            "optional": comp.get("optional", False),
            "default_policy": comp.get("update_policy_default", "notify"),
            "assets": assets})

    # --- capture rules (signed separately, hot-updated) ------------------
    components.append({
        "id": "rules", "name": "捕获规则", "version": rules_version,
        "default_policy": "auto", "assets": []})

    # --- Qt runtime: transparency only, never updates alone -------------
    components.append({
        "id": "qt-runtime", "name": "Qt 运行时（随应用）", "version": "bundled",
        "default_policy": "off", "bundled_with_app": True, "assets": []})

    import datetime
    manifest = {
        "schema_version": 1,
        "generated_at": datetime.datetime.now(datetime.timezone.utc)
                        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "components": components,
    }

    key_b64 = os.environ.get("WCD_MANIFEST_SIGNING_KEY", "")
    if key_b64:
        # Ed25519 signing without third-party deps is not in stdlib; the
        # release job signs with the Go helper. Fail loudly rather than
        # emitting a manifest that looks signed but is not.
        print("WCD_MANIFEST_SIGNING_KEY set but stdlib cannot sign Ed25519; "
              "sign with the Go release helper before publishing.",
              file=sys.stderr)
        return 1

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    print(f"manifest written: {args.out} "
          f"({len(components)} components, unsigned — app refuses unsigned "
          "manifests fail-closed until the release key is pinned/signed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
