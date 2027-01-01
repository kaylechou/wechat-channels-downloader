#!/usr/bin/env python3
"""Fetch pinned third-party components (FFmpeg, aria2c) into a staging tree.

Trust anchor is packaging/components.lock.json: the archive sha256 pinned
there (reviewed by a human) must match before anything is extracted.
A .sha256 served by the same origin as the binary is never trusted at
fetch time. Entries with status != "pinned" are refused (fail-closed):
first download on the release machine, compare against the publisher's
published value, fill the hash into the lockfile, then fetch.

Usage:
  fetch_components.py --platform windows --arch amd64 --staging dist/stage
  fetch_components.py --check            # validate lockfile only
  fetch_components.py --list
  fetch_components.py --component aria2c --platform windows --arch amd64 \
      --staging dist/stage --cache-dir .cache/components
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LOCK = os.path.join(ROOT, "packaging", "components.lock.json")
MAX_ENTRIES = 512
MAX_EXTRACT_BYTES = 1 << 30


def load_lock(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def is_sha256(s):
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


def check_lock(lock):
    problems = []
    if lock.get("schema_version") != 1:
        problems.append("schema_version must be 1")
    for comp in lock.get("components", []):
        for asset in comp.get("assets", []):
            tag = f"{comp.get('id')} {asset.get('platform')}/{asset.get('arch')}"
            if asset.get("status") == "pinned":
                if not is_sha256(asset.get("sha256", "")):
                    problems.append(f"{tag}: pinned but sha256 missing/invalid")
                if not asset.get("url", "").startswith("https://"):
                    problems.append(f"{tag}: pinned but url is not https")
                for extra in asset.get("extra_assets", []):
                    if not is_sha256(extra.get("sha256", "")):
                        problems.append(f"{tag}: extra asset pinned but sha256 missing")
            elif asset.get("status") == "pending-pin":
                pass  # allowed in lockfile, refused at fetch time
            else:
                problems.append(f"{tag}: unknown status {asset.get('status')!r}")
    return problems


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url, dest, max_bytes):
    if not url.startswith("https://"):
        raise SystemExit(f"refusing non-https URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "wcd-fetch-components"})
    part = dest + ".part"
    total = 0
    with urllib.request.urlopen(req, timeout=120) as resp, open(part, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                out.close()
                os.remove(part)
                raise SystemExit(f"download exceeds cap {max_bytes}: {url}")
            out.write(chunk)
    os.replace(part, dest)
    return total


def fetch_archive(url, want_sha, max_bytes, cache_dir):
    """Return a local path to the verified archive (cache or download)."""
    name = url.rsplit("/", 1)[-1] or "archive"
    cached = os.path.join(cache_dir, f"{want_sha[:16]}-{name}")
    if os.path.exists(cached) and sha256_file(cached) == want_sha:
        print(f"  cache hit {name}")
        return cached
    os.makedirs(cache_dir, exist_ok=True)
    print(f"  downloading {url}")
    download(url, cached, max_bytes)
    got = sha256_file(cached)
    if got != want_sha:
        os.remove(cached)
        raise SystemExit(
            f"sha256 mismatch for {url}\n  lockfile: {want_sha}\n  actual:   {got}\n"
            "Refusing to extract. If upstream legitimately rebuilt, re-pin "
            "deliberately after checking the publisher's published value.")
    print(f"  sha256 verified {name}")
    return cached


def extract_allowlist(archive, staging, extract):
    """Extract only listed members; reject traversal/symlinks/oversize."""
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise SystemExit("archive has too many entries")
        by_name = {i.filename: i for i in infos}
        total = 0
        for member, dest_rel in extract.items():
            info = by_name.get(member)
            if info is None:
                raise SystemExit(f"archive missing required member: {member}")
            if info.external_attr >> 16 & 0o170000 == 0o120000:
                raise SystemExit(f"archive member is a symlink: {member}")
            total += info.file_size
            if total > MAX_EXTRACT_BYTES:
                raise SystemExit("extracted size exceeds cap")
            dest = os.path.normpath(os.path.join(staging, dest_rel))
            if not dest.startswith(os.path.normpath(staging) + os.sep):
                raise SystemExit(f"extract path escapes staging: {dest_rel}")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with zf.open(info) as src, open(dest, "wb") as out:
                shutil.copyfileobj(src, out)
            os.chmod(dest, 0o755)
            print(f"  extracted {dest_rel}")


def fetch_component(comp, platform, arch, staging, cache_dir):
    asset = next((a for a in comp["assets"]
                  if a["platform"] == platform and a["arch"] == arch), None)
    if asset is None:
        raise SystemExit(f"{comp['id']}: no asset for {platform}/{arch}")
    if asset.get("status") != "pinned":
        raise SystemExit(
            f"{comp['id']} {platform}/{arch} is {asset.get('status')}: "
            "not pinned in components.lock.json, refusing to bundle. "
            + asset.get("pin_note", ""))
    print(f"{comp['id']} {comp['version']} ({platform}/{arch}) from {asset.get('builder')}")
    max_bytes = asset.get("max_download_bytes", 256 << 20)
    archive = fetch_archive(asset["url"], asset["sha256"].lower(), max_bytes, cache_dir)
    extract_allowlist(archive, staging, asset["extract"])
    for extra in asset.get("extra_assets", []):
        archive = fetch_archive(extra["url"], extra["sha256"].lower(), max_bytes, cache_dir)
        extract_allowlist(archive, staging, extra["extract"])
    return {"id": comp["id"], "version": comp["version"], "license": comp.get("license"),
            "builder": asset.get("builder"), "url": asset["url"],
            "sha256": asset["sha256"].lower(), "platform": platform, "arch": arch}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lock", default=DEFAULT_LOCK)
    ap.add_argument("--platform", choices=["windows", "darwin", "linux"])
    ap.add_argument("--arch", choices=["amd64", "arm64"])
    ap.add_argument("--staging")
    ap.add_argument("--component", action="append", help="default: ffmpeg only; repeatable")
    ap.add_argument("--cache-dir", default=os.path.join(ROOT, ".cache", "components"))
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    lock = load_lock(args.lock)
    problems = check_lock(lock)
    if problems:
        for p in problems:
            print("LOCK PROBLEM:", p, file=sys.stderr)
        return 1
    if args.check:
        print("components.lock.json OK")
        return 0
    if args.list:
        for comp in lock["components"]:
            for a in comp["assets"]:
                print(f"{comp['id']:8} {comp['version']:8} {a['platform']}/{a['arch']:6} "
                      f"{a['status']:12} {a.get('builder','')}")
        return 0
    if not (args.platform and args.arch and args.staging):
        ap.error("--platform, --arch and --staging are required for fetching")
    wanted = args.component or ["ffmpeg"]
    os.makedirs(args.staging, exist_ok=True)
    provenance = []
    for comp in lock["components"]:
        if comp["id"] in wanted:
            provenance.append(fetch_component(comp, args.platform, args.arch,
                                              args.staging, args.cache_dir))
    missing = set(wanted) - {p["id"] for p in provenance}
    if missing:
        raise SystemExit(f"unknown component(s): {sorted(missing)}")
    prov_path = os.path.join(args.staging, "components-provenance.json")
    existing = []
    if os.path.exists(prov_path):
        with open(prov_path, encoding="utf-8") as f:
            existing = [p for p in json.load(f) if p["id"] not in wanted]
    with open(prov_path, "w", encoding="utf-8") as f:
        json.dump(existing + provenance, f, ensure_ascii=False, indent=2)
    print(f"provenance written: {prov_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
