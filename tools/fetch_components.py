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
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LOCK = os.path.join(ROOT, "packaging", "components.lock.json")
MAX_ENTRIES = 512
MAX_EXTRACT_FILE_BYTES = 512 << 20  # per-file cap, counted on actual bytes
MAX_EXTRACT_BYTES = 1 << 30  # total cap, counted on actual bytes
MAX_DOWNLOAD_BYTES = 1 << 30
KNOWN_EXECUTABLES = {"ffmpeg", "ffprobe", "aria2c", "wcd",
                     "wechatchannelsdownloader"}
DOC_SUFFIXES = (".txt", ".md", ".json", ".license", ".rst")
DOC_STEMS = {"license", "licence", "copying", "readme", "notice",
             "authors", "changelog"}


def extract_perm(dest_rel, member_mode=0):
    """Documents/licences 0644; known executables/.exe/exec-bit 0755."""
    base = os.path.basename(dest_rel).lower()
    stem, dot, ext = base.rpartition(".")
    if base.endswith(DOC_SUFFIXES) or (stem if dot else base) in DOC_STEMS:
        return 0o644
    name = base[:-4] if base.endswith(".exe") else base
    if name in KNOWN_EXECUTABLES or base.endswith(".exe") or member_mode & 0o111:
        return 0o755
    return 0o644


def load_lock(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def is_sha256(s):
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


def check_lock(lock):
    problems = []
    if lock.get("schema_version") != 1:
        problems.append("schema_version must be 1")
    seen_ids, seen_assets = set(), set()
    for comp in lock.get("components", []):
        cid = comp.get("id")
        if not cid or cid in seen_ids:
            problems.append(f"duplicate/missing component id: {cid!r}")
        seen_ids.add(cid)
        for asset in comp.get("assets", []):
            tag = f"{cid} {asset.get('platform')}/{asset.get('arch')}"
            if tag in seen_assets:
                problems.append(f"{tag}: duplicate asset")
            seen_assets.add(tag)
            cap = asset.get("max_download_bytes", 256 << 20)
            if not isinstance(cap, int) or not 0 < cap <= MAX_DOWNLOAD_BYTES:
                problems.append(f"{tag}: max_download_bytes out of range")
            if asset.get("status") == "pinned":
                if not is_sha256(asset.get("sha256", "")):
                    problems.append(f"{tag}: pinned but sha256 missing/invalid")
                if not asset.get("url", "").startswith("https://"):
                    problems.append(f"{tag}: pinned but url is not https")
                if not asset.get("extract"):
                    problems.append(f"{tag}: pinned but extract map empty")
                for extra in asset.get("extra_assets", []):
                    if not is_sha256(extra.get("sha256", "")):
                        problems.append(f"{tag}: extra asset pinned but sha256 missing")
                    if not extra.get("url", "").startswith("https://"):
                        problems.append(f"{tag}: extra asset url is not https")
                    if not extra.get("extract"):
                        problems.append(f"{tag}: extra asset extract map empty")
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


class _HTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirect downgrades away from https."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise SystemExit(f"refusing non-https redirect: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HTTPSRedirectHandler)


def download(url, dest, max_bytes):
    if not url.startswith("https://"):
        raise SystemExit(f"refusing non-https URL: {url}")
    if not 0 < max_bytes <= MAX_DOWNLOAD_BYTES:
        raise SystemExit(f"download cap out of range: {max_bytes}")
    req = urllib.request.Request(url, headers={"User-Agent": "wcd-fetch-components"})
    part = dest + ".part"
    total = 0
    try:
        with _OPENER.open(req, timeout=120) as resp, open(part, "wb") as out:
            declared = resp.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                raise SystemExit(f"download exceeds cap {max_bytes}: {url}")
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:  # actual bytes, header may lie
                    raise SystemExit(f"download exceeds cap {max_bytes}: {url}")
                out.write(chunk)
    except BaseException:
        if os.path.exists(part):
            os.remove(part)
        raise
    os.replace(part, dest)
    return total


def fetch_archive(url, want_sha, max_bytes, cache_dir):
    """Return a local path to the verified archive (cache or download)."""
    name = os.path.basename(url.rsplit("/", 1)[-1].split("?")[0]) or "archive"
    if name in (".", ".."):
        name = "archive"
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
    """Extract only listed members; reject traversal/symlinks/oversize.

    Sizes are counted from the actual streamed bytes: the ZIP header's
    file_size is attacker-controlled and never trusted for the limits
    (per-file cap + total cap + entry-count cap). Partial files are
    removed on any failure.
    """
    staging_abs = os.path.normpath(os.path.abspath(staging))
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise SystemExit("archive has too many entries")
        by_name = {}
        for i in infos:
            if i.filename in extract and i.filename in by_name:
                raise SystemExit(f"archive has duplicate member: {i.filename}")
            by_name.setdefault(i.filename, i)
        total = 0
        seen_dest = set()
        for member, dest_rel in extract.items():
            info = by_name.get(member)
            if info is None:
                raise SystemExit(f"archive missing required member: {member}")
            ftype = info.external_attr >> 16 & 0o170000
            if ftype == 0o120000:
                raise SystemExit(f"archive member is a symlink: {member}")
            if ftype not in (0, 0o100000):  # regular file (or unset) only
                raise SystemExit(f"archive member is not a regular file: {member}")
            if dest_rel in seen_dest:
                raise SystemExit(f"extract destination duplicated: {dest_rel}")
            seen_dest.add(dest_rel)
            dest = os.path.normpath(os.path.join(staging_abs, dest_rel))
            if not dest.startswith(staging_abs + os.sep):
                raise SystemExit(f"extract path escapes staging: {dest_rel}")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            budget = min(MAX_EXTRACT_FILE_BYTES, MAX_EXTRACT_BYTES - total)
            written = 0
            try:
                with zf.open(info) as src, open(dest, "wb") as out:
                    while True:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > budget:
                            raise SystemExit(
                                f"extracted size exceeds cap "
                                f"(per-file {MAX_EXTRACT_FILE_BYTES} / "
                                f"total {MAX_EXTRACT_BYTES}): {member}")
                        out.write(chunk)
            except BaseException:
                if os.path.exists(dest):
                    os.remove(dest)
                raise
            total += written
            os.chmod(dest, extract_perm(dest_rel, info.external_attr >> 16))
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
    unknown = set(wanted) - {c["id"] for c in lock["components"]}
    if unknown:
        raise SystemExit(f"unknown component(s): {sorted(unknown)}")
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
