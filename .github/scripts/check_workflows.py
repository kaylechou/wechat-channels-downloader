#!/usr/bin/env python3
"""Static supply-chain gate for .github/workflows (run in CI, stdlib+PyYAML).

Asserts the invariants the second architecture review (section 6.1)
requires, so a future edit cannot silently regress them:
  * every workflow declares top-level `permissions: contents: read`;
  * `contents: write` appears only on the release job of release.yml;
  * every `uses:` is pinned to a full 40-hex commit SHA (no @v4 tags);
  * no `run:` block interpolates ${{ inputs.* }} / ${{ github.event.* }}
    (script injection, H-05) -- pass values via env: and validate;
  * dependabot.yml covers github-actions and gomod.
Exit 1 with one line per problem; exit 0 when clean.
"""
import glob
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
INJECTION = re.compile(r"\$\{\{\s*(inputs\.|github\.event\.)")


def check_workflow(path, problems):
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    name = os.path.relpath(path, ROOT)
    if not isinstance(doc, dict) or "jobs" not in doc:
        problems.append(f"{name}: not a workflow (no jobs)")
        return
    perms = doc.get("permissions")
    if perms != {"contents": "read"}:
        problems.append(
            f"{name}: top-level permissions must be exactly "
            f"contents: read, got {perms!r}")
    for job_id, job in (doc.get("jobs") or {}).items():
        job = job or {}
        jperms = job.get("permissions") or {}
        if jperms.get("contents") == "write":
            if not (os.path.basename(path) == "release.yml"
                    and job_id == "release"):
                problems.append(
                    f"{name}: job {job_id} has contents: write; only the "
                    "release job of release.yml may")
        for step in job.get("steps") or []:
            step = step or {}
            uses = step.get("uses")
            if uses and not PINNED.match(str(uses)):
                problems.append(
                    f"{name}: job {job_id} uses unpinned action {uses!r} "
                    "(need full 40-hex commit SHA)")
            run = step.get("run")
            if run and INJECTION.search(str(run)):
                problems.append(
                    f"{name}: job {job_id} interpolates inputs/event "
                    "into a run: block (H-05); pass via env: instead")


def main():
    problems = []
    workflows = sorted(glob.glob(os.path.join(
        ROOT, ".github", "workflows", "*.yml")))
    if not workflows:
        problems.append("no workflows found under .github/workflows/")
    for path in workflows:
        check_workflow(path, problems)
    dep_path = os.path.join(ROOT, ".github", "dependabot.yml")
    try:
        with open(dep_path, encoding="utf-8") as f:
            dep = yaml.safe_load(f)
        ecosystems = {u.get("package-ecosystem")
                      for u in (dep or {}).get("updates") or []}
        for want in ("github-actions", "gomod"):
            if want not in ecosystems:
                problems.append(f"dependabot.yml: missing {want} updates")
    except OSError as e:
        problems.append(f"dependabot.yml unreadable: {e}")
    for p in problems:
        print("WORKFLOW PROBLEM:", p, file=sys.stderr)
    if problems:
        return 1
    print(f"workflows OK: {len(workflows)} files, permissions/pins/"
          "injection/dependabot invariants hold")
    return 0


if __name__ == "__main__":
    sys.exit(main())
