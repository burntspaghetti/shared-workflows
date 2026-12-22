#!/usr/bin/env python3
"""Check every pinned CI tool in this repo against the OSV advisory database.

Covers:
  - Actions pinned by SHA in .github/workflows/*.yml (OSV ecosystem "GitHub Actions").
    The version comes from the "# vX.Y.Z" comment, which is first checked against
    the pinned SHA with `git ls-remote`, so a wrong comment can't hide an advisory.
  - Scanner images in tools/Dockerfile, mapped by stage name to the package they
    ship (Go module or PyPI package) at the image's tag version.

Also queries one known-vulnerable canary per ecosystem. If a canary comes back
clean, the check itself is broken and the run fails, so silence always means
"checked and clean", never "didn't work".

Standard library only. No token needed: OSV and public git refs are anonymous.
Exit 0 = clean, 1 = advisory found or check broken.
"""
import argparse
import glob
import json
import re
import subprocess
import sys
import urllib.request

# Stage name in tools/Dockerfile -> (OSV ecosystem, package that the image ships).
# Adding a stage without a mapping fails the run on purpose.
IMAGE_PACKAGES = {
    "gitleaks": ("Go", "github.com/zricethezav/gitleaks/v8"),
    "osv-scanner": ("Go", "github.com/google/osv-scanner/v2"),
    "semgrep": ("PyPI", "semgrep"),
}

# Known-vulnerable versions, one per ecosystem used above.
CANARIES = [
    ("GitHub Actions", "tj-actions/changed-files", "45.0.7"),  # GHSA-mrrh-fwg8-r2c3
    ("Go", "github.com/gin-gonic/gin", "1.6.0"),
    ("PyPI", "requests", "2.19.0"),
]

USES_RE = re.compile(
    r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(/[^@\s]*)?@([0-9a-f]{40})\s*(?:#\s*(\S+))?"
)
FROM_RE = re.compile(r"^\s*FROM\s+(\S+?):([^@\s]+)@sha256:[0-9a-f]{64}\s+AS\s+(\S+)", re.I)


def norm(version):
    return version[1:] if version[:1] in ("v", "V") else version


def tag_sha(repo, tag):
    out = subprocess.run(
        ["git", "ls-remote", f"https://github.com/{repo}.git", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
        capture_output=True, text=True, timeout=60, check=True,
    ).stdout
    shas = {}
    for line in out.splitlines():
        sha, ref = line.split("\t")
        shas[ref] = sha
    # Annotated tags: the peeled ^{} entry is the commit.
    return shas.get(f"refs/tags/{tag}^{{}}") or shas.get(f"refs/tags/{tag}")


def collect(root):
    pins, problems = [], []
    seen = set()
    for path in sorted(glob.glob(f"{root}/.github/workflows/*.y*ml")):
        for n, line in enumerate(open(path, encoding="utf-8"), 1):
            m = USES_RE.match(line)
            if not m:
                continue
            repo, sub, sha, comment = m.groups()
            where = f"{path}:{n}"
            if not comment:
                problems.append(f"{where}: {repo}@{sha[:12]} has no '# vX.Y.Z' version comment")
                continue
            key = (repo, sub or "", sha, comment)
            if key in seen:
                continue
            seen.add(key)
            actual = tag_sha(repo, comment)
            if actual != sha:
                problems.append(f"{where}: comment says {repo} {comment}, but that tag is {actual or 'missing'}, not {sha[:12]}")
                continue
            for name in [repo] + ([repo + sub] if sub else []):
                if ("GitHub Actions", name, norm(comment)) not in seen:
                    seen.add(("GitHub Actions", name, norm(comment)))
                    pins.append(("GitHub Actions", name, norm(comment), where))
    dockerfile = f"{root}/tools/Dockerfile"
    for n, line in enumerate(open(dockerfile, encoding="utf-8"), 1):
        if not line.strip().upper().startswith("FROM"):
            continue
        m = FROM_RE.match(line)
        where = f"{dockerfile}:{n}"
        if not m:
            problems.append(f"{where}: FROM line is not 'image:tag@sha256:digest AS name'")
            continue
        _image, tag, stage = m.groups()
        if stage not in IMAGE_PACKAGES:
            problems.append(f"{where}: no package mapping for stage '{stage}' in IMAGE_PACKAGES")
            continue
        eco, pkg = IMAGE_PACKAGES[stage]
        pins.append((eco, pkg, norm(tag), where))
    return pins, problems


def query(osv_url, items):
    body = {"queries": [{"package": {"ecosystem": e, "name": p}, "version": v} for e, p, v, *_ in items]}
    req = urllib.request.Request(f"{osv_url}/v1/querybatch", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        results = json.load(r)["results"]
    if len(results) != len(items):
        raise RuntimeError("OSV returned a different number of results than queries")
    return [[v["id"] for v in (res.get("vulns") or [])] for res in results]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--osv-url", default="https://api.osv.dev")
    args = ap.parse_args()

    pins, problems = collect(args.root)
    failed = False
    for p in problems:
        print(f"::error::{p}")
        failed = True

    canary_items = [(e, p, v, "canary") for e, p, v in CANARIES]
    try:
        hits = query(args.osv_url, canary_items + pins)
    except Exception as exc:  # network or API change: fail loudly
        print(f"::error::OSV query failed: {exc}")
        return 1

    for (e, p, v, _), ids in zip(canary_items, hits[: len(canary_items)]):
        if ids:
            print(f"canary ok: {e} {p} {v} -> {len(ids)} advisories")
        else:
            print(f"::error::Canary {e} {p} {v} returned no advisories; the check is broken")
            failed = True

    for (e, p, v, where), ids in zip(pins, hits[len(canary_items):]):
        if ids:
            links = ", ".join(f"https://osv.dev/vulnerability/{i}" for i in ids)
            print(f"::error::{e} {p} {v} ({where}) has known advisories: {links}")
            failed = True
        else:
            print(f"clean: {e} {p} {v}")

    print(f"checked {len(pins)} pins")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
