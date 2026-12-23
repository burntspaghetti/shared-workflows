#!/usr/bin/env python3
"""Check every pinned CI tool in this repo against the OSV advisory database.

Covers:
  - Actions pinned by SHA in .github/workflows/*.yml (OSV ecosystem "GitHub Actions").
    The version comes from the "# vX.Y.Z" comment, which is first checked against
    the pinned SHA with `git ls-remote`, so a wrong comment can't hide an advisory.
  - Scanner images in tools/Dockerfile, mapped by stage name to the package they
    ship (Go module or PyPI package) at the image's tag version.

How matching works: for Go and PyPI, OSV's API matches the version itself. For
"GitHub Actions" it can't: OSV has no version ordering for that ecosystem and its
records carry only ECOSYSTEM ranges, no enumerated versions, so a version query
returns nothing (seen on the first live run, Dec 22). So for actions this script
fetches every advisory for the package and compares the ranges itself. Any range
it can't read with certainty fails the run instead of counting as clean.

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


def post(osv_url, path, body):
    req = urllib.request.Request(f"{osv_url}{path}", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


class Unreadable(Exception):
    pass


def vkey(version):
    """Numeric dotted version -> tuple padded to 3 parts. Anything else is unreadable."""
    v = norm(version)
    if not re.fullmatch(r"\d+(\.\d+)*", v):
        raise Unreadable(f"version '{version}'")
    parts = [int(x) for x in v.split(".")]
    return tuple(parts + [0] * (3 - len(parts))) if len(parts) < 3 else tuple(parts)


def affected(aff, version):
    """True if `version` is affected per one OSV `affected` entry (ECOSYSTEM/SEMVER ranges)."""
    if version in aff.get("versions", []) or ("v" + version) in aff.get("versions", []):
        return True
    ranges = aff.get("ranges") or []
    if not ranges and not aff.get("versions"):
        raise Unreadable("affected entry has no ranges or versions")
    v = vkey(version)
    for rng in ranges:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            raise Unreadable(f"range type {rng.get('type')}")
        intro = None
        for ev in rng.get("events", []):
            (k, val), = ev.items()
            if k == "introduced":
                intro = (0, 0, 0) if val == "0" else vkey(val)
            elif k in ("fixed", "last_affected"):
                if intro is None:
                    raise Unreadable(f"'{k}' without 'introduced'")
                end = vkey(val)
                if intro <= v and (v < end if k == "fixed" else v <= end):
                    return True
                intro = None
            else:
                raise Unreadable(f"range event '{k}'")
        if intro is not None and intro <= v:
            return True
    return False


def query_versioned(osv_url, items):
    results = post(osv_url, "/v1/querybatch",
                   {"queries": [{"package": {"ecosystem": e, "name": p}, "version": v} for e, p, v, *_ in items]})["results"]
    if len(results) != len(items):
        raise RuntimeError("OSV returned a different number of results than queries")
    return [[x["id"] for x in (r.get("vulns") or [])] for r in results]


def query_by_ranges(osv_url, eco, pkg, version):
    """All advisories for the package, matched here. Raises Unreadable on doubt."""
    hits, token = [], None
    while True:
        body = {"package": {"ecosystem": eco, "name": pkg}}
        if token:
            body["page_token"] = token
        res = post(osv_url, "/v1/query", body)
        for vuln in res.get("vulns") or []:
            for aff in vuln.get("affected", []):
                p = aff.get("package", {})
                if p.get("ecosystem") == eco and p.get("name", "").lower() == pkg.lower():
                    try:
                        if affected(aff, version):
                            hits.append(vuln["id"])
                            break
                    except Unreadable as exc:
                        raise Unreadable(f"{vuln['id']}: {exc}") from None
        token = res.get("next_page_token")
        if not token:
            return hits


def query(osv_url, items):
    out = [None] * len(items)
    versioned = [i for i, it in enumerate(items) if it[0] != "GitHub Actions"]
    if versioned:
        for i, ids in zip(versioned, query_versioned(osv_url, [items[i] for i in versioned])):
            out[i] = ids
    for i, (e, p, v, *_rest) in enumerate(items):
        if e == "GitHub Actions":
            out[i] = query_by_ranges(osv_url, e, p, v)
    return out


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
    except Unreadable as exc:
        print(f"::error::Can't interpret an advisory range, so the result isn't trustworthy: {exc}")
        return 1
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
