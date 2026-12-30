#!/usr/bin/env python3
"""Fail unless every advisory of the glibc project is fixed in the glibc we build, or triaged.

glibc publishes its advisories (GLIBC-SA) in its own repository, each with the commit and the release or release branch
that fixes it. NVD takes weeks to add the affected versions, and cve_gate.py, which asks NVD by version, is blind until then.

The version comes from glibc/sources.tsv, the position on its release branch from the name of the patch in glibc/branch:
2.44-117-g5c705fa2e5.patch is glibc 2.44 with the first 117 commits of release/2.44/master.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(__file__))
import cve_gate  # noqa: E402

REPOSITORY = "https://sourceware.org/git/glibc.git"


def severity(score):
    return next(name for least, name in ((9, "CRITICAL"), (7, "HIGH"), (4, "MEDIUM"), (0, "LOW")) if score >= least)


def parse(name, text):
    tags = {}
    for key, value in re.findall(r"^([A-Z][A-Za-z-]+): *(.+?) *$", text, re.M):
        tags.setdefault(key, []).append(value)

    def releases(key):
        return [m[1] for v in tags.get(key, []) if (m := re.search(r"\(([^)]+)\)$", v))]

    score = re.search(r"- *(\d+\.\d+)$", (tags.get("CVSS") or [""])[0])
    return {
        "name": name,
        "title": text.strip().splitlines()[0],
        "cves": tags.get("CVE-Id", []),
        "rejected": "Rejected-Date" in tags,
        "severity": severity(float(score[1])) if score else "UNKNOWN",
        "fixes": releases("Fix-Commit"),
        "origins": releases("Vulnerable-Commit"),
    }


def affected(advisory, version):
    """False only when every commit that brought the fault in is newer than our release."""
    ours = cve_gate.release(version)[0]
    known = [cve_gate.release(o) for o in advisory["origins"]]
    return not known or any(k is None or k[0] <= ours for k in known)


def gate(advisories, version, position, triage):
    failures = 0
    for a in advisories:
        if a["rejected"] or not affected(a, version) or any(cve_gate.carries(version, position, f) for f in a["fixes"]):
            continue
        for cve in a["cves"] or [a["name"]]:
            ok, why = cve_gate.judge({"name": "glibc", "version": version}, cve, triage, severity=a["severity"])
            print(f"  {'ok  ' if ok else 'FAIL'} {a['name']} {cve} {a['severity']}: {why} ({a['title']})")
            failures += not ok
    return failures


def load(folder):
    out = []
    for name in sorted(os.listdir(folder)):
        if name.startswith("GLIBC-SA-"):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                out.append(parse(name, f.read()))
    return out


def fetch(folder):
    def git(*args):
        subprocess.run(["git", *args], check=True, timeout=300)

    git("clone", "-q", "--depth=1", "--filter=blob:none", "--sparse", REPOSITORY, folder)
    git("-C", folder, "sparse-checkout", "set", "advisories")
    return load(os.path.join(folder, "advisories"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--advisories", help="a folder with the advisories, instead of upstream's repository")
    args = ap.parse_args()
    sources = cve_gate.load_sources(os.path.join(cve_gate.ROOT, "glibc/sources.tsv"), set())
    version = next(c["version"] for c in sources if c["name"] == "glibc")
    position = cve_gate.branch_position(version)
    if position is None:
        sys.exit(f"glibc/branch is not one patch for glibc {version}: run glibc/branch/update.sh or remove the patch")
    if args.advisories:
        advisories = load(args.advisories)
    else:
        with tempfile.TemporaryDirectory() as folder:
            advisories = fetch(folder)
    if len(advisories) < 50:
        sys.exit(f"only {len(advisories)} advisories found: the source has moved")
    print(f"glibc {version} with {position} commits of its release branch, {len(advisories)} advisories")
    failures = gate(advisories, version, position, cve_gate.load_triage([os.path.join(cve_gate.ROOT, "glibc/triage.json")]))
    print(f"{failures} open glibc advisories")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
