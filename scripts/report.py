#!/usr/bin/env python3
"""Rewrite the CVE table in README.md from the digests currently published on ghcr.

Trivy scans the images built from distro packages. The source-built glibc images
carry an SBOM that Trivy cannot match, so their components are looked up in NVD and
only CVEs that glibc/triage.json does not resolve are counted.
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(__file__))
import cve_gate  # noqa: E402

REGISTRY = "ghcr.io/dorskfr"
REPO = "https://github.com/DorskFR/base-images"
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
START = "<!-- cve-report:start -->"
END = "<!-- cve-report:end -->"
TRIVY_IMAGES = [
    ("base-alpine", "3.24"),
    ("base-node", "26"),
    ("base-python", "3.14"),
    ("base-python", "3.15"),
    ("base-static", "debian13"),
]


def targets(root):
    sources = cve_gate.load_sources(os.path.join(root, "glibc/sources.tsv"), set())
    version = {c["name"]: c["version"] for c in sources}
    python = ".".join(version["python"].split(".")[:2])
    with open(os.path.join(root, "desktop/Dockerfile")) as f:
        desktop = re.search(r"^FROM [^:\s]+:([^@\s]+)@", f.read(), re.M).group(1)
    out = [{"image": i, "tag": t, "source": "trivy"} for i, t in TRIVY_IMAGES]
    out += [
        {"image": "base-glibc", "tag": version["glibc"], "source": "nvd"},
        {"image": "base-glibc-python", "tag": python, "source": "nvd"},
        {"image": "base-python-media", "tag": python, "source": "nvd"},
        {"image": "desktop-hardened", "tag": desktop, "source": "trivy"},
    ]
    return out


def run(*cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"{' '.join(cmd)} exited {r.returncode}: {r.stderr.strip()}")
    return r.stdout


def resolve(ref):
    digest = json.loads(run("docker", "buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest}}"))["digest"]
    config = json.loads(run("docker", "buildx", "imagetools", "inspect", ref, "--format", "{{json .Image}}"))
    if "created" not in config:
        config = next(iter(config.values()))
    created = config.get("created", "")[:10]
    return digest, "—" if created < "2000" else created


def count_trivy(report):
    counts = Counter()
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            counts[v["Severity"]] += 1
            counts["fixable"] += bool(v.get("FixedVersion"))
    return counts


def scan_trivy(ref):
    out = run("trivy", "image", "--quiet", "--skip-db-update", "--cache-backend", "memory", "--image-src", "remote", "--scanners", "vuln",
              "--timeout", "30m", "--format", "json", ref)
    return count_trivy(json.loads(out))


def severity(record):
    metrics = record.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []):
            s = m["cvssData"].get("baseSeverity") or m.get("baseSeverity")
            if s:
                return s.upper()
    return "UNKNOWN"


def sbom_components(sbom, sources):
    spec = {c["name"]: c["nvd"] for c in sources}
    out = []
    for c in sbom["components"]:
        nvd = spec.get(c["name"])
        if nvd is None and c.get("cpe"):
            nvd = "cpe:" + ":".join(c["cpe"].split(":")[3:5])
        out.append({"name": c["name"], "version": c["version"], "nvd": nvd or "none"})
    return out


class CachedNvd:
    def __init__(self, nvd):
        self.nvd, self.seen = nvd, {}

    def _memo(self, key, fn):
        if key not in self.seen:
            self.seen[key] = fn()
        return self.seen[key]

    def records(self, params):
        return self._memo(("records", tuple(sorted(params.items()))), lambda: self.nvd.records(params))

    def product_exists(self, vendor, product):
        return self._memo(("product", vendor, product), lambda: self.nvd.product_exists(vendor, product))


def count_nvd(components, triage, nvd):
    counts = Counter()
    for comp in components:
        q = cve_gate.query(nvd, comp)
        if q is None:
            continue
        for record in nvd.records(q):
            ok, _ = cve_gate.judge(comp, record["id"], triage)
            counts["triaged" if ok else severity(record)] += 1
    return counts


def read_sbom(ref):
    run("docker", "pull", "--quiet", ref)
    cid = run("docker", "create", ref, "none").strip()
    try:
        with tempfile.TemporaryDirectory() as d:
            run("docker", "cp", f"{cid}:/usr/share/base-images/sbom.cdx.json", d)
            with open(os.path.join(d, "sbom.cdx.json")) as f:
                return json.load(f)
    finally:
        run("docker", "rm", cid)


def render_row(t):
    c = t["counts"]
    short = t["digest"].split(":")[1][:12]
    cells = [
        f"`{t['image']}:{t['tag']}`",
        f"[`{short}`]({REPO}/pkgs/container/{t['image']})",
        t["created"],
        *(str(c[s]) for s in SEVERITIES),
    ]
    if t["source"] == "trivy":
        cells.append(str(c["fixable"]))
        notes = "Trivy"
    else:
        cells.append("—")
        notes = f"NVD, {c['triaged']} triaged" if c["triaged"] else "NVD"
    if c["UNKNOWN"]:
        notes += f", {c['UNKNOWN']} unknown severity"
    cells.append(notes)
    return "| " + " | ".join(cells) + " |"


def render_table(rows):
    head = ["Image", "Digest", "Built", "Critical", "High", "Medium", "Low", "Fixable", "Source"]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * 2 + ":-:|" * 7]
    return "\n".join(lines + [render_row(t) for t in rows])


def splice(readme, table, today):
    start, end = readme.index(START) + len(START), readme.index(END)
    if render_table_of(readme[start:end]) == table:
        return readme
    block = (
        f"\nVulnerabilities in the digest each tag points to now, rescanned daily by "
        f"[`report.yml`]({REPO}/actions/workflows/report.yml). Last change: {today}.\n\n{table}\n"
    )
    return readme[:start] + block + readme[end:]


def render_table_of(block):
    return "\n".join(line for line in block.strip().splitlines() if line.startswith("|"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    args = ap.parse_args()
    sources = cve_gate.load_sources(os.path.join(args.root, "glibc/sources.tsv"), set())
    with open(os.path.join(args.root, "glibc/triage.json")) as f:
        triage = json.load(f)
    nvd = CachedNvd(cve_gate.Nvd(os.environ.get("NVD_API_KEY") or None))

    def scan(t):
        t["digest"], t["created"] = resolve(f"{REGISTRY}/{t['image']}:{t['tag']}")
        pinned = f"{REGISTRY}/{t['image']}@{t['digest']}"
        if t["source"] == "trivy":
            t["counts"] = scan_trivy(pinned)
        else:
            t["counts"] = count_nvd(sbom_components(read_sbom(pinned), sources), triage, nvd)
        print(render_row(t), flush=True)
        return t

    def scan_all(ts):
        return [scan(t) for t in ts]

    rows = targets(args.root)
    run("trivy", "image", "--download-db-only", "--quiet")
    with ThreadPoolExecutor() as pool:
        jobs = [pool.submit(scan, t) for t in rows if t["source"] == "trivy"]
        jobs.append(pool.submit(scan_all, [t for t in rows if t["source"] == "nvd"]))
        for j in jobs:
            j.result()
    path = os.path.join(args.root, "README.md")
    with open(path) as f:
        readme = f.read()
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    with open(path, "w") as f:
        f.write(splice(readme, render_table(rows), today))


if __name__ == "__main__":
    main()
