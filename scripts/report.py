#!/usr/bin/env python3
"""Rewrite the CVE table in README.md from the digests currently published on ghcr.

Every image is scanned by Trivy and Grype; the source-built glibc images also have
their SBOM components looked up in NVD. Findings go through the same triage as the
publishing gates (scan_gate), and Node/CPython runtimes are checked against their
upstream release lines (runtime_gate).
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
import runtime_gate  # noqa: E402
import scan_gate  # noqa: E402

REGISTRY = "ghcr.io/dorskfr"
REPO = "https://github.com/DorskFR/base-images"
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
START = "<!-- cve-report:start -->"
END = "<!-- cve-report:end -->"
ALPINE = [
    ("base-alpine", "3.24", None),
    ("base-node", "26", "node"),
    ("base-python", "3.14", "python"),
    ("base-python", "3.15", "python"),
]


def targets(root):
    sources = cve_gate.load_sources(os.path.join(root, "glibc/sources.tsv"), set())
    version = {c["name"]: c["version"] for c in sources}
    python = ".".join(version["python"].split(".")[:2])
    with open(os.path.join(root, "desktop/Dockerfile")) as f:
        desktop = re.search(r"^FROM [^:\s]+:([^@\s]+)@", f.read(), re.M).group(1)
    out = [{"image": i, "tag": t, "os": "alpine", "runtime": r, "nvd": False,
            "triage": ["alpine/triage.json"] + (["python/triage.json"] if r == "python" else [])}
           for i, t, r in ALPINE]
    out.append({"image": "base-static", "tag": "debian13", "os": "debian", "triage": [], "runtime": None, "nvd": False})
    for image, tag, runtime in (("base-glibc", version["glibc"], None), ("base-glibc-python", python, "python"),
                                ("base-python-media", python, "python")):
        out.append({"image": image, "tag": tag, "os": "none", "triage": ["glibc/triage.json"], "runtime": runtime, "nvd": True})
    out.append({"image": "desktop-hardened", "tag": desktop, "os": "ubuntu", "triage": [], "runtime": None, "nvd": False})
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


def scan_trivy(ref):
    out = run("trivy", "image", "--quiet", "--skip-db-update", "--cache-backend", "memory", "--image-src", "remote",
              "--scanners", "vuln", "--list-all-pkgs", "--timeout", "30m", "--format", "json", ref)
    return json.loads(out)


def scan_grype(ref):
    return json.loads(run("grype", "--quiet", f"registry:{ref}", "-o", "json"))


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


def nvd_findings(components, nvd):
    for comp in components:
        q = cve_gate.query(nvd, comp)
        if q is None:
            continue
        for record in nvd.records(q):
            yield {"id": record["id"], "pkg": comp["name"], "version": comp["version"],
                   "severity": severity(record), "fix": "", "scanner": "nvd"}


def runtime_cell(ref, runtime):
    if not runtime:
        return "—", []
    version, _ = runtime_gate.shipped_version(ref, runtime)
    result = runtime_gate.check(runtime, version)
    if result["problems"]:
        return f"{runtime} {version} → {result['latest']} ✗", result["problems"]
    return f"{runtime} {version} ✓", []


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
    sources = ["Trivy", "Grype"] + (["NVD"] if t["nvd"] else [])
    if t["runtime"]:
        sources.append({"node": "nodejs.org", "python": "python.org"}[t["runtime"]])
    coverage = "; ".join(t["problems"]) if t["problems"] else "complete"
    cells = [
        f"`{t['image']}:{t['tag']}`",
        f"[`{short}`]({REPO}/pkgs/container/{t['image']})",
        t["created"],
        *(str(c[s]) for s in SEVERITIES),
        str(c["fixable"]),
        str(c["accepted"]) if t["triage"] else "—",
        str(c["dismissed"]) if t["triage"] else "—",
        t["runtime_cell"],
        ", ".join(sources) + (f", {c['UNKNOWN']} unknown severity" if c["UNKNOWN"] else ""),
        coverage,
    ]
    return "| " + " | ".join(cells) + " |"


def render_table(rows):
    head = ["Image", "Digest", "Built", "Critical", "High", "Medium", "Low", "Fixable", "Accepted", "Dismissed",
            "Runtime", "Sources", "Coverage"]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * 2 + ":-:|" * 9 + "---|" * 2]
    return "\n".join(lines + [render_row(t) for t in rows])


def render_exceptions(rows):
    """The High findings that an exception lets through, or "" when there are none."""
    seen = {}
    for t in rows:
        for f in t["exceptions"]:
            key = (f["id"], f["severity"], json.dumps(f["exception"], sort_keys=True))
            pkgs, images = seen.setdefault(key, (set(), []))
            pkgs.add(f"{f['pkg']} {f['version']}")
            image = f"`{t['image']}:{t['tag']}`"
            if image not in images:
                images.append(image)
    if not seen:
        return ""
    lines = ["| Exception | Packages | Images | Scanners | Maker | Until | Reason |", "|" + "---|" * 7]
    for (cve, sev, exception), (pkgs, images) in sorted(seen.items()):
        e = json.loads(exception)
        lines.append(f"| {cve} | {', '.join(sorted(pkgs))} | {', '.join(images)} | {sev.capitalize()} | "
                     f"[{e['maker']['rating']}]({e['maker']['ref']}) | {e['expires']} | {e['reason']} |")
    return "\n".join(lines)


def splice(readme, table, today):
    start, end = readme.index(START) + len(START), readme.index(END)
    if render_table_of(readme[start:end]) == render_table_of(table):
        return readme
    block = (
        f"\nFindings in the digest each tag points to now, rescanned daily by "
        f"[`report.yml`]({REPO}/actions/workflows/report.yml). Last change: {today}.\n\n"
        "Severity columns count every known vulnerability, including accepted ones. Accepted: no fix exists for the "
        "shipped release line, recorded with an expiry; an accepted High is an exception, listed below the table. Dismissed: scanner false positives (fixed by a backport, "
        "not applicable), not counted. Runtime: the Node.js or CPython version against its upstream release line. "
        "Coverage: whether every expected inventory was found.\n\n"
        f"{table}\n"
    )
    return readme[:start] + block + readme[end:]


def render_table_of(block):
    return "\n".join(line for line in block.strip().splitlines() if line.startswith("|"))


def scan_target(t, root, sources, nvd):
    t["digest"], t["created"] = resolve(f"{REGISTRY}/{t['image']}:{t['tag']}")
    pinned = f"{REGISTRY}/{t['image']}@{t['digest']}"
    trivy, grype = scan_trivy(pinned), scan_grype(pinned)
    streams = [scan_gate.trivy_findings(trivy), scan_gate.grype_findings(grype)]
    if t["nvd"]:
        streams.append(list(nvd_findings(sbom_components(read_sbom(pinned), sources), nvd)))
    triage = cve_gate.load_triage(os.path.join(root, path) for path in t["triage"])
    findings = scan_gate.judge(scan_gate.merge(*streams), triage)
    t["counts"] = scan_gate.counts(findings)
    t["exceptions"] = [f for f in findings if "exception" in f]
    t["problems"] = scan_gate.inventory_problems(trivy, grype, t["os"]) if t["os"] != "ubuntu" else []
    if t["runtime"]:
        run("docker", "pull", "--quiet", pinned)
    t["runtime_cell"], runtime_problems = runtime_cell(pinned, t["runtime"])
    t["problems"] += runtime_problems
    print(render_row(t), flush=True)
    return t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    args = ap.parse_args()
    sources = cve_gate.load_sources(os.path.join(args.root, "glibc/sources.tsv"), set())
    nvd = CachedNvd(cve_gate.Nvd(os.environ.get("NVD_API_KEY") or None))
    rows = targets(args.root)
    run("trivy", "image", "--download-db-only", "--quiet")
    run("grype", "db", "update")
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(scan_target, t, args.root, sources, nvd) for t in rows if not t["nvd"]]
        jobs.append(pool.submit(lambda: [scan_target(t, args.root, sources, nvd) for t in rows if t["nvd"]]))
        for j in jobs:
            j.result()
    path = os.path.join(args.root, "README.md")
    with open(path) as f:
        readme = f.read()
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    with open(path, "w") as f:
        f.write(splice(readme, "\n\n".join(filter(None, [render_table(rows), render_exceptions(rows)])), today))


if __name__ == "__main__":
    main()
