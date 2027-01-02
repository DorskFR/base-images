#!/usr/bin/env python3
"""Gate an image on the union of Trivy and Grype findings.

A finding passes only through a triage entry (see cve_gate.judge). The scan also
fails when an expected OS package inventory is empty or a scanner database is stale.
"""

import argparse
import datetime
import json
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(__file__))
import cve_gate  # noqa: E402

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def norm_severity(s):
    s = (s or "UNKNOWN").upper()
    return "LOW" if s == "NEGLIGIBLE" else s if s in SEVERITIES else "UNKNOWN"


def cve_id(vid, related):
    if vid.startswith("CVE-"):
        return vid
    return next((r for r in related if r.startswith("CVE-")), vid)


def trivy_findings(report):
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            yield {
                "id": cve_id(v["VulnerabilityID"], v.get("VendorIDs") or []),
                "pkg": v["PkgName"],
                "version": v.get("InstalledVersion", ""),
                "severity": norm_severity(v.get("Severity")),
                "fix": v.get("FixedVersion", ""),
                "scanner": "trivy",
            }


def grype_findings(report):
    for m in report.get("matches") or []:
        v, a = m["vulnerability"], m["artifact"]
        yield {
            "id": cve_id(v["id"], [r["id"] for r in m.get("relatedVulnerabilities") or []]),
            "pkg": a["name"],
            "version": a.get("version", ""),
            "severity": norm_severity(v.get("severity")),
            "fix": ",".join(v.get("fix", {}).get("versions") or []),
            "scanner": "grype",
        }


def merge(*streams):
    out = {}
    for stream in streams:
        for f in stream:
            key = (f["id"], f["pkg"], f["version"])
            if key in out:
                cur = out[key]
                cur["scanners"].add(f["scanner"])
                cur["fix"] = cur["fix"] or f["fix"]
                if SEVERITIES.index(f["severity"]) < SEVERITIES.index(cur["severity"]):
                    cur["severity"] = f["severity"]
            else:
                out[key] = {**f, "scanners": {f.pop("scanner")}}
    return sorted(out.values(), key=lambda f: (SEVERITIES.index(f["severity"]), f["id"], f["pkg"]))


def judge(findings, triage, today=None):
    for f in findings:
        ok, f["why"] = cve_gate.judge(
            {"name": f["pkg"], "version": f["version"]}, f["id"], triage, today, f["severity"]
        )
        if not ok:
            f["verdict"] = "open"
        else:
            entry = cve_gate.entry_for(triage, f["id"], f["pkg"])
            f["verdict"] = "accepted" if entry["status"] == "accepted" else "dismissed"
            if f["verdict"] == "accepted" and f["severity"] == "HIGH":
                f["exception"] = {k: entry[k] for k in ("maker", "reason", "expires")}
    return findings


def counts(findings):
    c = Counter()
    for f in findings:
        if f["verdict"] == "dismissed":
            c["dismissed"] += 1
            continue
        c[f["severity"]] += 1
        c["fixable"] += bool(f["fix"])
        c["accepted"] += f["verdict"] == "accepted"
        c["open"] += f["verdict"] == "open"
    return c


def inventory_problems(trivy, grype, expect_os):
    if expect_os == "none":
        return []
    problems = []
    family = ((trivy.get("Metadata") or {}).get("OS") or {}).get("Family")
    packages = sum(len(r.get("Packages") or []) for r in trivy.get("Results") or [] if r.get("Class") == "os-pkgs")
    if family != expect_os or packages == 0:
        problems.append(f"trivy inventoried {packages} {family or 'unknown-OS'} packages, expected {expect_os}")
    distro = (grype.get("distro") or {}).get("name")
    if distro != expect_os:
        problems.append(f"grype detected distro {distro!r}, expected {expect_os}")
    return problems


def declared_problems(syft, sources_path):
    declared = {c["name"]: c["version"] for c in cve_gate.load_sources(sources_path, set())}
    problems = []
    for a in syft.get("artifacts") or []:
        if a.get("type") in ("apk", "deb"):
            continue
        want = declared.get(a["name"])
        if want is None:
            problems.append(f"undeclared component {a['name']} {a.get('version')} found by syft")
        elif a.get("version") != want:
            problems.append(f"{a['name']} {a.get('version')} found by syft, sources.tsv declares {want}")
    return problems


def parse_time(s):
    s = re.sub(r"(\.\d{6})\d+", r"\1", s.strip().replace("Z", "+00:00"))
    t = datetime.datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)


def db_problems(trivy_version, grype_status, max_age_hours, now=None):
    """(problems, ages, warnings). An old Trivy list only warns while Grype's own list is fresh: no build means no patches either."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    problems, ages, old = [], {}, {}
    stamps = {
        "trivy": (trivy_version.get("VulnerabilityDB") or {}).get("UpdatedAt"),
        "grype": grype_status.get("built"),
    }
    for name, stamp in stamps.items():
        if not stamp:
            problems.append(f"{name} database build time unknown")
            continue
        age = (now - parse_time(stamp)).total_seconds() / 3600
        ages[name] = round(age, 1)
        if age > max_age_hours:
            old[name] = f"{name} database is {age:.0f}h old (limit {max_age_hours}h)"
    if list(old) == ["trivy"] and "grype" in ages:
        return problems, ages, [f"{old['trivy']}: newer holes were looked up by Grype alone, its list is {ages['grype']:.0f}h old"]
    return problems + list(old.values()), ages, []


def render(image, findings, problems, ages, warnings=()):
    c = counts(findings)
    lines = [f"## {image}", ""]
    if ages:
        lines.append("Scanner databases: " + ", ".join(f"{k} {v}h old" for k, v in ages.items()))
        lines.append("")
    if findings:
        lines += ["| CVE | Package | Version | Severity | Fix | Scanners | Verdict |", "|---|---|---|---|---|---|---|"]
        for f in findings:
            lines.append(
                f"| {f['id']} | {f['pkg']} | {f['version']} | {f['severity']} | {f['fix'] or '—'} | "
                f"{'+'.join(sorted(f['scanners']))} | {f['verdict']}: {f['why']} |"
            )
        lines.append("")
    for w in warnings:
        lines.append(f"- **WARNING**: {w}")
    for p in problems:
        lines.append(f"- coverage: {p}")
    lines.append(f"open {c['open']}, accepted {c['accepted']}, dismissed {c['dismissed']}")
    lines.append(f"result: {'FAIL' if c['open'] or problems else 'PASS'}")
    return "\n".join(lines) + "\n"


def load(path, default=None):
    if not path:
        return default
    with open(path) as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--trivy", required=True)
    ap.add_argument("--grype", required=True)
    ap.add_argument("--triage", nargs="+", default=[])
    ap.add_argument("--os", dest="expect_os", required=True, choices=["alpine", "debian", "none"])
    ap.add_argument("--trivy-version")
    ap.add_argument("--grype-db")
    ap.add_argument("--max-db-age-hours", type=float, default=48)
    ap.add_argument("--syft", help="syft JSON of the image, reconciled against --declared")
    ap.add_argument("--declared", help="sources.tsv the image was built from")
    ap.add_argument("--json")
    args = ap.parse_args()

    trivy, grype = load(args.trivy), load(args.grype)
    findings = judge(merge(trivy_findings(trivy), grype_findings(grype)), cve_gate.load_triage(args.triage))
    problems = inventory_problems(trivy, grype, args.expect_os)
    if args.syft and args.declared:
        problems += declared_problems(load(args.syft), args.declared)
    ages, warnings = {}, []
    if args.trivy_version or args.grype_db:
        db, ages, warnings = db_problems(load(args.trivy_version, {}), load(args.grype_db, {}), args.max_db_age_hours)
        problems += db
    text = render(args.image, findings, problems, ages, warnings)
    sys.stdout.write(text)
    if os.environ.get("GITHUB_ACTIONS"):
        for w in warnings:
            print(f"::warning title={args.image}::{w}")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(text)
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"image": args.image, "problems": problems, "warnings": warnings, "db_age_hours": ages,
                       "findings": [{**x, "scanners": sorted(x["scanners"])} for x in findings]}, f, indent=2)
    c = counts(findings)
    return 1 if c["open"] or problems else 0


if __name__ == "__main__":
    sys.exit(main())
