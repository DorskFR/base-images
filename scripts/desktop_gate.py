#!/usr/bin/env python3
"""Gate a Trivy JSON report for desktop-hardened.

CRITICAL and HIGH fail whether or not a fix exists. A fixable MEDIUM, LOW or
UNKNOWN fails unless an unexpired triage.json entry explains why it cannot be cleared. Unfixed
MEDIUM and LOW pass and are summarised by status.
"""
import argparse
import collections
import datetime
import json
import os
import sys

BLOCKING = {"CRITICAL", "HIGH"}


def findings(report):
    seen = set()
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            key = (v["VulnerabilityID"], v["PkgName"])
            if key in seen:
                continue
            seen.add(key)
            yield {
                "cve": v["VulnerabilityID"],
                "pkg": v["PkgName"],
                "severity": v.get("Severity", "UNKNOWN"),
                "status": v.get("Status", ""),
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion", ""),
            }


def triaged(f, triage, today=None):
    today = today or datetime.date.today()
    for t in triage:
        if t["cve"] != f["cve"] or f["pkg"] not in t["packages"] or not t.get("reason") or not t.get("ref"):
            continue
        if t.get("expires") and datetime.date.fromisoformat(t["expires"]) >= today:
            return t
    return None


def gate(report, triage):
    failures, accepted, unfixed, used = [], [], collections.Counter(), set()
    for f in findings(report):
        if f["severity"] in BLOCKING:
            failures.append((f, f"{f['severity']} blocks publishing"))
        elif f["status"] == "fixed":
            t = triaged(f, triage)
            if t is None:
                failures.append((f, f"fix {f['fixed']} available: upgrade, purge, or record it in triage.json"))
            else:
                used.add(id(t))
                accepted.append((f, t))
        else:
            unfixed[(f["severity"], f["status"] or "unknown")] += 1
    stale = [t for t in triage if id(t) not in used]
    return failures, accepted, unfixed, stale


def summary(failures, accepted, unfixed, stale):
    lines = ["## desktop-hardened gate", ""]
    if failures:
        lines += ["### Blocking", "", "| CVE | Package | Severity | Installed | Why |", "|---|---|---|---|---|"]
        lines += [f"| {f['cve']} | {f['pkg']} | {f['severity']} | {f['installed']} | {why} |" for f, why in failures]
        lines.append("")
    if accepted:
        lines += ["### Fixable, recorded in triage.json", "", "| CVE | Package | Severity | Reason |", "|---|---|---|---|"]
        lines += [f"| {f['cve']} | {f['pkg']} | {f['severity']} | {t['reason']} |" for f, t in accepted]
        lines.append("")
    if unfixed:
        lines += ["### No fix released", "", "| Severity | Status | Count |", "|---|---|---|"]
        lines += [f"| {sev} | {st} | {n} |" for (sev, st), n in sorted(unfixed.items())]
        lines.append("")
    for t in stale:
        lines.append(f"note: triage entry {t['cve']} no longer matches; remove it")
    lines.append(f"result: {'FAIL' if failures else 'PASS'}")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("triage")
    args = ap.parse_args()
    with open(args.report) as f:
        report = json.load(f)
    with open(args.triage) as f:
        triage = json.load(f)
    failures, accepted, unfixed, stale = gate(report, triage)
    text = summary(failures, accepted, unfixed, stale)
    sys.stdout.write(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(text)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
