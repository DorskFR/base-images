#!/usr/bin/env python3
"""Gate the Trivy and Grype reports of desktop-hardened.

CRITICAL and HIGH fail whether or not a fix exists, unless an unexpired triage.json
entry with status not_affected, assessed for the installed version, shows the code
is not shipped or not reachable. A fixable MEDIUM, LOW or UNKNOWN fails unless an
unexpired triage.json entry explains why it cannot be cleared. Unfixed MEDIUM and
LOW pass and are summarised by status.
"""
import argparse
import collections
import datetime
import json
import os
import sys

BLOCKING = {"CRITICAL", "HIGH"}


SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def trivy_findings(report):
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            yield {
                "cve": v["VulnerabilityID"],
                "pkg": v["PkgName"],
                "severity": v.get("Severity", "UNKNOWN"),
                "status": v.get("Status", ""),
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion", ""),
            }


def grype_findings(report):
    for m in report.get("matches") or []:
        v, a = m["vulnerability"], m["artifact"]
        related = [r["id"] for r in m.get("relatedVulnerabilities") or [] if r["id"].startswith("CVE-")]
        severity = (v.get("severity") or "UNKNOWN").upper()
        fix = v.get("fix") or {}
        yield {
            "cve": v["id"] if v["id"].startswith("CVE-") or not related else related[0],
            "pkg": a["name"],
            "severity": "LOW" if severity == "NEGLIGIBLE" else severity if severity in SEVERITIES else "UNKNOWN",
            "status": "fixed" if fix.get("state") == "fixed" else fix.get("state") or "",
            "installed": a.get("version", ""),
            "fixed": ",".join(fix.get("versions") or []),
        }


def findings(report, grype=None):
    out = {}
    for f in [*trivy_findings(report), *grype_findings(grype or {})]:
        cur = out.setdefault((f["cve"], f["pkg"]), f)
        if cur is f:
            continue
        if SEVERITIES.index(f["severity"]) < SEVERITIES.index(cur["severity"]):
            cur["severity"] = f["severity"]
        if f["status"] == "fixed" and cur["status"] != "fixed":
            cur["status"], cur["fixed"] = "fixed", f["fixed"]
    return list(out.values())


def triaged(f, triage, today=None, not_affected=False):
    today = today or datetime.date.today()
    for t in triage:
        if t["cve"] != f["cve"] or f["pkg"] not in t["packages"] or not t.get("reason") or not t.get("ref"):
            continue
        if not t.get("expires") or datetime.date.fromisoformat(t["expires"]) < today:
            continue
        if t.get("status") == "not_affected":
            if f["installed"] in t.get("versions", []):
                return t
        elif not not_affected:
            return t
    return None


def gate(report, triage, grype=None):
    failures, accepted, unfixed, used = [], [], collections.Counter(), set()
    for f in findings(report, grype):
        if f["severity"] in BLOCKING:
            t = triaged(f, triage, not_affected=True)
            if t is None:
                failures.append((f, f"{f['severity']} blocks publishing"))
            else:
                used.add(id(t))
                accepted.append((f, t))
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
        lines += ["### Recorded in triage.json", "", "| CVE | Package | Severity | Reason |", "|---|---|---|---|"]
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
    ap.add_argument("--grype")
    args = ap.parse_args()
    with open(args.report) as f:
        report = json.load(f)
    with open(args.triage) as f:
        triage = json.load(f)
    grype = None
    if args.grype:
        with open(args.grype) as f:
            grype = json.load(f)
    failures, accepted, unfixed, stale = gate(report, triage, grype)
    text = summary(failures, accepted, unfixed, stale)
    sys.stdout.write(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(text)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
