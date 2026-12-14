import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import desktop_gate  # noqa: E402


def vuln(cve, pkg, severity, status="affected", fixed=""):
    return {"VulnerabilityID": cve, "PkgName": pkg, "Severity": severity, "Status": status,
            "InstalledVersion": "1", "FixedVersion": fixed}


def report(*vulns):
    return {"Results": [{"Target": "os", "Vulnerabilities": list(vulns)}, {"Target": "empty"}]}


ENTRY = {"cve": "CVE-M", "packages": ["libm"], "reason": "not in archive", "ref": "https://x", "expires": "2999-01-01"}


def gmatch(vid, pkg, severity, state="not-fixed", fixes=(), version="1", related=()):
    return {"vulnerability": {"id": vid, "severity": severity, "fix": {"state": state, "versions": list(fixes)}},
            "relatedVulnerabilities": [{"id": r} for r in related], "artifact": {"name": pkg, "version": version}}


NA = {"cve": "CVE-W", "packages": ["wheel"], "status": "not_affected", "versions": ["0.45.1"], "reason": "vendored",
      "ref": "https://x", "expires": "2999-01-01"}


class GrypeTest(unittest.TestCase):
    def test_grype_only_high_blocks(self):
        g = {"matches": [gmatch("GHSA-x", "wheel", "High", "fixed", ["0.46.2"], "0.45.1", ["CVE-W"])]}
        failures, *_ = desktop_gate.gate(report(), [], g)
        self.assertEqual([(f["cve"], f["severity"]) for f, _ in failures], [("CVE-W", "HIGH")])

    def test_not_affected_clears_high_only_for_the_assessed_version(self):
        g = {"matches": [gmatch("CVE-W", "wheel", "High", version="0.45.1")]}
        failures, accepted, *_ = desktop_gate.gate(report(), [NA], g)
        self.assertEqual((failures, len(accepted)), ([], 1))
        g = {"matches": [gmatch("CVE-W", "wheel", "High", version="0.46.0")]}
        self.assertEqual(len(desktop_gate.gate(report(), [NA], g)[0]), 1)
        self.assertEqual(len(desktop_gate.gate(report(), [{**NA, "expires": "2000-01-01"}], g)[0]), 1)

    def test_pending_fix_entry_never_clears_high(self):
        entry = {**ENTRY, "cve": "CVE-W", "packages": ["wheel"]}
        g = {"matches": [gmatch("CVE-W", "wheel", "High")]}
        self.assertEqual(len(desktop_gate.gate(report(), [entry], g)[0]), 1)

    def test_union_keeps_worst_severity_and_a_fix_from_either_scanner(self):
        g = {"matches": [gmatch("CVE-M", "libm", "High", "fixed", ["2"])]}
        failures, *_ = desktop_gate.gate(report(vuln("CVE-M", "libm", "MEDIUM")), [], g)
        self.assertEqual(failures[0][0]["severity"], "HIGH")
        g = {"matches": [gmatch("CVE-L", "libl", "Low", "fixed", ["2"])]}
        failures, *_ = desktop_gate.gate(report(vuln("CVE-L", "libl", "LOW")), [], g)
        self.assertIn("fix 2 available", failures[0][1])

    def test_negligible_counts_as_low(self):
        _, _, unfixed, _ = desktop_gate.gate(report(), [], {"matches": [gmatch("CVE-N", "x", "Negligible")]})
        self.assertEqual(list(unfixed), [("LOW", "not-fixed")])


class GateTest(unittest.TestCase):
    def test_unfixed_high_blocks(self):
        failures, *_ = desktop_gate.gate(report(vuln("CVE-H", "web", "HIGH")), [])
        self.assertEqual([f["cve"] for f, _ in failures], ["CVE-H"])

    def test_critical_blocks_even_when_triaged(self):
        entry = {**ENTRY, "cve": "CVE-C", "packages": ["c"]}
        failures, *_ = desktop_gate.gate(report(vuln("CVE-C", "c", "CRITICAL", "fixed", "2")), [entry])
        self.assertEqual(len(failures), 1)

    def test_fixable_medium_without_triage_blocks(self):
        failures, *_ = desktop_gate.gate(report(vuln("CVE-M", "libm", "MEDIUM", "fixed", "2")), [])
        self.assertEqual(len(failures), 1)
        self.assertIn("fix 2 available", failures[0][1])

    def test_fixable_medium_with_triage_passes(self):
        failures, accepted, _, stale = desktop_gate.gate(report(vuln("CVE-M", "libm", "MEDIUM", "fixed", "2")), [ENTRY])
        self.assertEqual(failures, [])
        self.assertEqual(accepted[0][1]["reason"], "not in archive")
        self.assertEqual(stale, [])

    def test_expired_or_undated_triage_does_not_count(self):
        for entry in ({**ENTRY, "expires": "2000-01-01"}, {k: v for k, v in ENTRY.items() if k != "expires"}):
            failures, *_ = desktop_gate.gate(report(vuln("CVE-M", "libm", "MEDIUM", "fixed", "2")), [entry])
            self.assertEqual(len(failures), 1, entry)

    def test_triage_without_ref_does_not_count(self):
        entry = {k: v for k, v in ENTRY.items() if k != "ref"}
        failures, *_ = desktop_gate.gate(report(vuln("CVE-M", "libm", "MEDIUM", "fixed", "2")), [entry])
        self.assertEqual(len(failures), 1)

    def test_triage_covers_only_listed_packages(self):
        failures, *_ = desktop_gate.gate(report(vuln("CVE-M", "other", "LOW", "fixed", "2")), [ENTRY])
        self.assertEqual(len(failures), 1)

    def test_unfixed_medium_and_low_pass_and_are_counted(self):
        r = report(vuln("A", "a", "MEDIUM"), vuln("B", "b", "MEDIUM"), vuln("C", "c", "LOW", "will_not_fix"))
        failures, _, unfixed, _ = desktop_gate.gate(r, [])
        self.assertEqual(failures, [])
        self.assertEqual(unfixed, {("MEDIUM", "affected"): 2, ("LOW", "will_not_fix"): 1})

    def test_duplicate_findings_count_once(self):
        r = report(vuln("A", "a", "MEDIUM"))
        r["Results"].append({"Target": "again", "Vulnerabilities": [vuln("A", "a", "MEDIUM")]})
        _, _, unfixed, _ = desktop_gate.gate(r, [])
        self.assertEqual(sum(unfixed.values()), 1)

    def test_unused_triage_entry_is_stale(self):
        *_, stale = desktop_gate.gate(report(), [ENTRY])
        self.assertEqual(stale, [ENTRY])
        text = desktop_gate.summary([], [], {}, stale)
        self.assertIn("CVE-M no longer matches", text)
        self.assertIn("result: PASS", text)

    def test_repo_triage_entries_are_complete(self):
        import json
        with open(os.path.join(os.path.dirname(__file__), "..", "desktop", "triage.json")) as f:
            for t in json.load(f):
                self.assertTrue(t["cve"] and t["packages"] and t["reason"] and t["ref"] and t["expires"], t)
                if t.get("status") == "not_affected":
                    self.assertTrue(t["versions"], t)


if __name__ == "__main__":
    unittest.main()
