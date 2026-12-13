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


if __name__ == "__main__":
    unittest.main()
