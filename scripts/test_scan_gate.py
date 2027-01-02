import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import scan_gate  # noqa: E402

TODAY = datetime.date(2026, 12, 14)


def trivy(*vulns, family="alpine", packages=3):
    return {
        "Metadata": {"OS": {"Family": family}},
        "Results": [{"Class": "os-pkgs", "Packages": [{}] * packages, "Vulnerabilities": list(vulns)}],
    }


def tv(cve, pkg, version="1", severity="HIGH", fixed=""):
    return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": version, "Severity": severity, "FixedVersion": fixed}


def grype(*matches, distro="alpine"):
    return {"distro": {"name": distro}, "matches": list(matches)}


def gm(vid, pkg, version="1", severity="Medium", fix=(), related=()):
    return {
        "vulnerability": {"id": vid, "severity": severity, "fix": {"versions": list(fix)}},
        "relatedVulnerabilities": [{"id": r} for r in related],
        "artifact": {"name": pkg, "version": version},
    }


def run(t, g, triage=()):
    return scan_gate.judge(scan_gate.merge(scan_gate.trivy_findings(t), scan_gate.grype_findings(g)), list(triage), TODAY)


class ScanGateTest(unittest.TestCase):
    def test_union_dedupes_and_keeps_highest_severity(self):
        f = run(trivy(tv("CVE-1", "busybox", severity="MEDIUM")), grype(gm("CVE-1", "busybox", severity="High"), gm("CVE-2", "musl")))
        self.assertEqual([(x["id"], x["severity"], sorted(x["scanners"])) for x in f],
                         [("CVE-1", "HIGH", ["grype", "trivy"]), ("CVE-2", "MEDIUM", ["grype"])])
        self.assertEqual(scan_gate.counts(f)["open"], 2)

    def test_ghsa_is_reported_under_its_cve(self):
        f = run(trivy(), grype(gm("GHSA-x", "python", related=["CVE-9"])))
        self.assertEqual(f[0]["id"], "CVE-9")

    def test_grype_only_finding_fails_without_triage(self):
        f = run(trivy(), grype(gm("CVE-3", "python", "3.14.11")))
        self.assertEqual(scan_gate.counts(f)["open"], 1)

    def test_triage_splits_accepted_and_dismissed(self):
        triage = [
            {"cve": "CVE-1", "component": "busybox", "status": "accepted", "versions": ["1"], "expires": "2027-01-01",
             "reason": "r", "ref": "u"},
            {"cve": "CVE-2", "component": "python", "status": "fixed", "fixed_in": ["3.14.11"], "reason": "r", "ref": "u"},
        ]
        f = run(trivy(), grype(gm("CVE-1", "busybox"), gm("CVE-2", "python", "3.14.11", fix=["3.16.0"])), triage)
        c = scan_gate.counts(f)
        self.assertEqual((c["open"], c["accepted"], c["dismissed"], c["MEDIUM"]), (0, 1, 1, 1))

    def test_accepted_high_stays_open(self):
        triage = [{"cve": "CVE-1", "component": "busybox", "status": "accepted", "versions": ["1"],
                   "expires": "2027-01-01", "reason": "r", "ref": "u"}]
        f = run(trivy(tv("CVE-1", "busybox", severity="HIGH")), grype(), triage)
        self.assertEqual((f[0]["verdict"], scan_gate.counts(f)["open"]), ("open", 1))

    def test_exception_is_counted_and_carries_what_the_report_shows(self):
        maker = {"rating": "Low", "ref": "https://openssl-library.org/news/secadv/20261222.txt"}
        triage = [{"cve": "CVE-1", "component": "libssl3", "status": "accepted", "versions": ["1"],
                   "expires": "2027-01-20", "reason": "r", "ref": "u", "maker": maker}]
        f = run(trivy(tv("CVE-1", "libssl3", severity="HIGH")), grype(), triage)
        c = scan_gate.counts(f)
        self.assertEqual((c["open"], c["accepted"], c["HIGH"]), (0, 1, 1))
        self.assertEqual(f[0]["exception"], {"maker": maker, "reason": "r", "expires": "2027-01-20"})
        f = run(trivy(tv("CVE-1", "libssl3", severity="MEDIUM")), grype(), triage)
        self.assertNotIn("exception", f[0])

    def test_expired_acceptance_reopens(self):
        triage = [{"cve": "CVE-1", "component": "busybox", "status": "accepted", "versions": ["1"],
                   "expires": "2026-12-01", "reason": "r", "ref": "u"}]
        f = run(trivy(), grype(gm("CVE-1", "busybox")), triage)
        self.assertEqual(f[0]["verdict"], "open")

    def test_empty_os_inventory_is_a_coverage_failure(self):
        self.assertEqual(scan_gate.inventory_problems(trivy(), grype(), "alpine"), [])
        self.assertTrue(scan_gate.inventory_problems(trivy(packages=0), grype(), "alpine"))
        self.assertTrue(scan_gate.inventory_problems(trivy(family=None), grype(distro=None), "alpine"))
        self.assertEqual(scan_gate.inventory_problems(trivy(family=None), grype(distro=None), "none"), [])

    def test_binaries_found_in_the_image_must_match_sources_tsv(self):
        path = os.path.join(os.path.dirname(__file__), "..", "glibc", "sources.tsv")
        python = next(c["version"] for c in scan_gate.cve_gate.load_sources(path, set()) if c["name"] == "python")
        syft = {"artifacts": [{"type": "binary", "name": "python", "version": python}, {"type": "apk", "name": "musl"}]}
        self.assertEqual(scan_gate.declared_problems(syft, path), [])
        syft["artifacts"] += [{"type": "binary", "name": "python", "version": "3.14.1"},
                              {"type": "binary", "name": "curl", "version": "8"}]
        self.assertEqual(len(scan_gate.declared_problems(syft, path)), 2)

    def test_stale_databases_fail(self):
        now = datetime.datetime(2026, 12, 14, 12, tzinfo=datetime.timezone.utc)
        fresh = ({"VulnerabilityDB": {"UpdatedAt": "2026-12-14T06:11:20.665019061Z"}}, {"built": "2026-12-13T20:00:00Z"})
        problems, ages, warnings = scan_gate.db_problems(*fresh, 48, now)
        self.assertEqual((problems, warnings), ([], []))
        self.assertEqual(ages["trivy"], 5.8)
        problems, _, _ = scan_gate.db_problems({"VulnerabilityDB": {"UpdatedAt": "2026-12-10T00:00:00Z"}}, {}, 48, now)
        self.assertEqual(len(problems), 2)

    def test_an_old_trivy_list_only_warns_while_grypes_is_fresh(self):
        now = datetime.datetime(2026, 12, 14, 12, tzinfo=datetime.timezone.utc)
        old, fresh = "2026-12-10T00:00:00Z", "2026-12-13T20:00:00Z"
        problems, _, warnings = scan_gate.db_problems({"VulnerabilityDB": {"UpdatedAt": old}}, {"built": fresh}, 48, now)
        self.assertEqual(problems, [])
        self.assertIn("trivy database is 108h old", warnings[0])
        self.assertIn("WARNING", scan_gate.render("x", [], problems, {}, warnings))
        for trivy_at, grype_at, count in ((fresh, old, 1), (old, old, 2), (None, fresh, 1)):
            problems, _, warnings = scan_gate.db_problems({"VulnerabilityDB": {"UpdatedAt": trivy_at}}, {"built": grype_at}, 48, now)
            self.assertEqual((len(problems), warnings), (count, []))


if __name__ == "__main__":
    unittest.main()
