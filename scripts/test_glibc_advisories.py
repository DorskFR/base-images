import os
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(__file__))
import cve_gate  # noqa: E402
import glibc_advisories as ga  # noqa: E402

TEXT = """Potential buffer overread with crafted DNS response

Some text with a colon: here.

CVE-Id: CVE-2026-1
Public-Date: 2026-12-09
Vulnerable-Commit: f282cdbe7f436c75864e5640a409a10485e9abb2 (2.36)
Fix-Commit: 6aa93817a5ed753f1cf00a082b68cab455786452 (2.45)
Fix-Commit: 130a7a71ac164a3f1027acd4f0448eb77f903423 (2.44-107)
Fix-Commit: a518d1764e21ccfbff2bda2d55da2b4872c7fe4c (2.43-111)
CVSS: CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L - 7.1
"""


def advisory(**change):
    return {**ga.parse("GLIBC-SA-2026-0001", TEXT), **change}


class Advisories(unittest.TestCase):
    def failures(self, a, position=0, triage=()):
        return ga.gate([a], "2.44", position, list(triage))

    def test_parse(self):
        a = advisory()
        self.assertEqual((a["cves"], a["severity"], a["rejected"]), (["CVE-2026-1"], "HIGH", False))
        self.assertEqual((a["fixes"], a["origins"]), (["2.45", "2.44-107", "2.43-111"], ["2.36"]))

    def test_open_until_the_branch_has_the_fix(self):
        self.assertEqual(self.failures(advisory()), 1)
        self.assertEqual(self.failures(advisory(), 106), 1)
        self.assertEqual(self.failures(advisory(), 107), 0)

    def test_a_fix_on_an_older_branch_is_none(self):
        self.assertEqual(self.failures(advisory(fixes=["2.43-111"]), 117), 1)
        self.assertEqual(self.failures(advisory(fixes=["2.43"]), 0), 0)

    def test_no_fix_yet_fails_unless_rejected(self):
        self.assertEqual(self.failures(advisory(fixes=[]), 117), 1)
        self.assertEqual(self.failures(advisory(fixes=[], rejected=True), 117), 0)

    def test_only_a_fault_newer_than_the_release_is_left_out(self):
        self.assertEqual(self.failures(advisory(origins=["2.45"])), 0)
        self.assertEqual(self.failures(advisory(origins=["2.45", "2.44-12"])), 1)
        self.assertEqual(self.failures(advisory(origins=[])), 1)
        self.assertEqual(self.failures(advisory(origins=["unknown"])), 1)

    def test_a_high_cannot_be_accepted(self):
        entry = {"cve": "CVE-2026-1", "component": "glibc", "status": "accepted", "versions": ["2.44"],
                 "expires": "2999-01-01", "reason": "r", "ref": "u"}
        self.assertEqual(self.failures(advisory(), 0, [entry]), 1)
        self.assertEqual(self.failures(advisory(severity="LOW"), 0, [entry]), 0)

    def test_the_branch_position_comes_from_the_one_patch_for_this_release(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(cve_gate.branch_position("2.44", folder), 0)
            open(os.path.join(folder, "2.44-117-g5c705fa2e5.patch"), "w").close()
            self.assertEqual(cve_gate.branch_position("2.44", folder), 117)
            self.assertIsNone(cve_gate.branch_position("2.45", folder))
            open(os.path.join(folder, "2.44-118-g5c705fa2e6.patch"), "w").close()
            self.assertIsNone(cve_gate.branch_position("2.44", folder))

    def test_triage_knows_a_position_on_the_branch(self):
        entry = {"cve": "CVE-1", "component": "glibc", "status": "fixed", "fixed_in": "2.44-107", "reason": "r", "ref": "u"}
        glibc = {"name": "glibc", "version": "2.44"}
        with unittest.mock.patch.object(cve_gate, "branch_position", return_value=107):
            self.assertTrue(cve_gate.judge(glibc, "CVE-1", [entry])[0])
        for position in (106, 0, None):
            with unittest.mock.patch.object(cve_gate, "branch_position", return_value=position):
                self.assertFalse(cve_gate.judge(glibc, "CVE-1", [entry])[0])

    def test_the_committed_patch_fits_the_release(self):
        sources = cve_gate.load_sources(os.path.join(cve_gate.ROOT, "glibc/sources.tsv"), set())
        version = next(c["version"] for c in sources if c["name"] == "glibc")
        self.assertIsNotNone(cve_gate.branch_position(version))


if __name__ == "__main__":
    unittest.main()
