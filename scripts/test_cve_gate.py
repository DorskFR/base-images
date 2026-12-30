import datetime
import json
import os
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(__file__))
import cve_gate  # noqa: E402


class FakeNvd:
    def __init__(self, cves, products=None):
        self.cves_by = cves
        self.products = products
        self.calls = []

    def cves(self, params):
        self.calls.append(params)
        key = params.get("cpeName") or params.get("keywordSearch")
        return [c if isinstance(c, dict) else {"id": c, "severity": "MEDIUM"} for c in self.cves_by.get(key, [])]

    def product_exists(self, vendor, product):
        return self.products is None or (vendor, product) in self.products


GLIBC = {"name": "glibc", "version": "2.44", "nvd": "cpe:gnu:glibc"}
GLIBC_CPE = "cpe:2.3:a:gnu:glibc:2.44:*:*:*:*:*:*:*"


class GateTest(unittest.TestCase):
    def test_untriaged_cve_fails(self):
        nvd = FakeNvd({GLIBC_CPE: ["CVE-1"]})
        self.assertEqual(cve_gate.gate([GLIBC], [], nvd), 1)

    def test_clean_component_passes(self):
        self.assertEqual(cve_gate.gate([GLIBC], [], FakeNvd({})), 0)

    def test_fixed_entry_needs_shipped_version_at_least_fixed_in(self):
        nvd = FakeNvd({GLIBC_CPE: ["CVE-1"]})
        entry = {"cve": "CVE-1", "component": "glibc", "status": "fixed", "reason": "r", "ref": "u"}
        self.assertEqual(cve_gate.gate([GLIBC], [{**entry, "fixed_in": "2.44"}], nvd), 0)
        self.assertEqual(cve_gate.gate([GLIBC], [{**entry, "fixed_in": "2.45"}], nvd), 1)

    def test_version_compare_is_numeric(self):
        self.assertGreater(cve_gate.version_key("2.44"), cve_gate.version_key("2.5"))
        self.assertGreaterEqual(cve_gate.version_key("9.1"), cve_gate.version_key("8.0"))

    def test_version_compare_handles_letters_and_prereleases(self):
        k = cve_gate.version_key
        self.assertLess(k("2026e"), k("2026f"))
        self.assertLess(k("3.15.0rc1"), k("3.15.0"))
        self.assertLess(k("3.16.0a2"), k("3.16.0"))
        self.assertLess(k("1.37.0-r9"), k("1.37.0-r32"))
        self.assertGreater(k("3.14.11"), k("3.14.9"))

    def test_fixed_in_per_release_line(self):
        self.assertTrue(cve_gate.is_fixed("3.14.11", ["3.14.11", "3.15.3"]))
        self.assertFalse(cve_gate.is_fixed("3.14.10", ["3.14.11", "3.15.3"]))
        self.assertFalse(cve_gate.is_fixed("3.15.2", ["3.14.11", "3.15.3"]))
        self.assertFalse(cve_gate.is_fixed("3.14.11", ["3.16.0"]))
        self.assertTrue(cve_gate.is_fixed("3.17.0", ["3.14.11", "3.16.0"]))

    def test_entry_without_reason_or_ref_fails(self):
        nvd = FakeNvd({GLIBC_CPE: ["CVE-1"]})
        triage = [{"cve": "CVE-1", "component": "glibc", "status": "disputed", "reason": "", "ref": "u",
                   "versions": ["2.44"], "expires": "2999-01-01"}]
        self.assertEqual(cve_gate.gate([GLIBC], triage, nvd), 1)

    def test_scoped_entry_needs_assessed_version_and_unexpired_date(self):
        comp = {"name": "python", "version": "3.14.11"}
        base = {"cve": "CVE-1", "component": "python", "status": "accepted", "reason": "r", "ref": "u"}
        today = datetime.date(2026, 12, 14)
        ok = {**base, "versions": ["3.14.11"], "expires": "2027-01-01"}
        self.assertTrue(cve_gate.judge(comp, "CVE-1", [ok], today)[0])
        self.assertFalse(cve_gate.judge(comp, "CVE-1", [{**ok, "versions": ["3.14.10"]}], today)[0])
        self.assertFalse(cve_gate.judge(comp, "CVE-1", [{**ok, "expires": "2026-12-13"}], today)[0])
        self.assertFalse(cve_gate.judge(comp, "CVE-1", [{k: v for k, v in ok.items() if k != "expires"}], today)[0])
        for status in ("not_affected", "disputed"):
            self.assertFalse(cve_gate.judge(comp, "CVE-1", [{**base, "status": status}], today)[0])

    def test_patched_needs_the_patch_file_and_the_assessed_version(self):
        entry = {"cve": "CVE-1", "component": "ffmpeg", "status": "patched", "versions": ["9.1"], "reason": "r", "ref": "u"}
        with tempfile.TemporaryDirectory() as root, unittest.mock.patch.object(cve_gate, "PATCHES", [root]):
            comp = {"name": "ffmpeg", "version": "9.1"}
            self.assertFalse(cve_gate.judge(comp, "CVE-1", [entry], severity="HIGH")[0])
            os.mkdir(os.path.join(root, "ffmpeg"))
            open(os.path.join(root, "ffmpeg", "CVE-1.patch"), "w").close()
            self.assertTrue(cve_gate.judge(comp, "CVE-1", [entry], severity="HIGH")[0])
            self.assertFalse(cve_gate.judge({**comp, "version": "9.2"}, "CVE-1", [entry], severity="HIGH")[0])

    def test_every_carried_patch_has_a_triage_entry_and_the_reverse(self):
        for root in cve_gate.PATCHES:
            triage = cve_gate.load_triage([os.path.join(os.path.dirname(root), "triage.json")])
            triaged = {(t["component"], t["cve"]) for t in triage if t["status"] == "patched"}
            carried = {(d, f.removesuffix(".patch")) for d in os.listdir(root) for f in os.listdir(os.path.join(root, d))}
            self.assertEqual(triaged, carried)

    def test_accepted_critical_or_high_fails(self):
        entry = {"cve": "CVE-1", "component": "glibc", "status": "accepted", "versions": ["2.44"],
                 "expires": "2999-01-01", "reason": "r", "ref": "u"}
        for sev, failures in (("CRITICAL", 1), ("HIGH", 1), ("MEDIUM", 0), ("UNKNOWN", 0)):
            nvd = FakeNvd({GLIBC_CPE: [{"id": "CVE-1", "severity": sev}]})
            self.assertEqual(cve_gate.gate([GLIBC], [entry], nvd), failures, sev)

    def test_high_not_affected_passes(self):
        entry = {"cve": "CVE-1", "component": "glibc", "status": "not_affected", "versions": ["2.44"],
                 "expires": "2999-01-01", "reason": "r", "ref": "u"}
        nvd = FakeNvd({GLIBC_CPE: [{"id": "CVE-1", "severity": "HIGH"}]})
        self.assertEqual(cve_gate.gate([GLIBC], [entry], nvd), 0)

    def test_severity_is_the_highest_cvss_v3_or_v4(self):
        def m(sev):
            return {"cvssData": {"baseSeverity": sev}}
        rec = {"metrics": {"cvssMetricV31": [m("MEDIUM"), m("HIGH")], "cvssMetricV2": [{"baseSeverity": "CRITICAL"}]}}
        self.assertEqual(cve_gate.cvss_severity(rec), "HIGH")
        self.assertEqual(cve_gate.cvss_severity({"metrics": {"cvssMetricV40": [m("LOW")]}}), "LOW")
        self.assertEqual(cve_gate.cvss_severity({}), "UNKNOWN")

    def test_entry_may_cover_several_packages(self):
        entry = {"cve": "CVE-1", "component": ["busybox", "ssl_client"], "status": "accepted", "versions": ["1"],
                 "expires": "2999-01-01", "reason": "r", "ref": "u"}
        self.assertTrue(cve_gate.judge({"name": "ssl_client", "version": "1"}, "CVE-1", [entry])[0])
        self.assertFalse(cve_gate.judge({"name": "musl", "version": "1"}, "CVE-1", [entry])[0])

    def test_repo_triage_entries_are_complete(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for path in ("glibc/triage.json", "alpine/triage.json", "python/triage.json"):
            with open(os.path.join(root, path)) as f:
                for t in json.load(f):
                    self.assertTrue(t["reason"] and t["ref"], t)
                    if t["status"] == "fixed":
                        self.assertTrue(t["fixed_in"], t)
                    elif t["status"] == "patched":
                        self.assertTrue(t["versions"], t)
                    else:
                        self.assertIn(t["status"], cve_gate.SCOPED, t)
                        self.assertTrue(t["versions"], t)
                        datetime.date.fromisoformat(t["expires"])

    def test_entry_for_another_component_does_not_apply(self):
        nvd = FakeNvd({GLIBC_CPE: ["CVE-1"]})
        triage = [{"cve": "CVE-1", "component": "gcc", "status": "disputed", "reason": "r", "ref": "u",
                   "versions": ["2.44"], "expires": "2999-01-01"}]
        self.assertEqual(cve_gate.gate([GLIBC], triage, nvd), 1)

    def test_unknown_product_is_an_error_not_a_pass(self):
        with self.assertRaises(SystemExit):
            cve_gate.gate([GLIBC], [], FakeNvd({}, products=set()))

    def test_keyword_and_none(self):
        comps = [
            {"name": "mpdecimal", "version": "4.0.1", "nvd": "keyword:mpdecimal"},
            {"name": "tzdata", "version": "2026f", "nvd": "none"},
        ]
        nvd = FakeNvd({"mpdecimal": ["CVE-9"]})
        self.assertEqual(cve_gate.gate(comps, [], nvd), 1)
        self.assertEqual(nvd.calls, [{"keywordSearch": "mpdecimal"}])

    def test_load_sources_filters_layers(self):
        path = os.path.join(os.path.dirname(__file__), "..", "glibc", "sources.tsv")
        names = [c["name"] for c in cve_gate.load_sources(path, {"glibc"})]
        self.assertEqual(names, ["glibc", "gcc", "tzdata", "cacert"])


if __name__ == "__main__":
    unittest.main()
