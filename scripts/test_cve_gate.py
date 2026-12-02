import os
import sys
import unittest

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
        return self.cves_by.get(key, [])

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

    def test_entry_without_reason_or_ref_fails(self):
        nvd = FakeNvd({GLIBC_CPE: ["CVE-1"]})
        triage = [{"cve": "CVE-1", "component": "glibc", "status": "disputed", "reason": "", "ref": "u"}]
        self.assertEqual(cve_gate.gate([GLIBC], triage, nvd), 1)

    def test_entry_for_another_component_does_not_apply(self):
        nvd = FakeNvd({GLIBC_CPE: ["CVE-1"]})
        triage = [{"cve": "CVE-1", "component": "gcc", "status": "disputed", "reason": "r", "ref": "u"}]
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
