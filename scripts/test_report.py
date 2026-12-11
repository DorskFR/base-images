import os
import sys
import unittest
import unittest.mock
from collections import Counter

sys.path.insert(0, os.path.dirname(__file__))
import report  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class FakeNvd:
    def __init__(self, records):
        self.by = records

    def records(self, params):
        return self.by.get(params.get("cpeName") or params.get("keywordSearch"), [])

    def product_exists(self, vendor, product):
        return True


def cve(id_, **metrics):
    return {"id": id_, "metrics": metrics}


def v31(sev):
    return [{"cvssData": {"baseSeverity": sev}}]


def row(image="base-alpine", source="trivy", **counts):
    return {"image": image, "tag": "1", "source": source, "digest": "sha256:" + "ab" * 32,
            "created": "2026-12-10", "counts": Counter(counts)}


class TrivyTest(unittest.TestCase):
    def test_counts_by_severity_and_fixable(self):
        rep = {"Results": [
            {"Vulnerabilities": [{"Severity": "HIGH", "FixedVersion": "1.2"}, {"Severity": "MEDIUM"}]},
            {"Vulnerabilities": None},
            {},
        ]}
        self.assertEqual(report.count_trivy(rep), Counter(HIGH=1, MEDIUM=1, fixable=1))

    def test_clean_image(self):
        self.assertEqual(report.count_trivy({"Results": None}), Counter())


class SeverityTest(unittest.TestCase):
    def test_prefers_newest_cvss(self):
        rec = cve("C", cvssMetricV40=[{"cvssData": {"baseSeverity": "CRITICAL"}}], cvssMetricV31=v31("LOW"))
        self.assertEqual(report.severity(rec), "CRITICAL")

    def test_v2_severity_lives_outside_cvss_data(self):
        self.assertEqual(report.severity(cve("C", cvssMetricV2=[{"cvssData": {}, "baseSeverity": "MEDIUM"}])), "MEDIUM")

    def test_unscored(self):
        self.assertEqual(report.severity(cve("C")), "UNKNOWN")


class NvdTest(unittest.TestCase):
    def test_triaged_cves_are_not_counted_by_severity(self):
        comp = {"name": "glibc", "version": "2.44", "nvd": "cpe:gnu:glibc"}
        cpe = "cpe:2.3:a:gnu:glibc:2.44:*:*:*:*:*:*:*"
        nvd = FakeNvd({cpe: [cve("CVE-1", cvssMetricV31=v31("HIGH")), cve("CVE-2", cvssMetricV31=v31("LOW"))]})
        triage = [{"cve": "CVE-2", "component": "glibc", "status": "disputed", "reason": "r", "ref": "u"}]
        self.assertEqual(report.count_nvd([comp], triage, nvd), Counter(HIGH=1, triaged=1))

    def test_data_components_are_skipped(self):
        comp = {"name": "tzdata", "version": "2026f", "nvd": "none"}
        self.assertEqual(report.count_nvd([comp], [], FakeNvd({})), Counter())

    def test_sbom_version_wins_and_unknown_names_fall_back_to_cpe(self):
        sources = [{"name": "glibc", "version": "2.45", "nvd": "cpe:gnu:glibc"}]
        sbom = {"components": [
            {"name": "glibc", "version": "2.44"},
            {"name": "old", "version": "1", "cpe": "cpe:2.3:a:acme:old:1:*:*:*:*:*:*:*"},
            {"name": "tzdata", "version": "2026f"},
        ]}
        self.assertEqual(report.sbom_components(sbom, sources), [
            {"name": "glibc", "version": "2.44", "nvd": "cpe:gnu:glibc"},
            {"name": "old", "version": "1", "nvd": "cpe:acme:old"},
            {"name": "tzdata", "version": "2026f", "nvd": "none"},
        ])


class CachedNvdTest(unittest.TestCase):
    def test_repeated_queries_hit_nvd_once(self):
        class Counting(FakeNvd):
            calls = 0

            def records(self, params):
                Counting.calls += 1
                return super().records(params)

        nvd = report.CachedNvd(Counting({"x": [cve("CVE-1")]}))
        for _ in range(3):
            self.assertEqual(nvd.records({"keywordSearch": "x"}), [cve("CVE-1")])
        self.assertEqual(Counting.calls, 1)


class RenderTest(unittest.TestCase):
    def test_trivy_row(self):
        self.assertEqual(
            report.render_row(row(MEDIUM=3, fixable=3)),
            f"| `base-alpine:1` | [`abababababab`]({report.REPO}/pkgs/container/base-alpine) | 2026-12-10 "
            "| 0 | 0 | 3 | 0 | 3 | Trivy |",
        )

    def test_nvd_row(self):
        line = report.render_row(row(source="nvd", HIGH=1, triaged=4, UNKNOWN=2))
        self.assertTrue(line.endswith("| 0 | 1 | 0 | 0 | — | NVD, 4 triaged, 2 unknown severity |"), line)

    def test_header_matches_row_width(self):
        table = report.render_table([row()]).splitlines()
        self.assertEqual({line.count("|") for line in table}, {10})


class SpliceTest(unittest.TestCase):
    README = f"intro\n{report.START}\nold\n{report.END}\nrest\n"

    def test_replaces_block_and_keeps_surroundings(self):
        out = report.splice(self.README, report.render_table([row()]), "2026-12-11")
        self.assertTrue(out.startswith(f"intro\n{report.START}\n"))
        self.assertTrue(out.endswith(f"{report.END}\nrest\n"))
        self.assertIn("Last change: 2026-12-11.", out)
        self.assertIn("`base-alpine:1`", out)

    def test_unchanged_table_keeps_old_date(self):
        table = report.render_table([row()])
        once = report.splice(self.README, table, "2026-12-11")
        self.assertEqual(report.splice(once, table, "2026-12-12"), once)

    def test_changed_table_moves_date(self):
        once = report.splice(self.README, report.render_table([row()]), "2026-12-11")
        twice = report.splice(once, report.render_table([row(HIGH=1)]), "2026-12-12")
        self.assertIn("Last change: 2026-12-12.", twice)


class ResolveTest(unittest.TestCase):
    def inspect(self, created):
        manifest, image = '{"digest": "sha256:aa"}', '{"created": "%s"}' % created
        with unittest.mock.patch.object(report, "run", side_effect=[manifest, image]):
            return report.resolve("ref")

    def test_build_date(self):
        self.assertEqual(self.inspect("2026-12-10T03:20:00Z"), ("sha256:aa", "2026-12-10"))

    def test_reproducible_image_has_no_date(self):
        self.assertEqual(self.inspect("1970-01-01T00:00:00Z"), ("sha256:aa", "—"))


class RunTest(unittest.TestCase):
    def test_failure_carries_stderr(self):
        with self.assertRaisesRegex(RuntimeError, "exited 3: boom"):
            report.run("sh", "-c", "echo boom >&2; exit 3")


class TargetsTest(unittest.TestCase):
    def test_tags_come_from_the_repo(self):
        got = {(t["image"], t["source"]) for t in report.targets(ROOT)}
        self.assertIn(("base-glibc", "nvd"), got)
        self.assertIn(("desktop-hardened", "trivy"), got)
        tags = {t["image"]: t["tag"] for t in report.targets(ROOT)}
        self.assertRegex(tags["desktop-hardened"], r"^\d+\.\d+-\d+$")
        self.assertRegex(tags["base-glibc-python"], r"^\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
