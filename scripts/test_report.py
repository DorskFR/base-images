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


def row(image="base-alpine", nvd=False, runtime=None, triage=("alpine/triage.json",), problems=(), **counts):
    return {"image": image, "tag": "1", "nvd": nvd, "runtime": runtime, "triage": triage, "problems": list(problems),
            "runtime_cell": f"{runtime} 1 ✓" if runtime else "—", "digest": "sha256:" + "ab" * 32,
            "created": "2026-12-10", "counts": Counter(counts)}


class SeverityTest(unittest.TestCase):
    def test_prefers_newest_cvss(self):
        rec = cve("C", cvssMetricV40=[{"cvssData": {"baseSeverity": "CRITICAL"}}], cvssMetricV31=v31("LOW"))
        self.assertEqual(report.severity(rec), "CRITICAL")

    def test_v2_severity_lives_outside_cvss_data(self):
        self.assertEqual(report.severity(cve("C", cvssMetricV2=[{"cvssData": {}, "baseSeverity": "MEDIUM"}])), "MEDIUM")

    def test_unscored(self):
        self.assertEqual(report.severity(cve("C")), "UNKNOWN")


class NvdTest(unittest.TestCase):
    def test_nvd_matches_become_findings_with_severity(self):
        comp = {"name": "glibc", "version": "2.44", "nvd": "cpe:gnu:glibc"}
        cpe = "cpe:2.3:a:gnu:glibc:2.44:*:*:*:*:*:*:*"
        nvd = FakeNvd({cpe: [cve("CVE-1", cvssMetricV31=v31("HIGH")), cve("CVE-2", cvssMetricV31=v31("LOW"))]})
        got = [(f["id"], f["pkg"], f["severity"]) for f in report.nvd_findings([comp], nvd)]
        self.assertEqual(got, [("CVE-1", "glibc", "HIGH"), ("CVE-2", "glibc", "LOW")])

    def test_data_components_are_skipped(self):
        comp = {"name": "tzdata", "version": "2026f", "nvd": "none"}
        self.assertEqual(list(report.nvd_findings([comp], FakeNvd({}))), [])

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
    def test_alpine_row(self):
        self.assertEqual(
            report.render_row(row(MEDIUM=3, fixable=3, accepted=3, dismissed=2)),
            f"| `base-alpine:1` | [`abababababab`]({report.REPO}/pkgs/container/base-alpine) | 2026-12-10 "
            "| 0 | 0 | 3 | 0 | 3 | 3 | 2 | — | Trivy, Grype | complete |",
        )

    def test_glibc_row_with_runtime_and_gaps(self):
        line = report.render_row(row(nvd=True, runtime="python", HIGH=1, UNKNOWN=2, problems=["python 3.14.10: newer"]))
        self.assertTrue(line.endswith(
            "| 0 | 1 | 0 | 0 | 0 | 0 | 0 | python 1 ✓ | Trivy, Grype, NVD, python.org, 2 unknown severity "
            "| python 3.14.10: newer |"), line)

    def test_untriaged_image_shows_no_accepted_column(self):
        self.assertIn("| 0 | — | — | — |", report.render_row(row(triage=())))

    def test_header_matches_row_width(self):
        table = report.render_table([row()]).splitlines()
        self.assertEqual({line.count("|") for line in table}, {14})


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


class ExceptionsTest(unittest.TestCase):
    def finding(self, pkg):
        return {"id": "CVE-1", "pkg": pkg, "version": "3.5", "severity": "HIGH", "exception": {
            "maker": {"rating": "Low", "ref": "https://maker/adv"}, "reason": "why", "expires": "2027-02-02"}}

    def test_one_line_per_exception(self):
        rows = [{**row(image=i), "exceptions": [self.finding("libssl3"), self.finding("libcrypto3")]} for i in ("a", "b")]
        self.assertEqual(report.render_exceptions(rows).splitlines()[2:], [
            "| CVE-1 | libcrypto3 3.5, libssl3 3.5 | `a:1`, `b:1` | High | [Low](https://maker/adv) | 2027-02-02 | why |"])

    def test_nothing_without_exceptions(self):
        self.assertEqual(report.render_exceptions([{**row(), "exceptions": []}]), "")

    def test_a_new_exception_changes_the_readme_once(self):
        table = report.render_table([row()])
        once = report.splice(SpliceTest.README, table, "2026-12-11")
        both = table + "\n\n" + report.render_exceptions([{**row(), "exceptions": [self.finding("libssl3")]}])
        twice = report.splice(once, both, "2026-12-12")
        self.assertIn("Last change: 2026-12-12.", twice)
        self.assertEqual(report.splice(twice, both, "2026-12-13"), twice)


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
        ts = {t["image"]: t for t in report.targets(ROOT)}
        self.assertTrue(ts["base-glibc"]["nvd"])
        self.assertEqual(ts["base-node"]["runtime"], "node")
        self.assertEqual(ts["base-glibc-python"]["runtime"], "python")
        self.assertRegex(ts["desktop-hardened"]["tag"], r"^\d+\.\d+-\d+$")
        self.assertRegex(ts["base-glibc-python"]["tag"], r"^\d+\.\d+$")
        for t in ts.values():
            for path in t["triage"]:
                self.assertTrue(os.path.exists(os.path.join(ROOT, path)), t)


if __name__ == "__main__":
    unittest.main()
