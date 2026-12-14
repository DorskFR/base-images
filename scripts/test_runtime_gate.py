import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import runtime_gate  # noqa: E402

TODAY = datetime.date(2026, 12, 14)
INDEX = [
    {"version": "v27.0.0-alpha", "security": False},
    {"version": "v26.15.0", "security": True},
    {"version": "v26.14.0", "security": False},
    {"version": "v26.13.1", "security": True},
    {"version": "v24.22.1", "security": True},
]
SCHEDULE = {"v26": {"end": "2029-04-30"}, "v20": {"end": "2026-04-30"}}
RELEASES = [
    {"name": "Python 3.14.11", "pre_release": False},
    {"name": "Python 3.14.10", "pre_release": False},
    {"name": "Python 3.15.3", "pre_release": False},
    {"name": "Python 3.16.0a3", "pre_release": True},
    {"name": "Python 3.9.25", "pre_release": False},
]
CYCLE = {"3.14": {"status": "bugfix"}, "3.15": {"status": "bugfix"}, "3.9": {"status": "end-of-life"}}


class NodeTest(unittest.TestCase):
    def test_behind_a_security_release_fails(self):
        r = runtime_gate.check_node("26.14.0", INDEX, SCHEDULE, TODAY)
        self.assertEqual(r["security"], ["26.15.0"])
        self.assertTrue(r["problems"])

    def test_latest_passes(self):
        r = runtime_gate.check_node("26.15.0", INDEX, SCHEDULE, TODAY)
        self.assertEqual((r["latest"], r["problems"]), ("26.15.0", []))

    def test_behind_a_non_security_release_passes(self):
        index = [{"version": "v26.16.0", "security": False}, *INDEX]
        self.assertEqual(runtime_gate.check_node("26.15.0", index, SCHEDULE, TODAY)["problems"], [])

    def test_end_of_life_or_unknown_major_fails(self):
        self.assertTrue(runtime_gate.check_node("20.19.0", [{"version": "v20.19.0"}], SCHEDULE, TODAY)["problems"])
        self.assertTrue(runtime_gate.check_node("30.0.0", [{"version": "v30.0.0"}], SCHEDULE, TODAY)["problems"])


class PythonTest(unittest.TestCase):
    def test_behind_a_patch_release_fails(self):
        r = runtime_gate.check_python("3.14.10", RELEASES, CYCLE, TODAY)
        self.assertEqual(r["security"], ["3.14.11"])
        self.assertTrue(r["problems"])

    def test_latest_passes_and_prereleases_of_other_lines_are_ignored(self):
        for v in ("3.14.11", "3.15.3"):
            self.assertEqual(runtime_gate.check_python(v, RELEASES, CYCLE, TODAY)["problems"], [])

    def test_end_of_life_fails(self):
        self.assertTrue(runtime_gate.check_python("3.9.25", RELEASES, CYCLE, TODAY)["problems"])


if __name__ == "__main__":
    unittest.main()
