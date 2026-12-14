import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import sbom  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
SOURCES = os.path.join(ROOT, "glibc", "sources.tsv")


class SbomTest(unittest.TestCase):
    def test_layers_select_components(self):
        names = [c["name"] for c in sbom.document(SOURCES, {"glibc"})["components"]]
        self.assertEqual(names, ["glibc", "gcc", "tzdata", "cacert"])

    def test_records_compiler_and_recipe(self):
        recipe = os.path.join(ROOT, "glibc", "Dockerfile")
        doc = sbom.document(SOURCES, {"glibc", "python"}, "gcc (Debian 14.2.0-19) 14.2.0", recipe)
        self.assertEqual(doc["metadata"]["tools"]["components"][0]["version"], "gcc (Debian 14.2.0-19) 14.2.0")
        with open(recipe, "rb") as f:
            self.assertEqual(doc["metadata"]["properties"][0]["value"], hashlib.sha256(f.read()).hexdigest())
        python = next(c for c in doc["components"] if c["name"] == "python")
        self.assertTrue(python["cpe"].startswith("cpe:2.3:a:python:python:"))


if __name__ == "__main__":
    unittest.main()
