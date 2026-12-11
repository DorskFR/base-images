#!/usr/bin/env python3
"""Fail unless every component in a sources.tsv has zero untriaged NVD CVEs.

nvd column:
  cpe:<vendor>:<product>  CVEs whose CPE configuration matches this exact version
  keyword:<word>          every CVE mentioning the word (for software NVD has no product for)
  none                    data only (tzdata, CA bundle), not checked

A match passes only through a triage.json entry: "fixed" needs the shipped version
>= fixed_in, "not_affected" and "disputed" need a reason and a ref.
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

NVD = "https://services.nvd.nist.gov/rest/json"


def version_key(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def load_sources(path, layers):
    out = []
    with open(path) as f:
        for line in f:
            if not line.strip() or line.startswith("#"):
                continue
            layer, name, version, nvd, _url, _sha = line.rstrip("\n").split("\t")
            if layers and layer not in layers:
                continue
            out.append({"layer": layer, "name": name, "version": version, "nvd": nvd})
    return out


class Nvd:
    def __init__(self, key=None, delay=None):
        self.key = key
        self.delay = delay if delay is not None else (0.7 if key else 6.5)
        self.last = 0.0

    def get(self, endpoint, params):
        url = f"{NVD}/{endpoint}/2.0?" + urllib.parse.urlencode(params, safe=":*")
        headers = {"User-Agent": "base-images-cve-gate"}
        if self.key:
            headers["apiKey"] = self.key
        for attempt in range(6):
            wait = self.delay - (time.monotonic() - self.last)
            if wait > 0:
                time.sleep(wait)
            self.last = time.monotonic()
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
                    return json.load(r)
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
                print(f"  nvd {endpoint} attempt {attempt + 1} failed: {e}", file=sys.stderr)
                time.sleep(10 * (attempt + 1))
        raise SystemExit(f"NVD unreachable for {url}")

    def records(self, params):
        found, start = [], 0
        while True:
            d = self.get("cves", {**params, "noRejected": "", "startIndex": start, "resultsPerPage": 2000})
            found += [v["cve"] for v in d["vulnerabilities"]]
            start += d["resultsPerPage"]
            if start >= d["totalResults"]:
                return found

    def cves(self, params):
        return [r["id"] for r in self.records(params)]

    def product_exists(self, vendor, product):
        d = self.get("cpes", {"cpeMatchString": f"cpe:2.3:a:{vendor}:{product}", "resultsPerPage": 1})
        return d["totalResults"] > 0


def query(nvd, comp):
    kind, _, arg = comp["nvd"].partition(":")
    if kind == "none":
        return None
    if kind == "keyword":
        return {"keywordSearch": arg}
    if kind == "cpe":
        vendor, product = arg.split(":")
        if not nvd.product_exists(vendor, product):
            raise SystemExit(f"{comp['name']}: cpe:2.3:a:{vendor}:{product} is not in the NVD dictionary")
        return {"cpeName": f"cpe:2.3:a:{vendor}:{product}:{comp['version']}:*:*:*:*:*:*:*", "isVulnerable": ""}
    raise SystemExit(f"{comp['name']}: unknown nvd column {comp['nvd']!r}")


def lookup(nvd, comp):
    q = query(nvd, comp)
    return None if q is None else nvd.cves(q)


def judge(comp, cve, triage):
    entry = next((t for t in triage if t["cve"] == cve and t["component"] == comp["name"]), None)
    if entry is None:
        return False, "untriaged"
    if not entry.get("reason") or not entry.get("ref"):
        return False, "triage entry needs reason and ref"
    status = entry["status"]
    if status == "fixed":
        if version_key(comp["version"]) >= version_key(entry["fixed_in"]):
            return True, f"fixed in {entry['fixed_in']}"
        return False, f"fixed in {entry['fixed_in']}, shipping {comp['version']}"
    if status in ("not_affected", "disputed"):
        return True, status
    return False, f"unknown triage status {status!r}"


def gate(components, triage, nvd):
    failures, matched = 0, set()
    for comp in components:
        cves = lookup(nvd, comp)
        if cves is None:
            print(f"{comp['name']} {comp['version']}: not checked (data only)")
            continue
        print(f"{comp['name']} {comp['version']}: {len(cves)} NVD match(es)")
        for cve in cves:
            ok, why = judge(comp, cve, triage)
            matched.add((comp["name"], cve))
            print(f"  {'ok  ' if ok else 'FAIL'} {cve}: {why}")
            failures += not ok
    names = {c["name"] for c in components}
    for t in triage:
        if t["component"] in names and (t["component"], t["cve"]) not in matched:
            print(f"note: triage entry {t['component']} {t['cve']} no longer matches; remove it")
    return failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sources")
    ap.add_argument("triage")
    ap.add_argument("--layers", nargs="*", default=[])
    args = ap.parse_args()
    with open(args.triage) as f:
        triage = json.load(f)
    nvd = Nvd(os.environ.get("NVD_API_KEY") or None)
    failures = gate(load_sources(args.sources, set(args.layers)), triage, nvd)
    print(f"{failures} unresolved CVE(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
