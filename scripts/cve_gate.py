#!/usr/bin/env python3
"""Fail unless every component in a sources.tsv has zero untriaged NVD CVEs.

nvd column:
  cpe:<vendor>:<product>  CVEs whose CPE configuration matches this exact version
  keyword:<word>          every CVE mentioning the word (for software NVD has no product for)
  none                    data only (tzdata, CA bundle), not checked

A match passes only through a triage.json entry with a reason and a ref:
  fixed         the shipped version is at least fixed_in (a version, or one per release line; for glibc also a
                position on its release branch, 2.44-98, that glibc/branch has reached)
  patched       <family>/patches/<component>/<cve>.patch is applied to the shipped version (versions)
  not_affected  assessed for the shipped version (versions) and not yet past expires
  disputed      same as not_affected
  accepted      known vulnerable with no fix in the shipped line; versions and expires.
                Never for a Critical CVE. For a High only as an exception, see exception_problem().
"""

import argparse
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

NVD = "https://services.nvd.nist.gov/rest/json"


PRERELEASE = {"a", "alpha", "b", "beta", "c", "rc", "pre", "preview", "dev"}
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATCHES = [os.path.join(ROOT, family, "patches") for family in ("glibc", "python")]
BRANCH = os.path.join(ROOT, "glibc", "branch")
SCOPED = {"not_affected", "disputed", "accepted"}
LOWER = {"MODERATE", "MEDIUM", "LOW"}
EXCEPTION_DAYS = 45
# Where the makers publish their advisories. A package that is not here gets no exception.
ADVISORIES = {
    "libssl3": "https://openssl-library.org/news/secadv/",
    "libcrypto3": "https://openssl-library.org/news/secadv/",
}


def version_key(v):
    key = []
    for tok in re.findall(r"\d+|[a-z]+", v.lower()):
        if tok.isdigit():
            key.append((2, int(tok), ""))
        else:
            key.append((0 if tok in PRERELEASE else 1, 0, tok))
    return tuple(key) + ((1, 0, ""),)


def same_line(a, b):
    return re.findall(r"\d+", a)[:2] == re.findall(r"\d+", b)[:2]


def is_fixed(version, fixed_in):
    if isinstance(fixed_in, str):
        fixed_in = [fixed_in]
    line = [f for f in fixed_in if same_line(f, version)]
    if line:
        return any(version_key(version) >= version_key(f) for f in line)
    return all(version_key(version) >= version_key(f) for f in fixed_in)


def release(ref):
    """((2, 44), 77) for "2.44-77"; the second part is 0 for a release itself."""
    m = re.match(r"(?:glibc-)?(\d+)\.(\d+)(?:\.\d+)*(?:-(\d+))?$", ref)
    return ((int(m[1]), int(m[2])), int(m[3] or 0)) if m else None


def carries(version, position, ref):
    """Whether glibc `version` with `position` commits of its release branch contains a commit first found in `ref`."""
    at = release(ref)
    if at is None:
        return False
    line, commits = at
    ours = release(version)[0]
    return (line == ours and commits <= position) or (line < ours and commits == 0)


def branch_position(version, folder=None):
    """The position on glibc's release branch, from the one patch in glibc/branch; None when that isn't for `version`."""
    folder = folder or BRANCH
    names = [f for f in os.listdir(folder) if f.endswith(".patch")] if os.path.isdir(folder) else []
    if not names:
        return 0
    m = re.match(r"(\d+\.\d+)-(\d+)-g[0-9a-f]{10}\.patch$", names[0])
    return int(m[2]) if len(names) == 1 and m and m[1] == version else None


def on_branch(comp, fixed_in):
    """Whether the glibc we build has the fix from its release branch: fixed_in is then like "2.44-98"."""
    if comp["name"] != "glibc" or not isinstance(fixed_in, str) or not re.match(r"\d+\.\d+-\d+$", fixed_in):
        return False
    position = branch_position(comp["version"])
    return position is not None and carries(comp["version"], position, fixed_in)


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
        return [{"id": r["id"], "severity": cvss_severity(r)} for r in self.records(params)]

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


BLOCKING = {"CRITICAL", "HIGH"}
RANK = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def cvss_severity(record):
    """Highest CVSS v4/v3 base severity any source gives the CVE, else UNKNOWN."""
    metrics = record.get("metrics") or {}
    found = [
        m["cvssData"].get("baseSeverity")
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")
        for m in metrics.get(key, [])
    ]
    found = [f for f in found if f in RANK]
    return min(found, key=RANK.index) if found else "UNKNOWN"


def lookup(nvd, comp):
    q = query(nvd, comp)
    return None if q is None else nvd.cves(q)


def entry_for(triage, cve, name):
    for t in triage:
        names = t["component"] if isinstance(t["component"], list) else [t["component"]]
        if t["cve"] == cve and name in names:
            return t
    return None


def load_triage(paths):
    entries = []
    for path in paths:
        with open(path) as f:
            entries += json.load(f)
    return entries


def exception_problem(entry, name, today):
    """Why an accepted entry does not let a High through, or None when it does.

    The maker itself must rate the CVE lower ("maker": {"rating", "ref"}, ref being the
    maker's own advisory), and the entry must end within EXCEPTION_DAYS.
    """
    maker = entry.get("maker") or {}
    if not maker.get("rating"):
        return "no rating by the maker"
    if maker["rating"].upper() not in LOWER:
        return f"the maker rates it {maker['rating']}"
    site = ADVISORIES.get(name)
    if site is None:
        return f"no advisory site known for the maker of {name}"
    ref = maker.get("ref") or ""
    if not ref.startswith(site) or ref == site:
        return f"no link to the maker's advisory ({site}...)"
    try:
        expires = datetime.date.fromisoformat(entry.get("expires") or "")
    except ValueError:
        return "no valid end date"
    if expires < today:
        return f"the exception ended on {expires}"
    if (expires - today).days > EXCEPTION_DAYS:
        return f"the end date {expires} is more than {EXCEPTION_DAYS} days away"
    return None


def judge(comp, cve, triage, today=None, severity=None):
    entry = entry_for(triage, cve, comp["name"])
    if entry is None:
        return False, "untriaged"
    if not entry.get("reason") or not entry.get("ref"):
        return False, "triage entry needs reason and ref"
    status = entry["status"]
    today = today or datetime.date.today()
    if status == "fixed":
        if on_branch(comp, entry["fixed_in"]) or is_fixed(comp["version"], entry["fixed_in"]):
            return True, f"fixed in {entry['fixed_in']}"
        return False, f"fixed in {entry['fixed_in']}, shipping {comp['version']}"
    if status == "patched":
        if comp["version"] not in entry.get("versions", []):
            return False, f"patched {entry.get('versions')}, shipping {comp['version']}: re-assess"
        if not any(os.path.isfile(os.path.join(root, comp["name"], f"{cve}.patch")) for root in PATCHES):
            return False, f"no patches/{comp['name']}/{cve}.patch"
        return True, f"patched in {comp['version']}"
    if status == "accepted" and severity in BLOCKING:
        problem = "never for a CRITICAL" if severity != "HIGH" else exception_problem(entry, comp["name"], today)
        if problem:
            return False, f"{severity} cannot be accepted ({problem}): fix or remove the component"
    if status in SCOPED:
        if comp["version"] not in entry.get("versions", []):
            return False, f"{status} assessed for {entry.get('versions')}, shipping {comp['version']}: re-assess"
        expires = entry.get("expires")
        if not expires or datetime.date.fromisoformat(expires) < today:
            return False, f"{status} expired on {expires}: re-assess"
        return True, f"{status} until {expires}"
    return False, f"unknown triage status {status!r}"


def gate(components, triage, nvd):
    failures, matched = 0, set()
    for comp in components:
        cves = lookup(nvd, comp)
        if cves is None:
            print(f"{comp['name']} {comp['version']}: not checked (data only)")
            continue
        print(f"{comp['name']} {comp['version']}: {len(cves)} NVD match(es)")
        for c in cves:
            cve = c["id"]
            ok, why = judge(comp, cve, triage, severity=c["severity"])
            matched.add((comp["name"], cve))
            print(f"  {'ok  ' if ok else 'FAIL'} {cve} {c['severity']}: {why}")
            failures += not ok
    names = {c["name"] for c in components}
    for t in triage:
        if isinstance(t["component"], str) and t["component"] in names and (t["component"], t["cve"]) not in matched:
            print(f"note: triage entry {t['component']} {t['cve']} not matched by NVD")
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
