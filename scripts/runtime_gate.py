#!/usr/bin/env python3
"""Fail when an image's Node.js or CPython runtime is behind its upstream release line.

The version is read by running the interpreter inside the image, so it reflects what
ships rather than what a package database or label claims.
  node    a newer release of the same major flagged security on nodejs.org, or the major is EOL
  python  a newer patch release of the same minor on python.org (every one carries
          security fixes), or the minor is end-of-life
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.request

NODE_INDEX = "https://nodejs.org/dist/index.json"
NODE_SCHEDULE = "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json"
PY_RELEASES = "https://www.python.org/api/v2/downloads/release/?is_published=true"
PY_CYCLE = "https://peps.python.org/api/release-cycle.json"

PROBES = {
    "node": ["node", "--version"],
    "python": ["python3", "-c", "import platform; print(platform.python_version())"],
}
ENV = {"node": "NODE_VERSION", "python": "PYTHON_VERSION"}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "base-images-runtime-gate"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def vtuple(v):
    return tuple(int(x) for x in v.lstrip("v").split("."))


def shipped_version(image, runtime):
    cmd = ["docker", "run", "--rm", "--network", "none", "--entrypoint", PROBES[runtime][0], image, *PROBES[runtime][1:]]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip().lstrip("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+", out):
        raise SystemExit(f"{image}: could not read the {runtime} version (got {out!r})")
    env = subprocess.run(["docker", "image", "inspect", "-f", "{{json .Config.Env}}", image],
                         capture_output=True, text=True, check=True).stdout
    declared = next((e.split("=", 1)[1] for e in json.loads(env) or [] if e.startswith(ENV[runtime] + "=")), None)
    return out, declared


def check_node(version, index, schedule, today):
    major = vtuple(version)[0]
    line = [r for r in index if re.fullmatch(r"v\d+\.\d+\.\d+", r["version"]) and vtuple(r["version"])[0] == major]
    newer = [r for r in line if vtuple(r["version"]) > vtuple(version)]
    security = sorted((r["version"].lstrip("v") for r in newer if r.get("security")), key=vtuple)
    latest = max((r["version"].lstrip("v") for r in line), key=vtuple, default=version)
    end = (schedule.get(f"v{major}") or {}).get("end")
    problems = []
    if security:
        problems.append(f"node {version}: security release(s) {', '.join(security)} available")
    if not end:
        problems.append(f"node {major} is not in the release schedule")
    elif datetime.date.fromisoformat(end) < today:
        problems.append(f"node {major} reached end-of-life on {end}")
    return {"latest": latest, "security": security, "eol": end, "problems": problems}


def check_python(version, releases, cycle, today):
    minor = vtuple(version)[:2]
    line = []
    for r in releases:
        m = re.fullmatch(r"Python (\d+\.\d+\.\d+)", r["name"])
        if m and not r.get("pre_release") and vtuple(m.group(1))[:2] == minor:
            line.append(m.group(1))
    newer = sorted((v for v in line if vtuple(v) > vtuple(version)), key=vtuple)
    latest = max(line, key=vtuple, default=version)
    info = cycle.get(".".join(map(str, minor))) or {}
    problems = []
    if newer:
        problems.append(f"python {version}: newer release(s) {', '.join(newer)} available")
    if not info:
        problems.append(f"python {'.'.join(map(str, minor))} is not in the release cycle")
    elif info.get("status") == "end-of-life":
        problems.append(f"python {'.'.join(map(str, minor))} is end-of-life")
    return {"latest": latest, "security": newer, "eol": info.get("end_of_life"), "problems": problems}


def check(runtime, version, today=None):
    today = today or datetime.date.today()
    if runtime == "node":
        return check_node(version, fetch(NODE_INDEX), fetch(NODE_SCHEDULE), today)
    return check_python(version, fetch(PY_RELEASES), fetch(PY_CYCLE), today)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("runtime", choices=sorted(PROBES))
    ap.add_argument("--expect", help="version the build declares (sources.tsv)")
    ap.add_argument("--json")
    args = ap.parse_args()
    version, declared = shipped_version(args.image, args.runtime)
    result = {"image": args.image, "runtime": args.runtime, "version": version, **check(args.runtime, version)}
    for want, source in ((declared, "image env"), (args.expect, "--expect")):
        if want and want != version:
            result["problems"].append(f"{args.runtime} {version} ships, {source} says {want}")
    status = "FAIL" if result["problems"] else "ok"
    line = f"{args.image}: {args.runtime} {version} (latest in line {result['latest']}) {status}"
    print(line)
    for p in result["problems"]:
        print(f"  {p}")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(line + "\n" + "".join(f"- {p}\n" for p in result["problems"]))
    if args.json:
        with open(args.json, "w") as f:
            json.dump(result, f, indent=2)
    return 1 if result["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
