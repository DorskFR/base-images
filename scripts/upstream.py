#!/usr/bin/env python3
"""Find the latest upstream release of every pinned input: sources.tsv components,
Dockerfile FROM digests and the scanner binaries.

  upstream.py check   [glibc/sources.tsv]
  upstream.py digests [Dockerfile ...]
  upstream.py tools   [.github/actions/scanners/action.yml]

Each prints one line per input and exits 1 if any is behind, 2 if a lookup failed.
"""

import argparse
import functools
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

SOURCES = "glibc/sources.tsv"
ACTION = ".github/actions/scanners/action.yml"

GITHUB = {
    "zlib": "madler/zlib",
    "openssl": "openssl/openssl",
    "libffi": "libffi/libffi",
    "xz": "tukaani-project/xz",
    "expat": "libexpat/libexpat",
    "opus": "xiph/opus",
    "nv-codec-headers": "FFmpeg/nv-codec-headers",
    "espeak-ng": "espeak-ng/espeak-ng",
}
PAGES = {
    "glibc": "https://ftp.gnu.org/gnu/glibc/",
    "gcc": "https://ftp.gnu.org/gnu/gcc/",
    "bzip2": "https://sourceware.org/pub/bzip2/",
    "mpdecimal": "https://www.bytereef.org/mpdecimal/download.html",
    "ffmpeg": "https://ffmpeg.org/releases/",
    "tzdata": "https://data.iana.org/time-zones/releases/",
    "cacert": "https://curl.se/docs/caextract.html",
}
SQLITE = "https://sqlite.org/download.html"
PYTHON = "https://www.python.org/api/v2/downloads/"
TRACK = {"gcc": 1, "openssl": 2, "python": 2, "ffmpeg": 1, "nv-codec-headers": 2}

TOOLS = {
    "TRIVY": ("aquasecurity/trivy", 0, "trivy_{v}_Linux-64bit.tar.gz", "trivy_{v}_checksums.txt"),
    "GRYPE": ("anchore/grype", 0, "grype_{v}_linux_amd64.tar.gz", "grype_{v}_checksums.txt"),
    "SYFT": ("anchore/syft", 0, "syft_{v}_linux_amd64.tar.gz", "syft_{v}_checksums.txt"),
    "COSIGN": ("sigstore/cosign", 1, "cosign-linux-amd64", "cosign_checksums.txt"),
}

MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
FROM = re.compile(r"^(FROM\s+(?:--\S+\s+)*)([^\s:@]+):([^\s@]+)@(sha256:[0-9a-f]{64})", re.M)

VERSION = re.compile(
    r"(\d+(?:[._-]\d+)*)([a-z](?!.))?(?:[._-]?(alpha|beta|rc|dev|preview|pre|a(?=\d)|b(?=\d)|c(?=\d))(\d*))?"
)
PRE_RANK = {"dev": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3}


@dataclass
class Release:
    version: str
    url: str
    digest: tuple = None
    tag: str = None


class UpstreamError(Exception):
    pass


def parse(v):
    m = re.search(r"\d", v)
    if not m:
        return None
    m = VERSION.fullmatch(v[m.start():].lower())
    if not m:
        return None
    nums = tuple(int(x) for x in re.split(r"[._-]", m[1]))
    pre = (PRE_RANK[m[3]], int(m[4] or 0)) if m[3] else None
    return nums, m[2] or "", pre


def key(v):
    nums, letter, pre = parse(v)
    while len(nums) > 1 and nums[-1] == 0:
        nums = nums[:-1]
    return nums, letter, (1,) if pre is None else (0, *pre)


def is_pre(v):
    p = parse(v)
    return p is None or p[2] is not None


def in_track(depth, shipped, candidate):
    return parse(candidate)[0][:depth] == parse(shipped)[0][:depth]


def pick(versions, shipped, depth):
    ok = [v for v in versions if not is_pre(v) and in_track(depth, shipped, v)]
    return max(ok, key=key, default=None)


def newer(latest, shipped):
    return latest is not None and key(latest) > key(shipped)


def tag_version(tag):
    m = re.search(r"\d", tag)
    return tag[m.start():].replace("_", ".") if m else tag


def derive_url(url, old, new, old_tag=None, new_tag=None):
    if old_tag:
        return new_tag.join(p.replace(old, new) for p in url.split(old_tag))
    return url.replace(old, new)


def url_tag(url):
    m = re.search(r"/releases/download/([^/]+)/|/archive/refs/tags/(.+?)\.tar\.gz$", url)
    if not m:
        raise UpstreamError(f"no tag in {url}")
    return m[1] or m[2]


def request(url, headers=None, method="GET"):
    h = {"User-Agent": "base-images-upstream"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        h["Authorization"] = f"Bearer {token}"
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h, method=method)
    for attempt in range(4):
        try:
            return urllib.request.urlopen(req, timeout=120)
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429 or attempt == 3:
                raise
        except urllib.error.URLError:
            if attempt == 3:
                raise
        time.sleep(2 ** attempt * 3)


def get(url, headers=None):
    with request(url, headers) as r:
        return r.read()


def get_json(url):
    return json.loads(get(url))


def github_releases(repo, pages=5):
    out = []
    for page in range(1, pages + 1):
        batch = get_json(f"https://api.github.com/repos/{repo}/releases?per_page=100&page={page}")
        out += [r for r in batch if not r["draft"] and not r["prerelease"]]
        if len(batch) < 100:
            break
    return out


def latest_github(repo, shipped, url, depth):
    releases = {tag_version(r["tag_name"]): r for r in github_releases(repo)}
    v = pick(releases, shipped, depth)
    if v is None:
        raise UpstreamError(f"no release of {repo} in track of {shipped}")
    rel = releases[v]
    new = derive_url(url, shipped, v, url_tag(url), rel["tag_name"])
    if "/releases/download/" not in new:
        return Release(v, new, tag=rel["tag_name"])
    assets = {a["browser_download_url"]: a for a in rel["assets"]}
    if new not in assets:
        raise UpstreamError(f"{repo} {rel['tag_name']} has no asset {new.rsplit('/', 1)[-1]}")
    digest = assets[new].get("digest")
    return Release(v, new, tuple(digest.split(":", 1)) if digest else None, rel["tag_name"])


def page_pattern(page, url, version):
    rel = url[len(page):] if url.startswith(page) else url.rsplit("/", 1)[-1]
    head, sep, _ = rel.partition("/")
    seg = head + sep
    if version not in seg:
        raise UpstreamError(f"{version} not in {seg}")
    pre, _, post = seg.partition(version)
    return re.compile(rf"(?<![\w.-]){re.escape(pre)}(\d[\w.-]*?){re.escape(post)}(?![\w-])")


def listed_versions(html, pattern):
    return {m[1] for m in pattern.finditer(html)}


def latest_page(name, shipped, url):
    page = PAGES[name]
    versions = listed_versions(get(page).decode("utf-8", "replace"), page_pattern(page, url, shipped))
    v = pick(versions, shipped, TRACK.get(name, 0))
    if v is None:
        raise UpstreamError(f"no {name} release listed at {page}")
    return Release(v, derive_url(url, shipped, v))


def sqlite_code(v):
    a, b, c = (list(map(int, v.split("."))) + [0, 0])[:3]
    return f"{a}{b:02d}{c:02d}00"


def sqlite_products(text):
    return [line.split(",")[1:5] for line in text.splitlines() if line.startswith("PRODUCT,") and not line.startswith("PRODUCT,VERSION")]


def latest_sqlite(shipped, url, text=None):
    text = text if text is not None else get(SQLITE).decode()
    base = url.rsplit("/", 1)[-1]
    pattern = re.compile(re.escape(base).replace(sqlite_code(shipped), r"\d{7}") + "$")
    found = {v: (rel, sha3) for v, rel, _size, sha3 in sqlite_products(text) if pattern.search(rel)}
    v = pick(found, shipped, 0)
    if v is None:
        raise UpstreamError("no sqlite product matches " + base)
    rel, sha3 = found[v]
    new = urllib.parse.urljoin(url, "/" + rel)
    if new.rsplit("/", 1)[-1] != base.replace(sqlite_code(shipped), sqlite_code(v)):
        raise UpstreamError(f"sqlite {v} url {new} does not follow {url}")
    return Release(v, new, ("sha3-256", sha3))


def python_releases(data):
    out = {}
    for r in data:
        m = re.fullmatch(r"Python (\d+\.\d+\.\d+\S*)", r["name"])
        if m and not r["pre_release"]:
            out[m[1]] = r["resource_uri"].rstrip("/").rsplit("/", 1)[-1]
    return out


def latest_python(shipped, url):
    releases = python_releases(get_json(PYTHON + "release/?is_published=true"))
    v = pick(releases, shipped, TRACK["python"])
    if v is None:
        raise UpstreamError(f"no python release in track of {shipped}")
    new = derive_url(url, shipped, v)
    files = get_json(f"{PYTHON}release_file/?release={releases[v]}")
    match = [f for f in files if f["url"] == new]
    if not match or not match[0].get("sha256_sum"):
        raise UpstreamError(f"python.org lists no {new}")
    return Release(v, new, ("sha256", match[0]["sha256_sum"]))


def latest(name, shipped, url):
    if name == "python":
        return latest_python(shipped, url)
    if name == "sqlite":
        return latest_sqlite(shipped, url)
    if name in GITHUB:
        return latest_github(GITHUB[name], shipped, url, TRACK.get(name, 0))
    if name in PAGES:
        return latest_page(name, shipped, url)
    raise UpstreamError(f"no upstream known for {name}")


def read_sources(path):
    rows = []
    for line in Path(path).read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            layer, name, version, nvd, url, sha = line.split("\t")
            rows.append({"layer": layer, "name": name, "version": version, "nvd": nvd, "url": url, "sha256": sha})
    return rows


def rewrite_sources(text, name, version, url, sha):
    out, hit = [], False
    for line in text.splitlines(keepends=True):
        cols = line.rstrip("\n").split("\t")
        if not line.startswith("#") and len(cols) == 6 and cols[1] == name:
            cols[2:3], cols[4:6], hit = [version], [url, sha], True
            line = "\t".join(cols) + "\n"
        out.append(line)
    if not hit:
        raise UpstreamError(f"{name} not in sources")
    return "".join(out)


def registry(image):
    first, _, rest = image.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        return first, rest
    return "registry-1.docker.io", image if "/" in image else "library/" + image


def bearer(challenge):
    fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    query = urllib.parse.urlencode({k: fields[k] for k in ("service", "scope") if k in fields})
    data = get_json(f"{fields['realm']}?{query}")
    return data.get("token") or data["access_token"]


@functools.cache
def remote_digest(image, tag):
    host, repo = registry(image)
    if host == "registry-1.docker.io":
        return get_json(f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}")["digest"]
    url = f"https://{host}/v2/{repo}/manifests/{tag}"
    headers = {"Accept": MANIFEST_TYPES}
    try:
        r = request(url, headers, "HEAD")
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        headers["Authorization"] = "Bearer " + bearer(e.headers["WWW-Authenticate"])
        r = request(url, headers, "HEAD")
    with r:
        digest = r.headers.get("Docker-Content-Digest")
    if not digest:
        raise UpstreamError(f"{host} returned no digest for {image}:{tag}")
    return digest


def dockerfiles(root="."):
    return sorted(p for p in Path(root).glob("**/Dockerfile") if ".git" not in p.parts)


def pins(text):
    return [(m[2], m[3], m[4]) for m in FROM.finditer(text)]


def read_tools(text):
    versions = dict(re.findall(r"^\s*([A-Z]+)_VERSION:\s*\"?([^\s\"]+)\"?\s*$", text, re.M))
    shas = dict(re.findall(r"^\s*([A-Z]+)_SHA256:\s*\"?([0-9a-f]{64})\"?\s*$", text, re.M))
    return {k: (v, shas.get(k)) for k, v in versions.items() if k in TOOLS}


def rewrite_tool(text, tool, version, sha):
    text, n = re.subn(rf"^(\s*{tool}_VERSION:\s*\"?)[^\s\"]+", rf"\g<1>{version}", text, flags=re.M)
    text, m = re.subn(rf"^(\s*{tool}_SHA256:\s*\"?)[0-9a-f]{{64}}", rf"\g<1>{sha}", text, flags=re.M)
    if n != 1 or m != 1:
        raise UpstreamError(f"{tool}_VERSION/{tool}_SHA256 not found exactly once")
    return text


def latest_tool(tool, shipped):
    repo, depth, asset, sums = TOOLS[tool]
    releases = {tag_version(r["tag_name"]): r for r in github_releases(repo, pages=2)}
    v = pick(releases, shipped, depth)
    if v is None:
        raise UpstreamError(f"no {repo} release in track of {shipped}")
    assets = {a["name"]: a for a in releases[v]["assets"]}
    name, sums = asset.format(v=v), sums.format(v=v)
    if name not in assets or sums not in assets:
        raise UpstreamError(f"{repo} {v} lacks {name} or {sums}")
    digest = assets[name].get("digest")
    rel = Release(v, assets[name]["browser_download_url"], tuple(digest.split(":", 1)) if digest else None)
    return rel, assets[sums]["browser_download_url"]


def checksum_for(text, name):
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == name:
            return parts[0].lower()
    raise UpstreamError(f"{name} not in checksums file")


def run(items):
    status = 0
    for label, fn in items:
        try:
            line, behind = fn()
        except (UpstreamError, OSError, KeyError, ValueError) as e:
            print(f"ERROR    {label}: {e}")
            status = 2
            continue
        print(line)
        if behind and status == 0:
            status = 1
    return status


def check_sources(path):
    def one(row):
        def fn():
            rel = latest(row["name"], row["version"], row["url"])
            if newer(rel.version, row["version"]):
                return f"OUTDATED {row['name']} {row['version']} -> {rel.version}", True
            return f"ok       {row['name']} {row['version']}", False
        return row["name"], fn
    return run(one(r) for r in read_sources(path))


def check_digests(paths):
    def one(path, image, tag, pinned):
        def fn():
            current = remote_digest(image, tag)
            if current != pinned:
                return f"OUTDATED {path} {image}:{tag} {pinned[7:19]} -> {current[7:19]}", True
            return f"ok       {path} {image}:{tag}", False
        return f"{path} {image}:{tag}", fn
    return run(one(p, *pin) for p in paths for pin in pins(Path(p).read_text()))


def check_tools(path):
    def one(tool, version):
        def fn():
            rel, _ = latest_tool(tool, version)
            if newer(rel.version, version):
                return f"OUTDATED {tool.lower()} {version} -> {rel.version}", True
            return f"ok       {tool.lower()} {version}", False
        return tool, fn
    return run(one(t, v) for t, (v, _sha) in read_tools(Path(path).read_text()).items())


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check").add_argument("sources", nargs="?", default=SOURCES)
    sub.add_parser("digests").add_argument("dockerfiles", nargs="*")
    sub.add_parser("tools").add_argument("action", nargs="?", default=ACTION)
    args = ap.parse_args()
    if args.cmd == "check":
        return check_sources(args.sources)
    if args.cmd == "digests":
        return check_digests(args.dockerfiles or dockerfiles())
    return check_tools(args.action)


if __name__ == "__main__":
    sys.exit(main())
