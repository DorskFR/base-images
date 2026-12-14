#!/usr/bin/env python3
"""Rewrite pinned inputs to their latest upstream release and print a markdown summary.

  --digests  FROM <image>:<tag>@sha256 digests in every Dockerfile (tag unchanged)
  --sources  version, url and sha256 in glibc/sources.tsv (tarball downloaded and hashed)
  --tools    scanner versions and sha256 in .github/actions/scanners/action.yml

Exits 1 if any lookup or verification failed; everything that succeeded is still written.
"""

import argparse
import hashlib
import shutil
import sys
import tempfile
from pathlib import Path

import upstream


def download(url, directory):
    path = Path(directory) / url.rsplit("/", 1)[-1]
    hashes = {"sha256": hashlib.sha256(), "sha3-256": hashlib.sha3_256()}
    with upstream.request(url) as r, open(path, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
            for h in hashes.values():
                h.update(chunk)
    return path, {k: h.hexdigest() for k, h in hashes.items()}


def verify(rel, hashes):
    if rel.digest:
        algo, want = rel.digest
        if hashes.get(algo) != want.lower():
            raise upstream.UpstreamError(f"{rel.url}: {algo} {hashes.get(algo)} != published {want}")
    return hashes["sha256"]


def bump_digests(paths, changes):
    for path in paths:
        text = Path(path).read_text()
        for image, tag, pinned in upstream.pins(text):
            try:
                current = upstream.remote_digest(image, tag)
            except (upstream.UpstreamError, OSError, KeyError, ValueError) as e:
                yield f"{path} {image}:{tag}: {e}"
                continue
            if current != pinned:
                text = text.replace(f"{image}:{tag}@{pinned}", f"{image}:{tag}@{current}")
                Path(path).write_text(text)
                changes.append(f"| `{path}` | `{image}:{tag}` | `{pinned[7:19]}` | `{current[7:19]}` |")


def bump_sources(path, changes, tmp):
    text = Path(path).read_text()
    for row in upstream.read_sources(path):
        name, shipped = row["name"], row["version"]
        try:
            rel = upstream.latest(name, shipped, row["url"])
            if not upstream.newer(rel.version, shipped):
                continue
            file, hashes = download(rel.url, tmp)
            sha = verify(rel, hashes)
            file.unlink()
            text = upstream.rewrite_sources(text, name, rel.version, rel.url, sha)
            Path(path).write_text(text)
            changes.append(f"| {name} | {shipped} | [{rel.version}]({rel.url}) | `{sha}` |")
        except (upstream.UpstreamError, OSError, KeyError, ValueError) as e:
            yield f"{name}: {e}"


def bump_tools(path, changes, tmp):
    text = Path(path).read_text()
    for tool, (shipped, _sha) in upstream.read_tools(text).items():
        try:
            rel, sums_url = upstream.latest_tool(tool, shipped)
            if not upstream.newer(rel.version, shipped):
                continue
            file, hashes = download(rel.url, tmp)
            sha = verify(rel, hashes)
            file.unlink()
            listed = upstream.checksum_for(upstream.get(sums_url).decode(), rel.url.rsplit("/", 1)[-1])
            if listed != sha:
                raise upstream.UpstreamError(f"{rel.url}: sha256 {sha} != {sums_url} {listed}")
            text = upstream.rewrite_tool(text, tool, rel.version, sha)
            Path(path).write_text(text)
            changes.append(f"| {tool.lower()} | {shipped} | [{rel.version}]({rel.url}) | `{sha}` |")
        except (upstream.UpstreamError, OSError, KeyError, ValueError) as e:
            yield f"{tool.lower()}: {e}"


def section(title, header, rows):
    if not rows:
        return []
    return [f"### {title}", "", header, "|" + "---|" * header.count("|", 1), *rows, ""]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--digests", action="store_true")
    ap.add_argument("--sources", action="store_true")
    ap.add_argument("--tools", action="store_true")
    ap.add_argument("--sources-file", default=upstream.SOURCES)
    ap.add_argument("--action-file", default=upstream.ACTION)
    ap.add_argument("--summary")
    args = ap.parse_args()
    if not (args.digests or args.sources or args.tools):
        ap.error("nothing to do: pass --digests, --sources and/or --tools")

    digests, sources, tools, errors = [], [], [], []
    tmp = tempfile.mkdtemp(prefix="bump-")
    try:
        if args.digests:
            errors += bump_digests(upstream.dockerfiles(), digests)
        if args.sources:
            errors += bump_sources(args.sources_file, sources, tmp)
        if args.tools:
            errors += bump_tools(args.action_file, tools, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    lines = [
        *section("Base image digests (same tag)", "| File | Image | From | To |", digests),
        *section("Source tarballs", "| Component | From | To | SHA-256 |", sources),
        *section("Scanner binaries", "| Tool | From | To | SHA-256 |", tools),
    ]
    if errors:
        lines += ["### Not updated (lookup or verification failed)", "", *[f"- {e}" for e in errors], ""]
    summary = "\n".join(lines) if lines else "No updates.\n"
    if args.summary:
        Path(args.summary).write_text(summary)
    else:
        print(summary)
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
