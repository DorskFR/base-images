#!/usr/bin/env python3
"""Print a CycloneDX SBOM for the sources.tsv components of the given layers."""

import argparse
import hashlib
import json
import sys


def components(path, layers, branches=()):
    branches = dict(b.split("=", 1) for b in branches)
    out = []
    with open(path) as f:
        for line in f:
            if not line.strip() or line.startswith("#"):
                continue
            layer, name, version, nvd, url, sha = line.rstrip("\n").split("\t")
            if layer not in layers:
                continue
            c = {
                "type": "data" if nvd == "none" else "library",
                "name": name,
                "version": version,
                "purl": f"pkg:generic/{name}@{version}?download_url={url}",
                "hashes": [{"alg": "SHA-256", "content": sha}],
                "externalReferences": [{"type": "distribution", "url": url}],
            }
            if nvd.startswith("cpe:"):
                vendor, product = nvd[4:].split(":")
                c["cpe"] = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
            if name in branches:
                c["properties"] = [{"name": "base-images:release-branch", "value": branches[name]}]
            out.append(c)
    return out


def document(path, layers, compiler=None, recipe=None, branches=()):
    metadata = {"component": {"type": "container", "name": "base-glibc-" + "-".join(sorted(layers))}}
    if compiler:
        metadata["tools"] = {"components": [{"type": "application", "name": "compiler", "version": compiler}]}
    if recipe:
        with open(recipe, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        metadata["properties"] = [{"name": "base-images:recipe-sha256", "value": digest}]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": metadata,
        "components": components(path, layers, branches),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sources")
    ap.add_argument("layers", nargs="+")
    ap.add_argument("--compiler", help="compiler that built the components, e.g. gcc --version | head -1")
    ap.add_argument("--recipe", help="Dockerfile whose SHA-256 identifies the build options")
    ap.add_argument("--branch", action="append", default=[], metavar="NAME=DESCRIBE",
                    help="a component built from a release plus its release branch, e.g. glibc=2.44-117-g5c705fa2e5")
    args = ap.parse_args()
    json.dump(document(args.sources, set(args.layers), args.compiler, args.recipe, args.branch), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
