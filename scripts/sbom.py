#!/usr/bin/env python3
"""Print a CycloneDX SBOM for the sources.tsv components of the given layers."""

import json
import sys


def components(path, layers):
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
            out.append(c)
    return out


def main():
    path, layers = sys.argv[1], set(sys.argv[2:])
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "container", "name": "base-glibc-" + "-".join(sorted(layers))}},
        "components": components(path, layers),
    }
    json.dump(doc, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
