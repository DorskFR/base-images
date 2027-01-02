# base-images

Minimal, hardened base images published to `ghcr.io/dorskfr`. The goal is not zero CVEs, which a real image cannot promise, but no known Critical or High vulnerability (a High passes only as a listed, dated [exception](#how-an-image-gets-published)) and a recorded reason for every other one. An image is published only when every required check passes, no Critical or High is known outside such an exception, and each remaining Medium, Low or Unknown finding has an entry with a reason and a reference in a triage file. They are rebuilt daily, signed, and the table below rescans what each tag points to. A zero there means no scanner or advisory source found anything; it is not a proof of absence.

| Image | Tags | Upstream |
|---|---|---|
| `base-alpine` | `3.24` | `alpine:3.24` |
| `base-node` | `26` | `node:26-alpine3.24`, without npm, npx, corepack and yarn |
| `base-python` | `3.14`, `3.15` | `python:<v>-alpine3.24`, without pip |
| `base-static` | `debian13` | `gcr.io/distroless/static-debian13:nonroot` |

Every tag also has a dated `<tag>-YYYYMMDD` variant. Consumers pin by digest.

All images except `base-static` carry `ca-certificates`, `tzdata` and a `nonroot` user (uid/gid 65532). Every image runs as 65532 by default. `base-node` and `base-python` are runtime images: install dependencies in a builder stage and copy them in. A stage that installs packages switches to root and back:

```dockerfile
FROM ghcr.io/dorskfr/base-alpine:3.24@sha256:...
USER root
RUN apk add --no-cache ...
USER 65532:65532
```

## How an image gets published

Each candidate passes every gate below before it is pushed. The same checks rescan the published digests daily.

| Gate | What it proves | Script |
|---|---|---|
| Non-root | the default user is not root | workflow step |
| Contents | every ELF file is owned by an OS package or matches `inventory/<image>.txt`, and every library it needs resolves inside the image | `scripts/inventory.py` |
| Runtime | the Node.js or CPython the image actually runs (`node --version`, `python3`) has no newer security release in its line (nodejs.org) or no newer patch release (python.org), and the line is not end-of-life | `scripts/runtime_gate.py` |
| Vulnerabilities | Trivy and Grype (on a Syft SBOM) find no Critical, no High without an exception and nothing else outside triage; each found an OS package inventory; their databases are under 48 h old (an older Trivy list only warns while Grype's is fresh) | `scripts/scan_gate.py` |
| Sources | every input in `glibc/sources.tsv` is the latest upstream release of its track, and NVD has no Critical or High and nothing else outside triage for it | `scripts/upstream.py`, `scripts/cve_gate.py` |
| glibc advisories | every advisory in glibc's own repository is fixed in the glibc we build, or triaged; NVD takes weeks to add the affected versions | `scripts/glibc_advisories.py` |

A finding is closed only by an entry in `alpine/triage.json`, `python/triage.json`, `glibc/triage.json` or `desktop/triage.json`, each with a reason and a reference:

| Status | Meaning | Scope |
|---|---|---|
| `fixed` | scanner false positive: the shipped version carries the fix (`fixed_in`, one version per release line; for glibc also a position on its release branch, `2.44-98`) | until the version drops below it |
| `patched` | the upstream fix is not released yet and `<family>/patches/<component>/<cve>.patch` is applied to the source at build time | the assessed `versions`: the next release drops the patch |
| `not_affected`, `disputed` | the vulnerable code is not shipped or not reachable | the assessed `versions`, until `expires` |
| `accepted` | really vulnerable, no fix exists for the shipped line; never for a Critical, for a High only as an exception (below) | the assessed `versions`, until `expires`; counted in the table |

A High blocks until it is fixed or removed, with one narrow exception: its maker rates it lower. The `accepted` entry then also needs `maker`, with the maker's own `rating` (Moderate, Medium or Low) and a `ref` to the maker's advisory, and it must end within 45 days. Anything missing, wrong or past blocks as before. `scripts/cve_gate.py` lists the makers' advisory sites; a package that is not there gets no exception. `desktop-hardened` has none. Exceptions in force are listed under the table below.

Publishing pushes the candidate, checks that the pushed config digest is the one that was scanned, signs it with cosign (keyless, GitHub OIDC), and attaches the CycloneDX SBOM and SLSA build provenance. The scan results of every run are kept as workflow artifacts for 90 days. To verify an image:

```sh
cosign verify ghcr.io/dorskfr/base-alpine@sha256:... \
  --certificate-identity-regexp '^https://github.com/DorskFR/base-images/.github/workflows/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/dorskfr/base-alpine@sha256:... --owner DorskFR
```

### Updates

`update.yml` runs daily. It opens `bump/digests` when a pinned `FROM` tag has a new digest, and `automerge.yml` merges it once every workflow passed on its head commit and the diff is only `FROM` digest lines. It opens `bump/sources` for new upstream tarballs in `glibc/sources.tsv` (version and SHA-256, checked against the upstream's published hash where there is one) and for new scanner releases (pinned by SHA-256 in `.github/actions/scanners`); that PR always needs a human review. Dependabot bumps the GitHub Actions.

The workflow only pushes those branches: Actions may not open pull requests in this repository. `scripts/open-bump-prs.sh` opens them from a machine where `gh` is signed in, every two hours through `scripts/open-bump-prs.timer` (`systemctl --user enable --now "$PWD/scripts/open-bump-prs.timer"`, after `systemctl --user link` for the service).

## Current vulnerabilities

<!-- cve-report:start -->
Findings in the digest each tag points to now, rescanned daily by [`report.yml`](https://github.com/DorskFR/base-images/actions/workflows/report.yml). Last change: 2027-01-02.

Severity columns count every known vulnerability, including accepted ones. Accepted: no fix exists for the shipped release line, recorded with an expiry; an accepted High is an exception, listed below the table. Dismissed: scanner false positives (fixed by a backport, not applicable), not counted. Runtime: the Node.js or CPython version against its upstream release line. Coverage: whether every expected inventory was found.

| Image | Digest | Built | Critical | High | Medium | Low | Fixable | Accepted | Dismissed | Runtime | Sources | Coverage |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|---|
| `base-alpine:3.24` | [`0e79cb6bcb30`](https://github.com/DorskFR/base-images/pkgs/container/base-alpine) | 2027-01-02 | 0 | 2 | 3 | 0 | 0 | 5 | 3 | — | Trivy, Grype | complete |
| `base-node:26` | [`96f5294cd878`](https://github.com/DorskFR/base-images/pkgs/container/base-node) | 2027-01-02 | 0 | 2 | 3 | 0 | 0 | 5 | 3 | node 26.15.1 ✓ | Trivy, Grype, nodejs.org | complete |
| `base-python:3.14` | [`5ac032da3870`](https://github.com/DorskFR/base-images/pkgs/container/base-python) | 2027-01-02 | 0 | 3 | 32 | 2 | 4 | 18 | 11 | python 3.14.11 ✓ | Trivy, Grype, python.org | complete |
| `base-python:3.15` | [`dee2f7e23210`](https://github.com/DorskFR/base-images/pkgs/container/base-python) | 2027-01-02 | 0 | 3 | 31 | 2 | 3 | 17 | 11 | python 3.15.3 ✓ | Trivy, Grype, python.org | complete |
| `base-static:debian13` | [`1306fdf38923`](https://github.com/DorskFR/base-images/pkgs/container/base-static) | — | 0 | 0 | 0 | 0 | 0 | — | — | — | Trivy, Grype | complete |
| `base-glibc:2.44` | [`d885cd8f34fe`](https://github.com/DorskFR/base-images/pkgs/container/base-glibc) | 2026-12-30 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | — | Trivy, Grype, NVD | complete |
| `base-glibc-python:3.14` | [`909ccb4888c6`](https://github.com/DorskFR/base-images/pkgs/container/base-glibc-python) | 2026-12-30 | 0 | 0 | 1 | 2 | 3 | 3 | 10 | python 3.14.11 ✓ | Trivy, Grype, NVD, python.org | complete |
| `base-python-media:3.14` | [`020c8112a012`](https://github.com/DorskFR/base-images/pkgs/container/base-python-media) | 2026-12-30 | 0 | 0 | 2 | 4 | 3 | 6 | 41 | python 3.14.11 ✓ | Trivy, Grype, NVD, python.org | complete |
| `desktop-hardened:26.04-20261210143958` | [`98beece990c1`](https://github.com/DorskFR/base-images/pkgs/container/desktop-hardened) | 2027-01-02 | 0 | 2 | 5506 | 105 | 4 | — | — | — | Trivy, Grype | complete |

| Exception | Packages | Images | Scanners | Maker | Until | Reason |
|---|---|---|---|---|---|---|
| CVE-2026-120664 | libcrypto3 3.5.10-r0, libssl3 3.5.10-r0 | `base-alpine:3.24`, `base-node:26`, `base-python:3.14`, `base-python:3.15` | High | [Low](https://openssl-library.org/news/secadv/20261222.txt) | 2027-02-02 | Checking a crafted certificate chain can take up to about a minute of CPU, but only in a program whose verify callback accepts every error, and the chain is still rejected; the fix comes with OpenSSL 3.5.11 on 26 January 2027. |
<!-- cve-report:end -->

## base-glibc and base-python-media: built from source

| Image | Tags | Contents |
|---|---|---|
| `base-glibc` | `2.44` | glibc, GCC runtime (`libstdc++`, `libgcc_s`, `libgomp`), CA bundle, tzdata, `nonroot` |
| `base-glibc-python` | `3.14` | + CPython, OpenSSL 3.5, zlib, libffi, xz, bzip2, sqlite, expat, mpdecimal |
| `base-python-media` | `3.14` | + ffmpeg 9.1 with libopus and NVENC/NVDEC (driver ≥ 570), espeak-ng with its data (`PHONEMIZER_ESPEAK_LIBRARY` is set) |

`base-glibc-python:3.14-ffmpeg` still exists in the registry but is no longer built, so it gets no security fixes: use `base-python-media:3.14`.

glibc is the release plus the fixes of its release branch: `glibc/branch/2.44-117-g5c705fa2e5.patch` is upstream's own diff
from 2.44 to commit 117 of `release/2.44/master`, and every run compares it with upstream. When an advisory names a later
commit, the gate fails: `glibc/branch/update.sh` writes the new patch. With the next glibc release the patch goes.

For software that needs glibc: CUDA/torch and other manylinux wheels, dynamically linked binaries. Every component is compiled from the upstream release pinned by SHA-256 in `glibc/sources.tsv` (`glibc/Dockerfile`); nothing from the Debian builder ships. No shell and no package manager; the images run as uid 65532.

Trivy finds nothing to scan in a source-built image and Grype only recognises the CPython and ffmpeg binaries, so `scripts/cve_gate.py` also matches each component's CPE at its exact version against NVD (by keyword for mpdecimal, which NVD has no product for), and `scripts/upstream.py` fails when a component is behind its upstream release: NVD often has no CPE data for a CVE in its first weeks, and upstream security fixes always ship as a new release. Binaries Syft finds must match the versions declared in `sources.tsv`. The SBOM in the image (`/usr/share/base-images/sbom.cdx.json`) records the declared sources, the compiler and the SHA-256 of `glibc/Dockerfile`.

The source gates also run daily on main, so a new CVE or upstream release turns the workflow red without a commit, and `update.yml` proposes the bump.

Python apps build their venv in a builder stage that has the same interpreter, then copy it in:

```dockerfile
FROM debian:trixie-slim AS build
COPY --from=ghcr.io/dorskfr/base-glibc-python:3.14@sha256:... /usr/local /usr/local
COPY --from=ghcr.io/astral-sh/uv:<ver> /uv /usr/local/bin/
RUN uv venv /opt/venv --python /usr/local/bin/python3 && uv sync --locked --no-dev  # UV_PROJECT_ENVIRONMENT=/opt/venv

FROM ghcr.io/dorskfr/base-glibc-python:3.14@sha256:...
COPY --from=build /opt/venv /opt/venv
```

CUDA comes from the `nvidia-*` wheels and the driver from the node's container runtime; there is no CUDA in the base. NVENC/NVDEC load the encoder library from the driver at runtime, so the pod needs `NVIDIA_DRIVER_CAPABILITIES=compute,utility,video`. Without a GPU the other codecs still work.

## desktop-hardened: the one exception

`ghcr.io/dorskfr/desktop-hardened:<upstream-tag>` is `ghcr.io/selkies-project/selkies-egl-desktop` (Ubuntu 26.04, pinned by digest) with `apt upgrade` applied and the compilers, binutils, libc and kernel headers, git, printing, LibreOffice, Okular, Firefox, Lutris and WebKitGTK purged, and the unused Pebble service manager removed. It is the shared base for the GPU desktops that stream a game through selkies.

Unlike the other images, it cannot record a reason for every finding. A full KDE Plasma, Wine and GStreamer desktop carries hundreds of Ubuntu CVEs that have no fix yet, and no smaller base can run it. Its own workflow (`.github/workflows/desktop.yml`) gates instead, through `scripts/desktop_gate.py` on the union of Trivy and Grype findings, on:

| Finding | Gate |
|---|---|
| Critical or High, fixed or not | blocks publishing: upgrade or purge the package, unless `desktop/triage.json` records it `not_affected` for the installed version (code not shipped or not reachable), with a reference and an expiry |
| Medium, Low or Unknown with a fix | blocks unless [`desktop/triage.json`](desktop/triage.json) records why it cannot be cleared, with a reference and an expiry |
| Medium or Low without a fix | passes; counted by Ubuntu status in the job summary |

and on `linux-libc-dev`, `gcc`, `binutils` and `libc6-dev` being absent, with no `gcc`, `cc`, `ld` or `as` on the PATH. A triage entry that no longer matches is reported as a note so it can be removed.

`cpp` and `gdb` stay because `x11-xserver-utils` (xrdb) and `plasma-workspace` depend on them. The image is rebuilt daily like the others. Moving to a newer upstream means bumping the `FROM` tag and digest in `desktop/Dockerfile`.
