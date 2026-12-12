# base-images

Hardened base images published to `ghcr.io/dorskfr`. An image is published only when Trivy reports zero vulnerabilities, fixed or not, at every severity. They are rebuilt daily so OS package fixes land without a commit.

| Image | Tags | Upstream |
|---|---|---|
| `base-alpine` | `3.24` | `alpine:3.24` |
| `base-node` | `26` | `node:26-alpine`, without npm, npx, corepack and yarn |
| `base-python` | `3.14`, `3.15` | `python:<v>-alpine`, without pip |
| `base-static` | `debian13` | `gcr.io/distroless/static-debian13:nonroot` |

Every tag also has a dated `<tag>-YYYYMMDD` variant. Consumers pin by digest.

All images except `base-static` carry `ca-certificates`, `tzdata` and a `nonroot` user (uid/gid 65532). `base-node` and `base-python` are runtime images: install dependencies in a builder stage and copy them in.

## Current vulnerabilities

<!-- cve-report:start -->
Vulnerabilities in the digest each tag points to now, rescanned daily by [`report.yml`](https://github.com/DorskFR/base-images/actions/workflows/report.yml). Last change: 2026-12-11.

| Image | Digest | Built | Critical | High | Medium | Low | Fixable | Source |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `base-alpine:3.24` | [`600fdc3809a6`](https://github.com/DorskFR/base-images/pkgs/container/base-alpine) | 2026-12-11 | 0 | 0 | 0 | 0 | 0 | Trivy |
| `base-node:26` | [`e502a3c21c50`](https://github.com/DorskFR/base-images/pkgs/container/base-node) | 2026-12-11 | 0 | 0 | 0 | 0 | 0 | Trivy |
| `base-python:3.14` | [`4be029db38bd`](https://github.com/DorskFR/base-images/pkgs/container/base-python) | 2026-12-11 | 0 | 0 | 0 | 0 | 0 | Trivy |
| `base-python:3.15` | [`59f55273be15`](https://github.com/DorskFR/base-images/pkgs/container/base-python) | 2026-12-11 | 0 | 0 | 0 | 0 | 0 | Trivy |
| `base-static:debian13` | [`1306fdf38923`](https://github.com/DorskFR/base-images/pkgs/container/base-static) | — | 0 | 0 | 0 | 0 | 0 | Trivy |
| `base-glibc:2.44` | [`a37fb741af1f`](https://github.com/DorskFR/base-images/pkgs/container/base-glibc) | 2026-12-02 | 0 | 0 | 0 | 0 | — | NVD, 4 triaged |
| `base-glibc-python:3.14` | [`8add68a6c60e`](https://github.com/DorskFR/base-images/pkgs/container/base-glibc-python) | 2026-12-02 | 0 | 0 | 0 | 0 | — | NVD, 5 triaged |
| `base-python-media:3.14` | [`93d16d784bef`](https://github.com/DorskFR/base-images/pkgs/container/base-python-media) | 2026-12-02 | 0 | 0 | 0 | 0 | — | NVD, 7 triaged |
| `desktop-hardened:26.04-20261129140527` | [`08bf872c7c7f`](https://github.com/DorskFR/base-images/pkgs/container/desktop-hardened) | 2026-12-04 | 0 | 16 | 1580 | 78 | 251 | Trivy |
<!-- cve-report:end -->

## base-glibc and base-python-media: built from source

| Image | Tags | Contents |
|---|---|---|
| `base-glibc` | `2.44` | glibc, GCC runtime (`libstdc++`, `libgcc_s`, `libgomp`), CA bundle, tzdata, `nonroot` |
| `base-glibc-python` | `3.14` | + CPython, OpenSSL 3.5, zlib, libffi, xz, bzip2, sqlite, expat, mpdecimal |
| `base-python-media` | `3.14` | + ffmpeg 9.1 with libopus and NVENC/NVDEC (driver ≥ 570), espeak-ng with its data (`PHONEMIZER_ESPEAK_LIBRARY` is set) |

For software that needs glibc: CUDA/torch and other manylinux wheels, dynamically linked binaries. Every component is compiled from the upstream release pinned by SHA-256 in `glibc/sources.tsv` (`glibc/Dockerfile`); nothing from the Debian builder ships. No shell and no package manager; the images run as uid 65532.

Trivy finds nothing to scan in a source-built image, so the gate is `scripts/cve_gate.py`: each component's CPE at its exact version is matched against NVD, and any CVE fails the build unless `glibc/triage.json` resolves it.

- `fixed`: the shipped version must be at least `fixed_in`. Used when NVD's record has no or a wrong end version.
- `not_affected` or `disputed`: needs a reason and a reference.

Components NVD has no product for (mpdecimal) are checked by keyword instead. The gate also runs daily on the published pins, so a new CVE turns the workflow red without a commit. Images are rebuilt only when `sources.tsv` changes: bump the version and SHA-256 there.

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

It does not meet the zero-total gate. A full KDE Plasma, Wine and GStreamer desktop carries hundreds of Ubuntu CVEs that have no fix yet, and no smaller base can run it. Its own workflow (`.github/workflows/desktop.yml`) gates instead, through `scripts/desktop_gate.py`, on:

| Finding | Gate |
|---|---|
| Critical or High, fixed or not | blocks publishing: upgrade or purge the package |
| Medium, Low or Unknown with a fix | blocks unless [`desktop/triage.json`](desktop/triage.json) records why it cannot be cleared, with a reference |
| Medium or Low without a fix | passes; counted by Ubuntu status in the job summary |

and on `linux-libc-dev`, `gcc`, `binutils` and `libc6-dev` being absent, with no `gcc`, `cc`, `ld` or `as` on the PATH. A triage entry that no longer matches is reported as a note so it can be removed.

`cpp` and `gdb` stay because `x11-xserver-utils` (xrdb) and `plasma-workspace` depend on them. The image is rebuilt daily like the others. Moving to a newer upstream means bumping the `FROM` tag and digest in `desktop/Dockerfile`.
