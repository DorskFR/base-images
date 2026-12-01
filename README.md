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

## desktop-hardened: the one exception

`ghcr.io/dorskfr/desktop-hardened:<upstream-tag>` is `ghcr.io/selkies-project/selkies-egl-desktop` (Ubuntu 26.04, pinned by digest) with `apt upgrade` applied and the compilers, binutils, libc and kernel headers, git, printing, LibreOffice, Okular and Firefox purged, and the unused Pebble service manager removed. It is the shared base for the GPU desktops that stream a game through selkies.

It does not meet the zero-total gate. A full KDE Plasma, Wine and GStreamer desktop carries hundreds of Ubuntu CVEs that have no fix yet, and no smaller base can run it. Its own workflow (`.github/workflows/desktop.yml`) gates instead on:

- zero fixable vulnerabilities (`trivy --ignore-unfixed --exit-code 1`)
- `linux-libc-dev`, `gcc`, `binutils` and `libc6-dev` absent, with no `gcc`, `cc`, `ld` or `as` on the PATH

`cpp` and `gdb` stay because `x11-xserver-utils` (xrdb) and `plasma-workspace` depend on them. The image is rebuilt daily like the others. Moving to a newer upstream means bumping the `FROM` tag and digest in `desktop/Dockerfile`.
