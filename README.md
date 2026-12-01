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
