FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata \
 && python -m pip uninstall -y pip \
 && rm -rf /usr/local/lib/python*/ensurepip /root/.cache \
 && addgroup -S -g 65532 nonroot \
 && adduser -S -D -H -u 65532 -G nonroot -s /sbin/nologin nonroot
