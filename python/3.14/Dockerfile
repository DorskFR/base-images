FROM python:3.14-alpine@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata \
 && python -m pip uninstall -y pip \
 && rm -rf /usr/local/lib/python*/ensurepip /root/.cache \
 && addgroup -S -g 65532 nonroot \
 && adduser -S -D -H -u 65532 -G nonroot -s /sbin/nologin nonroot
