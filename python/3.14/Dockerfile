FROM python:3.14-alpine3.24@sha256:b2b27d69687bdc7f560d17c3dd9b588d944aea91d665389bd8ca80d2dd11d6fa
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata \
 && python -m pip uninstall -y pip \
 && rm -rf /usr/local/lib/python*/ensurepip /root/.cache \
 && addgroup -S -g 65532 nonroot \
 && adduser -S -D -H -u 65532 -G nonroot -s /sbin/nologin nonroot
USER 65532:65532
