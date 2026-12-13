FROM python:3.15-alpine@sha256:f45f653bdb4fe612ace86462b88f185fbcd54d2a000bff80be87fc09e1605732
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata \
 && python -m pip uninstall -y pip \
 && rm -rf /usr/local/lib/python*/ensurepip /root/.cache \
 && addgroup -S -g 65532 nonroot \
 && adduser -S -D -H -u 65532 -G nonroot -s /sbin/nologin nonroot
USER 65532:65532
