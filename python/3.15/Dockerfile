FROM python:3.15-alpine3.24@sha256:550c6ac9dec1fe3330ce2d0e5532f1455f3ef81b16a4b0c23f41e7ea19edf919
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata \
 && python -m pip uninstall -y pip \
 && rm -rf /usr/local/lib/python*/ensurepip /root/.cache /usr/local/lib/python*/lib-dynload/_tkinter.*.so \
           /usr/local/lib/python*/tkinter /usr/local/lib/python*/idlelib /usr/local/lib/python*/turtledemo \
           /usr/local/lib/python*/config-*/python.o \
 && addgroup -S -g 65532 nonroot \
 && adduser -S -D -H -u 65532 -G nonroot -s /sbin/nologin nonroot
USER 65532:65532
