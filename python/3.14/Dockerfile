FROM python:3.14-alpine3.24@sha256:648478d95d4e8bc6962522ad90027fbef3ffce2cfe17f964138dfab8f2c5b6c7 AS sqlite
RUN apk upgrade --no-cache
COPY patches/ /python/patches/
COPY sqlite/ /python/sqlite/
RUN /python/sqlite/build.sh /out

FROM python:3.14-alpine3.24@sha256:648478d95d4e8bc6962522ad90027fbef3ffce2cfe17f964138dfab8f2c5b6c7
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata \
 && python -m pip uninstall -y pip \
 && rm -rf /usr/local/lib/python*/ensurepip /root/.cache /usr/local/lib/python*/lib-dynload/_tkinter.*.so \
           /usr/local/lib/python*/tkinter /usr/local/lib/python*/idlelib /usr/local/lib/python*/turtledemo \
           /usr/local/lib/python*/config-*/python.o \
 && addgroup -S -g 65532 nonroot \
 && adduser -S -D -H -u 65532 -G nonroot -s /sbin/nologin nonroot
COPY --from=sqlite /out/ /
USER 65532:65532
