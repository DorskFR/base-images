FROM python:3.15-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1 AS sqlite
RUN apk upgrade --no-cache
COPY patches/ /python/patches/
COPY sqlite/ /python/sqlite/
RUN /python/sqlite/build.sh /out

FROM python:3.15-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1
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
