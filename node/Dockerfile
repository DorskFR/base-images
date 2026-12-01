FROM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-* \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg \
 && addgroup -S -g 65532 nonroot \
 && adduser -S -D -H -u 65532 -G nonroot -s /sbin/nologin nonroot
