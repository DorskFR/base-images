# syntax=docker/dockerfile:1
# Build context: repository root.

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS builder
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bison bzip2 ca-certificates curl file g++ gawk gcc libc-dev libgmp-dev libmpc-dev libmpfr-dev \
      make nasm patch perl pkg-config python3 texinfo xz-utils \
 && rm -rf /var/lib/apt/lists/*

FROM builder AS fetch
COPY glibc/sources.tsv /sources.tsv
RUN set -eu; mkdir /src; cd /src; \
    grep -v '^#' /sources.tsv | while IFS="$(printf '\t')" read -r layer name version nvd url sha; do \
      file="${url##*/}"; case "$file" in [0-9]*) file="$name-$file";; esac; \
      curl -fsSL --retry 5 -o "$file" "$url"; \
      echo "$sha  $file" | sha256sum -c -; \
    done

FROM builder AS sbom
COPY glibc/sources.tsv /sources.tsv
COPY glibc/Dockerfile /recipe
COPY glibc/branch/ /branch/
COPY scripts/sbom.py /sbom.py
RUN set -eu; mkdir /sbom; cc="$(gcc --version | head -1)"; branch="$(basename /branch/*.patch .patch)"; \
    python3 /sbom.py /sources.tsv glibc --compiler "$cc" --recipe /recipe --branch "glibc=$branch" > /sbom/glibc.cdx.json; \
    python3 /sbom.py /sources.tsv glibc python --compiler "$cc" --recipe /recipe --branch "glibc=$branch" > /sbom/python.cdx.json; \
    python3 /sbom.py /sources.tsv glibc python media --compiler "$cc" --recipe /recipe --branch "glibc=$branch" > /sbom/media.cdx.json

FROM builder AS gcc
COPY --from=fetch /src/gcc-*.tar.xz /src/
RUN set -eu; mkdir /build; cd /build; tar -xf /src/gcc-*.tar.xz --strip-components=1; \
    mkdir obj; cd obj; \
    ../configure --prefix=/usr --libdir=/usr/lib64 --enable-languages=c,c++ --disable-multilib \
      --disable-bootstrap --disable-nls --enable-default-pie --enable-default-ssp; \
    make -j"$(nproc)" all-target-libgcc all-target-libstdc++-v3 all-target-libgomp; \
    make DESTDIR=/out install-target-libgcc install-target-libstdc++-v3 install-target-libgomp; \
    mkdir -p /runtime/usr/lib64; \
    cp -a /out/usr/lib64/libgcc_s.so.1 /out/usr/lib64/libstdc++.so.6 /out/usr/lib64/libstdc++.so.6.*[0-9] \
          /out/usr/lib64/libgomp.so.1 /out/usr/lib64/libgomp.so.1.*[0-9] /runtime/usr/lib64/; \
    strip --strip-unneeded /runtime/usr/lib64/*; \
    rm -rf /build /out

FROM builder AS glibc
COPY --from=fetch /src/glibc-*.tar.xz /src/
COPY glibc/branch/ /branch/
RUN set -eu; mkdir /build; cd /build; tar -xf /src/glibc-*.tar.xz --strip-components=1; \
    for p in /branch/*.patch; do patch -p1 -F0 -i "$p"; done; \
    find . -name configure -exec touch {} +; \
    mkdir obj; cd obj; \
    ../configure --prefix=/usr --disable-werror --enable-kernel=5.4 --enable-stack-protector=strong \
      --enable-bind-now --enable-fortify-source --disable-nscd --disable-timezone-tools; \
    make -j"$(nproc)"; \
    make DESTDIR=/out install; \
    mkdir /tools; cp /out/sbin/ldconfig /tools/ldconfig; \
    rm -rf /out/usr/include /out/usr/bin /out/usr/sbin /out/sbin /out/usr/libexec /out/usr/share /out/var /out/etc; \
    find /out -name '*.a' -delete; find /out -name '*.o' -delete; \
    find /out/lib64 /out/usr/lib64 -maxdepth 1 -name '*.so' ! -name 'ld-linux*' -delete; \
    find /out -name '*.so*' -type f -exec strip --strip-debug {} +; \
    grep -q OUTPUT_CHARSET "$(find /out -name 'ld-linux-x86-64.so.2' | head -1)"; \
    rm -rf /build

FROM builder AS rootfs
COPY --from=glibc /out/ /rootfs/
COPY --from=gcc /runtime/ /rootfs/
COPY --from=fetch /src/tzdata*.tar.gz /src/cacert-*.pem /src/
COPY --from=sbom /sbom/glibc.cdx.json /rootfs/usr/share/base-images/sbom.cdx.json
RUN set -eu; mkdir /tz; tar -xzf /src/tzdata*.tar.gz -C /tz; cd /tz; \
    zic -b slim -d /rootfs/usr/share/zoneinfo africa antarctica asia australasia europe northamerica \
      southamerica etcetera backward factory; \
    cp zone.tab zone1970.tab iso3166.tab version /rootfs/usr/share/zoneinfo/; \
    mkdir -p /rootfs/etc/ssl/certs; \
    install -m 0644 /src/cacert-*.pem /rootfs/etc/ssl/certs/ca-certificates.crt; \
    ln -s certs/ca-certificates.crt /rootfs/etc/ssl/cert.pem; \
    ln -s ../usr/share/zoneinfo/Etc/UTC /rootfs/etc/localtime; \
    printf 'root:x:0:0:root:/root:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\n' > /rootfs/etc/passwd; \
    printf 'root:x:0:\nnonroot:x:65532:\n' > /rootfs/etc/group; \
    printf 'passwd: files\ngroup: files\nshadow: files\nhosts: files dns\nservices: files\nprotocols: files\n' > /rootfs/etc/nsswitch.conf; \
    printf '/usr/local/lib\n' > /rootfs/etc/ld.so.conf; \
    install -d -m 1777 /rootfs/tmp; \
    install -d -m 0700 /rootfs/root; \
    install -d -m 0700 -o 65532 -g 65532 /rootfs/home/nonroot; \
    mkdir -p /rootfs/usr/local/lib /rootfs/usr/local/bin

FROM builder AS zlib
COPY --from=fetch /src/zlib-*.tar.xz /src/
RUN set -eu; mkdir /build; cd /build; tar -xf /src/zlib-*.tar.xz --strip-components=1; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib; \
    make -j"$(nproc)"; make install; rm -rf /build

FROM zlib AS python
COPY --from=fetch /src/openssl-*.tar.gz /src/libffi-*.tar.gz /src/xz-*.tar.xz /src/bzip2-*.tar.gz \
     /src/sqlite-*.tar.gz /src/expat-*.tar.xz /src/mpdecimal-*.tar.gz /src/Python-*.tar.xz /src/
ENV PKG_CONFIG_PATH=/usr/local/lib/pkgconfig
RUN set -eu; mkdir /build; cd /build; tar -xf /src/openssl-*.tar.gz --strip-components=1; \
    ./Configure --prefix=/usr/local --libdir=lib --openssldir=/etc/ssl shared no-tests no-docs \
      -Wl,-rpath=/usr/local/lib; \
    make -j"$(nproc)"; make install_sw; rm -rf /build
RUN set -eu; mkdir /build; cd /build; tar -xf /src/libffi-*.tar.gz --strip-components=1; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib --disable-static --disable-docs; \
    make -j"$(nproc)"; make install; rm -rf /build
RUN set -eu; mkdir /build; cd /build; tar -xf /src/xz-*.tar.xz --strip-components=1; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib --disable-static --disable-doc --disable-nls \
      --disable-xz --disable-xzdec --disable-lzmadec --disable-lzmainfo --disable-lzma-links --disable-scripts; \
    make -j"$(nproc)"; make install; rm -rf /build
RUN set -eu; mkdir /build; cd /build; tar -xf /src/bzip2-*.tar.gz --strip-components=1; \
    make -f Makefile-libbz2_so -j"$(nproc)"; \
    cp libbz2.so.1.0.8 /usr/local/lib/; \
    ln -s libbz2.so.1.0.8 /usr/local/lib/libbz2.so.1.0; ln -s libbz2.so.1.0 /usr/local/lib/libbz2.so; \
    cp bzlib.h /usr/local/include/; rm -rf /build
COPY glibc/patches/sqlite/ /patches/
RUN set -eu; mkdir /build; cd /build; tar -xf /src/sqlite-*.tar.gz --strip-components=1; \
    for p in /patches/*.patch; do patch -F0 -i "$p" sqlite3.c; done; rm -rf /patches; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib --disable-static; \
    make -j"$(nproc)"; make install; rm -rf /build
RUN set -eu; mkdir /build; cd /build; tar -xf /src/expat-*.tar.xz --strip-components=1; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib --disable-static --without-docbook \
      --without-examples --without-tests --without-xmlwf; \
    make -j"$(nproc)"; make install; rm -rf /build
RUN set -eu; mkdir /build; cd /build; tar -xf /src/mpdecimal-*.tar.gz --strip-components=1; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib --disable-cxx; \
    make -j"$(nproc)"; make install; rm -rf /build
COPY glibc/patches/python/ /patches/
RUN set -eu; mkdir /build; cd /build; tar -xf /src/Python-*.tar.xz --strip-components=1; \
    for p in /patches/*.patch; do patch -p1 -F0 -i "$p"; done; rm -rf /patches; \
    ./configure --prefix=/usr/local --enable-shared --with-lto \
      --with-system-expat --with-system-libmpdec --with-openssl=/usr/local --with-ensurepip=no \
      --without-static-libpython \
      CPPFLAGS=-I/usr/local/include LDFLAGS="-L/usr/local/lib -Wl,-rpath=/usr/local/lib"; \
    make -j"$(nproc)"; make install; rm -rf /build
RUN set -eu; cd /usr/local; \
    rm -rf share bin/openssl bin/c_rehash bin/sqlite3 bin/idle3* bin/2to3* lib/engines-3 lib/ossl-modules/legacy.so \
      lib/python3.*/test lib/python3.*/idlelib lib/python3.*/tkinter lib/python3.*/turtledemo \
      lib/python3.*/config-3.*/*.a; \
    find . -name '*.a' -delete; find . -name '*.la' -delete; \
    find . -depth -name __pycache__ -exec rm -rf {} +; \
    find lib -name '*.so*' -type f -exec strip --strip-unneeded {} +; \
    strip --strip-unneeded bin/python3.*[0-9]; \
    mkdir -p /pyroot/usr; cp -a /usr/local /pyroot/usr/local; \
    ln -sf python3 /pyroot/usr/local/bin/python

FROM zlib AS opus
COPY --from=fetch /src/opus-*.tar.gz /src/
RUN set -eu; mkdir /build; cd /build; tar -xzf /src/opus-*.tar.gz --strip-components=1; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib --disable-static --disable-doc \
      --disable-extra-programs; \
    make -j"$(nproc)"; make install; rm -rf /build

FROM opus AS ffmpeg
COPY --from=fetch /src/nv-codec-headers-*.tar.gz /src/ffmpeg-*.tar.xz /src/
COPY glibc/patches/ffmpeg/ /patches/
RUN set -eu; mkdir /nv; cd /nv; tar -xzf /src/nv-codec-headers-*.tar.gz --strip-components=1; \
    make PREFIX=/usr/local install; rm -rf /nv
RUN set -eu; mkdir /build; cd /build; tar -xf /src/ffmpeg-*.tar.xz --strip-components=1; \
    for p in /patches/*.patch; do patch -p1 -F0 -i "$p"; done; rm -rf /patches; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib --enable-shared --disable-static \
      --disable-debug --disable-doc --disable-ffplay --disable-autodetect --enable-zlib \
      --enable-libopus --enable-ffnvcodec --enable-nvenc --enable-nvdec --enable-cuvid \
      --extra-cflags=-I/usr/local/include --extra-ldflags="-L/usr/local/lib -Wl,-rpath=/usr/local/lib"; \
    make -j"$(nproc)"; make install; rm -rf /build; \
    mkdir -p /ffroot/usr/local/bin /ffroot/usr/local/lib; \
    cp -a /usr/local/bin/ffmpeg /usr/local/bin/ffprobe /ffroot/usr/local/bin/; \
    cp -a /usr/local/lib/libav*.so* /usr/local/lib/libsw*.so* /usr/local/lib/libopus.so* /ffroot/usr/local/lib/; \
    cp -a /usr/local/include /ffroot/usr/local/include; rm -rf /ffroot/usr/local/include/z*.h /ffroot/usr/local/include/ffnvcodec; \
    strip --strip-unneeded /ffroot/usr/local/bin/* /ffroot/usr/local/lib/*.so.*[0-9]

FROM builder AS espeak
RUN apt-get update && apt-get install -y --no-install-recommends autoconf automake libtool \
 && rm -rf /var/lib/apt/lists/*
COPY --from=fetch /src/espeak-ng-*.tar.gz /src/
RUN set -eu; mkdir /build; cd /build; tar -xzf /src/espeak-ng-*.tar.gz --strip-components=1; \
    ./autogen.sh; \
    ./configure --prefix=/usr/local --libdir=/usr/local/lib --disable-static --without-pcaudio \
      --without-sonic --without-speechplayer --without-mbrola --without-klatt; \
    make; make install; rm -rf /build; \
    mkdir -p /esroot/usr/local/lib /esroot/usr/local/share /esroot/usr/local/include; \
    cp -a /usr/local/lib/libespeak-ng.so* /esroot/usr/local/lib/; \
    cp -a /usr/local/share/espeak-ng-data /esroot/usr/local/share/; \
    cp -a /usr/local/include/espeak-ng /esroot/usr/local/include/; \
    strip --strip-unneeded /esroot/usr/local/lib/*.so.*[0-9]

FROM builder AS ldcache-python
COPY --from=rootfs /rootfs/ /t/
COPY --from=python /pyroot/ /t/
COPY --from=glibc /tools/ldconfig /ldconfig
RUN /ldconfig -r /t

FROM ldcache-python AS ldcache-media
COPY --from=ffmpeg /ffroot/ /t/
COPY --from=espeak /esroot/ /t/
RUN /ldconfig -r /t

FROM scratch AS base-glibc
COPY --from=rootfs /rootfs/ /
ENV LANG=C.UTF-8 PATH=/usr/local/bin:/usr/bin:/bin
USER 65532:65532

FROM base-glibc AS base-glibc-python
COPY --from=python /pyroot/ /
COPY --from=ldcache-python /t/etc/ld.so.cache /etc/ld.so.cache
COPY --from=sbom /sbom/python.cdx.json /usr/share/base-images/sbom.cdx.json
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

FROM base-glibc-python AS base-python-media
COPY --from=ffmpeg /ffroot/ /
COPY --from=espeak /esroot/ /
COPY --from=ldcache-media /t/etc/ld.so.cache /etc/ld.so.cache
COPY --from=sbom /sbom/media.cdx.json /usr/share/base-images/sbom.cdx.json
ENV PHONEMIZER_ESPEAK_LIBRARY=/usr/local/lib/libespeak-ng.so.1

FROM builder AS hello
COPY glibc/test/hello.cc /hello.cc
RUN g++ -O2 -fopenmp -o /hello /hello.cc

FROM base-glibc AS test-glibc
COPY --from=hello /hello /hello
RUN ["/hello"]

FROM base-glibc-python AS test-python
COPY glibc/test/smoke.py /smoke.py
RUN ["python3", "/smoke.py"]

FROM base-python-media AS test-media
COPY glibc/test/smoke.py /smoke.py
RUN ["python3", "/smoke.py", "--media"]
