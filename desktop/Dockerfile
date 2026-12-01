# cpp and gdb stay: x11-xserver-utils (xrdb) depends on cpp and plasma-workspace on gdb.
FROM ghcr.io/selkies-project/selkies-egl-desktop:26.04-20261129140527@sha256:e5360c9a438707869f3af154c3299e7bf373f5f5a728a1709efc0612d089865c
USER root
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get purge -y --autoremove \
        gcc gcc-15 gcc-x86-64-linux-gnu gcc-15-x86-64-linux-gnu gcc-multilib gcc-15-multilib \
        'binutils*' 'libc6-dev*' linux-libc-dev libgcc-15-dev lib32gcc-15-dev libx32gcc-15-dev git git-man \
        cups-daemon cups-filters cups-filters-core-drivers ghostscript libgs10 libgs10-common libspectre1 \
        okular kdegraphics-thumbnailers 'libreoffice*' python3-uno firefox \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /var/log/apt/* /var/log/dpkg.log /usr/bin/pebble /var/lib/pebble
USER 1000
