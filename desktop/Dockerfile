# cpp and gdb stay: x11-xserver-utils (xrdb) depends on cpp and plasma-workspace on gdb.
# lutris is the only user of WebKitGTK, which carries unfixed High CVEs; its orphans are left in place.
FROM ghcr.io/selkies-project/selkies-egl-desktop:26.04-20261210143958@sha256:f0f03b9420c60ee76c6792aa4d905cdfa772c7744178bd9dd04e8dbc9da07f9d
USER root
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get purge -y --autoremove \
        gcc gcc-15 gcc-x86-64-linux-gnu gcc-15-x86-64-linux-gnu gcc-multilib gcc-15-multilib \
        'binutils*' 'libc6-dev*' linux-libc-dev libgcc-15-dev lib32gcc-15-dev libx32gcc-15-dev git git-man \
        cups-daemon cups-filters cups-filters-core-drivers ghostscript libgs10 libgs10-common libspectre1 \
        okular kdegraphics-thumbnailers 'libreoffice*' python3-uno firefox \
    && DEBIAN_FRONTEND=noninteractive apt-get purge -y \
        lutris gir1.2-webkit2-4.1 gir1.2-javascriptcoregtk-4.1 libwebkit2gtk-4.1-0 libjavascriptcoregtk-4.1-0 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /var/log/apt/* /var/log/dpkg.log /usr/bin/pebble /var/lib/pebble
USER 1000
