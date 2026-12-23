# Toolchains for the reproduction sandbox. Containers from this image run with no network, so
# anything a build needs has to be installed here or in an image of your own (build.image).
FROM debian:trixie-slim

# A closer or faster Debian mirror: slopshield sandbox build --mirror http://ftp.fr.debian.org/debian
# apt checks Debian's signatures whatever the mirror. Security updates still come from Debian.
ARG MIRROR=http://deb.debian.org/debian

# The cache mounts keep finished downloads, so a build that fails on a bad connection goes on from
# there when it is run again. They are not part of the image.
RUN --mount=type=cache,target=/var/cache/apt/archives --mount=type=cache,target=/var/lib/apt/lists \
    rm -f /etc/apt/apt.conf.d/docker-clean \
 && sed -i "s|http://deb.debian.org/debian\$|$MIRROR|" /etc/apt/sources.list.d/debian.sources \
 && apt-get -o Acquire::Retries=5 update \
 && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      autoconf automake build-essential ca-certificates clang cmake git libssl-dev libtool \
      meson netcat-openbsd ninja-build perl pkg-config python3 python3-pytest zlib1g-dev

USER 65534:65534
WORKDIR /work
