# Toolchains for the reproduction sandbox. Containers from this image run with no network, so
# anything a build needs has to be installed here or in an image of your own (build.image).
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      autoconf automake build-essential ca-certificates clang cmake git libssl-dev libtool \
      meson netcat-openbsd ninja-build perl pkg-config python3 python3-pytest zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

USER 65534:65534
WORKDIR /work
