# syntax=docker/dockerfile:1
# =============================================================================
# Dockerfile - reproducible build of a HARDENED Linux kernel.
#
# Produces installable .deb packages with:
#   * KSPP hardening options (see hardened.config)
#   * kernel lockdown in confidentiality mode
#   * FORCED module signing using YOUR key (only your signed modules load)
#   * hardened compiler flags (stack protector strong, fortify, gcc plugins)
#
# PRE-REQUISITES & ENVIRONMENT:
#   * Requires Docker with BuildKit enabled (DOCKER_BUILDKIT=1)
#   * Container image includes 'ca-certificates' (prevents SSL wget error 5) 
#     and 'debhelper' (prevents dpkg-checkbuilddeps packaging failure)
#
# BEFORE building:
#   1) cd kernel/module-signing && ./generate-keys.sh
#   2) Place ctf_signing_key.pem next to this Dockerfile
#      # NOTE: Key is mounted securely at build-time and NEVER stored in layers.
# Add Yourself to the Docker Group
#   sudo usermod -aG docker $USER
#   newgrp docker
# Build & Extract .deb Packages Directly to Host (Recommended):
#
#   DOCKER_BUILDKIT=1 docker build \
#     --secret id=signing_key,src=./ctf_signing_key.pem \
#     --build-arg KERNEL_VERSION=6.6.30 \
#     --progress=plain \
#     --target export \
#     --output type=local,dest=./dist .
#
# Fallback Extraction (Traditional Image Build):
#   DOCKER_BUILDKIT=1 docker build \
#     --secret id=signing_key,src=./ctf_signing_key.pem \
#     --build-arg KERNEL_VERSION=6.6.30 \
#     -t ctf-kernel .
#   docker create --name k ctf-kernel && docker cp k:/out ./out && docker rm k
#
# Install on target:
#   sudo dpkg -i out/linux-image-*.deb out/linux-headers-*.deb && sudo reboot
# =============================================================================

FROM debian:bookworm

ARG KERNEL_VERSION=6.6.30
ARG DEBIAN_FRONTEND=noninteractive
# Debian bookworm ships gcc-12; plugin dev must match the compiler.
ARG GCC_VER=12

# Install kernel compilation and Debian packaging dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    debhelper \
    rsync \
    bison \
    flex \
    libssl-dev \
    libelf-dev \
    bc \
    kmod \
    cpio \
    ccache \
    ca-certificates \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Setup ccache environment
ENV PATH="/usr/lib/ccache:$PATH"
ENV CCACHE_DIR=/build/.ccache

WORKDIR /build

# Fetch and unpack kernel source (Cached in its own layer)
RUN MAJ=$(echo "${KERNEL_VERSION}" | cut -d. -f1) && \
    wget -q "https://cdn.kernel.org/pub/linux/kernel/v${MAJ}.x/linux-${KERNEL_VERSION}.tar.xz" && \
    tar -xf "linux-${KERNEL_VERSION}.tar.xz" && \
    rm "linux-${KERNEL_VERSION}.tar.xz"

WORKDIR /build/linux-${KERNEL_VERSION}

# Copy the hardening config
COPY hardened.config /build/hardened.config

# Generate merged configuration
RUN make defconfig && \
    ./scripts/kconfig/merge_config.sh -m .config /build/hardened.config && \
    make olddefconfig

# Build step: Mounts ccache directory AND secret key securely
RUN --mount=type=cache,target=/build/.ccache \
    --mount=type=secret,id=signing_key,target=/build/linux-${KERNEL_VERSION}/certs/ctf_signing_key.pem \
    make -j"$(nproc)" bindeb-pkg LOCALVERSION=-ctfhardened

# Package output
RUN mkdir -p /out && cp /build/linux-*.deb /out/

CMD ["sh", "-c", "ls -lh /out && echo 'Extract packages with: docker cp <container>:/out ./out'"]

FROM scratch AS export
COPY --from=0 /out /