# =============================================================================
# Dockerfile - reproducible build of a HARDENED Linux kernel.
#
# Produces installable .deb packages with:
#   * KSPP hardening options (see hardened.config)
#   * kernel lockdown in confidentiality mode
#   * FORCED module signing using YOUR key (only your signed modules load)
#   * hardened compiler flags (stack protector strong, fortify, gcc plugins)
#
# BEFORE building:
#   1) cd kernel/module-signing && ./generate-keys.sh
#   2) cp module-signing/ctf_signing_key.pem ./ctf_signing_key.pem   (next to this Dockerfile)
#      # this key is SECRET — do not commit it anywhere
#
# Build:
#   docker build --build-arg KERNEL_VERSION=6.6.30 -t ctf-kernel .
# Extract the .deb packages:
#   docker create --name k ctf-kernel && docker cp k:/out ./out && docker rm k
# Install on target:
#   sudo dpkg -i out/linux-image-*.deb out/linux-headers-*.deb && sudo reboot
# =============================================================================
FROM debian:bookworm

ARG KERNEL_VERSION=6.6.30
ARG DEBIAN_FRONTEND=noninteractive
# Debian bookworm ships gcc-12; plugin dev must match the compiler.
ARG GCC_VER=12

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential fakeroot dpkg-dev \
      libncurses-dev bison flex libssl-dev libelf-dev bc \
      kmod cpio rsync wget xz-utils ca-certificates \
      gcc-${GCC_VER}-plugin-dev \
      dwarves zstd \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Fetch and unpack the kernel source
RUN MAJ=$(echo "${KERNEL_VERSION}" | cut -d. -f1) && \
    wget -q "https://cdn.kernel.org/pub/linux/kernel/v${MAJ}.x/linux-${KERNEL_VERSION}.tar.xz" && \
    tar -xf "linux-${KERNEL_VERSION}.tar.xz" && \
    rm "linux-${KERNEL_VERSION}.tar.xz"

WORKDIR /build/linux-${KERNEL_VERSION}

# Bring in our hardening fragment and the signing key
COPY hardened.config /build/hardened.config
# Signing key must be provided in the build context (see header). It is placed
# where CONFIG_MODULE_SIG_KEY expects it: certs/ctf_signing_key.pem
COPY ctf_signing_key.pem certs/ctf_signing_key.pem

# Base config from the running arch's defconfig, then merge our hardening on top,
# then resolve dependencies non-interactively.
RUN make defconfig && \
    ./scripts/kconfig/merge_config.sh -m .config /build/hardened.config && \
    make olddefconfig && \
    echo "==== effective hardening-relevant options ====" && \
    grep -E 'MODULE_SIG|LOCKDOWN|STACKPROTECTOR|FORTIFY|RANDSTRUCT|HARDENED_USERCOPY|INIT_ON_ALLOC' .config || true

# Harden compiler flags on top of what Kconfig sets, and build .deb packages.
# KCFLAGS adds belt-and-suspenders flags; most hardening comes from Kconfig.
RUN nproc && \
    KCFLAGS="-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fstack-clash-protection" \
    make -j"$(nproc)" bindeb-pkg LOCALVERSION=-ctfhardened

# Collect the resulting packages
RUN mkdir -p /out && cp /build/linux-*.deb /out/ && ls -lh /out

# Default: show what was produced
CMD ["sh", "-c", "ls -lh /out && echo 'Copy these out with: docker cp <container>:/out ./out'"]
