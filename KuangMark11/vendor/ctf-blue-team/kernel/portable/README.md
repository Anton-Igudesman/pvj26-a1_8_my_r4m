# Portable kernel — build once, push to any distro

For when you don't know in advance which distro Gold Team hands you (Arch,
Debian, Fedora, something obscure). **The kernel binary is distro-agnostic; only
the packaging + initramfs + bootloader glue is distro-specific.** So build one
hardened kernel and adapt at install time.

## Why a bare tarball bricks a box (and how we avoid it)

Dropping just a `bzImage` in `/boot` panics the box with **"unable to mount root
fs"** because:
1. the disk-controller/root-fs drivers for *that* machine aren't available at
   mount time (on a VM that's almost always **virtio**), and
2. the initramfs wasn't regenerated, and
3. the bootloader wasn't told about the new kernel.

We fix all three:
- **(1) is solved at build time** — `builtin-drivers.config` compiles virtio,
  NVMe, AHCI, ext4/xfs/btrfs, and dm/LVM *into* the kernel (`=y`). The kernel can
  then mount root with **no initramfs at all**, so you don't depend on each
  distro's initramfs generator. This is the key to "push anywhere."
- **(2) and (3) are solved at install time** — `install-kernel.sh` detects the
  distro and runs the right initramfs tool (`mkinitcpio`/`dracut`/
  `update-initramfs`) and bootloader update (`update-grub`/`grub-mkconfig`/
  `grub2-mkconfig`/`kernel-install`).

## Workflow (recommended)

Build the tarball once, on your machine with Docker:
```bash
cd kernel/portable
./build-portable.sh 6.6.30            # -> out/ctf-kernel-6.6.30-ctfhardened.tar.zst
```

Then for every box you get, regardless of distro:
```bash
scp out/ctf-kernel-*.tar.zst install-kernel.sh root@TARGET:/root/
ssh root@TARGET 'bash /root/install-kernel.sh /root/ctf-kernel-*.tar.zst'
# reboot, pick the new "CTF Hardened" entry; old kernel stays as fallback
```

The installer:
- lays down `vmlinuz`, `System.map`, `config`, and the **pre-signed** modules
  tree (they're signed with your key at build time — no re-signing on target),
- regenerates the initramfs with whatever tool the box has,
- adds a bootloader entry **alongside** the existing kernel (your safety net),
- never reboots and never deletes the running kernel.

> Keep the old kernel in the menu until the new one is proven on that box. If the
> new kernel won't boot, select the old entry and you've lost nothing.

## About Arch (since you asked)

You do **not** need to learn `makepkg`/PKGBUILD. Arch's "native" path is a
`.pkg.tar.zst` built from a PKGBUILD, with `mkinitcpio` for the initramfs and
usually GRUB or systemd-boot. The portable tarball sidesteps all of that: it just
drops files into `/boot` and `/lib/modules` and calls `mkinitcpio` +
`grub-mkconfig`, which is exactly what an Arch kernel package's install hook does
anyway. `install-kernel.sh` already handles Arch.

## Alternative: per-distro native packages (more "correct", more work)

If you'd rather ship real packages (so the package manager tracks files and runs
the distro's kernel hooks automatically), build a matrix instead of one tarball.
Pattern — a Dockerfile that takes a `DISTRO` build-arg and switches base image +
packaging target:

| DISTRO | base image        | package target        | output            |
|--------|-------------------|-----------------------|-------------------|
| debian | `debian:bookworm` | `make bindeb-pkg`     | `.deb`            |
| fedora | `fedora:40`       | `make rpm-pkg`        | `.rpm`            |
| arch   | `archlinux:base-devel` | `makepkg` (PKGBUILD) | `.pkg.tar.zst` |

```bash
for d in debian fedora arch; do
  docker build -f Dockerfile.matrix --build-arg DISTRO=$d \
    --build-arg KERNEL_VERSION=6.6.30 -t ctf-kernel-$d .
done
```
Each stage merges `hardened.config` + `builtin-drivers.config` the same way; only
the packaging step differs. Downside: you build N times and maintain N packaging
recipes. For "unknown distro under time pressure," the single portable tarball is
the better bet — one build, one artifact, adapts on landing.

## Gotchas

- **Architecture must match.** An x86_64 build won't boot an arm64 box. If any
  targets are arm64, build a second tarball with an arm64 cross-compile (or on an
  arm64 builder). `install-kernel.sh` refuses nothing here — check `uname -m`.
- **Secure Boot.** If a target enforces Secure Boot, your unsigned *kernel image*
  won't load until you enroll your key via MOK (`mokutil --import`, see
  `../module-signing/enforce-signing.sh mok`). Module signing (inside the kernel)
  is separate from kernel-image signing (Secure Boot).
- **LVM/encrypted root** still needs a working initramfs even with built-in
  drivers, because unlocking/assembling happens in userspace. The installer
  builds one when a generator is present; if none is present it warns you not to
  reboot.
