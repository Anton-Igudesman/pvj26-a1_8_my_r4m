# Boot-time self-hardening

Make a box **scan for backdoors and harden itself on every boot**, with no
`fdisk` and no spare partition. Two tiers — start with Tier 1.

## The key fact
`initramfs` is a cpio file, not a partition. You never repartition to use it, and
with `CONFIG_INITRAMFS_SOURCE` it compiles *into* the kernel image you already
push. But your real scripts (`harden.sh`, `backdoor-scan.sh`) need the mounted
real system + full userland, so they belong in an early **systemd oneshot**, not
in the initramfs. The initramfs is only useful here as a delivery mechanism that
plants those scripts before hand-off.

---

## Tier 1 — systemd oneshot (do this first; near-zero brick risk)

Everything runs on the real root, early in boot, before sshd/network exposure.
No initramfs surgery.

```bash
sudo boot-selfharden/install.sh /path/to/ctf-blue-team \
    --team-subnet 10.0.0.0/24 --key-file team.pub --alt-port 2222
# run it now without rebooting:
sudo systemctl start ctf-selfharden.service
journalctl -u ctf-selfharden -e
cat /var/log/ctf-selfharden.log
```

What it does each boot (`selfharden.sh`):
1. Restores the toolkit from an **immutable** golden copy at `/usr/lib/ctf-toolkit`
   (self-heals if red team deleted the working copy).
2. Runs the **read-only backdoor scan**, logging findings.
3. Runs `harden.sh --apply` (firewall/sysctl/accounts) using your team subnet.
4. Re-asserts **resilient access** (watchdog + alt sshd).
5. Optionally runs the destructive `lockdown.sh` purge — **off by default**
   (`DO_PURGE=1` in `/etc/ctf/selfharden.conf` to enable).

Config lives in `/etc/ctf/selfharden.conf`. To edit anything that was made
immutable: `chattr -i <file>`, edit, `chattr +i <file>`.

**To make it survive Gold Team handing you a fresh box:** bake the result into
your golden image, OR add the toolkit to your kernel `.deb` and call
`install.sh` from firstboot. Simplest reliable path for churning boxes:
run `install.sh` as the first thing you do on each new box (it's a few seconds).

---

## Tier 2 — payload baked into the kernel image (advanced, brick risk)

This is the "self-contained kernel that brings its own setup" you saw at work.
The toolkit is embedded in an initramfs compiled into the `bzImage`; on every
boot `initramfs/init` mounts the real root, plants the toolkit + enables the
service, then hands off. Because the payload lives inside the **signed** kernel,
red team can't strip it off disk — a reboot re-plants it.

> **WARNING**
> * `initramfs/init` becomes the kernel's first userspace program. If it can't
>   hand off to the real init, the box won't boot. It's written best-effort
>   (falls through / drops to a shell rather than hard-hang), but still:
> * It only handles a **plain ext4/xfs root** (`root=UUID=…` or `root=/dev/…`).
>   **LVM, encrypted, RAID, or network root → use Tier 1.**
> * **TEST IN A VM** before putting this on a scored box.

### Wiring it into the kernel build

1. Stage the initramfs contents (busybox + our payload). Example layout to feed
   to `CONFIG_INITRAMFS_SOURCE`:
   ```
   initramfs-root/
   ├── init                      (copy of boot-selfharden/initramfs/init, chmod +x)
   ├── bin/busybox               (static busybox; symlink sh, mount, cp, ln, switch_root, findfs, blkid, mountpoint...)
   └── ctf-payload/              (copy of the whole ctf-blue-team toolkit)
       ├── selfharden.sh
       ├── ctf-selfharden.service
       ├── detect/ harden/ respond/ ...
   ```
   Get a static busybox (`apt-get install busybox-static` then copy
   `/bin/busybox`) and create the applet symlinks it needs.

2. Point the kernel at it — add to `kernel/hardened.config`:
   ```
   CONFIG_BLK_DEV_INITRD=y
   CONFIG_INITRAMFS_SOURCE="/build/initramfs-root"
   CONFIG_INITRAMFS_COMPRESSION_GZIP=y
   CONFIG_DEVTMPFS=y
   CONFIG_DEVTMPFS_MOUNT=y
   ```

3. In `kernel/Dockerfile`, `COPY initramfs-root /build/initramfs-root` before the
   `make` step so the path in `CONFIG_INITRAMFS_SOURCE` exists at build time.
   The embedded initramfs is then part of the compiled (and signed) image.

4. Build, install the resulting `.deb`, set `root=UUID=… rootfstype=ext4` on the
   kernel command line (it usually already is), **and test in a VM**.

### Simpler middle ground (recommended over full Tier 2)
Skip the custom `/init` entirely. Ship the toolkit + `ctf-selfharden.service`
as **files inside the kernel `.deb`** (add them to the package staging in the
Dockerfile), so installing the kernel also lays down `/usr/lib/ctf-toolkit` and
the unit. You get "carried with the kernel push" and self-heal from an immutable
copy, with **none** of the initramfs brick risk. This is what most people
actually want when they say "bake it into the kernel."
