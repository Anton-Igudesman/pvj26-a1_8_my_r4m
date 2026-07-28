# Blue Team CTF — Standard Operating Procedures

A runbook for defending a box the red team has (or will) backdoor. Work
top-to-bottom on a fresh box; jump to the relevant section during the match.

> **Golden rules**
> 1. **Get your own access first**, before you break anything.
> 2. **Snapshot before you change** — you can't detect drift without a baseline.
> 3. **Back up before you delete** — every script here backs up; keep those backups.
> 4. **Don't reboot into a broken state** — test sshd config before restarting, keep a console/OOB session open.

---

## 0. First 15 minutes (do these in order)

| # | Action | Command |
|---|--------|---------|
| 1 | Open a **second** root session and keep it open (never close your lifeline). | (separate terminal) |
| 2 | Install your team key + admin user, don't touch anything else yet. | `sudo ./respond/lockdown.sh --key-file team.pub` *(dry run first)* then `--apply` |
| 3 | Snapshot known state for later diffing. | `sudo ./detect/make-baseline.sh save /root/baseline` |
| 4 | Full read-only scan; save the output. | `sudo ./detect/backdoor-scan.sh \| tee /root/scan-t0.log` |
| 5 | Change **all** passwords, including root and service accounts. | `passwd`, `passwd <user>` |
| 6 | Stand up the self-healing access watchdog + alt sshd. | `sudo ./respond/resilient-access.sh --key-file team.pub --alt-port 2222 --apply` |
| 7 | Baseline firewall + sysctl hardening. | `sudo ./harden/harden.sh --apply --team-subnet <your/cidr>` |
| 8 | Now start removing the backdoors you found in step 4. | see §3 |

Keep `scan-t0.log`. Re-run the scanner every 10–15 min and **diff** against it —
new `[!]` lines are the red team's fresh moves.

---

## 1. Tool reference

### `detect/backdoor-scan.sh` (read-only)
Never changes the system. Hunts LD_PRELOAD hooks, kernel module anomalies, rogue
accounts, SSH keys/config, cron/systemd/at persistence, shell-rc/alias tricks,
boot/init and udev persistence, SUID/capabilities, listeners, suspicious
processes, immutable files, and web shells. Run it repeatedly; `tee` the output.

### `detect/make-baseline.sh {save|diff}`
`save` writes hashes of `/bin /sbin /usr /lib /etc /boot`, plus copies of key
config, SUID list, listeners, modules and units. `diff` re-collects and shows
exactly what changed. This catches replaced binaries and quiet config edits the
scanner's heuristics might miss.

### `respond/lockdown.sh` (dry-run by default; `--apply` to act)
Claims access (your key on root + a `bluadmin` user), removes `/etc/ld.so.preload`
and `LD_*` injections, drops a hardened `sshd_config`, strips foreign
`authorized_keys` (keeping yours), quarantines beacon-looking cron/systemd units,
then optionally locks the filesystem:
- `--readonly immutable` — `chattr +i` critical files (**recommended**, reversible).
- `--readonly remount` — remount `/` read-only (aggressive; can break services).

Everything removed is copied to `/root/ctf-backup-<timestamp>` first.

### `respond/resilient-access.sh` (`--apply` to act)
Three independent ways back in:
- **Watchdog** (`ctf-restore.timer`, every 60 s) restores your key + hardened
  sshd from an immutable golden copy in `/var/lib/ctf-gold` and restarts sshd if
  it's down.
- **Alt sshd** on `--alt-port` (own service, auto-restart) survives edits to the
  main sshd.
- **Reverse tunnel** (`--tunnel user@jump:port`) to a jump host *you* control, so
  you can reach the box even if inbound gets firewalled. Needs your own jump host.

### `harden/harden.sh` (dry-run by default; `--apply`)
sysctl hardening, default-deny firewall (allow SSH from `--team-subnet`), locks
unused/empty-password accounts, disables commonly-abused services, installs
auditd tamper rules, enables fail2ban if present.

### `kernel/` (see §5)
Dockerfile + config to build a hardened, module-signing-enforced kernel;
`module-signing/` to create your signing key and enforce signatures.

---

## 2. How to hunt each backdoor class by hand

The scanner automates this, but know what it's looking at so you can verify.

**LD_PRELOAD / loader hooks** — the most common userland rootkit.
```bash
cat /etc/ld.so.preload 2>/dev/null          # should not exist
grep -R LD_PRELOAD /etc/environment /etc/profile* /etc/*.bashrc 2>/dev/null
for p in /proc/[0-9]*; do tr '\0' '\n' < $p/environ 2>/dev/null | grep -q LD_PRELOAD && echo "$p"; done
```
Remove the file / env line, then **restart the affected service** (the hook is
loaded into running processes until they restart).

**Kernel modules / LKM rootkits.**
```bash
cat /proc/sys/kernel/tainted                 # non-zero => out-of-tree module
lsmod | while read m _; do modinfo "$m" >/dev/null 2>&1 || echo "no-file: $m"; done
```
A loaded module with no backing file is a red flag. Real fix = the signed kernel
in §5 (unsigned modules won't load at all).

**Rogue accounts / sudo.**
```bash
awk -F: '$3==0 && $1!="root"' /etc/passwd    # extra UID-0 users
awk -F: '$2==""' /etc/shadow                 # empty passwords
grep -R NOPASSWD /etc/sudoers /etc/sudoers.d/
```

**SSH.** Enumerate `authorized_keys` for **every** user (red team loves
`/home/*/.ssh`). Watch for `command=`/`from=` entries (callbacks), and for
`AuthorizedKeysCommand`, `ForceCommand`, `PermitUserEnvironment yes`, or `Match`
blocks in `sshd_config` / `sshd_config.d/*`.

**Scheduled tasks.** `/etc/cron*`, per-user crontabs (`/var/spool/cron*`), `atq`,
and `systemctl list-timers`. Look for `curl|wget|nc|/dev/tcp|base64 -d|/tmp`.

**Shell rc / aliases.** Malicious `alias ls=`, `alias ps=` hide files/processes;
`/dev/tcp` or `curl … | bash` in `/etc/profile.d/*`, `~/.bashrc`, etc.

**Boot/init/udev.** `/etc/rc.local`, `/etc/init.d/*`, udev `RUN+=` rules.

**Replaced binaries.** Trust the baseline hash diff over `ls`; a trojaned `ps`
or `ss` will lie to you. Cross-check with `/proc` directly and busybox if unsure.

**Reverse shells / beacons.** `ss -tulpn` for unexpected listeners; established
outbound to odd ports; processes whose `/proc/PID/exe` is `(deleted)` or lives in
`/tmp`, `/dev/shm`, `/run`.

---

## 3. Removal order (avoid re-infection)

1. **Cut new inbound**: firewall to default-deny except your team subnet (§harden).
2. **Kill the loader hook** (`ld.so.preload`, `LD_*`) and restart affected daemons.
3. **Remove persistence** so it can't respawn: cron, systemd units/timers, rc,
   udev, authorized_keys, PAM edits.
4. **Kill live implants**: suspicious processes (note the port/PID from the scan).
5. **Restore trusted binaries** from packages if hashes changed:
   `apt-get install --reinstall <pkg>` / `dnf reinstall <pkg>`.
6. **Re-scan** and **diff the baseline**. Repeat until clean.
7. **Lock it down**: `--readonly immutable`, then the signed kernel.

> Do 1–3 close together. If you remove a cron job but leave the beacon that
> re-adds it running, it comes right back.

---

## 4. Filesystem read-only strategy

Two approaches, pick per box:

- **Immutable files (recommended, reversible).** `chattr +i` on `/etc/passwd`,
  `/etc/shadow`, `sshd_config`, `authorized_keys`, `crontab`, PAM files. Nothing
  can modify them until you `chattr -i`. To edit later:
  `chattr -i FILE && edit && chattr +i FILE`. This is what `lockdown.sh
  --readonly immutable` does.
- **Full remount read-only (aggressive).** `mount -o remount,ro /`. Only works if
  nothing holds `/` open for write, and breaks services that write under `/`
  (logs, `/var`). Prep by ensuring `/var`, `/tmp`, `/run` are separate mounts or
  tmpfs. Revert: `mount -o remount,rw /`. Use only when you've moved writable
  state off the root FS.

> The watchdog from `resilient-access.sh` intentionally `chattr -i`'s, restores,
> and re-`chattr +i`'s your access files — so immutability protects you without
> locking *you* out.

---

## 5. Hardened kernel + module signing

**Why:** kernel-level backdoors (LKM rootkits, patched syscalls) beat userland
detection. A kernel that (a) is in **lockdown/confidentiality** mode and (b)
**only loads modules signed by your key** removes that whole attack class — the
red team can't insert a module, and can't read/patch kernel memory the easy ways.

**Build (on a machine with Docker + internet):**
```bash
cd kernel
./module-signing/generate-keys.sh        # make YOUR signing key (keep it secret)
./build.sh 6.6.30                        # build hardened kernel -> ./out/*.deb
```
`build.sh` bakes `ctf_signing_key.pem` into the kernel at
`CONFIG_MODULE_SIG_KEY`, with `CONFIG_MODULE_SIG_FORCE=y` — so a module that
isn't signed by that key **cannot load**, even as root.

**Install on the target:**
```bash
sudo dpkg -i out/linux-image-*.deb out/linux-headers-*.deb
sudo reboot           # keep an OOB/console session open in case boot fails
```
After reboot, confirm:
```bash
uname -r                              # ...-ctfhardened
cat /sys/kernel/security/lockdown     # [confidentiality] selected
dmesg | grep -i 'module verification' # enforcing
```

**If you can't rebuild the kernel** (no time/console), use the distro kernel path
in `module-signing/enforce-signing.sh`:
- `./enforce-signing.sh sign-all` — sign installed modules with your key.
- `./enforce-signing.sh mok` — enroll your cert (Secure Boot systems).
- `./enforce-signing.sh enforce` — add `module.sig_enforce=1 lockdown=confidentiality`
  to the boot params, then reboot.

**Signing an extra module later:**
```bash
kernel/module-signing/enforce-signing.sh sign /path/to/mymodule.ko
```

---

## 6. Common mistakes that lose points

- Closing your only session after breaking sshd. Always keep a lifeline open and
  `sshd -t` before restarting.
- Deleting the beacon's persistence but not the running process (it respawns).
- Trusting `ls`/`ps`/`ss` output on a box with a userland rootkit — use the
  baseline hash diff and `/proc`.
- Firewalling yourself out (lock the rule allowing your team subnet in *first*).
- `chattr +i` on a file a critical service must write (e.g. a log) — lock config,
  not runtime state.
- Forgetting per-user `authorized_keys` under `/home/*/.ssh` and service accounts.

---

## 7. Re-check loop (run every ~15 min)

```bash
sudo ./detect/backdoor-scan.sh | tee /root/scan-$(date +%s).log
sudo ./detect/make-baseline.sh diff /root/baseline
sudo systemctl status ctf-restore.timer sshd-ctf-alt.service --no-pager
```
Investigate every new `[!]` and every drift line. Rinse, repeat, hold the box.
