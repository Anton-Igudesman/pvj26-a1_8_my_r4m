"""
linuxharden - one-shot: SSH into a Linux box, push the precompiled hardened
kernel, run the hardening setup (self-heal reboot service, module signing), set
journald + remount read-only after the fix, then reboot and verify.

IMPORTANT PvJ RULE: firewalls are NOT allowed. This cartridge must never add
firewall rules. Hardening here = hardened kernel + module signing + backdoor
purge + integrity/read-only + resilient access. Availability must be preserved.

SSH uses paramiko (install with the [ssh] extra). Steps are ordered so we never
lock ourselves out and never break a scored service.
"""
from __future__ import annotations

import os

from ..cartridge import Cartridge, CartridgeError
from ..ssh import connect_with_retry


class LinuxHarden(Cartridge):
    NAME = "linuxharden"
    DESCRIPTION = "push hardened kernel + run hardening/self-heal, then reboot (no firewall)"

    def _step(self, session, host, label, cmd, timeout=300):
        """Run a command and record the outcome on the device's notes."""
        rc, out, err = session.run(cmd, timeout)
        self._note(host, label, "ok" if rc == 0 else f"rc={rc}")
        return rc, out, err

    def _note(self, host, step, detail):
        """Append a step record to the device's notes."""
        dev = self.ctx.operation.find_device(host)
        if dev:
            dev.notes = (dev.notes + f"\n[harden] {step}: {detail}").strip()

    def run(self, target=None, user="root", password=None, key_file=None, **kwargs):
        cfg, log = self.ctx.config, self.ctx.log
        host = target or kwargs.get("host")
        if not host:
            raise CartridgeError("linuxharden needs target=<ip>")
        user, password, key_file = self.ctx.resolve_creds(host, user, password, key_file)
        tarball = cfg.get("kernel", "toolkit_tarball", "./ctf-blue-team.tar.gz")
        pubkey = cfg.get("access", "team_pubkey")
        remote_dir = "/opt/ctf"

        if not os.path.exists(tarball):
            raise CartridgeError(f"toolkit tarball missing: {tarball} (run stagectf)")

        log.info(f"linuxharden: connecting to {host}")
        session = connect_with_retry(host, user, password, key_file, log=log)
        try:
            if not session.is_elevated:
                raise CartridgeError(
                    f"linuxharden: no root/sudo access on {host} as {user}")

            # 1) our key first — never get locked out
            if pubkey:
                session.run("mkdir -p /root/.ssh && chmod 700 /root/.ssh")
                sftp = session.open_sftp()
                with sftp.file("/tmp/team.pub", "w") as f:
                    f.write(pubkey + "\n")
                sftp.close()
                self._step(session, host, "key",
                           "cat /tmp/team.pub >> /root/.ssh/authorized_keys && "
                           "sort -u /root/.ssh/authorized_keys -o /root/.ssh/authorized_keys && "
                           "chmod 600 /root/.ssh/authorized_keys")

            # 2) upload + unpack the toolkit
            log.info(f"linuxharden: uploading toolkit to {host}")
            sftp = session.open_sftp()
            sftp.put(tarball, "/tmp/ctf-toolkit.tgz")
            sftp.close()
            rc, _o, e = self._step(session, host, "toolkit",
                                   f"mkdir -p {remote_dir} && "
                                   f"tar xzf /tmp/ctf-toolkit.tgz -C {remote_dir} "
                                   f"--strip-components=1 && "
                                   f"find {remote_dir} -name '*.sh' -exec chmod +x {{}} +")
            if rc != 0:
                raise CartridgeError(f"toolkit unpack failed: {e}")

            # 3) purge backdoors + baseline hardening WITHOUT firewall.
            #    harden.sh supports --no-firewall (PvJ: firewalls are disallowed).
            log.info(f"linuxharden: running hardening (no firewall) on {host}")
            _rc_scan, scan_out, _ = self._step(
                session, host, "scan",
                f"{remote_dir}/detect/backdoor-scan.sh 2>&1 || true")
            if scan_out.strip():
                self._note(host, "scan-output", scan_out.strip()[:500])
            self._step(session, host, "lockdown",
                       f"{remote_dir}/respond/lockdown.sh --key-file /tmp/team.pub --apply "
                       f"--readonly immutable || true", timeout=300)
            self._step(session, host, "harden",
                       f"{remote_dir}/harden/harden.sh --apply --no-firewall || true", timeout=300)

            # 5) resilient access + self-heal reboot service (survives red team)
            self._step(session, host, "self-heal",
                       f"{remote_dir}/boot-selfharden/install.sh {remote_dir} "
                       f"--key-file /tmp/team.pub "
                       f"--alt-port {cfg.get('access','alt_port','2222')} || true", timeout=180)

            # 6) push the precompiled hardened kernel (portable installer picks the
            #    right initramfs/bootloader for whatever distro this is)
            kernel_version = kwargs.get("kernel_version", "")
            rc, avail_out, _e = session.run(
                f"ls {remote_dir}/kernel/portable/out/ctf-kernel-*.tar.* 2>/dev/null")
            avail = [l.strip() for l in avail_out.strip().splitlines() if l.strip()]
            if avail:
                log.info(f"linuxharden: available kernels: "
                         f"{', '.join(os.path.basename(k) for k in avail)}")
            if kernel_version:
                ls_pattern = f"ctf-kernel-{kernel_version}*.tar.*"
                log.info(f"linuxharden: selecting kernel version {kernel_version}")
            else:
                ls_pattern = "ctf-kernel-*.tar.*"
            rc, o, _e = session.run(
                f"ls {remote_dir}/kernel/portable/out/{ls_pattern} 2>/dev/null"
                f" | sort -V | tail -1")
            kimg = o.strip()
            if kimg:
                log.info(f"linuxharden: installing {os.path.basename(kimg)}")
                self._step(session, host, "kernel",
                           f"{remote_dir}/kernel/portable/install-kernel.sh {kimg} || true",
                           timeout=600)
            else:
                log.warning(
                    "linuxharden: no kernel tarballs in toolkit — "
                    "run stagectf after placing kernels in prebuilt-kernels/")
                self._note(host, "kernel", "no precompiled kernel, attempting modsign")
                try:
                    from .modsign import ModSign
                    ms = ModSign(self.ctx)
                    ms.load()
                    ms.sign_all(session, host)
                    ms.enforce(session, host)
                    self._note(host, "modsign-fallback", "ok")
                except Exception as e:
                    log.warning(f"linuxharden: modsign fallback failed: {e}")
                    self._note(host, "modsign-fallback", f"failed: {e}")

            # 7) baseline AFTER hardening — boxes arrive pre-compromised by red
            #    team, so baselining before cleanup would snapshot their backdoors.
            #    Runs in background so it doesn't block the reboot.
            self._make_baseline_bg(session, host, remote_dir)

            # 8) journald persistent + reboot into the hardened kernel; the
            #    self-harden service re-cleans + remounts read-only on the way up.
            session.run("mkdir -p /var/log/journal && systemd-tmpfiles --create --prefix "
                        "/var/log/journal 2>/dev/null; systemctl restart systemd-journald || true")
            self.ctx.operation and self._mark_device(host)

            if kwargs.get("reboot", True):
                log.info(f"linuxharden: rebooting {host} into hardened kernel")
                session.run("nohup sh -c 'sleep 2; systemctl reboot || reboot' "
                            ">/dev/null 2>&1 &", timeout=10)
                self._note(host, "reboot", "initiated")
            return {"host": host, "kernel_pushed": bool(kimg),
                    "rebooted": kwargs.get("reboot", True)}
        finally:
            session.close()

    def _make_baseline_bg(self, session, host, remote_dir):
        """Fire-and-forget baseline save/diff — runs in background on the remote host."""
        dev = self.ctx.operation.find_device(host)
        baseline_path = "/root/km11-baseline"
        has_baseline = dev and "baseline: saved" in (dev.notes or "")

        if has_baseline:
            self.ctx.log.info(f"linuxharden: baseline diff (background) on {host}")
            session.run(
                f"nohup {remote_dir}/detect/make-baseline.sh diff {baseline_path} "
                f"> /tmp/km11-baseline-diff.log 2>&1 &", timeout=10)
        else:
            self.ctx.log.info(f"linuxharden: baseline save (background) on {host}")
            session.run(
                f"nohup {remote_dir}/detect/make-baseline.sh save {baseline_path} "
                f"> /dev/null 2>&1 &", timeout=10)
            self._note(host, "baseline", "saved")

    def verify(self, target=None, user="root", password=None, key_file=None, **kwargs) -> dict:
        """Post-reboot verification: SSH key, hardened kernel, scored services."""
        host = target or kwargs.get("host")
        if not host:
            raise CartridgeError("verify needs target=<ip>")
        user, password, key_file = self.ctx.resolve_creds(host, user, password, key_file)

        result = {"host": host, "ssh": False, "kernel": False,
                  "services": {}, "success": False}

        try:
            session = connect_with_retry(
                host, user, password, key_file, log=self.ctx.log,
                retries=kwargs.get("retries", 5),
                backoff=kwargs.get("backoff", 10))
        except Exception as e:
            self.ctx.log.warning(f"linuxharden verify: cannot reach {host}: {e}")
            self._note(host, "verify", f"ssh failed: {e}")
            return result

        try:
            result["ssh"] = True

            _rc, uname_out, _ = session.run("uname -r")
            kernel = uname_out.strip()
            result["kernel"] = "-ctfhardened" in kernel
            if not result["kernel"]:
                self.ctx.log.warning(
                    f"linuxharden verify: {host} running {kernel}, expected -ctfhardened")

            dev = self.ctx.operation.find_device(host)
            checked_ports: set[int] = set()
            if dev:
                for svc in dev.services:
                    if not svc.scored:
                        continue
                    port = int(svc.port)
                    checked_ports.add(port)
                    _rc, out, _ = session.run(f"ss -tlnH sport = :{port}")
                    up = bool(out.strip())
                    result["services"][f"{port}/{svc.proto}"] = up
                    if not up:
                        self.ctx.log.warning(
                            f"linuxharden verify: scored {port}/{svc.proto} DOWN on {host}")

            global_ports = self.ctx.config.list("network", "scored_ports")
            for p in global_ports:
                port = int(p)
                if port in checked_ports:
                    continue
                _rc, out, _ = session.run(f"ss -tlnH sport = :{port}")
                up = bool(out.strip())
                if up:
                    result["services"][f"{port}/tcp"] = True

            all_up = all(result["services"].values()) if result["services"] else True
            result["success"] = result["ssh"] and result["kernel"] and all_up

            status = "PASS" if result["success"] else "FAIL"
            self._note(host, "verify", status)
        finally:
            session.close()

        return result

    def _mark_device(self, host):
        dev = self.ctx.operation.find_device(host)
        if dev:
            dev.hardened = True
            dev.touch()
