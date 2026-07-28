"""
modsign - enforce kernel module signing on a target's existing distro kernel.

Fallback path when no precompiled hardened kernel is available: push our signing
key + enforce-signing.sh and sign all loaded modules with our key, then add the
module.sig_enforce boot parameter so only signed modules can load.

SSH uses paramiko (install with the [ssh] extra). Like linuxharden, the signing
key is never interpolated into shell commands — paths are our own constants.
"""
from __future__ import annotations

import os

from ..cartridge import Cartridge, CartridgeError
from ..ssh import connect


class ModSign(Cartridge):
    NAME = "modsign"
    DESCRIPTION = "sign kernel modules + enforce loading policy on distro kernels (no firewall)"

    def _note(self, host, step, detail):
        dev = self.ctx.operation.find_device(host)
        if dev:
            dev.notes = (dev.notes + f"\n[modsign] {step}: {detail}").strip()

    def _upload_assets(self, session, host):
        """Push enforce-signing.sh + signing key to /opt/ctf/modsign on the target."""
        cfg = self.ctx.config
        toolkit_dir = cfg.get("kernel", "toolkit_dir", "./vendor/ctf-blue-team")
        script = os.path.join(toolkit_dir, "kernel", "module-signing", "enforce-signing.sh")
        signing_key = cfg.get(
            "kernel", "signing_key",
            os.path.join(toolkit_dir, "kernel", "module-signing", "ctf_signing_key.pem"),
        )

        if not os.path.isfile(script):
            raise CartridgeError(f"enforce-signing.sh not found: {script}")
        if not os.path.isfile(signing_key):
            raise CartridgeError(f"signing key not found: {signing_key}")

        remote_dir = "/opt/ctf/modsign"
        session.run(f"mkdir -p {remote_dir}")
        sftp = session.open_sftp()
        sftp.put(script, f"{remote_dir}/enforce-signing.sh")
        sftp.put(signing_key, f"{remote_dir}/ctf_signing_key.pem")
        sftp.close()
        session.run(f"chmod +x {remote_dir}/enforce-signing.sh")
        self.ctx.log.info(f"modsign: uploaded assets to {host}:{remote_dir}")
        return remote_dir

    def sign_all(self, session, host):
        """Sign every .ko under /lib/modules on the target."""
        remote_dir = self._upload_assets(session, host)
        rc, out, err = session.run(f"{remote_dir}/enforce-signing.sh sign-all", timeout=600)
        status = "ok" if rc == 0 else f"rc={rc}"
        self._note(host, "sign-all", status)
        self.ctx.log.info(f"modsign sign-all on {host}: {status}")
        return rc, out, err

    def enforce(self, session, host):
        """Add module.sig_enforce=1 to the boot command line."""
        remote_dir = "/opt/ctf/modsign"
        rc, out, err = session.run(f"{remote_dir}/enforce-signing.sh enforce")
        status = "ok" if rc == 0 else f"rc={rc}"
        self._note(host, "enforce", status)
        self.ctx.log.info(f"modsign enforce on {host}: {status}")
        return rc, out, err

    def mok(self, session, host):
        """Enroll our certificate via MOK for Secure Boot."""
        remote_dir = "/opt/ctf/modsign"
        rc, out, err = session.run(f"{remote_dir}/enforce-signing.sh mok")
        status = "ok" if rc == 0 else f"rc={rc}"
        self._note(host, "mok", status)
        self.ctx.log.info(f"modsign mok on {host}: {status}")
        return rc, out, err

    def run(self, target=None, user="root", password=None, key_file=None, **kwargs):
        host = target or kwargs.get("host")
        if not host:
            raise CartridgeError("modsign needs target=<ip>")
        mode = kwargs.get("mode", "sign-all")
        user, password, key_file = self.ctx.resolve_creds(host, user, password, key_file)

        self.ctx.log.info(f"modsign: connecting to {host} (mode={mode})")
        session = connect(host, user, password, key_file, log=self.ctx.log)
        try:
            result = {"host": host, "mode": mode}
            if mode in ("sign-all", "full"):
                rc, _o, _e = self.sign_all(session, host)
                result["sign_all"] = rc == 0
            if mode in ("enforce", "full"):
                rc, _o, _e = self.enforce(session, host)
                result["enforce"] = rc == 0
            if mode == "mok":
                rc, _o, _e = self.mok(session, host)
                result["mok"] = rc == 0
            return result
        finally:
            session.close()
