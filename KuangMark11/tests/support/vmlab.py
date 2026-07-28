"""
tests.support.vmlab - Docker + VirtualBox harness for the kernel integration
tests. Implements the contract consumed by tests/test_integration_kernel.py:

  build_portable_kernel(version, out_dir) -> Path
  tar_names(path) -> list[str]
  import_vm(distro) -> VM
  VM.start() / VM.wait_for_ssh(timeout) -> bool
  VM.push_and_install_kernel(kernel_path)
  VM.reboot()
  VM.ssh(cmd) -> str
  VM.destroy()

Base images: ubuntu (cloud image OVA), archlinux (Vagrant cloud), rocky (generic
cloud). Downloaded once and cached under ~/.cache/vmlab/. Each test gets a fresh
snapshot so state doesn't leak between runs.
"""
from __future__ import annotations

import glob
import hashlib
import os
import shutil
import socket
import subprocess
import tarfile
import time
from pathlib import Path

TOOLKIT_KERNEL_PORTABLE = (
    Path(__file__).resolve().parents[2] / "vendor" / "ctf-blue-team" / "kernel" / "portable"
)

CACHE_DIR = Path(os.environ.get("VMLAB_CACHE", Path.home() / ".cache" / "vmlab"))

CLOUD_IMAGES: dict[str, dict] = {
    "ubuntu": {
        "url": "https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.ova",
        "format": "ova",
        "user": "ubuntu",
    },
    "archlinux": {
        "url": "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2",
        "format": "qcow2",
        "user": "arch",
    },
    "rocky": {
        "url": "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2",
        "format": "qcow2",
        "user": "rocky",
    },
}

SSH_PORT_BASE = 22200


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop("timeout", 300), **kw)


def _free_port(start: int = SSH_PORT_BASE) -> int:
    for p in range(start, start + 100):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    raise RuntimeError("no free port found for VM SSH forwarding")


def build_portable_kernel(version: str, out_dir: Path) -> Path:
    """Build the hardened portable kernel via the toolkit's build-portable.sh."""
    if not shutil.which("docker"):
        raise RuntimeError("docker is required to build portable kernels")

    script = TOOLKIT_KERNEL_PORTABLE / "build-portable.sh"
    if not script.is_file():
        raise FileNotFoundError(f"build script not found: {script}")

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    existing = glob.glob(str(out_dir / f"ctf-kernel-{version}*.tar.*"))
    if existing:
        return Path(existing[0])

    cp = _run([str(script), version, str(out_dir)], timeout=1800)
    if cp.returncode != 0:
        raise RuntimeError(f"kernel build failed (rc={cp.returncode}): {cp.stderr[:500]}")

    produced = glob.glob(str(out_dir / f"ctf-kernel-{version}*.tar.*"))
    if not produced:
        raise RuntimeError("build completed but no tarball found")
    return Path(produced[0])


def tar_names(path: Path) -> list[str]:
    """List names inside a kernel tarball (handles zstd)."""
    mode = "r:zst" if str(path).endswith(".zst") else "r:*"
    try:
        with tarfile.open(path, mode) as t:
            return t.getnames()
    except Exception:
        out = _run(["tar", "-tf", str(path)])
        return out.stdout.splitlines()


def _download(url: str, dest: Path) -> Path:
    """Download a file if not already cached."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    tool = "curl" if shutil.which("curl") else "wget"
    if tool == "curl":
        _run(["curl", "-fSL", "-o", str(dest), url], timeout=1800)
    else:
        _run(["wget", "-q", "-O", str(dest), url], timeout=1800)
    if not dest.exists():
        raise RuntimeError(f"download failed: {url}")
    return dest


def _vbox(*args: str, timeout: int = 120) -> str:
    cp = _run(["VBoxManage", *args], timeout=timeout)
    if cp.returncode != 0:
        raise RuntimeError(f"VBoxManage {args[0]} failed: {cp.stderr[:300]}")
    return cp.stdout


def _convert_qcow2_to_vdi(qcow2: Path, vdi: Path) -> Path:
    """Convert qcow2 to VDI format for VirtualBox."""
    if vdi.exists():
        return vdi
    _run(["qemu-img", "convert", "-f", "qcow2", "-O", "vdi", str(qcow2), str(vdi)],
         timeout=600)
    if not vdi.exists():
        raise RuntimeError(f"qcow2->vdi conversion failed for {qcow2}")
    return vdi


class VM:
    """A VirtualBox VM managed for integration testing."""

    def __init__(self, distro: str, name: str, ssh_port: int, user: str = "root"):
        self.distro = distro
        self.name = name
        self.ssh_port = ssh_port
        self.user = user
        self._key_path: str | None = None

    def start(self) -> None:
        _vbox("startvm", self.name, "--type", "headless")

    def wait_for_ssh(self, timeout: int = 300) -> bool:
        """Poll until SSH is reachable on the forwarded port."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.ssh_port), timeout=5):
                    time.sleep(2)
                    return True
            except OSError:
                time.sleep(3)
        return False

    def ssh(self, cmd: str) -> str:
        """Run a command on the VM over SSH; returns stdout."""
        ssh_cmd = [
            "ssh", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=10",
            "-p", str(self.ssh_port),
        ]
        if self._key_path:
            ssh_cmd += ["-i", self._key_path]
        ssh_cmd += [f"{self.user}@127.0.0.1", cmd]
        cp = _run(ssh_cmd, timeout=120)
        return cp.stdout

    def push_and_install_kernel(self, kernel_path: Path) -> None:
        """SCP the kernel tarball to the VM and run the portable installer."""
        scp_cmd = [
            "scp", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-P", str(self.ssh_port),
        ]
        if self._key_path:
            scp_cmd += ["-i", self._key_path]
        scp_cmd += [str(kernel_path), f"{self.user}@127.0.0.1:/tmp/kernel.tar.zst"]
        _run(scp_cmd, timeout=120)

        install_script = TOOLKIT_KERNEL_PORTABLE / "install-kernel.sh"
        if install_script.is_file():
            scp_script = list(scp_cmd)
            scp_script[-1] = f"{self.user}@127.0.0.1:/tmp/install-kernel.sh"
            scp_script[-2] = str(install_script)
            _run(scp_script, timeout=60)
            self.ssh("chmod +x /tmp/install-kernel.sh && /tmp/install-kernel.sh /tmp/kernel.tar.zst")
        else:
            self.ssh(
                "mkdir -p /tmp/kernel && "
                "tar xf /tmp/kernel.tar.zst -C /tmp/kernel && "
                "cp /tmp/kernel/boot/vmlinuz-* /boot/ && "
                "cp -r /tmp/kernel/lib/modules/* /lib/modules/ && "
                "update-grub 2>/dev/null || grub2-mkconfig -o /boot/grub2/grub.cfg 2>/dev/null || true"
            )

    def reboot(self) -> None:
        try:
            self.ssh("nohup sh -c 'sleep 1; reboot' >/dev/null 2>&1 &")
        except Exception:
            pass
        time.sleep(5)

    def destroy(self) -> None:
        """Power off and unregister+delete the VM."""
        try:
            _vbox("controlvm", self.name, "poweroff", timeout=30)
        except Exception:
            pass
        time.sleep(2)
        try:
            _vbox("unregistervm", self.name, "--delete", timeout=60)
        except Exception:
            pass


def _vm_name(distro: str) -> str:
    return f"km11-test-{distro}-{hashlib.sha256(distro.encode()).hexdigest()[:8]}"


def import_vm(distro: str) -> VM:
    """Download the official base image for `distro`, import into VirtualBox,
    set up SSH port forwarding, and return a VM ready to start."""
    if distro not in CLOUD_IMAGES:
        raise ValueError(f"unknown distro: {distro} (supported: {list(CLOUD_IMAGES)})")

    info = CLOUD_IMAGES[distro]
    url = info["url"]
    fmt = info["format"]
    user = info["user"]
    name = _vm_name(distro)
    ssh_port = _free_port()

    img_name = url.rsplit("/", 1)[-1]
    img_path = _download(url, CACHE_DIR / img_name)

    try:
        _vbox("unregistervm", name, "--delete", timeout=30)
    except Exception:
        pass

    if fmt == "ova":
        _vbox("import", str(img_path), "--vsys", "0", "--vmname", name, timeout=300)
    elif fmt == "qcow2":
        vdi_path = img_path.with_suffix(".vdi")
        _convert_qcow2_to_vdi(img_path, vdi_path)
        _vbox("createvm", "--name", name, "--ostype", "Linux_64", "--register")
        _vbox("modifyvm", name, "--memory", "2048", "--cpus", "2")
        _vbox("storagectl", name, "--name", "SATA", "--add", "sata",
              "--controller", "IntelAhci")
        _vbox("storageattach", name, "--storagectl", "SATA", "--port", "0",
              "--device", "0", "--type", "hdd", "--medium", str(vdi_path))
    else:
        raise ValueError(f"unsupported image format: {fmt}")

    _vbox("modifyvm", name, "--natpf1", f"guestssh,tcp,,{ssh_port},,22")

    vm = VM(distro, name, ssh_port, user)
    return vm
