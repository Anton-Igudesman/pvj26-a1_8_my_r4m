"""
Heavy integration tests: build the hardened kernel with Docker, then push +
install it into a fresh VirtualBox VM of each target distro, reboot, and verify
the box comes back on the hardened kernel and is clean.

These are SLOW and need Docker + VirtualBox. They are marked `integration` and
auto-skip when the tooling or VM images aren't present, so the normal unit run
(and the 80% coverage gate) never depends on them.

Run explicitly with:   hatch run integration:kernel
The concrete VM driver (image download, import, ssh, reboot, verify) is provided
by tests/support/vmlab.py — see IMPLEMENTATION_PLAN.md §Testing for the contract.
"""
import shutil
import subprocess

import pytest

pytestmark = pytest.mark.integration

TARGET_DISTROS = ["ubuntu", "archlinux", "rocky"]  # rocky = RHEL-compatible


def _have(tool: str) -> bool:
    return shutil.which(tool) is not None


def _tool_ok(tool, *version_args) -> bool:
    if not _have(tool):
        return False
    try:
        subprocess.run([tool, *version_args], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=15, check=True)
        return True
    except Exception:
        return False


requires_docker = pytest.mark.skipif(
    not _tool_ok("docker", "info"), reason="docker not available/running")
requires_vbox = pytest.mark.skipif(
    not _tool_ok("VBoxManage", "--version"), reason="VirtualBox (VBoxManage) not available")


@requires_docker
def test_kernel_builds_in_docker(tmp_path):
    """Build one hardened, module-signing kernel tarball and assert artifacts."""
    vmlab = pytest.importorskip("tests.support.vmlab")
    out = vmlab.build_portable_kernel(version="6.6.30", out_dir=tmp_path)
    assert out.exists() and out.stat().st_size > 1_000_000
    # tarball must contain a vmlinuz and a signed modules tree
    names = vmlab.tar_names(out)
    assert any(n.startswith("boot/vmlinuz-") for n in names)
    assert any("/lib/modules/" in n for n in names)


@requires_docker
@requires_vbox
@pytest.mark.parametrize("distro", TARGET_DISTROS)
def test_push_reboot_and_verify(distro, tmp_path):
    """Full loop per distro: import VM -> push kernel -> reboot -> verify clean."""
    vmlab = pytest.importorskip("tests.support.vmlab")
    kernel = vmlab.build_portable_kernel(version="6.6.30", out_dir=tmp_path)
    vm = vmlab.import_vm(distro)              # downloads/imports base image if needed
    try:
        vm.start()
        vm.wait_for_ssh(timeout=300)
        vm.push_and_install_kernel(kernel)    # scp tarball + install-kernel.sh
        vm.reboot()
        assert vm.wait_for_ssh(timeout=420), f"{distro} did not return after reboot"
        # verify: running the hardened kernel
        rel = vm.ssh("uname -r")
        assert "ctfhardened" in rel, f"{distro} not on hardened kernel: {rel!r}"
        # verify: module signature enforcement + lockdown active
        assert "[confidentiality]" in vm.ssh("cat /sys/kernel/security/lockdown")
        # verify: clean — no ld.so.preload, no unbacked modules
        assert vm.ssh("test -e /etc/ld.so.preload && echo bad || echo ok").strip() == "ok"
        clean = vm.ssh(r"lsmod | awk 'NR>1{print \$1}' | while read m; do "
                       r"modinfo \$m >/dev/null 2>&1 || echo UNBACKED:\$m; done")
        assert "UNBACKED:" not in clean, f"{distro} has unbacked modules: {clean}"
    finally:
        vm.destroy()
