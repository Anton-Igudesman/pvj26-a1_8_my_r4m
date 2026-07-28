import json
import os
import shutil
import subprocess
import urllib.error
import urllib.request

from kuangmark11.cartridge import CartridgeManager
from kuangmark11.cartridges.stagectf import StageCTF, _valid_kernel_version
from kuangmark11.console import Console, build_context


def test_build_context(tmp_path):
    ctx = build_context(str(tmp_path / "k.conf"))
    assert ctx.operation.event == "Pros vs Joes"
    assert ctx.report is not None


def test_console_dispatch_basic(tmp_path, capsys):
    ctx = build_context(str(tmp_path / "k.conf"))
    con = Console(ctx)
    assert con.dispatch("cartridges") is True
    out = capsys.readouterr().out
    assert "scan" in out and "linuxharden" in out
    con.dispatch("status")
    assert con.dispatch("quit") is False


def test_console_report_and_state(tmp_path):
    ctx = build_context(str(tmp_path / "k.conf"))
    con = Console(ctx)
    md = tmp_path / "r.md"
    con.dispatch(f"report md {md}")
    assert md.exists()
    st = tmp_path / "s.json"
    con.dispatch(f"save {st}")
    assert st.exists()
    con.dispatch(f"load-state {st}")   # should not raise


def test_console_ask_with_fake_llm(tmp_path, monkeypatch):
    ctx = build_context(str(tmp_path / "k.conf"))

    class FakeLLM:
        def available(self): return True
        def chat(self, q, context="", **kw): return f"answer to: {q} | ctx={bool(context)}"

    class FakeRAG:
        def retrieve(self, q, **kw): return "doc"

    ctx.llm = FakeLLM(); ctx.rag = FakeRAG()
    con = Console(ctx)
    con.dispatch("ask how do I block AXFR")  # exercises rag+llm path


def test_stagectf_non_interactive(tmp_path):
    ctx = build_context(str(tmp_path / "k.conf"))
    toolkit_dir = tmp_path / "toolkit"
    (toolkit_dir / "kernel" / "portable").mkdir(parents=True)
    (toolkit_dir / "kernel" / "portable" / "Dockerfile.portable").touch()
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("kernel", "prebuilt_dir", str(tmp_path / "prebuilt"))
    tb = tmp_path / "toolkit.tgz"
    ctx.config._cp.set("kernel", "toolkit_tarball", str(tb))
    mgr = CartridgeManager(ctx); mgr.discover()
    ctx.extras["ask"] = lambda prompt, default=True: False  # decline builds
    res = mgr.run("stagectf")
    assert "packed" in res["toolkit_tarball"]
    assert tb.exists()
    assert "not found" in res["kernels"]


# ---- _build_kernels -------------------------------------------------------

def _setup_toolkit(tmp_path):
    """Create the toolkit dir with a build-portable.sh script."""
    toolkit_dir = tmp_path / "toolkit"
    script_dir = toolkit_dir / "kernel" / "portable"
    script_dir.mkdir(parents=True)
    script = script_dir / "build-portable.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    return toolkit_dir


def test_valid_kernel_version():
    assert _valid_kernel_version("6.6.30") is True
    assert _valid_kernel_version("5.15.160") is True
    assert _valid_kernel_version("") is False
    assert _valid_kernel_version("6.6.30; rm -rf /") is False
    assert _valid_kernel_version("6.6.30-rc1") is False


def test_build_kernels_no_docker(ctx, tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda cmd: None)
    ctx.config._cp.set("kernel", "prebuilt_dir", str(tmp_path / "prebuilt"))
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30"])
    assert "no prebuilt" in result and "docker not installed" in result


def test_build_kernels_no_script(ctx, tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/docker")
    ctx.config._cp.set("kernel", "toolkit_dir", str(tmp_path / "empty"))
    ctx.config._cp.set("kernel", "prebuilt_dir", str(tmp_path / "prebuilt"))
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30"])
    assert "not found" in result


class _FakePopen:
    """Simulates Popen for kernel build tests."""
    def __init__(self, cmd, rc=0, output="ok\n", side_effect=None, **kw):
        self.cmd = cmd
        self.returncode = None
        self._rc = rc
        self._side_effect = side_effect
        import io
        self.stdout = io.StringIO(output)

    def wait(self, timeout=None):
        if self._side_effect:
            self._side_effect(self.cmd)
        self.returncode = self._rc

    def kill(self):
        pass


def test_build_kernels_success(ctx, tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/docker")
    toolkit_dir = _setup_toolkit(tmp_path)
    out_dir = toolkit_dir / "kernel" / "portable" / "out"
    prebuilt = tmp_path / "prebuilt"
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("kernel", "prebuilt_dir", str(prebuilt))

    def fake_popen(cmd, **kwargs):
        ver = cmd[1]
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"ctf-kernel-{ver}-ctfhardened.tar.zst").touch()
        return _FakePopen(cmd)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30", "6.1.90"])
    assert "6.6.30: built" in result
    assert "6.1.90: built" in result
    assert (prebuilt / "ctf-kernel-6.6.30-ctfhardened.tar.zst").exists()
    assert (prebuilt / "ctf-kernel-6.1.90-ctfhardened.tar.zst").exists()


def test_build_kernels_idempotent(ctx, tmp_path, monkeypatch):
    """Kernel already in out_dir gets backfilled to prebuilt_dir."""
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/docker")
    toolkit_dir = _setup_toolkit(tmp_path)
    out_dir = toolkit_dir / "kernel" / "portable" / "out"
    out_dir.mkdir(parents=True)
    (out_dir / "ctf-kernel-6.6.30-ctfhardened.tar.zst").touch()
    prebuilt = tmp_path / "prebuilt"
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("kernel", "prebuilt_dir", str(prebuilt))

    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30"])
    assert "6.6.30: present" in result
    assert (prebuilt / "ctf-kernel-6.6.30-ctfhardened.tar.zst").exists()


def test_build_kernels_invalid_version(ctx, tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/docker")
    toolkit_dir = _setup_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("kernel", "prebuilt_dir", str(tmp_path / "prebuilt"))

    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30; rm -rf /"])
    assert "invalid version" in result


def test_build_kernels_failure(ctx, tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/docker")
    toolkit_dir = _setup_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("kernel", "prebuilt_dir", str(tmp_path / "prebuilt"))

    monkeypatch.setattr(subprocess, "Popen",
                        lambda cmd, **kw: _FakePopen(cmd, rc=1, output="error\n"))
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30"])
    assert "6.6.30: failed" in result


# ---- _build_rags -----------------------------------------------------------

class _FakeOllamaResp:
    """Simulates an Ollama /api/tags response with nomic-embed-text present."""
    status = 200
    def __init__(self, models=None):
        self._models = models or [{"name": "nomic-embed-text:latest"}]
    def read(self):
        return json.dumps({"models": self._models}).encode()
    def __enter__(self): return self
    def __exit__(self, *a): return False


def _patch_ollama(monkeypatch, models=None):
    resp = _FakeOllamaResp(models)
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: resp)


def _setup_rag_toolkit(tmp_path, with_sources=False):
    toolkit_dir = tmp_path / "toolkit"
    script_dir = toolkit_dir / "local-ai"
    script_dir.mkdir(parents=True)
    ingest = script_dir / "ingest.py"
    ingest.write_text("#!/usr/bin/env python3\n")
    ingest.chmod(0o755)
    if with_sources:
        for kb in ("dns", "linux"):
            d = script_dir / "docs" / kb
            d.mkdir(parents=True)
            (d / "SOURCES.txt").write_text("")
    return toolkit_dir


def test_build_rags_no_ollama(ctx, monkeypatch):
    def boom(*a, **k):
        raise urllib.error.URLError("down")
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_rags()
    assert "unavailable" in result["_status"]


def test_build_rags_no_embed_model(ctx, monkeypatch):
    _patch_ollama(monkeypatch, models=[{"name": "qwen2.5-coder:7b"}])
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_rags()
    assert "unavailable" in result["_status"]


def test_build_rags_no_script(ctx, tmp_path, monkeypatch):
    _patch_ollama(monkeypatch)
    ctx.config._cp.set("kernel", "toolkit_dir", str(tmp_path / "empty"))
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_rags()
    assert "not found" in result["_status"]


def test_build_rags_empty_docs(ctx, tmp_path, monkeypatch):
    _patch_ollama(monkeypatch)
    toolkit_dir = _setup_rag_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("llm", "docs_dir", str(tmp_path / "nodocs"))
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_rags()
    assert "no knowledge bases" in result["_status"]


def test_build_rags_success(ctx, tmp_path, monkeypatch):
    _patch_ollama(monkeypatch)
    toolkit_dir = _setup_rag_toolkit(tmp_path)
    docs_dir = tmp_path / "docs"
    (docs_dir / "dns").mkdir(parents=True)
    (docs_dir / "dns" / "bind.md").write_text("bind docs")
    (docs_dir / "hardening").mkdir(parents=True)
    (docs_dir / "hardening" / "guide.md").write_text("hardening guide")
    index_dir = tmp_path / "index"
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("llm", "docs_dir", str(docs_dir))
    ctx.config._cp.set("llm", "rag_index_dir", str(index_dir))

    def fake_run(cmd, **kwargs):
        kb_docs_arg = cmd[2]
        kb_name = os.path.basename(kb_docs_arg)
        d = index_dir / kb_name
        d.mkdir(parents=True, exist_ok=True)
        (d / "index.npz").touch()
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_rags()
    assert result["dns"] == "built"
    assert result["hardening"] == "built"


def test_build_rags_script_fails(ctx, tmp_path, monkeypatch):
    _patch_ollama(monkeypatch)
    toolkit_dir = _setup_rag_toolkit(tmp_path)
    docs_dir = tmp_path / "docs"
    (docs_dir / "dns").mkdir(parents=True)
    (docs_dir / "dns" / "bind.md").write_text("bind docs")
    index_dir = tmp_path / "index"
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("llm", "docs_dir", str(docs_dir))
    ctx.config._cp.set("llm", "rag_index_dir", str(index_dir))

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "", "fail")

    monkeypatch.setattr(subprocess, "run", fake_run)
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_rags()
    assert "failed" in result["dns"]


# ---- prebuilt kernel cache (Phase 8) ----------------------------------------

import io
import tarfile


def _make_kernel_tarball(path, version="6.6.30-ctfhardened", valid=True):
    """Create a fake kernel tarball with the expected structure."""
    with tarfile.open(str(path), "w:gz") as tf:
        if valid:
            ver_data = version.encode()
            info = tarfile.TarInfo(name="VERSION")
            info.size = len(ver_data)
            tf.addfile(info, io.BytesIO(ver_data))

            vmlinuz = tarfile.TarInfo(name=f"boot/vmlinuz-{version}")
            vmlinuz.size = 4
            tf.addfile(vmlinuz, io.BytesIO(b"fake"))

            moddep = tarfile.TarInfo(name=f"lib/modules/{version}/modules.dep")
            moddep.size = 0
            tf.addfile(moddep, io.BytesIO(b""))
        else:
            junk = tarfile.TarInfo(name="garbage.txt")
            junk.size = 5
            tf.addfile(junk, io.BytesIO(b"junk\n"))


def test_verify_prebuilt_valid(tmp_path):
    tb = tmp_path / "ctf-kernel-6.6.30-ctfhardened.tar.gz"
    _make_kernel_tarball(tb, version="6.6.30-ctfhardened")
    info = StageCTF._verify_prebuilt(str(tb))
    assert info is not None
    assert info["version"] == "6.6.30-ctfhardened"
    assert "vmlinuz-6.6.30" in info["vmlinuz"]
    assert info["modules_count"] == 1


def test_verify_prebuilt_invalid(tmp_path):
    tb = tmp_path / "bad.tar.gz"
    _make_kernel_tarball(tb, valid=False)
    info = StageCTF._verify_prebuilt(str(tb))
    assert info is None


def test_verify_prebuilt_nonexistent():
    info = StageCTF._verify_prebuilt("/nonexistent/file.tar.gz")
    assert info is None


def test_verify_all_kernels(ctx, tmp_path):
    prebuilt = tmp_path / "prebuilt-kernels"
    prebuilt.mkdir()
    _make_kernel_tarball(prebuilt / "ctf-kernel-6.6.30-ctfhardened.tar.gz")
    _make_kernel_tarball(prebuilt / "ctf-kernel-6.1.90-ctfhardened.tar.gz",
                         version="6.1.90-ctfhardened")
    toolkit_dir = tmp_path / "toolkit"
    out_dir = toolkit_dir / "kernel" / "portable" / "out"
    out_dir.mkdir(parents=True)
    _make_kernel_tarball(out_dir / "ctf-kernel-5.15.160-ctfhardened.tar.gz",
                         version="5.15.160-ctfhardened")
    ctx.config._cp.set("kernel", "prebuilt_dir", str(prebuilt))
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    cart = StageCTF(ctx)
    cart.load()
    result = cart.run(verify=True)
    assert len(result) == 3
    assert result["ctf-kernel-6.6.30-ctfhardened.tar.gz"]["version"] == "6.6.30-ctfhardened"


def test_verify_all_kernels_empty(ctx, tmp_path):
    ctx.config._cp.set("kernel", "prebuilt_dir", str(tmp_path / "nope"))
    ctx.config._cp.set("kernel", "toolkit_dir", str(tmp_path / "nope2"))
    cart = StageCTF(ctx)
    cart.load()
    result = cart.run(verify=True)
    assert result.get("_status") == "no kernel tarballs found"


def test_build_kernels_prefers_prebuilt(ctx, tmp_path, monkeypatch):
    """prebuilt_dir is checked first and staged to out_dir without Docker."""
    prebuilt = tmp_path / "prebuilt-kernels"
    prebuilt.mkdir()
    _make_kernel_tarball(prebuilt / "ctf-kernel-6.6.30-ctfhardened.tar.gz")
    toolkit_dir = _setup_toolkit(tmp_path)
    out_dir = toolkit_dir / "kernel" / "portable" / "out"
    ctx.config._cp.set("kernel", "prebuilt_dir", str(prebuilt))
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))

    docker_called = []
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: docker_called.append(1))

    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30"])
    assert "6.6.30: present" in result
    assert not docker_called
    assert (out_dir / "ctf-kernel-6.6.30-ctfhardened.tar.gz").exists()


def test_build_kernels_falls_back_to_docker(ctx, tmp_path, monkeypatch):
    """When no prebuilt exists, builds via Docker and caches to prebuilt_dir."""
    prebuilt = tmp_path / "prebuilt-kernels"
    prebuilt.mkdir()  # empty
    toolkit_dir = _setup_toolkit(tmp_path)
    out_dir = toolkit_dir / "kernel" / "portable" / "out"
    ctx.config._cp.set("kernel", "prebuilt_dir", str(prebuilt))
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/docker")

    def fake_popen(cmd, **kwargs):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"ctf-kernel-{cmd[1]}-ctfhardened.tar.zst").touch()
        return _FakePopen(cmd)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30"])
    assert "6.6.30: built" in result
    assert (prebuilt / "ctf-kernel-6.6.30-ctfhardened.tar.zst").exists()


def test_build_kernels_no_prebuilt_no_docker(ctx, tmp_path, monkeypatch):
    """When no prebuilt exists and no Docker, returns a clear message."""
    prebuilt = tmp_path / "prebuilt-kernels"
    prebuilt.mkdir()
    toolkit_dir = _setup_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "prebuilt_dir", str(prebuilt))
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    monkeypatch.setattr(shutil, "which", lambda cmd: None)

    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30"])
    assert "no prebuilt" in result and "docker" in result


def test_config_has_prebuilt_dir():
    from kuangmark11.config import Config
    c = Config.load("/nonexistent/path.conf")
    assert c.get("kernel", "prebuilt_dir") == "./prebuilt-kernels"


# ---- KB staging + SOP ingestion + Ollama check (Phase 11) --------------------

def test_check_embed_model_present(ctx, monkeypatch):
    _patch_ollama(monkeypatch)
    cart = StageCTF(ctx)
    cart.load()
    assert cart._check_embed_model() == "present"


def test_check_embed_model_missing(ctx, monkeypatch):
    _patch_ollama(monkeypatch, models=[{"name": "qwen2.5-coder:7b"}])
    cart = StageCTF(ctx)
    cart.load()
    result = cart._check_embed_model()
    assert "MISSING" in result
    assert "ollama pull nomic-embed-text" in result


def test_stage_sop_copies_file(ctx, tmp_path):
    toolkit_dir = tmp_path / "vendor" / "ctf-blue-team"
    (toolkit_dir / "docs").mkdir(parents=True)
    (toolkit_dir / "docs" / "SOP.md").write_text("# Standard Operating Procedure\n")
    docs_dir = tmp_path / "docs"
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("llm", "docs_dir", str(docs_dir))
    cart = StageCTF(ctx)
    cart.load()
    result = cart._stage_sop()
    assert result == "staged"
    assert (docs_dir / "linux" / "SOP.md").exists()
    assert "Standard Operating Procedure" in (docs_dir / "linux" / "SOP.md").read_text()


def test_stage_sop_already_staged(ctx, tmp_path):
    toolkit_dir = tmp_path / "vendor" / "ctf-blue-team"
    (toolkit_dir / "docs").mkdir(parents=True)
    (toolkit_dir / "docs" / "SOP.md").write_text("# SOP\n")
    docs_dir = tmp_path / "docs"
    (docs_dir / "linux").mkdir(parents=True)
    (docs_dir / "linux" / "SOP.md").write_text("existing")
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("llm", "docs_dir", str(docs_dir))
    cart = StageCTF(ctx)
    cart.load()
    assert cart._stage_sop() == "already staged"
    assert (docs_dir / "linux" / "SOP.md").read_text() == "existing"


def test_stage_sop_no_toolkit(ctx, tmp_path):
    ctx.config._cp.set("kernel", "toolkit_dir", str(tmp_path / "nope"))
    cart = StageCTF(ctx)
    cart.load()
    assert cart._stage_sop() == "no SOP.md in toolkit"


def test_stage_kbs_reports_missing_and_empty(ctx, tmp_path):
    docs_dir = tmp_path / "docs"
    (docs_dir / "dns").mkdir(parents=True)
    (docs_dir / "dns" / "bind.md").write_text("bind")
    (docs_dir / "linux").mkdir(parents=True)  # empty
    # windows and pfsense missing entirely
    cart = StageCTF(ctx)
    cart.load()
    status = cart._stage_kbs(str(docs_dir))
    assert status["dns"] == "1 files"
    assert status["linux"] == "empty"
    assert status["windows"] == "missing"
    assert status["pfsense"] == "missing"


def test_stage_sources_downloads(ctx, tmp_path, monkeypatch):
    """_stage_sources reads SOURCES.txt and downloads URLs."""
    toolkit_dir = tmp_path / "toolkit"
    sources_dir = toolkit_dir / "local-ai" / "docs" / "dns"
    sources_dir.mkdir(parents=True)
    (sources_dir / "SOURCES.txt").write_text(
        "https://example.com/bind-docs\n"
        "# comment line\n"
        "https://example.com/nsd-guide\n"
    )
    docs_dir = tmp_path / "docs"
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))

    call_count = [0]

    def fake_urlopen(req, **kwargs):
        call_count[0] += 1
        body = (b"<html><body><p>DNS documentation content that is long enough"
                b" to pass the minimum length check for valid fetched documents</p></body></html>")

        class Resp:
            def read(self):
                return body
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        return Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    cart = StageCTF(ctx)
    cart.load()
    status = cart._stage_sources(str(docs_dir))
    assert "dns" in status
    assert "2 docs" in status["dns"]
    assert call_count[0] == 2
    dns_dir = docs_dir / "dns"
    assert dns_dir.exists()
    files = [f for f in os.listdir(str(dns_dir)) if not f.startswith('.')]
    assert len(files) == 2


def test_stage_sources_skips_cached(ctx, tmp_path, monkeypatch):
    """_stage_sources skips URLs already fetched."""
    toolkit_dir = tmp_path / "toolkit"
    sources_dir = toolkit_dir / "local-ai" / "docs" / "dns"
    sources_dir.mkdir(parents=True)
    (sources_dir / "SOURCES.txt").write_text("https://example.com/bind-docs\n")
    docs_dir = tmp_path / "docs"
    (docs_dir / "dns").mkdir(parents=True)
    from kuangmark11.cartridges.stagectf import _url_to_filename
    cached = docs_dir / "dns" / _url_to_filename("https://example.com/bind-docs")
    cached.write_text("already here")
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))

    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("should not fetch")))
    cart = StageCTF(ctx)
    cart.load()
    status = cart._stage_sources(str(docs_dir))
    assert "1 docs" in status["dns"]


def test_stage_sources_retries_429(ctx, tmp_path, monkeypatch):
    """_stage_sources retries on HTTP 429 with backoff."""
    toolkit_dir = tmp_path / "toolkit"
    sources_dir = toolkit_dir / "local-ai" / "docs" / "dns"
    sources_dir.mkdir(parents=True)
    (sources_dir / "SOURCES.txt").write_text("https://example.com/bind-docs\n")
    docs_dir = tmp_path / "docs"
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))

    attempts = [0]

    def fake_urlopen(req, **kwargs):
        attempts[0] += 1
        if attempts[0] < 3:
            raise urllib.error.HTTPError(
                req.full_url, 429, "Too Many Requests", {}, None)
        body = (b"<html><body><p>DNS documentation content that is long enough"
                b" to pass the minimum length check for valid fetched documents</p></body></html>")

        class Resp:
            def read(self):
                return body
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        return Resp()

    import time
    monkeypatch.setattr(time, "sleep", lambda s: None)
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    cart = StageCTF(ctx)
    cart.load()
    status = cart._stage_sources(str(docs_dir))
    assert "1 docs" in status["dns"]
    assert attempts[0] == 3


def test_stage_sources_no_toolkit(ctx, tmp_path):
    """_stage_sources returns empty when toolkit has no sources."""
    ctx.config._cp.set("kernel", "toolkit_dir", str(tmp_path / "nope"))
    cart = StageCTF(ctx)
    cart.load()
    assert cart._stage_sources(str(tmp_path / "docs")) == {}


def test_seed_toolkit_docs(ctx, tmp_path):
    """_seed_toolkit_docs copies READMEs from toolkit into docs/toolkit/."""
    toolkit_dir = tmp_path / "toolkit"
    (toolkit_dir / "harden").mkdir(parents=True)
    (toolkit_dir / "harden" / "README.md").write_text("# Harden\nSteps here")
    (toolkit_dir / "kernel").mkdir(parents=True)
    (toolkit_dir / "kernel" / "README.md").write_text("# Kernel\nBuild info")
    # local-ai READMEs should be skipped
    (toolkit_dir / "local-ai").mkdir(parents=True)
    (toolkit_dir / "local-ai" / "README.md").write_text("# Local AI\nskip me")
    docs_dir = tmp_path / "docs"
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    cart = StageCTF(ctx)
    cart.load()
    cart._seed_toolkit_docs(str(docs_dir))
    toolkit_kb = docs_dir / "toolkit"
    assert toolkit_kb.exists()
    files = sorted(os.listdir(str(toolkit_kb)))
    assert len(files) == 2
    assert not any("local-ai" in f for f in files)


def test_build_rags_skips_empty_kbs(ctx, tmp_path, monkeypatch):
    """_build_rags skips KB dirs with no source docs."""
    _patch_ollama(monkeypatch)
    toolkit_dir = _setup_rag_toolkit(tmp_path)
    docs_dir = tmp_path / "docs"
    (docs_dir / "dns").mkdir(parents=True)  # empty — should be skipped
    (docs_dir / "linux").mkdir(parents=True)
    (docs_dir / "linux" / "SOP.md").write_text("content")
    index_dir = tmp_path / "index"
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    ctx.config._cp.set("llm", "docs_dir", str(docs_dir))
    ctx.config._cp.set("llm", "rag_index_dir", str(index_dir))

    def fake_run(cmd, **kwargs):
        kb_docs_arg = cmd[2]
        kb_name = os.path.basename(kb_docs_arg)
        d = index_dir / kb_name
        d.mkdir(parents=True, exist_ok=True)
        (d / "index.npz").touch()
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_rags()
    assert result["linux"] == "built"
    assert "dns" not in result


def test_config_has_llm_docs_defaults():
    from kuangmark11.config import Config
    c = Config.load("/nonexistent/path.conf")
    assert c.get("llm", "docs_dir") == "./docs"
    assert c.get("llm", "auto_fetch_docs") == "false"


# ---- tarball whitelist (security) -------------------------------------------

def test_pack_toolkit_whitelist(ctx, tmp_path):
    """Only whitelisted files end up in the tarball; signing keys, bluectl,
    local-ai, and other excluded content must NOT be present."""
    toolkit_dir = tmp_path / "toolkit"

    # Create whitelisted files
    for rel in StageCTF._TARBALL_INCLUDE:
        p = toolkit_dir / rel
        if rel.endswith("/out"):
            p.mkdir(parents=True, exist_ok=True)
            (p / "ctf-kernel-6.6.30.tar.zst").write_bytes(b"fake-kernel")
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"# {rel}\n")

    # Create files that must be EXCLUDED
    excluded = [
        "bluectl/bluectl.py",
        "local-ai/build-all.sh",
        "kernel/module-signing/ctf_signing_key.pem",
        "kernel/module-signing/enforce-signing.sh",
        "kernel/Dockerfile",
        "kernel/build.sh",
        "docs/SOP.md",
        "run.py",
        "respond/first-contact.sh",
        "README.md",
    ]
    for rel in excluded:
        p = toolkit_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"EXCLUDED: {rel}\n")

    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))
    tb = tmp_path / "toolkit.tgz"

    cart = StageCTF(ctx)
    cart.load()
    result = cart._pack_toolkit(str(toolkit_dir), str(tb))
    assert "packed" in result
    assert tb.exists()

    with tarfile.open(str(tb), "r:gz") as tf:
        names = tf.getnames()

    # Whitelisted files present
    assert any("harden.sh" in n for n in names)
    assert any("install.sh" in n for n in names)
    assert any("backdoor-scan.sh" in n for n in names)
    assert any("ctf-kernel-6.6.30" in n for n in names)

    # Excluded files absent
    for excl in excluded:
        basename = excl.split("/")[-1]
        assert not any(basename in n and excl.split("/")[0] in n for n in names), \
            f"excluded file {excl} found in tarball: {names}"


# ---- kernel staging warnings ------------------------------------------------

class _CapLog:
    """Thin wrapper that records warning() calls and forwards the rest."""
    def __init__(self, real):
        self._real = real
        self.warnings = []
    def warning(self, msg, *a, **kw):
        self.warnings.append(msg)
    def __getattr__(self, name):
        return getattr(self._real, name)


def test_build_kernels_warns_when_none_staged(ctx, tmp_path, monkeypatch):
    """_build_kernels logs a WARNING when no kernels are available."""
    monkeypatch.setattr(shutil, "which", lambda cmd: None)
    toolkit_dir = _setup_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "prebuilt_dir", str(tmp_path / "prebuilt"))
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))

    cap = _CapLog(ctx.log)
    ctx.log = cap

    cart = StageCTF(ctx)
    cart.load()
    result = cart._build_kernels(["6.6.30", "6.1.90"])
    assert "no prebuilt" in result, f"unexpected result: {result}"
    assert any("NO KERNELS STAGED" in w for w in cap.warnings), f"warnings: {cap.warnings}"


def test_build_kernels_no_warning_when_staged(ctx, tmp_path, monkeypatch):
    """No warning when at least one kernel is staged successfully."""
    prebuilt = tmp_path / "prebuilt-kernels"
    prebuilt.mkdir()
    _make_kernel_tarball(prebuilt / "ctf-kernel-6.6.30-ctfhardened.tar.gz")
    toolkit_dir = _setup_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "prebuilt_dir", str(prebuilt))
    ctx.config._cp.set("kernel", "toolkit_dir", str(toolkit_dir))

    cap = _CapLog(ctx.log)
    ctx.log = cap

    cart = StageCTF(ctx)
    cart.load()
    cart._build_kernels(["6.6.30"])
    assert not any("NO KERNELS STAGED" in w for w in cap.warnings)


def test_pack_toolkit_warns_no_kernels(ctx, tmp_path):
    """_pack_toolkit warns when no kernel tarballs are in the directory."""
    toolkit_dir = tmp_path / "toolkit"
    for rel in StageCTF._TARBALL_INCLUDE:
        p = toolkit_dir / rel
        if rel.endswith("/out"):
            p.mkdir(parents=True, exist_ok=True)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"# {rel}\n")
    tb = tmp_path / "toolkit.tgz"

    cap = _CapLog(ctx.log)
    ctx.log = cap

    cart = StageCTF(ctx)
    cart.load()
    cart._pack_toolkit(str(toolkit_dir), str(tb))
    assert any("NO kernel tarballs" in w for w in cap.warnings)


def test_pack_toolkit_no_warning_with_kernels(ctx, tmp_path):
    """No warning when kernel tarballs are present."""
    toolkit_dir = tmp_path / "toolkit"
    for rel in StageCTF._TARBALL_INCLUDE:
        p = toolkit_dir / rel
        if rel.endswith("/out"):
            p.mkdir(parents=True, exist_ok=True)
            (p / "ctf-kernel-6.6.30.tar.zst").write_bytes(b"fake")
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"# {rel}\n")
    tb = tmp_path / "toolkit.tgz"

    cap = _CapLog(ctx.log)
    ctx.log = cap

    cart = StageCTF(ctx)
    cart.load()
    cart._pack_toolkit(str(toolkit_dir), str(tb))
    assert not any("NO kernel tarballs" in w for w in cap.warnings)
