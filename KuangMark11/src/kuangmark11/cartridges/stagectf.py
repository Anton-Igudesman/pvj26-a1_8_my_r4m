"""
stagectf - readiness cartridge. Verifies the whole system is set up before the
game: kernel-build Dockerfile present, precompiled hardened kernels available (or
offer to build 3 versions), RAG indexes present (or offer to build), and
kuangmark11.conf present (or write a default).

Interactive prompts go through ctx.extras['ask'] (a callable) so the console can
supply them and tests can inject a scripted answerer. Nothing here is destructive.
"""
from __future__ import annotations

import glob
import os
import shutil
import subprocess
import tarfile

from ..cartridge import Cartridge


def _valid_kernel_version(ver: str) -> bool:
    """Digits and dots only (e.g. 6.6.30) — never pass to a shell unvalidated."""
    return bool(ver) and all(c.isdigit() or c == '.' for c in ver)


def _html_to_text(raw: str) -> str:
    """Strip HTML to plain text using stdlib only (same logic as stage-kb.sh fallback)."""
    import html as html_mod
    import re
    t = re.sub(r'(?is)<(script|style).*?</\1>', ' ', raw)
    t = re.sub(r'(?s)<[^>]+>', ' ', t)
    t = html_mod.unescape(t)
    t = re.sub(r'[ \t]+', ' ', t)
    return re.sub(r'\n\s*\n\s*', '\n\n', t).strip()


def _url_to_filename(url: str) -> str:
    """Safe filename from a URL, capped at 80 chars."""
    name = url.split('://', 1)[-1].rstrip('/')
    for c in '/:?&= #':
        name = name.replace(c, '_')
    return name[:80] + '.txt'


class StageCTF(Cartridge):
    NAME = "stagectf"
    DESCRIPTION = "verify/prepare the environment (Dockerfile, kernels, RAGs, conf)"

    def _ask(self, prompt: str, default: bool = True) -> bool:
        ask = self.ctx.extras.get("ask")
        if ask is None:
            return default          # non-interactive (tests/automation)
        return bool(ask(prompt, default))

    def run(self, **kwargs) -> dict:
        if kwargs.get("verify"):
            return self._verify_all_kernels()

        cfg, log = self.ctx.config, self.ctx.log
        result: dict = {}

        # 1) config file
        if not os.path.exists(getattr(cfg, "path", "kuangmark11.conf")):
            if self._ask("kuangmark11.conf missing — write a default?"):
                p = cfg.write_default()
                result["config"] = f"created {p}"
            else:
                result["config"] = "missing (declined)"
        else:
            result["config"] = "present"

        # 2) kernel build Dockerfile + kernel tarballs
        toolkit_dir = cfg.get("kernel", "toolkit_dir", "./vendor/ctf-blue-team")
        dockerfile = os.path.join(toolkit_dir, "kernel", "portable", "Dockerfile.portable")
        versions = cfg.list("kernel", "versions") or ["6.6.30", "6.1.90", "5.15.160"]
        if not os.path.exists(dockerfile):
            result["kernels"] = f"Dockerfile.portable not found at {dockerfile}"
        else:
            result["kernels"] = self._build_kernels(versions)

        # 3) pack toolkit tarball — linuxharden uploads this single file to
        #    each remote host via SFTP, so it must reflect the current toolkit state.
        tb = cfg.get("kernel", "toolkit_tarball", "./ctf-blue-team.tar.gz")
        result["toolkit_tarball"] = self._pack_toolkit(toolkit_dir, tb)

        # 4) RAG indexes
        rag = self.ctx.rag
        if rag and rag.enabled():
            result["rag"] = "indexes present"
        else:
            if self._ask("RAG indexes not found — build them now?"):
                result["rag"] = self._build_rags()
            else:
                result["rag"] = "missing (declined)"

        # 5) LLM reachability + embed model check
        llm = self.ctx.llm
        if llm and llm.available():
            result["llm"] = "reachable"
            result["ollama_embed"] = self._check_embed_model()
        else:
            result["llm"] = "unreachable"

        # 6) stage SOP into docs if toolkit is vendored
        result["sop"] = self._stage_sop()

        log.info(f"stagectf readiness: {result}")
        return result

    # --- prebuilt kernel helpers -----------------------------------------------
    @staticmethod
    def _verify_prebuilt(path: str) -> dict | None:
        """Validate a kernel tarball contains the expected structure.

        Returns {version, vmlinuz, modules_count} or None if invalid.
        """
        try:
            with tarfile.open(path, "r:*") as tf:
                names = tf.getnames()
        except (tarfile.TarError, OSError):
            return None

        version = None
        vmlinuz = None
        modules_count = 0
        for n in names:
            if n == "VERSION" or n.endswith("/VERSION"):
                try:
                    with tarfile.open(path, "r:*") as tf:
                        member = tf.getmember(n)
                        f = tf.extractfile(member)
                        if f:
                            version = f.read().decode().strip()
                except Exception:
                    pass
            if "/vmlinuz-" in n or n.startswith("boot/vmlinuz-"):
                vmlinuz = os.path.basename(n)
            if n.endswith("modules.dep"):
                modules_count += 1

        if not version or not vmlinuz:
            return None
        return {"version": version, "vmlinuz": vmlinuz, "modules_count": modules_count}

    def _verify_all_kernels(self) -> dict:
        """Walk prebuilt_dir + toolkit out dir and validate each tarball."""
        cfg = self.ctx.config
        prebuilt_dir = cfg.get("kernel", "prebuilt_dir", "./prebuilt-kernels")
        toolkit_dir = cfg.get("kernel", "toolkit_dir", "./vendor/ctf-blue-team")
        out_dir = os.path.join(toolkit_dir, "kernel", "portable", "out")
        result: dict[str, dict | str] = {}
        for d in [prebuilt_dir, out_dir]:
            if not os.path.isdir(d):
                continue
            for tb in sorted(glob.glob(os.path.join(d, "ctf-kernel-*.tar.*"))):
                name = os.path.basename(tb)
                info = self._verify_prebuilt(tb)
                if info:
                    info["source"] = d
                    result[name] = info
                    self.ctx.log.info(f"stagectf: {name} -> valid ({info['version']})")
                else:
                    result[name] = "invalid"
                    self.ctx.log.warning(f"stagectf: {name} -> INVALID tarball")
        if not result:
            result["_status"] = "no kernel tarballs found"
        return result

    # --- build helpers --------------------------------------------------------
    def _build_kernels(self, versions: list[str]) -> str:
        """Build hardened kernels with prebuilt_dir as the persistent cache.

        Flow per version:
        1. Check prebuilt_dir (canonical cache) — if found, stage to out_dir.
        2. Check out_dir (previous build / manual placement) — if found,
           backfill to prebuilt_dir.
        3. Build via Docker into out_dir, then cache to prebuilt_dir.
        """
        cfg = self.ctx.config
        prebuilt_dir = cfg.get("kernel", "prebuilt_dir", "./prebuilt-kernels")
        toolkit_dir = cfg.get("kernel", "toolkit_dir", "./vendor/ctf-blue-team")
        out_dir = os.path.join(toolkit_dir, "kernel", "portable", "out")
        script = os.path.join(toolkit_dir, "kernel", "portable", "build-portable.sh")

        os.makedirs(prebuilt_dir, exist_ok=True)
        os.makedirs(out_dir, exist_ok=True)
        results = []
        for ver in versions:
            if not _valid_kernel_version(ver):
                results.append(f"{ver}: skipped (invalid version)")
                continue

            prebuilt = self._find_prebuilt(prebuilt_dir, ver)
            if prebuilt:
                dest = os.path.join(out_dir, os.path.basename(prebuilt))
                if not os.path.exists(dest):
                    shutil.copy2(prebuilt, dest)
                    self.ctx.log.info(f"stagectf: {ver} staged from prebuilt-kernels")
                results.append(f"{ver}: present")
                continue

            existing = glob.glob(os.path.join(out_dir, f"ctf-kernel-{ver}*.tar.*"))
            if existing:
                self._cache_to_prebuilt(existing[0], prebuilt_dir)
                results.append(f"{ver}: present")
                continue

            if not shutil.which("docker"):
                results.append(f"{ver}: no prebuilt, docker not installed")
                continue
            if not os.path.isfile(script):
                results.append(f"{ver}: no prebuilt, {script} not found")
                continue

            self.ctx.log.info(f"stagectf: building kernel {ver} via Docker"
                             f" (this takes ~30 min)...")
            try:
                proc = subprocess.Popen(
                    [script, ver],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, bufsize=1,
                )
                for line in proc.stdout:
                    self.ctx.log.info(f"  [build {ver}] {line.rstrip()}")
                proc.wait(timeout=1800)
                if proc.returncode != 0:
                    results.append(f"{ver}: failed (rc={proc.returncode})")
                    continue
                produced = glob.glob(os.path.join(out_dir, f"ctf-kernel-{ver}*.tar.*"))
                if produced:
                    self._cache_to_prebuilt(produced[0], prebuilt_dir)
                    results.append(f"{ver}: built")
                else:
                    results.append(f"{ver}: no tarball produced")
            except subprocess.TimeoutExpired:
                proc.kill()
                results.append(f"{ver}: timed out")
            except OSError as e:
                results.append(f"{ver}: error ({e})")

        summary = "; ".join(results)
        staged = any(r.endswith(": present") or r.endswith(": built") for r in results)
        if not staged:
            self.ctx.log.warning(
                "stagectf: NO KERNELS STAGED — place ctf-kernel-*.tar.* files in "
                f"{prebuilt_dir}/ or install Docker to build them. "
                "The toolkit tarball will ship WITHOUT a hardened kernel.")
        return summary

    def _cache_to_prebuilt(self, src: str, prebuilt_dir: str) -> None:
        """Copy a kernel tarball into the persistent prebuilt cache."""
        dest = os.path.join(prebuilt_dir, os.path.basename(src))
        if not os.path.exists(dest):
            shutil.copy2(src, dest)
            self.ctx.log.info(f"stagectf: cached {os.path.basename(src)} -> {prebuilt_dir}")

    def _find_prebuilt(self, prebuilt_dir: str, ver: str) -> str | None:
        """Find a valid prebuilt tarball for a kernel version."""
        if not os.path.isdir(prebuilt_dir):
            return None
        candidates = glob.glob(os.path.join(prebuilt_dir, f"ctf-kernel-{ver}*.tar.*"))
        for c in candidates:
            info = self._verify_prebuilt(c)
            if info:
                return c
            self.ctx.log.warning(f"stagectf: prebuilt {c} is invalid, skipping")
        return None

    # Only these paths go into the tarball — everything else is local-only or
    # unused. Keeping signing keys, LLM tooling, and the superseded orchestrator
    # off game servers.
    _TARBALL_INCLUDE = [
        "detect/backdoor-scan.sh",
        "detect/make-baseline.sh",
        "respond/lockdown.sh",
        "respond/resilient-access.sh",
        "harden/harden.sh",
        "boot-selfharden/install.sh",
        "boot-selfharden/selfharden.sh",
        "boot-selfharden/ctf-selfharden.service",
        "kernel/portable/install-kernel.sh",
        "kernel/portable/out",
    ]

    def _pack_toolkit(self, toolkit_dir: str, dest: str) -> str:
        """Pack only the remote-needed files into a tarball for linuxharden.

        Excludes bluectl/, local-ai/, module-signing keys, legacy build files,
        docs, and READMEs — none of those are executed on the remote host, and
        the signing key is a security risk if left on disk.
        """
        log = self.ctx.log
        if not os.path.isdir(toolkit_dir):
            return f"toolkit dir not found: {toolkit_dir}"
        try:
            abs_toolkit = os.path.abspath(toolkit_dir)
            basename = os.path.basename(abs_toolkit)
            log.info(f"packing toolkit tarball -> {dest}")
            file_count = 0
            total_size = 0
            included_dirs: dict[str, int] = {}
            with tarfile.open(dest, "w:gz") as tf:
                for rel in self._TARBALL_INCLUDE:
                    full = os.path.join(abs_toolkit, rel)
                    if not os.path.exists(full):
                        continue
                    arcbase = os.path.join(basename, rel)
                    if os.path.isdir(full):
                        for dirpath, _dirs, files in os.walk(full):
                            for f in files:
                                fpath = os.path.join(dirpath, f)
                                arcname = os.path.join(
                                    arcbase, os.path.relpath(fpath, full))
                                tf.add(fpath, arcname=arcname)
                                total_size += os.path.getsize(fpath)
                                file_count += 1
                                top = rel.split("/")[0]
                                included_dirs[top] = included_dirs.get(top, 0) + 1
                    else:
                        tf.add(full, arcname=arcbase)
                        total_size += os.path.getsize(full)
                        file_count += 1
                        top = rel.split("/")[0]
                        included_dirs[top] = included_dirs.get(top, 0) + 1
            for d in sorted(included_dirs):
                log.info(f"  {d}/ ({included_dirs[d]} files)")
            mb = total_size / (1024 * 1024)
            out_path = os.path.join(abs_toolkit, "kernel", "portable", "out")
            has_kernels = (os.path.isdir(out_path) and any(
                f.startswith("ctf-kernel-") for f in os.listdir(out_path)))
            if not has_kernels:
                log.warning(
                    "stagectf: toolkit tarball has NO kernel tarballs — "
                    "linuxharden will not push a hardened kernel to remote hosts")
            log.info(f"packed {file_count} files ({mb:.1f} MB) -> {dest}")
            return f"packed {file_count} files ({mb:.1f} MB) -> {dest}"
        except OSError as e:
            return f"pack failed: {e}"

    def _ollama_has_model(self, model: str) -> bool:
        """Check if Ollama is running and has the specified embedding model."""
        import json
        import urllib.request
        url = self.ctx.config.get("llm", "ollama_url", "http://127.0.0.1:11434").rstrip("/")
        try:
            with urllib.request.urlopen(url + "/api/tags", timeout=5) as r:
                data = json.loads(r.read())
                return any(m.get("name", "").startswith(model)
                           for m in data.get("models", []))
        except Exception:
            return False

    def _check_embed_model(self) -> str:
        """Verify nomic-embed-text is pulled; log instruction if missing."""
        embed_model = "nomic-embed-text"
        if self._ollama_has_model(embed_model):
            return "present"
        self.ctx.log.warning(
            f"stagectf: {embed_model} not found — run: ollama pull {embed_model}")
        return f"MISSING (run: ollama pull {embed_model})"

    def _stage_sop(self) -> str:
        """Copy SOP.md from toolkit into docs/linux/ for RAG indexing."""
        cfg = self.ctx.config
        toolkit_dir = cfg.get("kernel", "toolkit_dir", "./vendor/ctf-blue-team")
        docs_dir = cfg.get("llm", "docs_dir", "./docs")
        sop_src = os.path.join(toolkit_dir, "docs", "SOP.md")
        if not os.path.isfile(sop_src):
            return "no SOP.md in toolkit"
        linux_kb = os.path.join(docs_dir, "linux")
        os.makedirs(linux_kb, exist_ok=True)
        dest = os.path.join(linux_kb, "SOP.md")
        if os.path.exists(dest):
            return "already staged"
        shutil.copy2(sop_src, dest)
        self.ctx.log.info(f"stagectf: staged SOP.md -> {dest}")
        return "staged"

    def _stage_kbs(self, docs_dir: str) -> dict[str, str]:
        """Check KB subdirs have content; warn on empty ones."""
        expected = ["dns", "linux", "windows", "pfsense"]
        status: dict[str, str] = {}
        for kb in expected:
            kb_dir = os.path.join(docs_dir, kb)
            if not os.path.isdir(kb_dir):
                status[kb] = "missing"
                self.ctx.log.warning(f"stagectf: KB dir {kb_dir} does not exist")
                continue
            files = [f for f in os.listdir(kb_dir)
                     if not f.startswith(".") and f != "SOURCES.txt"]
            if not files:
                status[kb] = "empty"
                self.ctx.log.warning(f"stagectf: KB dir {kb_dir} has no source docs")
            else:
                status[kb] = f"{len(files)} files"
        return status

    def _stage_sources(self, docs_dir: str) -> dict[str, str]:
        """Download docs from SOURCES.txt URLs into docs/<kb>/ directories.

        Reads each SOURCES.txt from the toolkit's local-ai/docs/<kb>/ and
        fetches URLs into the matching KM11 docs/<kb>/ directory. Idempotent:
        skips URLs already fetched. PDFs are skipped (need pdftotext).
        """
        import time
        import urllib.error
        import urllib.request

        cfg = self.ctx.config
        toolkit_dir = cfg.get("kernel", "toolkit_dir", "./vendor/ctf-blue-team")
        sources_base = os.path.join(toolkit_dir, "local-ai", "docs")
        log = self.ctx.log
        status: dict[str, str] = {}

        if not os.path.isdir(sources_base):
            return status

        for kb in sorted(os.listdir(sources_base)):
            src_file = os.path.join(sources_base, kb, "SOURCES.txt")
            if not os.path.isfile(src_file):
                continue

            kb_dir = os.path.join(docs_dir, kb)
            os.makedirs(kb_dir, exist_ok=True)

            fetched, skipped, failed = 0, 0, 0
            with open(src_file) as f:
                for line in f:
                    line = line.split('#')[0].strip()
                    if not line or not line.startswith(('http://', 'https://')):
                        continue

                    if '.pdf' in line.lower().split('?')[0][-5:]:
                        log.info(f"stagectf: {kb}: skip PDF {line.split('/')[-1]}")
                        continue

                    name = _url_to_filename(line)
                    dest = os.path.join(kb_dir, name)
                    if os.path.exists(dest) and os.path.getsize(dest) > 0:
                        skipped += 1
                        continue

                    raw = None
                    for attempt in range(3):
                        try:
                            req = urllib.request.Request(line, headers={
                                'User-Agent': 'Mozilla/5.0 (KuangMark11 RAG)'
                            })
                            with urllib.request.urlopen(req, timeout=30) as r:
                                raw = r.read().decode('utf-8', 'ignore')
                            break
                        except urllib.error.HTTPError as e:
                            if e.code == 429 and attempt < 2:
                                wait = 2 ** (attempt + 1)
                                log.info(f"stagectf: {kb}: 429 on {name}, retry in {wait}s")
                                time.sleep(wait)
                                continue
                            raise
                    if raw is None:
                        failed += 1
                        continue

                    try:
                        text = _html_to_text(raw)
                        if len(text) < 50:
                            continue
                        with open(dest, 'w') as out:
                            out.write(text)
                        fetched += 1
                        log.info(f"stagectf: {kb}: fetched {name}")
                    except Exception as e:
                        log.warning(f"stagectf: {kb}: failed {line}: {e}")
                        failed += 1

            total = len([fn for fn in os.listdir(kb_dir)
                         if not fn.startswith('.') and fn != 'SOURCES.txt'
                         and os.path.getsize(os.path.join(kb_dir, fn)) > 0])
            status[kb] = f"{total} docs"
            if fetched or failed:
                log.info(
                    f"stagectf: {kb}: {fetched} fetched, {skipped} cached, "
                    f"{failed} failed")

        return status

    def _seed_toolkit_docs(self, docs_dir: str) -> None:
        """Copy toolkit READMEs into docs/toolkit/ for RAG indexing."""
        cfg = self.ctx.config
        toolkit_dir = cfg.get("kernel", "toolkit_dir", "./vendor/ctf-blue-team")
        if not os.path.isdir(toolkit_dir):
            return
        toolkit_kb = os.path.join(docs_dir, "toolkit")
        os.makedirs(toolkit_kb, exist_ok=True)
        for root, _, files in os.walk(toolkit_dir):
            if "local-ai" in root:
                continue
            for fn in files:
                if fn == "README.md":
                    src = os.path.join(root, fn)
                    rel = os.path.relpath(src, toolkit_dir).replace(os.sep, '_')
                    dest = os.path.join(toolkit_kb, rel)
                    if not os.path.exists(dest):
                        shutil.copy2(src, dest)

    def _build_rags(self) -> dict[str, str]:
        """Stage docs from SOURCES.txt then build RAG indexes with ingest.py.

        Full pipeline: fetch docs from SOURCES.txt URLs, stage local content
        (SOP, toolkit READMEs), then embed each KB using ingest.py directly
        with correct paths. Missing Ollama, embed model, or numpy degrades
        to a status message instead of crashing.
        """
        embed_model = "nomic-embed-text"
        if not self._ollama_has_model(embed_model):
            return {"_status": f"unavailable: Ollama or {embed_model} not found"}

        cfg = self.ctx.config
        toolkit_dir = cfg.get("kernel", "toolkit_dir", "./vendor/ctf-blue-team")
        docs_dir = cfg.get("llm", "docs_dir", "./docs")
        index_dir = cfg.get("llm", "rag_index_dir", "./index")
        ingest = os.path.join(toolkit_dir, "local-ai", "ingest.py")

        if not os.path.isfile(ingest):
            return {"_status": f"ingest.py not found: {ingest}"}

        os.makedirs(docs_dir, exist_ok=True)

        # 1) Stage: download docs from SOURCES.txt
        source_status = self._stage_sources(docs_dir)

        # 2) Stage: toolkit READMEs (SOP staged separately in run())
        self._seed_toolkit_docs(docs_dir)

        # 3) Check KB status
        kb_status = self._stage_kbs(docs_dir)

        # 4) Find KBs with actual content (not just SOURCES.txt)
        def _has_content(d):
            return any(fn for fn in os.listdir(d)
                       if not fn.startswith('.') and fn != 'SOURCES.txt'
                       and os.path.isfile(os.path.join(d, fn)))

        kbs = sorted(d for d in os.listdir(docs_dir)
                     if os.path.isdir(os.path.join(docs_dir, d))
                     and _has_content(os.path.join(docs_dir, d)))
        if not kbs:
            return {"_status": "no knowledge bases with content found",
                    "_kb_status": kb_status, "_sources": source_status}

        # 5) Build index per KB using ingest.py directly (not build-all.sh)
        self.ctx.log.info(f"stagectf: building RAG indexes for {kbs}")
        result: dict[str, str] = {}
        for kb in kbs:
            kb_docs = os.path.join(docs_dir, kb)
            kb_index = os.path.join(index_dir, kb)
            try:
                cp = subprocess.run(
                    ["python3", ingest, kb_docs, "--out", kb_index],
                    capture_output=True, text=True, timeout=300,
                )
                if cp.returncode == 0:
                    result[kb] = "built"
                    self.ctx.log.info(f"stagectf: {kb} index built")
                else:
                    result[kb] = f"failed (rc={cp.returncode})"
                    stderr = cp.stderr.strip()[:200]
                    if stderr:
                        self.ctx.log.warning(f"stagectf: {kb}: {stderr}")
            except subprocess.TimeoutExpired:
                result[kb] = "timed out"
            except OSError as e:
                result[kb] = f"error: {e}"

        return result
