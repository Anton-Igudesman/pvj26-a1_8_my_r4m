# KuangMark11

Modular **defensive and offensive** blue-team operations framework for the Pros-vs-Joes CTF.
Discovers our own assets, pushes a hardened self-signing kernel, runs the
hardening/self-heal toolkit, and gives you a local-LLM console — no cloud, light
install.

## Install

```bash
pipx install hatch
hatch env create
hatch run console            # launch the REPL
# or a plain venv:
python -m venv .venv && . .venv/bin/activate
pip install -e '.[all,dev]'
km11                          # console entry point (also: kuangmark11)
```

Base install is stdlib-only. Capabilities live behind extras: `[ssh]` (paramiko,
for kernel push), `[rag]` (numpy, for the local RAG), `[all]`, `[dev]`.

## Concepts

- **Operation graph** — `Operation → Analyst / Network → Device → Service →
  Vulnerability`, all serializable (hydrate/dehydrate) so state survives restarts.
- **Cartridges** — loadable capability modules you `load / run / stop / unload`:
  - `stagectf` — verify/prepare everything (kernel Dockerfile, 3 kernel builds,
    RAG indexes, `kuangmark11.conf`).
  - `scan` — perpetual ICMP/TCP discovery of your ranges; adds hosts/services to
    the Operation, marks them offline when they vanish, and auto-fires a per-OS
    hook (e.g. `linuxharden`) on newly discovered boxes.
  - `linuxharden` — SSH in, push the precompiled hardened kernel, run the purge +
    hardening + self-heal reboot service, reboot into it. **No firewall.**
  - `windowsharden` — stub; Windows is handled by the Windows crew.
- **Backend** — `Reporter` (Markdown/HTML status), `LLM` (local Ollama), `RAG`
  (soft retrieval over `index/<kb>` from the local-ai tooling).

## Console

```
km11> stagectf              # check readiness (via: run stagectf)
km11> run scan              # start perpetual discovery
km11> status                # cartridge + operation summary
km11> report html status.html
km11> ask how do I block AXFR on this DNS box?   # local LLM, soft-RAG grounded
km11> save                  # dehydrate the Operation to JSON
```

## Config

`kuangmark11.conf` (INI). `stagectf` writes a default if missing. Key knobs:
network `ranges`/`offline_after`/`scan_interval`, `access` team pubkey/alt-port,
`kernel` versions/tarball, `llm` model/url/index dir, and `[hooks]` mapping an OS
label to the cartridge to auto-run on discovery.

## Development

See `CLAUDE.md` (conventions + guardrails) and `IMPLEMENTATION_PLAN.md` (phased
tasks). Tests: `hatch run cov` (≥80% gate). Heavy kernel tests:
`hatch run integration:kernel` (needs Docker + VirtualBox; skips cleanly otherwise).
