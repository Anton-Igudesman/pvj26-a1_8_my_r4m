# Offline local-LLM assistant + RAG for the CTF floor

A local model won't out-reason online Claude, but on a dead network a small model
**grounded in your own docs** is a real force multiplier: instant recall of your
SOP, DNS-server config, and backdoor patterns with zero connectivity.

Everything here is stdlib + numpy + Ollama. No cloud, no heavy vector DB.

## The one rule: pre-stage at home

The CTF network is unusable. You **cannot** download a 14GB model or `pip install`
on-site. So, days before:
```bash
GEN_MODEL=gpt-oss:20b ./setup.sh     # pulls models, deps, seeds docs, builds index
```
Then **prove it's offline**: turn WiFi off and run `python3 ask.py --interactive`.
If it answers with WiFi off, you're ready.

## Pick a model for your laptop (June 2026)

Runtime = **Ollama** (`localhost:11434`, OpenAI-compatible). Set `GEN_MODEL` to
whatever you pull.

| Your machine                | Pull this                          | Notes |
|-----------------------------|------------------------------------|-------|
| **No GPU, 16GB RAM (you)**  | `qwen2.5-coder:7b` (~5GB)          | responsive default; leaves RAM for your tools |
| No GPU, 16GB, harder Qs     | `qwen2.5-coder:14b` (~9GB)         | smarter but ~30–60s/answer on CPU; close other apps |
| ~12GB VRAM GPU              | `qwen3:14b` or `gemma3:12b`        | 20–40 tok/s |
| 24GB+ VRAM / 32GB+ Mac      | `qwen3-coder:30b` (~19GB, 256K)    | MoE, fast + best quality/GB |
| Weak/old, CPU-only          | `gemma3:4b` / `qwen3:4b` / `llama3.2:3b` | 2–8 tok/s, still handy |

> On a 16GB no-GPU laptop, avoid the 14GB-class models (`gpt-oss:20b`): the model
> plus OS, browser, scanners and Ollama will thrash swap. 7B is the sweet spot;
> keep 14B pulled as a backup and switch to it with `--model` only when needed.

Embeddings model (small, always pull): `nomic-embed-text`.

## What to load into the RAG (`docs/`)

`setup.sh` seeds it with your toolkit's SOP + READMEs and tries to grab local man
pages. Since you're **scored on DNS this year**, run `./fetch-dns-docs.sh` at home
to stage authoritative docs for all the common servers at once (BIND ARM, unbound,
nsd, Knot, PowerDNS) — you don't know which one the box runs yet, and you can't
fetch on-site. Then trim to the real one once you know. Good additions:
- your `docs/SOP.md` and all toolkit READMEs (auto-added),
- the DNS server's man pages / admin guide (BIND ARM is the big one),
- a hardening cheat-sheet (a starter is written to `docs/dns/HARDENING_HINTS.txt`),
- notes on the specific backdoor patterns you expect (paste from the SOP).

Re-run `python3 ingest.py ./docs --out ./index` whenever you add docs.

## Multiple knowledge bases (one per domain)

The whole team shares this, so keep a separate KB per domain instead of one blob.
Layout is `docs/<kb>/` → `index/<kb>/`:

```
docs/linux/     index/linux/      ← you
docs/pfsense/   index/pfsense/    ← firewall person
docs/windows/   index/windows/    ← Windows people
docs/dns/       index/dns/        ← scored service this year
```

Each domain ships a `docs/<kb>/SOURCES.txt` with vetted starting docs (Netgate
best-practices for pfSense, the Microsoft baseline for Windows, BIND/unbound/nsd
for DNS, Arch/Debian hardening for Linux). Fill and build them **at home**:

```bash
./stage-kb.sh pfsense          # downloads + converts what's in docs/pfsense/SOURCES.txt
./stage-kb.sh windows
./stage-kb.sh linux
./fetch-dns-docs.sh            # DNS: local man pages + BIND ARM (or ./stage-kb.sh dns)
./build-all.sh                 # (re)build index/<name> for every populated docs/<name>
```

## Use it

```bash
# ask a specific domain KB
python3 ask.py --kb dns "how do I block AXFR in BIND and verify with dig?"
python3 ask.py --kb pfsense "least-privilege WAN firewall rules for a scored box"
python3 ask.py --kb windows "disable SMBv1 and enforce NTLMv2 via GPO"
# don't know which KB? search them all and let scoring pick:
python3 ask.py --kb auto "where do I check for a reverse-shell beacon?"
# REPL against one KB
python3 ask.py --kb linux --interactive
```
Answers cite `[kb] source (chunk)` so you can trust-but-verify against the real
manual before pasting anything into a scored box.

## Auto-reading the ticketing system

`ticket-watch.py` is a **skeleton** — the CTF's ticket interface is the unknown,
so you adapt `fetch_tickets()` to whatever it is (JSON API, RSS, IMAP mailbox, or
a shared file staff append to). It watches for "box released" style tickets,
rings the terminal bell, and can summarize the ticket with your local model:
```bash
python3 ticket-watch.py --source http://scorebot.local/api/tickets --summarize
```
It will **not** auto-run anything destructive by default. Once you trust the
parsing, you can wire `--on-release` to a safe notifier (or, carefully, to
`first-contact.sh` on the freshly-released IP) — but a human in the loop for the
first box or two is the sane default in a live game.

## Reality check
- Keep Ollama bound to `127.0.0.1`, not `0.0.0.0` — don't serve your model to the
  hostile network.
- A 3B–20B model will get syntax and recall right far more often than novel
  reasoning. Use it for "what's the flag/config/command," not "make my strategy."
- Verify every command it gives you before running it on a scored box.
