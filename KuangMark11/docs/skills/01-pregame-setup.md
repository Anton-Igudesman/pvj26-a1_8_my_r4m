# Skill: Pre-game Setup

**Purpose:** Get KuangMark11 fully staged before the Pros vs Joes match starts.
Run this 1-2 hours before game time.

---

## Prerequisites

- Python 3.10+ with pip or hatch
- Docker (for kernel builds — optional if using prebuilts)
- Team SSH key pair (ed25519 recommended)
- Kernel signing key (generate once, commit to team repo)

## Steps

### 1. Install the framework

```bash
cd KuangMark11
pip install -e '.[all,dev]'
# OR: hatch env create
```

Extras breakdown:
- `[ssh]` — paramiko for remote operations
- `[rag]` — numpy for knowledge base embeddings
- `[exploit]` — msgpack for Metasploit RPC
- `[all]` — all of the above
- `[dev]` — pytest, coverage, ruff

### 2. Generate the module-signing key (one-time)

```bash
cd vendor/ctf-blue-team/kernel/module-signing
./generate-keys.sh
# Outputs: ctf_signing_key.pem + ctf_signing_cert.der
```

This key gets baked into the hardened kernel. Unsigned modules will be rejected
at boot. Keep it secret — commit only to the private team repo.

### 3. Stage or build hardened kernels

**Option A — Use pre-compiled tarballs (fastest):**

```bash
mkdir -p prebuilt-kernels/
# Place tarballs here:
#   ctf-kernel-6.6.30-ctfhardened.tar.zst
#   ctf-kernel-6.1.90-ctfhardened.tar.zst
#   ctf-kernel-5.15.160-ctfhardened.tar.zst
```

**Option B — Build from Docker (~30 min per kernel):**

```bash
cd vendor/ctf-blue-team/kernel/portable
./build-portable.sh 6.6.30
./build-portable.sh 6.1.90
./build-portable.sh 5.15.160
# Output: vendor/ctf-blue-team/kernel/portable/out/ctf-kernel-*.tar.zst
```

**Option C — Let `stagectf` handle it (build only, does NOT deploy):**

```
km11> run stagectf
```

`stagectf` builds/stages kernel tarballs locally — it does NOT push them
to any host. Deployment happens when `linuxharden` runs against a target.

It reads versions from `[kernel] versions` in config (default:
`6.6.30, 6.1.90, 5.15.160`), checks `vendor/ctf-blue-team/kernel/portable/out/`
for existing tarballs, copies valid prebuilts from `prebuilt-kernels/` if
found, falls back to Docker build, then warns if neither works.

Override which versions get built:

```ini
[kernel]
versions = 6.6.30,6.1.90
```

### 4. Configure `kuangmark11.conf`

Key sections to fill in:

| Section | Key | Example | Notes |
|---------|-----|---------|-------|
| `network` | `ranges` | `10.0.X.0/24` | Your team's subnet |
| `network` | `scored_ports` | `53,80,443,25` | Ports the scorebot grades |
| `access` | `team_pubkey` | `ssh-ed25519 AAAA...` | Your team key |
| `access` | `initial_key_file` | `~/.ssh/pvj_team_key` | Private key path |
| `access` | `initial_user` | `root` | Default SSH user for all boxes |
| `access` | `initial_password` | `CompetitionPW` | Default password from PvJ |
| `kernel` | `toolkit_dir` | `./vendor/ctf-blue-team` | Blue team scripts |
| `beacon` | `callback_host` | `10.0.X.Y` | Your analyst machine |
| `hooks` | `linux` | `linuxharden` | Auto-harden on discovery |

### 4b. Set initial credentials

PvJ gives you a default user/password for all servers. Set it in the config:

```ini
[access]
initial_user = root
initial_password = CompetitionPW
```

Or at runtime:

```
km11> creds default root CompetitionPW
```

All auto-discovered devices will use this credential. When you change a
box's password, store it per-device:

```
km11> creds add 10.0.0.5 root NewPassword123
```

That box uses its stored credential; all others keep using the default.

### 5. Stage knowledge bases (optional, for AI assistant)

```bash
ollama serve &
ollama pull nomic-embed-text
ollama pull qwen2.5-coder:7b

mkdir -p docs/dns docs/linux docs/windows docs/pfsense
# Copy relevant docs into each KB dir
```

### 6. Pack the toolkit tarball

```bash
tar czf ctf-blue-team.tar.gz -C vendor ctf-blue-team/
```

### 7. Run the pregame playbook

```
km11> playbook pregame
```

This runs `stagectf` which validates everything:
- Config exists and has required fields
- Kernel tarballs are valid (correct structure, vmlinuz present)
- Embed model is pulled (if Ollama is running)
- SOP.md is staged in `docs/linux/`
- RAG indexes are built for non-empty KB directories

### 8. Verify readiness

```
km11> run stagectf verify=True
```

Check output for any warnings. Every kernel tarball should show:
`version, vmlinuz path, module count, VALID`.

## Verification checklist

- [ ] `pip install -e '.[all,dev]'` succeeds
- [ ] Signing key exists: `ctf_signing_key.pem` + `ctf_signing_cert.der`
- [ ] At least one kernel tarball validates
- [ ] `kuangmark11.conf` has correct subnet and key paths
- [ ] Initial credentials set (`creds default` or `[access]` in config)
- [ ] `playbook pregame` completes without errors
- [ ] `hatch run test` passes (confirms framework integrity)
