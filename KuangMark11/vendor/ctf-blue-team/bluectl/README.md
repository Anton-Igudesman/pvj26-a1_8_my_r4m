# bluectl — blue-team CTF orchestrator

A small Python framework that watches your sources (ticketing system, web
scanner) and runs playbooks against your boxes: *"new machine appears → SSH in →
apply the toolkit → verify → (gated) reboot"* and *"new scan finding → suggest/
apply a fix."*

## Design in one breath
- **Deterministic control flow.** Plain Python rules decide what runs. The local
  LLM is **advisory only** — it extracts an IP/creds from messy ticket text or
  proposes a patch for you to approve. It never decides to reboot or purge.
- **Destructive actions are gated.** `AUTO_APPLY` and `AUTO_REBOOT` default OFF.
  You run in dry-run, watch the log for a box or two, then flip them on.
- **Ticket text is treated as untrusted.** Hosts/users are validated against
  strict patterns; ticket text is never interpolated into a shell command.
- **Idempotent.** Seen ticket/finding IDs are persisted, so a restart doesn't
  re-onboard the same box.
- **Auditable.** Everything goes to `bluectl.log`.

## Layout
```
run.py                     entry point (schedules tasks)
bluectl/
  core.py       scheduler, context, state store, input validation
  ssh.py        SSH executor (paramiko): connect/run/upload/reboot/wait
  sources.py    ticket + scanner fetchers and safe parsing  ← ADAPT fetch_*
  playbooks.py  onboard_new_box(), handle_finding()
  llm.py        optional advisory Ollama client
  notify.py     bell + log (extendable)
  config.example.py   → copy to config.py and edit
```

## Setup (pre-stage at home)
```bash
pip install paramiko            # the only external dep; install BEFORE the event
cp bluectl/config.example.py bluectl/config.py
$EDITOR bluectl/config.py       # set TEAM_PUBKEY, TEAM_SUBNET, SERVICE_PORTS, sources
# package the toolkit so the framework can push it:
#   (from the repo root) tar czf ctf-blue-team.tar.gz ctf-blue-team
python3 run.py                  # starts in DRY-RUN
```

## The two workflows

**Onboard a new box** (`playbooks.onboard_new_box`)
1. Drop our team key first (never get locked out).
2. Upload the toolkit tarball to `REMOTE_DIR`.
3. Run `respond/first-contact.sh` with your team subnet + scored ports (so uptime
   checks keep passing). Dry-run unless `AUTO_APPLY`.
4. Verify: our key present, sshd up, scored service answers (`VERIFY_CMD`).
5. Reboot only if verified **and** `AUTO_REBOOT` — then wait for it to return and
   re-verify. Off by default because reboots cost uptime.

**Handle a scan finding** (`playbooks.handle_finding`)
- Default: ask the local model for a specific fix and **notify a human** with it.
- Opt-in: map an exact finding title → your own vetted fix function in
  `AUTO_FIXES` and set `AUTO_APPLY`. You own the risk of anything automated here;
  free-form auto-patching of a web app is how you break your own scored service.

## Adapt these to the real CTF
- `sources.fetch_json_or_file` handles an HTTP JSON endpoint or a JSONL file. If
  tickets come via RSS/IMAP, implement that (imaplib/feedparser) and keep the same
  return shape (`[{id,title,body}, …]`).
- `sources.parse_new_box` regexes `user:`/`pass:` and any IP. If the ticket format
  is odd, the LLM fallback fills gaps — but a valid host is always required or the
  box is skipped.
- `VERIFY_CMD` should hit a name the Scorebot actually checks, e.g.
  `dig +short @127.0.0.1 <scored-zone> SOA`.

## Test it dry before you trust it
- Point `TICKET_SOURCE` at a local `tickets.jsonl`, append a fake release ticket,
  and watch it dry-run the onboarding against a scratch VM.
- Only then flip `AUTO_APPLY=True`, and later `AUTO_REBOOT=True`.
- Keep a human watching the log for the first couple of boxes. Automation is a
  force multiplier, not an autopilot — especially with reboots on a scored game.
```
