# Linux First-Touch Kit

Read-only collection and health-check helpers for the opening phase of the CTF.
These scripts write only to an operator-selected evidence directory. They do not
change users, passwords, SSH keys, services, packages, firewall rules, or guest
configuration.

## Contents

| File | Purpose |
| --- | --- |
| `RBMG_LINUX_RESPONSE_PLAYBOOK.md` | Living step-by-step response playbook built from the engagement findings. |
| `RBMG_SERVICE_BASELINE_TRACKER.md` | Host, service, health-check, dependency, rollback, and change tracker for Step 1. |
| `FIRST_HOUR_RUNBOOK.md` | Ordered engagement workflow, SSH ownership process, and stop conditions. |
| `collect-baseline.sh` | Collect a timestamped host, service, access, persistence, log, and configuration snapshot. |
| `audit-ssh.sh` | Report SSH key fingerprints, key-file metadata, risky key options, and effective SSH settings without copying public-key material. |
| `check-services.sh` | Test explicitly configured local systemd, TCP, and HTTP health checks. |
| `compare-baselines.sh` | Compare two collection directories without changing either one. |
| `services.example.tsv` | Safe example health-check configuration. |
| `audit-wrk0-ports.sh` | Classify current worker listeners without changing services or firewall rules. |
| `CELESTIAL_WRK0_LOCKDOWN.md` | Worker-specific containment record, dependency map, and perimeter policy. |

## Safety properties

- Default evidence permissions are restricted with `umask 077`.
- Collection continues when a command is missing or access is denied.
- `/etc/shadow` contents and private keys are never collected.
- SSH public keys are represented by fingerprints rather than copied.
- Health checks are restricted to loopback by default.
- Remote health checks require the explicit `--allow-remote` option.
- No script uses `eval` or executes commands from the service configuration.
- No archive or external transfer is performed automatically.

The collected evidence can contain usernames, IP addresses, process command
lines, service configuration, and authentication logs. Keep it inside the
authorized environment and protect it like incident data.

## Validate before the event

```bash
bash -n CTF-Linux-Quickstart/*.sh
```

If `shellcheck` is installed:

```bash
shellcheck CTF-Linux-Quickstart/*.sh
```

## Opening use

Keep the Proxmox console open. On one assigned guest, copy the directory to an
approved location and run:

```bash
cd CTF-Linux-Quickstart
sudo ./collect-baseline.sh --output ./evidence
```

The collector prints the new run directory. It invokes `audit-ssh.sh` and saves
its output inside the run.

Running without root is supported for practice, but the report will be partial:

```bash
./collect-baseline.sh --output ./practice-evidence
```

## Service checks

Copy and edit the example only after the scored services and expected results
are known:

```bash
cp services.example.tsv services.local.tsv
chmod 600 services.local.tsv
```

Run checks:

```bash
./check-services.sh --config services.local.tsv \
  --output ./evidence/service-health.tsv
```

The configuration is tab-separated:

```text
name<TAB>type<TAB>target<TAB>expected
```

Supported types:

- `systemd`: target is a unit; expected is `active` or `inactive`.
- `tcp`: target is `host:port`; expected is `open` or `closed`.
- `http`: target is a URL; expected is an HTTP status code or `any`.

Only `localhost` and `127.0.0.1` are accepted unless `--allow-remote` is given.
Do not enable remote checks until the assigned range and rules are confirmed.

## Compare two runs

```bash
./compare-baselines.sh \
  ./evidence/HOST-FIRST-RUN \
  ./evidence/HOST-LATER-RUN \
  --output ./evidence/HOST-diff.txt
```

Timestamp-specific manifest fields are excluded. Review differences in services,
ports, users, keys, scheduled tasks, processes, hashes, and authentication logs.
A difference is evidence to investigate, not automatic proof of compromise.

## Recommended operating sequence

1. Confirm the guest and its scored service.
2. Record external/Scorebot health.
3. Run the baseline collector.
4. Review `manifest.txt` and `collection-errors.log`.
5. Review `ssh-audit.txt` before changing access.
6. Configure local health checks and record the result.
7. Back up exact files before any approved remediation.
8. Make one narrow change.
9. Re-run health checks and collection.
10. Compare the before and after runs.

The wider repository contains additional heuristic and hardening tools. They are
intentionally not launched or required by this self-contained quickstart kit.
