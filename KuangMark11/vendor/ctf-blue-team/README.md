# CTF Blue Team Toolkit

Defensive tooling for a blue-team Capture-The-Flag: detect red-team backdoors,
seize and hold access, harden the host, and run a signed, locked-down kernel.

All scripts assume **Debian/Ubuntu + systemd** primarily (RHEL notes inline).
Mutating scripts are **dry-run by default** and back up whatever they touch.

```
ctf-blue-team/
├── README.md                     ← you are here
├── detect/
│   ├── backdoor-scan.sh          read-only backdoor/persistence hunter
│   └── make-baseline.sh          snapshot known-good state, diff for drift
├── respond/
│   ├── lockdown.sh               claim access, purge backdoors, lock FS
│   └── resilient-access.sh       self-healing watchdog + alt sshd + rev tunnel
├── harden/
│   └── harden.sh                 sysctl, firewall, accounts, services, auditd
├── kernel/
│   ├── Dockerfile                build a hardened, signed kernel → .deb
│   ├── build.sh                  one-shot build + extract helper
│   ├── hardened.config           KSPP + lockdown + forced module signing
│   └── module-signing/
│       ├── generate-keys.sh      create YOUR module-signing key
│       ├── x509.genkey           key parameters
│       └── enforce-signing.sh    sign modules / enforce on a distro kernel
└── docs/
    └── SOP.md                    the runbook — READ THIS
```

## Quick start (on the target box)

```bash
# 0) keep a SECOND root session open the whole time — your lifeline

# 1) grab your access first (dry run, then apply)
sudo ./respond/lockdown.sh --key-file team.pub
sudo ./respond/lockdown.sh --key-file team.pub --apply

# 2) snapshot + scan
sudo ./detect/make-baseline.sh save /root/baseline
sudo ./detect/backdoor-scan.sh | tee /root/scan-t0.log

# 3) resilient access + hardening
sudo ./respond/resilient-access.sh --key-file team.pub --alt-port 2222 --apply
sudo ./harden/harden.sh --apply --team-subnet 10.0.0.0/24

# 4) after cleanup, lock the filesystem
sudo ./respond/lockdown.sh --key-file team.pub --apply --readonly immutable

# 5) (offline, with Docker) build + deploy the hardened kernel
cd kernel && ./module-signing/generate-keys.sh && ./build.sh 6.6.30
sudo dpkg -i out/linux-image-*.deb out/linux-headers-*.deb && sudo reboot
```

**Read `docs/SOP.md` for the full procedure, the 15-minute checklist, and how to
hunt each backdoor class by hand.**

## Notes & caveats
- Test `sshd -t` before restarting sshd; never close your only session.
- `--readonly remount` can break services — prefer `--readonly immutable`.
- Keep `kernel/module-signing/ctf_signing_key.pem` **secret**; it's the trust
  anchor for your locked kernel.
- These are defensive tools for a box you administer. Only run them where you're
  authorized (your CTF environment).
