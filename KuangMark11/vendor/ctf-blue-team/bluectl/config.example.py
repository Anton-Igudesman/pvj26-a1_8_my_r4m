"""
config.py - copy from config.example.py and edit. All the knobs live here.

SAFETY DEFAULTS: AUTO_APPLY and AUTO_REBOOT are OFF. Start in dry-run, watch the
log for a box or two, then flip them on once you trust the parsing and playbooks.
"""

# --- who we are / how we get back in ---------------------------------------
TEAM_PUBKEY = "ssh-ed25519 AAAA...REPLACE_ME you@team"
INITIAL_KEY_FILE = None          # path to a key to try first, or None for password-from-ticket
ALT_PORT = 2222

# --- our defensive posture --------------------------------------------------
TEAM_SUBNET = "10.10.0.0/24"
SERVICE_PORTS = ["53/tcp", "53/udp"]   # DNS is scored this year; add 80/tcp,443/tcp,25/tcp as needed
SCOREBOT_SUBNET = ""                    # e.g. "10.10.0.5/32" to restrict scored ports to the checker
VERIFY_CMD = "dig +short +timeout=2 @127.0.0.1 . NS >/dev/null && echo OK"  # adapt to a scored name

# --- toolkit delivery -------------------------------------------------------
TOOLKIT_TARBALL = "./ctf-blue-team.tar.gz"   # the packaged toolkit to push
REMOTE_DIR = "/opt/ctf"

# --- the important safety gates (default OFF = dry run) ----------------------
AUTO_APPLY = False        # False: scripts run in dry-run; True: --apply for real
AUTO_REBOOT = False       # False: never auto-reboot (recommended early); True: reboot after verify
REBOOT_WAIT = 300         # seconds to wait for a box to return after reboot

# --- sources (ADAPT to the real CTF interfaces) -----------------------------
TICKET_SOURCE = "./tickets.jsonl"     # URL or file; see bluectl/sources.py
TICKET_INTERVAL = 60                  # seconds
SCANNER_SOURCE = "./scan-results.json"
SCANNER_INTERVAL = 300

# --- local model (advisory only) -------------------------------------------
USE_LLM = True
OLLAMA_URL = "http://127.0.0.1:11434"
GEN_MODEL = "qwen2.5-coder:7b"

# --- curated auto-fixes for scan findings (opt-in; you own the risk) --------
# Map an exact finding title -> a function(ctx, finding). Left empty by default.
AUTO_FIXES = {}
