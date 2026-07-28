#!/usr/bin/env bash
#
# setup.sh - PRE-STAGE the offline RAG. RUN THIS AT HOME WITH GOOD NETWORK,
# days before the event. On the CTF floor the network is unusable — you cannot
# download multi-GB models or pip packages there. Stage everything now, then
# test it with your laptop's WiFi OFF to prove it's truly offline.
#
#   GEN_MODEL=qwen2.5-coder:7b ./setup.sh
#
set -euo pipefail
cd "$(dirname "$0")"
# 7b is the responsive default for a 16GB, no-GPU working laptop (leaves headroom
# for your other tools). Also pull qwen2.5-coder:14b if you want a heavier backup.
GEN_MODEL="${GEN_MODEL:-qwen2.5-coder:7b}"
EMBED_MODEL="${EMBED_MODEL:-nomic-embed-text}"

echo "[*] 1/4 Ollama"
if ! command -v ollama >/dev/null 2>&1; then
  echo "    Ollama not found. Install it (needs network):"
  echo "      curl -fsSL https://ollama.com/install.sh | sh      # Linux/mac"
  echo "    then re-run this script."
  exit 1
fi
ollama serve >/dev/null 2>&1 &  # ensure the daemon is up (harmless if already running)
sleep 2

echo "[*] 2/4 Pulling models (this is the big download — do it now, not on-site)"
ollama pull "$GEN_MODEL"
ollama pull "$EMBED_MODEL"

echo "[*] 3/4 Python deps"
python3 -m pip install --quiet --upgrade numpy || pip install --quiet numpy

echo "[*] 4/4 Seeding docs/ with reference material"
mkdir -p docs/toolkit docs/dns
# Pull in the whole blue-team toolkit's docs so the model knows YOUR tools/SOP
if [ -d ../ ]; then
  cp -a ../README.md ../docs/SOP.md docs/toolkit/ 2>/dev/null || true
  find .. -name 'README.md' -not -path '*/local-ai/*' -exec sh -c \
    'cp "$1" "docs/toolkit/$(echo "$1" | tr "/" "_")"' _ {} \; 2>/dev/null || true
fi
# DNS server docs: convert local man pages to text if the tools are installed.
# (Whatever DNS server your box runs, add its docs here.)
for m in named.conf named-checkconf rndc unbound.conf nsd.conf knot.conf pdns.conf; do
  man -P cat "$m" > "docs/dns/${m}.txt" 2>/dev/null && echo "    + man $m" || true
done
cat > docs/dns/HARDENING_HINTS.txt <<'EOF'
DNS hardening quick reference (fill/extend from the box's actual server):
- BIND: allow-transfer { none; }; to block AXFR; recursion no; on authoritative;
  allow-recursion { trusted; }; rate limiting via response-rate-limiting; run
  named-checkconf; keep zones RO; version "none"; to hide version.
- unbound: access-control tightly; hide-identity yes; hide-version yes;
  harden-glue yes; harden-dnssec-stripped yes; qname-minimisation yes.
- nsd: only serves authoritative zones; keep pattern/zone files RO; verify with
  nsd-checkconf.
- Score protection: the checker must still resolve your zones — never break
  answers while hardening. Test with dig @localhost <scored-name> after changes.
EOF

echo
echo "[+] Building the index over docs/ ..."
GEN_MODEL="$GEN_MODEL" EMBED_MODEL="$EMBED_MODEL" python3 ingest.py ./docs --out ./index

echo
echo "[+] Done. TEST IT OFFLINE NOW:"
echo "      # turn WiFi OFF, then:"
echo "      GEN_MODEL=$GEN_MODEL python3 ask.py --interactive"
echo "    If that answers with your WiFi off, you're ready for the floor."
