#!/usr/bin/env bash
# build-all.sh - (re)build every knowledge base. Each docs/<name>/ -> index/<name>/.
# Run after staging docs. Needs Ollama up + nomic-embed-text pulled.
set -euo pipefail
cd "$(dirname "$0")"
[ -d docs ] || { echo "no docs/ dir"; exit 1; }
built=0
for d in docs/*/; do
  kb="$(basename "$d")"
  # skip empty KBs
  if ! find "$d" -type f \( -name '*.txt' -o -name '*.md' -o -name '*.conf' \) | grep -q .; then
    echo "[-] $kb: no docs yet (stage some first), skipping"; continue
  fi
  echo "[*] building KB '$kb'"
  python3 ingest.py --kb "$kb"
  built=$((built+1))
done
echo "[+] built $built knowledge base(s). Query with:  python3 ask.py --kb <name> \"...\"  (or --kb auto)"
ls -d index/*/ 2>/dev/null | sed 's/^/    /'
