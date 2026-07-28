#!/usr/bin/env bash
#
# fetch-dns-docs.sh - stage authoritative DNS server docs into docs/dns/ AT HOME.
# You don't know which server the box runs yet, so grab all the common ones now
# (a few MB of text). You canNOT do this on the CTF floor.
#
#   ./fetch-dns-docs.sh   # then re-index:  python3 ingest.py ./docs --out ./index
#
set -uo pipefail
cd "$(dirname "$0")"
mkdir -p docs/dns

echo "[*] Installing doc/server packages (best-effort; needs network + sudo)"
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update -y || true
  sudo apt-get install -y bind9-doc bind9-utils dnsutils unbound nsd knot pdns-server 2>/dev/null || true
elif command -v dnf >/dev/null 2>&1; then
  sudo dnf install -y bind bind-doc bind-utils unbound nsd knot 2>/dev/null || true
elif command -v pacman >/dev/null 2>&1; then
  sudo pacman -Sy --noconfirm bind unbound nsd knot 2>/dev/null || true
else
  echo "    Unknown package manager — install BIND/unbound/nsd docs manually."
fi

echo "[*] Copying BIND Administrator Reference Manual (the big authoritative doc)"
for d in /usr/share/doc/bind9-doc /usr/share/doc/bind9 /usr/share/doc/bind; do
  if [ -d "$d" ]; then
    mkdir -p docs/dns/bind-arm
    # prefer text/html; ingest reads text, so flatten html to .txt where possible
    find "$d" -type f \( -name '*.txt' -o -name '*.rst' -o -name '*.html' \) -print0 2>/dev/null \
      | while IFS= read -r -d '' f; do
          base="docs/dns/bind-arm/$(echo "$f" | tr '/ ' '__').txt"
          if command -v lynx >/dev/null 2>&1 && [[ "$f" == *.html ]]; then
            lynx -dump -nolist "$f" > "$base" 2>/dev/null || cp "$f" "$base"
          else
            cp "$f" "$base"
          fi
        done
    echo "  + BIND docs from $d"
  fi
done

echo "[*] Converting man pages to text"
for m in named.conf named.conf.options named-checkconf named rndc dig \
         unbound.conf unbound unbound-control \
         nsd.conf nsd nsd-checkconf \
         knot.conf knotd kdig \
         pdns.conf; do
  if man -P cat "$m" > "docs/dns/man_${m}.txt" 2>/dev/null; then
    echo "  + man $m"
  else
    rm -f "docs/dns/man_${m}.txt"
  fi
done

echo
echo "[+] Staged under docs/dns/. Now index it:"
echo "    python3 ingest.py ./docs --out ./index"
echo "    Once you learn the actual server on the box, you can trim the rest."
