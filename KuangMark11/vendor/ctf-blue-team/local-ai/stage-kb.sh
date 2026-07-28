#!/usr/bin/env bash
#
# stage-kb.sh <kb> - populate docs/<kb>/ from its SOURCES.txt, AT HOME.
# Each non-comment line in SOURCES.txt is either a URL (downloaded + converted to
# text) or a local path (copied). HTML is flattened to text so the RAG can read it.
#
#   ./stage-kb.sh pfsense
#   ./stage-kb.sh windows
#   ./stage-kb.sh linux
#
set -uo pipefail
cd "$(dirname "$0")"
KB="${1:-}"; [ -n "$KB" ] || { echo "usage: $0 <kb>  (linux|pfsense|windows|dns|...)"; exit 1; }
SRC="docs/$KB/SOURCES.txt"
OUT="docs/$KB"
[ -f "$SRC" ] || { echo "no $SRC — create it with one URL/path per line"; exit 1; }
mkdir -p "$OUT"

html2txt() {  # stdin html -> stdout text; prefer real tools, fall back to python
  if command -v lynx >/dev/null 2>&1; then lynx -stdin -dump -nolist
  elif command -v pandoc >/dev/null 2>&1; then pandoc -f html -t plain
  elif command -v html2text >/dev/null 2>&1; then html2text
  else python3 - <<'PY'
import sys,re,html
t=sys.stdin.read()
t=re.sub(r'(?is)<(script|style).*?</\1>',' ',t)
t=re.sub(r'(?s)<[^>]+>',' ',t)
print(html.unescape(re.sub(r'[ \t]*\n\s*\n\s*','\n\n',re.sub(r'[ \t]+',' ',t))))
PY
  fi
}

i=0
while IFS= read -r line; do
  line="${line%%#*}"; line="$(echo "$line" | xargs)"; [ -z "$line" ] && continue
  i=$((i+1)); name="$(printf '%s' "$line" | tr '/:?&= ' '_____' | cut -c1-80)"
  if printf '%s' "$line" | grep -qE '^https?://'; then
    echo "[*] fetch $line"
    if printf '%s' "$line" | grep -qiE '\.pdf($|\?)'; then
      curl -fsSL "$line" -o "$OUT/${name}.pdf" 2>/dev/null \
        && { command -v pdftotext >/dev/null && pdftotext -layout "$OUT/${name}.pdf" "$OUT/${name}.txt" 2>/dev/null \
             && rm -f "$OUT/${name}.pdf" && echo "    + ${name}.txt (from pdf)" \
             || echo "    saved PDF (install poppler-utils/pdftotext to extract text)"; } \
        || echo "    ! failed"
    else
      curl -fsSL "$line" 2>/dev/null | html2txt > "$OUT/${name}.txt" \
        && echo "    + ${name}.txt" || echo "    ! failed"
    fi
  elif [ -e "$line" ]; then
    echo "[*] copy $line"; cp -a "$line" "$OUT/" && echo "    + copied"
  else
    echo "[?] not a URL or existing path, skipping: $line"
  fi
done < "$SRC"

echo "[+] staged $i source(s) into $OUT. Now:  python3 ingest.py --kb $KB"
