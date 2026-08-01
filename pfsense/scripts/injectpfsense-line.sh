#!/bin/sh
# injectpfsense-line.sh
# this script will inject a line in any file you have access to. it injects the line on the line just before the search text. 
# see the bottom of the file for the suggested use of this script. (CVE-2017-1000479)
# tested working - the "--local" parameter was meant for testing and left in place for grins.
# do not copy this script to the firewall.

set -e

DRY_RUN=0
LOCAL=0

case "$1" in
  -d|--dry-run) DRY_RUN=1; shift ;;
esac

case "$1" in
  --local) LOCAL=1; shift ;;
esac

if [ "$#" -ne 4 ]; then
  printf '%s [-d|--dry-run] [--local] "user@host" "target_match" "text_to_inject" "file/to/inject/with/line"\n' "$0" >&2
  exit 1
fi

TARGET_HOST=$1   # kept as an argument even for --local
TARGET_MATCH=$2
INSERT_LINE=$3
TARGET_FILE=$4

if [ "$LOCAL" -eq 1 ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'Dry run locally on %s\n' "$TARGET_FILE"
  else
    printf 'Applying change locally on %s\n' "$TARGET_FILE"
  fi

  tmp="${TARGET_FILE}.tmp.$$"

  if [ "$DRY_RUN" -eq 0 ]; then
    ts=$(date +%Y%m%d_%H%M%S 2>/dev/null || echo unknown)
    bak="${TARGET_FILE}.${ts}.bak"
    cp -- "$TARGET_FILE" "$bak"
  fi

  awk -v ins="$INSERT_LINE" -v tgt="$TARGET_MATCH" '
    BEGIN { inserted = 0 }
    {
      if (!inserted && index($0, tgt) > 0) {
        if (!(NR > 1 && prev == ins)) {
          print ins
        }
        inserted = 1
      }
      print
      prev = $0
    }
  ' "$TARGET_FILE" > "$tmp"

  if [ "$DRY_RUN" -eq 1 ]; then
    if command -v diff >/dev/null 2>&1; then
      diff -u "$TARGET_FILE" "$tmp" || true
    fi
    rm -f -- "$tmp"
    printf 'Dry run complete. No files were modified.\n'
  else
    mv -- "$tmp" "$TARGET_FILE"
    printf 'Successfully updated %s\n' "$TARGET_FILE"
  fi

  exit 0
fi

# Remote mode
ssh "$TARGET_HOST" sh -s -- "$DRY_RUN" "$TARGET_MATCH" "$INSERT_LINE" "$TARGET_FILE" <<'EOF'
DRY_RUN=$1
TGT_MATCH=$2
INS_LINE=$3
FILE=$4

if [ ! -f "$FILE" ]; then
  printf 'Error: remote file not found: %s\n' "$FILE" >&2
  exit 2
fi

tmp="${FILE}.tmp.$$"

if [ "$DRY_RUN" -eq 0 ]; then
  ts=$(date +%Y%m%d_%H%M%S 2>/dev/null || echo unknown)
  bak="${FILE}.${ts}.bak"
  cp -- "$FILE" "$bak"
fi

awk -v ins="$INS_LINE" -v tgt="$TGT_MATCH" '
  BEGIN { inserted = 0 }
  {
    if (!inserted && index($0, tgt) > 0) {
      if (!(NR > 1 && prev == ins)) {
        print ins
      }
      inserted = 1
    }
    print
    prev = $0
  }
' "$FILE" > "$tmp"

if [ "$DRY_RUN" -eq 1 ]; then
  if command -v diff >/dev/null 2>&1; then
    diff -u "$FILE" "$tmp" || true
  fi
  rm -f -- "$tmp"
  printf 'Dry run complete. No files were modified.\n'
else
  mv -- "$tmp" "$FILE"
  printf 'Successfully updated %s\n' "$FILE"
fi
EOF

#suggested execution in pvj
#./injectpfsense-line.sh -d "USER@REMOTE_HOST" "csrf_startup" 'header("X-Frame-Options: SAMEORIGIN");' "/usr/local/www/guiconfig.inc"


