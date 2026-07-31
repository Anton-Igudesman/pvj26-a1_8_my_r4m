#!/bin/sh
# injectpfsense-line.sh
# this script will inject a line in any file you have access to. it injects the line on the line just before the search text.
# see the bottom of the file for the suggested use of this script.
set -e

DRY_RUN=false

# Check if the first argument is a dry-run flag
if [ "$1" = "-d" ] || [ "$1" = "--dry-run" ]; then
    DRY_RUN=true
    shift # Shift arguments left so $1 becomes the remote host
fi

# Validate remaining input arguments
if [ "$#" -ne 4 ]; then
    printf "Usage: %s [-d|--dry-run] \"user@targethost\" \"target_match\" \"insert_line\" \"/path/to/remote/file.txt\"\n" "$0" >&2
    exit 1
fi

REMOTE_HOST="$1"
TARGET_MATCH="$2"
INSERT_LINE="$3"
TARGET_FILE="$4"

if [ "$DRY_RUN" = true ]; then
    printf "Executing DRY RUN on %s...\n" "$REMOTE_HOST"
else
    printf "Connecting to %s to apply live changes...\n" "$REMOTE_HOST"
fi

# Execute logic safely on the remote server
ssh "$REMOTE_HOST" sh -s << EOF
  # 1. Verify the remote file actually exists and is readable
  if [ ! -f "$TARGET_FILE" ]; then
      printf "Error: Remote file %s does not exist or is not a regular file.\n" "$TARGET_FILE" >&2
      exit 2
  fi

  # 2. Create a timestamped backup copy (Skipped in Dry Run)
  if [ "$DRY_RUN" = false ]; then
      TIMESTAMP=\$(date +%Y%m%d_%H%M%S)
      BACKUP_FILE="${TARGET_FILE}.\${TIMESTAMP}.bak"
      
      if cp "$TARGET_FILE" "\${BACKUP_FILE}"; then
          printf "Backup created successfully at: %s\n" "\${BACKUP_FILE}"
      else
          printf "Error: Failed to create backup file. Aborting modification for safety.\n" >&2
          exit 4
      fi
  fi

  # 3. Run the strict POSIX awk buffer state machine
  awk \
    -v ins="$INSERT_LINE" \
    -v tgt="$TARGET_MATCH" '
    BEGIN { 
      tmp = "$TARGET_FILE.tmp" 
    }
    NR==1 { 
      p=\$0; next 
    }
    \$0~tgt { 
      if(p!~ins) print ins > tmp; 
      print p > tmp; 
      p=\$0; 
      next 
    }
    { 
      print p > tmp; 
      p=\$0 
    }
    END { 
      if(NR) print p > tmp; 
      close(tmp) 
    }
  ' "$TARGET_FILE"

  # 4. Handle Output (Diff vs. Apply)
  if [ "$DRY_RUN" = true ]; then
      printf "\n=== DRY RUN DIFF FOR %s ===\n" "$TARGET_FILE"
      # Show unified diff between original and proposed changes
      diff -u "$TARGET_FILE" "$TARGET_FILE.tmp" || true
      rm "$TARGET_FILE.tmp"
      printf "========================================\n"
      printf "Dry run complete. No files were modified.\n"
  else
      if [ -f "$TARGET_FILE.tmp" ]; then
          mv "$TARGET_FILE.tmp" "$TARGET_FILE"
          printf "Successfully updated %s\n" "$TARGET_FILE"
      else
          printf "Error: Modification failed. File left unchanged. Backup preserved.\n" >&2
          exit 3
      fi
  fi
EOF

#suggested execution in pvj
#./injectpfsense-line.sh -d "USER@REMOTE_HOST" "crsf_startup" 'header("X-Frame-Options: SAMEORIGIN");' "/usr/local/www/guiconfig.inc"

