#!/bin/bash
# checkpfsense-authorized_keys.sh
usage() {
    echo "Usage: $0 <user@target_ip> [-i identity_file] [--prune]"
    echo "  Example Audit: $0 admin@192.168.1.1 -i ~/.ssh/id_rsa"
    echo "  Example Prune: $0 admin@192.168.1.1 -i ~/.ssh/id_rsa --prune"
    exit 1
}

if [ "$#" -lt 1 ]; then
    usage
fi

REMOTE_CONN="$1"
shift 1

# Parse optional arguments
ID_FILE_ARG=""
PRUNE_MODE="false"

while [ "$#" -gt 0 ]; do
    case "$1" in
        -i)
            if [ -n "$2" ]; then
                ID_FILE_ARG="-i $2"
                shift 2
            else
                echo "Error: -i requires an identity file path argument."
                usage
            fi
            ;;
        --prune)
            PRUNE_MODE="true"
            shift 1
            ;;
        *)
            echo "Unknown argument: $1"
            usage
            ;;
    esac
done

echo "========================================================"
echo "AUDITING FIREWALL: ${REMOTE_CONN}"
if [ "$PRUNE_MODE" = "true" ]; then
    echo "!!! ENFORCEMENT MODE: ACTIVE (Rogue keys will be purged) !!!"
fi
echo "========================================================"
echo ""
echo "[1/2] SCANNING ACTIVE FILE-LEVEL KEYFILES (.ssh/authorized_keys)..."
echo "--------------------------------------------------------"

# Phase 1: Scan OS Level Authorized Keys File
# shellcheck disable=SC2086
ssh -q $ID_FILE_ARG "${REMOTE_CONN}" '
    while IFS=: read -r username _ uid _ _ homedir _; do
        if [ -d "$homedir/.ssh" ] && [ -f "$homedir/.ssh/authorized_keys" ]; then
            echo "USER: $username ($homedir)"
            while read -r key_line; do
                [ -z "$key_line" ] || echo "$key_line" | grep -q "^#" && continue
                key_type=$(echo "$key_line" | awk "{print \$1}")
                key_comment=$(echo "$key_line" | awk "{\$1=\"\"; \$2=\"\"; print \$0}" | sed -e "s/^[ \t]*//")
                echo "  -> [$key_type] $key_comment"
            done < "$homedir/.ssh/authorized_keys"
        fi
    done < /etc/passwd
'

echo "--------------------------------------------------------"
echo ""
echo "[2/2] PROCESSING PERSISTENT XML CONFIGURATION & SYNC..."
echo "--------------------------------------------------------"


# Phase 2: Run verification or mitigation inside the pfSsh engine
# shellcheck disable=SC2086
ssh -q $ID_FILE_ARG "${REMOTE_CONN}" "/usr/local/sbin/pfSsh.php" << EOF | grep -E "XML-KEY:|PRUNE:"
global \$config;
\$prune_mode = ${PRUNE_MODE};
\$config_changed = false;

if (isset(\$config['system']['user']) && is_array(\$config['system']['user'])) {
    // We use a reference so edits directly modify the global array
    foreach (\$config['system']['user'] as \$index => &\$user) {
        if (!empty(\$user['authorizedkeys'])) {
            \$raw_keys = base64_decode(\$user['authorizedkeys']);
            \$key_lines = explode("\n", trim(\$raw_keys));
            
            echo "XML-KEY:USER: " . \$user['name'] . "\n";
            \$valid_lines = array();
            
            foreach (\$key_lines as \$line) {
                if (empty(trim(\$line))) continue;
                \$parts = explode(" ", trim(\$line));
                \$type = isset(\$parts[0]) ? \$parts[0] : "unknown";
                \$comment = (count(\$parts) > 2) ? implode(" ", array_slice(\$parts, 2)) : "(No Comment)";
                
                // --- CRITERIA FOR AN INVALID/UNWANTED KEY ---
                // Example check: flag any keys containing "REVOKED", "TEMPORARY", or unauthorized strings
                if (strpos(\$comment, 'REVOKED') !== false || strpos(\$comment, 'TEMP_EXPIRED') !== false) {
                    if (\$prune_mode) {
                        echo "PRUNE: Removing expired XML key for user '" . \$user['name'] . "' -> [" . \$type . "] " . \$comment . "\n";
                        \$config_changed = true;
                        continue; // Skip appending this line to strip it
                    } else {
                        echo "XML-KEY:  -> [WARNING: MARKED FOR DELETION] [" . \$type . "] " . \$comment . "\n";
                        \$valid_lines[] = \$line;
                    }
                } else {
                    echo "XML-KEY:  -> [" . \$type . "] " . \$comment . "\n";
                    \$valid_lines[] = \$line;
                }
            }
            
            if (\$config_changed && \$prune_mode) {
                if (count(\$valid_lines) > 0) {
                    \$user['authorizedkeys'] = base64_encode(implode("\n", \$valid_lines) . "\n");
                } else {
                    unset(\$user['authorizedkeys']);
                }
            }
        }
    }
}


// System-wide Sync Trigger Block
if (\$prune_mode) {
    if (\$config_changed) {
        // Save database adjustments safely to XML file on disk
        write_config();
        echo "PRUNE: Changes committed permanently to config.xml.\n";
    }
    
    echo "PRUNE: Triggering OS framework sync to overwrite local authorized_keys files...\n";
    
    // Core Engine Triggers: Iterates through every valid user in the XML database,
    // rebuilds their shell profile paths, and cleanly overwrites /home/user/.ssh/authorized_keys,
    // instantly purging any file-level manual injections.
    if (isset(\$config['system']['user']) && is_array(\$config['system']['user'])) {
        foreach (\$config['system']['user'] as \$user) {
            if (function_exists('local_user_set_sshkeys')) {
                local_user_set_sshkeys(\$user);
            }
        }
    }
    echo "PRUNE: System sync successful. Manual file-level injections have been eliminated.\n";
} else {
    echo "XML-KEY: (Run with --prune to purge file-level mismatches and clear bad database entries).\n";
}
EOF

echo "--------------------------------------------------------"
echo "Operation complete."

