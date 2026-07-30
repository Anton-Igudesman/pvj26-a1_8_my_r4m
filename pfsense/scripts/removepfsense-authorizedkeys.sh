#!/bin/bash
#removepfsense-authorizedkeys.sh

# Print usage instructions
usage() {
    echo "Usage: $0 <user@target_ip> <username_to_clear> [-i identity_file]"
    echo "  Example: $0 admin@192.168.1.1 john_doe"
    echo "  Example: $0 admin@192.168.1.1 alice -i ~/.ssh/id_rsa"
    exit 1
}

# Ensure required connection and username arguments are present
if [ "$#" -lt 2 ]; then
    usage
fi

REMOTE_CONN="$1"
TARGET_USER="$2"
shift 2

# Parse optional identity file argument
ID_FILE_ARG=""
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
        *)
            echo "Unknown argument: $1"
            usage
            ;;
    esac
done

echo "Connecting to ${REMOTE_CONN} to completely strip keys for user '${TARGET_USER}'..."

# Stream the logic directly into the pfSense PHP engine
# shellcheck disable=SC2086
ssh -q $ID_FILE_ARG "${REMOTE_CONN}" /usr/local/sbin/pfSsh.php << EOF | grep "SYNC:"
global \$config;
\$target = '${TARGET_USER}';
\$user_found = false;

if (isset(\$config['system']['user']) && is_array(\$config['system']['user'])) {
    foreach (\$config['system']['user'] as &\$user) {
        if (\$user['name'] == \$target) {
            \$user_found = true;
            
            // Check if there are keys to actually clear
            if (isset(\$user['authorizedkeys'])) {
                unset(\$user['authorizedkeys']);
                
                // 1. Commit structural adjustment to config.xml
                write_config();
                echo "SYNC:SUCCESS_XML: Removed keys from XML database.\n";
            } else {
                echo "SYNC:NO_ACTION: User had no keys registered in XML database.\n";
            }
            
            // 2. Force systemic reset to rewrite the physical file to empty state
            if (function_exists('local_user_set_sshkeys')) {
                local_user_set_sshkeys(\$user);
                echo "SYNC:SUCCESS_OS: Local file-level authorized_keys cleared.\n";
            } else {
                echo "SYNC:ERROR_OS: Could not invoke local_user_set_sshkeys engine utility.\n";
            }
            break;
        }
    }
}

if (!\$user_found) {
    echo "SYNC:NOT_FOUND: Username '" . \$target . "' does not exist on this firewall.\n";
}
EOF
