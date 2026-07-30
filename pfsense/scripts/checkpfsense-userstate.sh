#!/bin/bash
# check user enable/disable on pfsense
# checkpfsense-userstate.sh
# Print usage instructions
usage() {
    echo "Usage: $0 <user@target_ip> <username_to_check> [-i identity_file]"
    echo "  Example: $0 admin@192.168.1.1 john_doe"
    echo "  Example: $0 admin@192.168.1.1 john_doe -i ~/.ssh/id_rsa"
    exit 1
}

# Ensure minimum required arguments are present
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

echo "Connecting to ${REMOTE_CONN} to check user '${TARGET_USER}'..."

# Stream the PHP payload over SSH directly into pfSsh.php
# shellcheck disable=SC2086
RESULT=$(ssh -q $ID_FILE_ARG "${REMOTE_CONN}" "/usr/local/sbin/pfSsh.php" << EOF | grep "RESULT:" | cut -d':' -f2
global \$config;
\$found = false;
foreach (\$config['system']['user'] as \$user) {
    if (\$user['name'] == '${TARGET_USER}') {
        \$found = true;
        echo "RESULT:" . (isset(\$user['disabled']) ? "DISABLED\n" : "ENABLED\n");
        break;
    }
}
if (!\$found) {
    echo "RESULT:NOT_FOUND\n";
}
EOF
)

# Parse the streamed response
case "$RESULT" in
    "DISABLED")
        echo "--> STATUS: Account is DISABLED."
        exit 0
        ;;
    "ENABLED")
        echo "--> STATUS: Account is ENABLED."
        exit 0
        ;;
    "NOT_FOUND")
        echo "--> ERROR: Username '${TARGET_USER}' does not exist on this system."
        exit 2
        ;;
    *)
        echo "--> ERROR: Connection failed, authentication failed, or unexpected output received."
        exit 3
        ;;
esac
