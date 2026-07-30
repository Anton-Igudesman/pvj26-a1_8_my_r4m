#!/bin/bash
# addpfsense-earlyshellcommand.sh

# Print usage instructions
usage() {
    echo "Usage: $0 <user@target_ip> \"<command_to_add>\" [-i identity_file]"
    echo "  Example: $0 admin@192.168.1.1 \"/usr/sbin/pkg install -y screen\""
    echo "  Example: $0 admin@192.168.1.1 \"/root/my_script.sh\" -i ~/.ssh/id_rsa"
    exit 1
}

# Ensure minimum required arguments are present
if [ "$#" -lt 2 ]; then
    usage
fi

REMOTE_CONN="$1"
CMD_TO_ADD="$2"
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

echo "Connecting to ${REMOTE_CONN} to add early shell command..."

# Escape any single quotes inside the command so it doesn't break PHP string boundaries
ESCAPED_CMD=$(echo "$CMD_TO_ADD" | sed "s/'/\\\'/g")

# Stream the configuration changes over SSH directly into pfSsh.php
# shellcheck disable=SC2086
RESULT=$(ssh -q $ID_FILE_ARG "${REMOTE_CONN}" "/usr/local/sbin/pfSsh.php" << EOF | grep "RESULT:" | cut -d':' -f2
global \$config;

// Ensure the system array element exists
if (!isset(\$config['system'])) {
    \$config['system'] = array();
}

// Ensure the earlyshellcommand array element exists
if (!isset(\$config['system']['earlyshellcommand'])) {
    \$config['system']['earlyshellcommand'] = array();
}

// Convert to array if it was single entry to handle multi-command appending smoothly
if (!is_array(\$config['system']['earlyshellcommand'])) {
    \$config['system']['earlyshellcommand'] = array(\$config['system']['earlyshellcommand']);
}

// Check if the command already exists to prevent duplicate entries
if (in_array('${ESCAPED_CMD}', \$config['system']['earlyshellcommand'])) {
    echo "RESULT:DUPLICATE\n";
    exit;
}

// Append the new command
\$config['system']['earlyshellcommand'][] = '${ESCAPED_CMD}';

// Write changes safely back to config.xml and clear caches
write_config();
echo "RESULT:SUCCESS\n";
EOF
)

# Parse the streamed response
case "$RESULT" in
    "SUCCESS")
        echo "--> SUCCESS: Command successfully added to pfSense earlyboot configuration."
        exit 0
        ;;
    "DUPLICATE")
        echo "--> NOTICE: Command already exists in configuration. No changes made."
        exit 0
        ;;
    *)
        echo "--> ERROR: Connection failed, authentication failed, or configuration save failed."
        exit 1
        ;;
esac
