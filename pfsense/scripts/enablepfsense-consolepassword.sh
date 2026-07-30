#!/bin/bash
# enable console password on pfsense
# enablepfsense-consolepassword.sh
# Exit immediately if a command exits with a non-zero status
set -e

# Configuration variables
TARGET_HOST="$1"

# PHP snippet to execute remotely
PHP_CODE=$(cat << 'EOF'
global $config;
$config['system']['disableconsolemenu'] = true;
write_config();
include_once("config.lib.inc");
include_once("pfsense-utils.inc");
if (function_exists('setup_serial_port')) {
    setup_serial_port();
}
exec;
EOF
)

echo "Streaming configuration changes to ${REMOTE_USER}@${REMOTE_HOST}..."

# Stream the code into the remote pfSsh.php interpreter over SSH
echo "$PHP_CODE" | ssh -T "${TARGET_HOST}" "pfSsh.php"

echo "Console menu password protection successfully enabled."
