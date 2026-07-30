#!/bin/bash
# togglepfsense-contentsecuritypolicy.sh
# this script should use a separate admin user with key when possible
# this will break some things, but it does make xss really hard.


# Validate that exactly two arguments are provided
if [ "$#" -ne 2 ]; then
    echo "Usage: $0 [cspon|cspoff] [user@ssh_host]"
    exit 1
fi

ACTION="$1"
SSH_HOST="$2"
TARGET_FILE="/usr/local/www/guiconfig.inc"

# Define the exact AWK injection and deletion commands as variables
AWK_ON="awk '/header\(\"X-Frame-Options: SAMEORIGIN\"\);/ { print; print \"header(\\\"Content-Security-Policy: default-src '\''self'\''; script-src '\''self'\'';\\\");\"; next } 1' $TARGET_FILE > /tmp/gui.tmp && mv /tmp/gui.tmp $TARGET_FILE"
AWK_OFF="awk '!/Content-Security-Policy: default-src '\''self'\''; script-src '\''self'\'';/' $TARGET_FILE > /tmp/gui.tmp && mv /tmp/gui.tmp $TARGET_FILE"

# Execute based on the requested argument flag
case "$ACTION" in
    cspon)
        echo "Connecting to $SSH_HOST to enable CSP..."
        ssh "$SSH_HOST" "$AWK_ON"
        ;;
    cspoff)
        echo "Connecting to $SSH_HOST to disable CSP..."
        ssh "$SSH_HOST" "$AWK_OFF"
        ;;
    *)
        echo "Invalid action: $ACTION. Use 'cspon' or 'cspoff'."
        exit 1
        ;;
esac

# Check if the SSH command executed successfully
if [ $? -eq 0 ]; then
    echo "Action '$ACTION' executed successfully on $SSH_HOST."
else
    echo "Error: Failed to execute action on remote host."
    exit 1
fi

