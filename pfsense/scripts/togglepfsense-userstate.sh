#!/bin/bash
# this script will enable or disable a user on a pfSense firewall.
# togglepfsense-userstate.sh

# Assign inputs
TARGET_HOST="$1"
ACTION="$2"
TARGET_USER="$3"

# 1. Validate Input Arguments and Usage
if [ -z "$TARGET_HOST" ] || [ "$ACTION" != "--enable" && "$ACTION" != "--disable" ] || [ -z "$TARGET_USER" ]; then
    echo "Error: Invalid or missing arguments."
    echo "Usage: $0 <user@host> <--enable|--disable> <username>"
    exit 1
fi

echo "Connecting to $TARGET_HOST to set state to '${ACTION#--}' for user '$TARGET_USER'..."

# 2. Stream the payload directly to the remote PHP interpreter
ssh "$TARGET_HOST" "php -q" << EOF
<?php
// Inject local Bash variables into the remote PHP context
\$target = '$TARGET_USER';
\$action = '$ACTION';
\$user_found = false;

// Bootstrap pfSense framework
require_once("config.inc");
require_once("auth.inc");

if (is_array(\$config['system']['user'])) {
    foreach (\$config['system']['user'] as &\$user) {
        if (\$user['name'] === \$target) {
            \$user_found = true;

            if (\$action === '--disable') {
                // Check if already disabled
                if (isset(\$user['disabled'])) {
                    printf("Notice: User '%s' is already disabled.\n", \$target);
                    exit(0);
                }
                // Set the account lockout flag
                \$user['disabled'] = true;
            } else if (\$action === '--enable') {
                // Check if already enabled
                if (!isset(\$user['disabled'])) {
                    printf("Notice: User '%s' is already active/enabled.\n", \$target);
                    exit(0);
                }
                // Strip the account lockout flag
                unset(\$user['disabled']);
            }
            
            // Rebuild the system backend files (/etc/passwd, shadow)
            local_user_set(\$user);
            break;
        }
    }
}

// Commit changes to disk if user was modified
if (\$user_found) {
    \$status_msg = (\$action === '--disable') ? 'disabled' : 'enabled';
    write_config();
    printf("Successfully %s user: %s\n", \$status_msg, \$target);
} else {
    printf("Error: User '%s' not found on the system.\n", \$target);
    exit(1);
}
?>
EOF

