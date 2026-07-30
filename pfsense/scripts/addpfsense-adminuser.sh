#!/bin/bash
# this command will create a new admin user on a pfsense firewall using the php helper shell
# addpfsense-adminuser.sh
# all commands are streamed over to the firewall, no file left behind.


# Target connection string (e.g., root@192.168.1.1)
TARGET_HOST="$1"
NEW_USER="$2"
NEW_PASS="$3"
NEW_SSHPUB="$4"

# 1. Validate Target Host (Mandatory)
if [ -z "$TARGET_HOST" ]; then
    echo "Error: Missing target host connection string."
    echo "Usage: $0 <user@host> [new_username] [new_password] [\"ssh-public-key\"]"
    exit 1
fi

# 2. Prompt for Username if missing
if [ -z "$NEW_USER" ]; then
    read -p "Enter new admin username: " NEW_USER
    if [ -z "$NEW_USER" ]; then
        echo "Error: Username cannot be empty."
        exit 1
    fi
fi

# 3. Prompt for Password securely if missing
if [ -z "$NEW_PASS" ]; then
    read -s -p "Enter new admin password: " NEW_PASS
    echo "" # Print a newline after hidden input
    if [ -z "$NEW_PASS" ]; then
        echo "Error: Password cannot be empty."
        exit 1
    fi
fi

# 4. Prompt for optional SSH Key if missing
if [ -z "$NEW_SSHPUB" ]; then
    read -p "Enter SSH Public Key (Optional, press Enter to skip): " NEW_SSHPUB
fi

echo "Connecting to $TARGET_HOST to stream user creation..."

# 5. Stream the payload directly to the remote PHP interpreter
ssh "$TARGET_HOST" "php -q" << EOF
<?php
// Inject local Bash variables directly into the remote execution context
\$username = '$NEW_USER';
\$password = '$NEW_PASS';
\$ssh_key  = '$NEW_SSHPUB';

// Bootstrap pfSense framework
require_once("config.inc");
require_once("auth.inc");

\$new_user = array();
\$new_user['name'] = \$username;
\$new_user['descr'] = "Admin streamed via automation script";
\$new_user['scope'] = "user";
\$new_user['priv'] = array("page-all", "user-ssh-shellaccess");

local_user_set_password(\$new_user, \$password);

if (!empty(\$ssh_key)) {
    \$new_user['authorizedkeys'] = base64_encode(\$ssh_key);
}

if (!is_array(\$config['system']['user'])) {
    \$config['system']['user'] = array();
}
\$config['system']['user'][] = \$new_user;

if (is_array(\$config['system']['group'])) {
    foreach (\$config['system']['group'] as &\$group) {
        if (\$group['name'] === 'admins') {
            if (!is_array(\$group['member'])) {
                \$group['member'] = array();
            }
            \$group['member'][] = \$username;
            break;
        }
    }
}

local_user_set(\$new_user);
// write_config("Admin user {\$username} streamed via local deployment script.");
write_config();
printf("Successfully deployed administrator: %s\n", \$username);
?>
EOF
