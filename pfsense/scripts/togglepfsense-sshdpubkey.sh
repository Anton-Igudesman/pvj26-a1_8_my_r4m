#!/bin/sh
# disables or enables password auth for sshd on pfsense
# togglepfsense-sshdpubkey.sh
# 1. Capture the argument or default to "enable"
ACTION="${1:-enable}"

# 2. Map the human-readable action to pfSense's expected array state
if [ "$ACTION" = "enable" ]; then
    # Enabling "Key Only" removes password access
    PHP_VALUE='"enabled"'
    MSG="ENABLING public-key-only auth (DISABLING passwords)."
elif [ "$ACTION" = "disable" ]; then
    # Disabling "Key Only" allows password OR public key access
    PHP_VALUE='""'
    MSG="DISABLING public-key-only auth (ENABLING passwords)."
else
    echo "Usage: $0 [enable|disable]"
    echo "  enable  - Force SSH key authentication only (No Passwords)"
    echo "  disable - Allow both password and SSH key authentication"
    exit 1
fi

echo "Action: $MSG"

# 3. Pipe the dynamically built PHP script into pfSsh.php
/usr/local/bin/pfSsh.php <<EOF
\$config['system']['ssh']['sshdkeyonly'] = ${PHP_VALUE};
write_config();
send_event("service restart sshd");
EOF

echo "pfSense configuration successfully updated and SSH service reloaded."

