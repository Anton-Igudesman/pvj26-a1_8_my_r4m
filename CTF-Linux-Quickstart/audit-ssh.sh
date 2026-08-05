#!/usr/bin/env bash

# Fingerprint-only SSH access inventory. This script makes no system changes.
set -uo pipefail
export LC_ALL=C
umask 077

output=""

usage() {
    cat <<'EOF'
Usage: audit-ssh.sh [--output FILE]

Reports SSH key fingerprints, key-file metadata, risky key options, configured
key sources, and effective sshd settings. Public-key bodies and private keys are
not copied.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --output)
            [ "$#" -ge 2 ] || { printf 'ERROR: --output requires a file\n' >&2; exit 2; }
            output="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -n "$output" ]; then
    if [ -L "$output" ]; then
        printf 'ERROR: output must not be a symlink: %s\n' "$output" >&2
        exit 2
    fi
    mkdir -p -- "$(dirname -- "$output")"
    exec >"$output" 2>&1
fi

section() {
    printf '\n## %s\n' "$1"
}

printf '# SSH access audit\n'
printf 'timestamp_utc: %s\n' "$(date -u +%FT%TZ)"
printf 'host: %s\n' "$(hostname 2>/dev/null || printf unknown)"
printf 'collector_uid: %s\n' "$(id -u)"

section "Configured SSH key sources and access controls"
config_found=0
for config in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    [ -r "$config" ] || continue
    config_found=1
    printf '\n### %s\n' "$config"
    grep -nEi '^[[:space:]]*(Include|AuthorizedKeysFile|AuthorizedKeysCommand|AuthorizedPrincipalsFile|TrustedUserCAKeys|ForceCommand|PermitUserEnvironment|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|AllowUsers|AllowGroups|Match)\b' \
        "$config" 2>/dev/null || true
done
[ "$config_found" -eq 1 ] || printf 'No readable sshd configuration found.\n'

section "Effective sshd settings"
if command -v sshd >/dev/null 2>&1; then
    sshd -T 2>&1 | grep -Ei \
        '^(authorizedkeys|authorizedprincipals|trusteduserca|permitrootlogin|passwordauthentication|pubkeyauthentication|permitempty|permituserenvironment|allowusers|allowgroups)' \
        || true
else
    printf 'sshd is not installed or not in PATH.\n'
fi

section "Authorized key files"
found=0
while IFS=: read -r user _ uid _ _ home shell; do
    [ -n "$home" ] || continue
    for key_file in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
        [ -f "$key_file" ] || continue
        found=1
        printf '\n### user=%s uid=%s shell=%s file=%s\n' "$user" "$uid" "$shell" "$key_file"
        stat -c 'metadata: mode=%A owner=%U:%G modified=%y size=%s' "$key_file" 2>/dev/null \
            || printf 'metadata: unavailable\n'
        key_lines=$(grep -cEv '^[[:space:]]*(#|$)' "$key_file" 2>/dev/null || true)
        printf 'non_comment_lines: %s\n' "${key_lines:-0}"

        if command -v ssh-keygen >/dev/null 2>&1; then
            printf 'fingerprints:\n'
            ssh-keygen -lf "$key_file" 2>&1 | sed 's/^/  /' || true
        else
            printf 'fingerprints: ssh-keygen unavailable\n'
        fi

        printf 'key_options:\n'
        awk '
            /^[[:space:]]*(#|$)/ { next }
            {
                found=0
                if ($0 ~ /(^|,)command=/) { print "  line " NR ": command option"; found=1 }
                if ($0 ~ /(^|,)from=/) { print "  line " NR ": from restriction"; found=1 }
                if ($0 ~ /(^|,)environment=/) { print "  line " NR ": environment option"; found=1 }
                if ($0 ~ /(^|,)permitopen=/) { print "  line " NR ": permitopen option"; found=1 }
                if ($0 ~ /(^|,)principals=/) { print "  line " NR ": principals option"; found=1 }
                if ($0 ~ /(^|,)(cert-authority|restrict|no-pty|no-agent-forwarding|no-port-forwarding|no-X11-forwarding)(,|[[:space:]])/) {
                    print "  line " NR ": restriction/certificate option"; found=1
                }
                if (!found) { print "  line " NR ": no leading option detected" }
            }
        ' "$key_file" 2>/dev/null || printf '  unreadable\n'
    done
done < <(getent passwd 2>/dev/null || cat /etc/passwd 2>/dev/null)

[ "$found" -eq 1 ] || printf 'No authorized_keys files found in passwd-listed home directories.\n'

section "SSH file permissions"
for directory in /root/.ssh /home/*/.ssh; do
    [ -e "$directory" ] || continue
    stat -c '%A %U:%G %y %n' "$directory" 2>/dev/null || true
    find "$directory" -maxdepth 1 -type f -printf '%M %u:%g %TY-%Tm-%TdT%TH:%TM:%TS %p\n' 2>/dev/null \
        | sort
done

section "Recent SSH authentication"
if command -v journalctl >/dev/null 2>&1; then
    journalctl -u ssh -u sshd --since '-2 hours' --no-pager 2>/dev/null | tail -n 300 || true
fi
for auth_log in /var/log/auth.log /var/log/secure; do
    [ -r "$auth_log" ] || continue
    printf '\n### %s\n' "$auth_log"
    grep -E 'Accepted|Failed|Invalid user|session opened|session closed' "$auth_log" 2>/dev/null \
        | tail -n 300 || true
done

section "Current sessions"
who -u 2>/dev/null || true
w 2>/dev/null || true
if command -v ss >/dev/null 2>&1; then
    ss -tnp 2>/dev/null | grep -E ':(22|2222)[[:space:]]' || true
fi

printf '\nAudit complete. No changes were made.\n'
