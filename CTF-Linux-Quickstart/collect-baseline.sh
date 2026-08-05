#!/usr/bin/env bash

# Timestamped, read-only host evidence collection.
set -uo pipefail
export LC_ALL=C
umask 077

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
output_root="$script_dir/evidence"
label="first-touch"

usage() {
    cat <<'EOF'
Usage: collect-baseline.sh [--output DIRECTORY] [--label LABEL]

Collects host, network, service, user, process, persistence, package, container,
log, SSH, and critical-file hash evidence. The system is not modified; only the
selected output directory is written.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --output)
            [ "$#" -ge 2 ] || { printf 'ERROR: --output requires a directory\n' >&2; exit 2; }
            output_root="$2"
            shift 2
            ;;
        --label)
            [ "$#" -ge 2 ] || { printf 'ERROR: --label requires a value\n' >&2; exit 2; }
            label="$2"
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

if [ -L "$output_root" ]; then
    printf 'ERROR: output root must not be a symlink: %s\n' "$output_root" >&2
    exit 2
fi
mkdir -p -- "$output_root"

host="$(hostname -s 2>/dev/null || hostname 2>/dev/null || printf unknown)"
host="${host//[^A-Za-z0-9_.-]/_}"
label="${label//[^A-Za-z0-9_.-]/_}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="$(mktemp -d "$output_root/${host}-${stamp}-${label}.XXXXXX")"
errors="$run_dir/collection-errors.log"
touch "$errors"

capture() {
    local name="$1"
    shift
    {
        printf '# command:'
        printf ' %q' "$@"
        printf '\n# collected_utc: %s\n\n' "$(date -u +%FT%TZ)"
        "$@"
    } >"$run_dir/$name" 2>&1 || {
        status=$?
        printf '%s exit=%s command=' "$(date -u +%FT%TZ)" "$status" >>"$errors"
        printf ' %q' "$@" >>"$errors"
        printf '\n' >>"$errors"
    }
}

capture_shell() {
    local name="$1"
    local command="$2"
    {
        printf '# shell_command: %s\n' "$command"
        printf '# collected_utc: %s\n\n' "$(date -u +%FT%TZ)"
        bash -o pipefail -c "$command"
    } >"$run_dir/$name" 2>&1 || {
        status=$?
        printf '%s exit=%s shell_command=%s\n' \
            "$(date -u +%FT%TZ)" "$status" "$command" >>"$errors"
    }
}

cat >"$run_dir/manifest.txt" <<EOF
format: pvj-linux-first-touch-v1
collected_utc: $(date -u +%FT%TZ)
host: $host
label: $label
collector_user: $(id -un 2>/dev/null || printf unknown)
collector_uid: $(id -u)
root_collection: $([ "$(id -u)" -eq 0 ] && printf yes || printf no)
script_sha256: $(sha256sum "$0" 2>/dev/null | awk '{print $1}')
EOF

capture host-date.txt date -Is
capture host-uname.txt uname -a
capture host-identity.txt id
capture host-uptime.txt uptime
capture_shell host-platform.txt 'hostnamectl 2>/dev/null; printf "\n--- os-release ---\n"; cat /etc/os-release 2>/dev/null; printf "\n--- time ---\n"; timedatectl 2>/dev/null'

capture_shell network-addresses.txt 'ip -brief address 2>/dev/null; printf "\n--- routes ---\n"; ip route 2>/dev/null; printf "\n--- neighbors ---\n"; ip neigh 2>/dev/null; printf "\n--- resolvers ---\n"; resolvectl status 2>/dev/null || cat /etc/resolv.conf 2>/dev/null'
capture_shell network-listeners.txt 'ss -lntup 2>/dev/null || netstat -lntup 2>/dev/null'
capture_shell network-connections.txt 'ss -tanup 2>/dev/null || netstat -tanup 2>/dev/null'
capture_shell firewall.txt 'nft list ruleset 2>/dev/null; iptables-save 2>/dev/null; ip6tables-save 2>/dev/null; ufw status verbose 2>/dev/null; firewall-cmd --list-all 2>/dev/null'

capture_shell services-running.txt 'systemctl list-units --type=service --state=running --no-pager 2>/dev/null; printf "\n--- failed ---\n"; systemctl --failed --no-pager 2>/dev/null; printf "\n--- enabled ---\n"; systemctl list-unit-files --type=service --state=enabled --no-pager 2>/dev/null'
capture_shell services-timers.txt 'systemctl list-timers --all --no-pager 2>/dev/null'
capture_shell processes.txt 'ps -eo user,pid,ppid,lstart,%cpu,%mem,args --sort=lstart 2>/dev/null; printf "\n--- tree ---\n"; pstree -ap 2>/dev/null'
capture_shell open-files-deleted.txt 'command -v lsof >/dev/null 2>&1 && lsof +L1 2>/dev/null'

capture_shell users.txt 'getent passwd 2>/dev/null; printf "\n--- groups ---\n"; getent group 2>/dev/null; printf "\n--- uid-zero ---\n"; awk -F: '\''$3 == 0 {print}'\'' /etc/passwd 2>/dev/null'
capture_shell privilege.txt 'grep -RnsE '\''NOPASSWD|!authenticate|ALL[[:space:]]*=.*ALL'\'' /etc/sudoers /etc/sudoers.d 2>/dev/null; printf "\n--- visudo ---\n"; visudo -c 2>&1'
capture_shell sessions.txt 'who -u 2>/dev/null; printf "\n--- w ---\n"; w 2>/dev/null; printf "\n--- last ---\n"; last -ai 2>/dev/null | head -n 200; printf "\n--- failed logins ---\n"; lastb -ai 2>/dev/null | head -n 200'

capture_shell cron.txt 'for path in /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /var/spool/cron /var/spool/cron/crontabs; do [ -e "$path" ] && { printf "\n### %s\n" "$path"; find "$path" -maxdepth 2 -ls 2>/dev/null; }; done'
capture_shell systemd-local.txt 'find /etc/systemd/system /run/systemd/system -type f -printf '\''%M %u:%g %TY-%Tm-%TdT%TH:%TM:%TS %p\n'\'' 2>/dev/null | sort'
capture_shell shell-startup.txt 'find /root /home /etc/profile.d -maxdepth 3 -type f \( -name '\''.bashrc'\'' -o -name '\''.profile'\'' -o -name '\''.bash_profile'\'' -o -name '\''.zshrc'\'' -o -name '\''*.sh'\'' \) -printf '\''%M %u:%g %TY-%Tm-%TdT%TH:%TM:%TS %p\n'\'' 2>/dev/null | sort'
capture_shell loader.txt 'printf "--- ld.so.preload ---\n"; cat /etc/ld.so.preload 2>/dev/null; printf "\n--- unusual loader paths ---\n"; grep -RIHnE '\''/(tmp|dev/shm|var/tmp|home|run)/'\'' /etc/ld.so.conf /etc/ld.so.conf.d 2>/dev/null'
capture_shell privileged-files.txt 'find / -xdev -type f -perm /6000 -printf '\''%M %u:%g %s %TY-%Tm-%TdT%TH:%TM:%TS %p\n'\'' 2>/dev/null | sort; printf "\n--- capabilities ---\n"; getcap -r / 2>/dev/null | sort'
capture_shell temp-files.txt 'find /tmp /var/tmp /dev/shm -xdev -type f -printf '\''%M %u:%g %s %TY-%Tm-%TdT%TH:%TM:%TS %p\n'\'' 2>/dev/null | sort'
capture_shell recent-web-files.txt 'find /var/www /srv/www /usr/share/nginx/html -xdev -type f -mtime -14 -printf '\''%M %u:%g %s %TY-%Tm-%TdT%TH:%TM:%TS %p\n'\'' 2>/dev/null | sort'

capture_shell containers.txt 'docker ps --no-trunc 2>/dev/null; printf "\n--- podman ---\n"; podman ps --no-trunc 2>/dev/null; printf "\n--- containerd ---\n"; ctr containers list 2>/dev/null'
capture_shell mounts-storage.txt 'df -hT 2>/dev/null; printf "\n--- mounts ---\n"; findmnt 2>/dev/null; printf "\n--- block devices ---\n"; lsblk -f 2>/dev/null'
capture_shell packages.txt 'dpkg-query -W -f='\''${binary:Package}\t${Version}\n'\'' 2>/dev/null || rpm -qa 2>/dev/null | sort'

capture_shell auth-recent.txt 'journalctl -u ssh -u sshd --since '\''-2 hours'\'' --no-pager 2>/dev/null; for log in /var/log/auth.log /var/log/secure; do [ -r "$log" ] && { printf "\n### %s\n" "$log"; tail -n 500 "$log"; }; done'
capture_shell journal-warnings.txt 'journalctl -p warning --since '\''-2 hours'\'' --no-pager 2>/dev/null | tail -n 1000'

capture_shell critical-hashes.txt 'for path in /etc/passwd /etc/group /etc/sudoers /etc/ssh/sshd_config /etc/hosts /etc/resolv.conf /etc/crontab /etc/ld.so.preload; do [ -f "$path" ] && sha256sum "$path"; done; find /etc/ssh/sshd_config.d /etc/sudoers.d /etc/cron.d /etc/systemd/system -type f -exec sha256sum {} + 2>/dev/null | sort'

if [ -x "$script_dir/audit-ssh.sh" ]; then
    "$script_dir/audit-ssh.sh" --output "$run_dir/ssh-audit.txt" || {
        printf '%s ssh audit returned nonzero\n' "$(date -u +%FT%TZ)" >>"$errors"
    }
else
    printf 'audit-ssh.sh is not executable or missing\n' >>"$errors"
fi

find "$run_dir" -type f -exec chmod 600 {} + 2>/dev/null || true
chmod 700 "$run_dir" 2>/dev/null || true

printf 'Collection complete: %s\n' "$run_dir"
printf 'Review first: %s\n' "$run_dir/collection-errors.log"
