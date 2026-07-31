#!/usr/bin/env bash

# Small, read-only Nmap inventory for an explicitly authorized PvJ network.
set -Eeuo pipefail
umask 077

target=""
ports=""
dry_run=0

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 2
}

usage() {
    cat <<'EOF'
Usage: host-inventory.sh TARGET [--ports PORTS] [--dry-run]

Examples:
  host-inventory.sh 10.20.30.0/24
  host-inventory.sh 10.20.30.0/24 --ports 22,80,443

The default is a conservative host-discovery scan. Nmap receives TARGET
unchanged; use only the assigned team network.
EOF
}

validate_ports() {
    [ -z "$ports" ] || [[ "$ports" =~ ^[0-9]+([,-][0-9]+)*$ ]] \
        || die "ports must contain numbers separated by commas or ranges"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --ports|-p)
            [ "$#" -ge 2 ] || die "$1 requires a value"
            ports="$2"
            shift 2
            ;;
        --ports=*)
            ports="${1#*=}"
            shift
            ;;
        --dry-run)
            dry_run=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            [ "$#" -eq 1 ] || die "provide one target"
            [ -z "$target" ] || die "provide one target"
            target="$1"
            shift
            ;;
        -*)
            die "unknown option: $1"
            ;;
        *)
            [ -z "$target" ] || die "provide one target"
            target="$1"
            shift
            ;;
    esac
done

[ -n "$target" ] || { usage >&2; exit 2; }
validate_ports
command -v nmap >/dev/null 2>&1 || die "nmap is required but was not found in PATH"

if [ "$dry_run" -eq 1 ]; then
    printf 'nmap -sn -T2 --reason -n %s\n' "$target"
    [ -z "$ports" ] || printf 'nmap -Pn -sT -T2 --reason --open -p %s -iL <live-hosts.txt>\n' "$ports"
    exit 0
fi

script_dir="$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)"
output_root="$script_dir/host-inventory"
if [ -L "$output_root" ]; then
    die "output directory must not be a symlink: $output_root"
fi
mkdir -p -- "$output_root"

timestamp="$(date -u '+%Y-%m-%dT%H%M%SZ')"
run_dir="$output_root/$timestamp-$$"
mkdir -- "$run_dir"

printf '[+] Discovering hosts in %s\n' "$target"
nmap -sn -T2 --reason -n -oA "$run_dir/discovery" "$target"

printf 'ip\tstatus\tdiscovered_at_utc\n' > "$run_dir/inventory.tsv"
awk -v observed="$timestamp" '/^Host: / && /Status: Up/ { print $2 "\tup\t" observed }' \
    "$run_dir/discovery.gnmap" >> "$run_dir/inventory.tsv"
awk -F '\t' 'NR > 1 { print $1 }' "$run_dir/inventory.tsv" > "$run_dir/live-hosts.txt"

if [ -n "$ports" ] && [ -s "$run_dir/live-hosts.txt" ]; then
    service_ran=1
    printf '[+] Checking requested TCP ports: %s\n' "$ports"
    nmap -Pn -sT -T2 --reason --open -p "$ports" \
        -iL "$run_dir/live-hosts.txt" -oA "$run_dir/services"
fi

{
    printf '# Host inventory\n\n'
    printf '%s\n' "- Target: \`$target\`"
    printf '%s\n' "- Generated (UTC): \`$timestamp\`"
    printf '\n| IP | Status |\n| --- | --- |\n'
    awk -F '\t' 'NR > 1 { printf "| %s | %s |\n", $1, $2 }' "$run_dir/inventory.tsv"
    printf '\nRaw Nmap output: `discovery.nmap`, `discovery.gnmap`, `discovery.xml`.\n'
    [ "${service_ran:-0}" -eq 0 ] || printf 'Optional service output: `services.nmap`, `services.gnmap`, `services.xml`.\n'
} > "$run_dir/inventory.md"

hosts="$(awk -F '\t' 'NR > 1 { count++ } END { print count + 0 }' "$run_dir/inventory.tsv")"
printf '[+] Hosts recorded: %s\n' "$hosts"
printf '[+] Evidence: %s\n' "$run_dir"
