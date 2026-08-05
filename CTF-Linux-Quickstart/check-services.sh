#!/usr/bin/env bash

# Explicit local service health checks. No configuration changes are made.
set -uo pipefail
export LC_ALL=C
umask 077

config=""
output=""
allow_remote=0

usage() {
    cat <<'EOF'
Usage: check-services.sh --config FILE [--output FILE] [--allow-remote]

TSV columns: name, type, target, expected
Types:
  systemd  UNIT                 active|inactive
  tcp      HOST:PORT            open|closed
  http     http[s]://HOST/PATH  STATUS_CODE|any

Loopback targets are required unless --allow-remote is explicitly provided.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --config)
            [ "$#" -ge 2 ] || { printf 'ERROR: --config requires a file\n' >&2; exit 2; }
            config="$2"
            shift 2
            ;;
        --output)
            [ "$#" -ge 2 ] || { printf 'ERROR: --output requires a file\n' >&2; exit 2; }
            output="$2"
            shift 2
            ;;
        --allow-remote)
            allow_remote=1
            shift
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

[ -n "$config" ] || { usage >&2; exit 2; }
[ -r "$config" ] || { printf 'ERROR: cannot read config: %s\n' "$config" >&2; exit 2; }

if [ -n "$output" ]; then
    [ ! -L "$output" ] || { printf 'ERROR: output must not be a symlink: %s\n' "$output" >&2; exit 2; }
    mkdir -p -- "$(dirname -- "$output")"
    exec >"$output"
fi

is_loopback_host() {
    case "$1" in
        localhost|127.0.0.1) return 0 ;;
        *) return 1 ;;
    esac
}

failures=0
printf 'timestamp_utc\tname\ttype\ttarget\texpected\tobserved\tstatus\n'

while IFS=$'\t' read -r name type target expected extra; do
    case "$name" in
        ''|'#'*) continue ;;
    esac
    if [ -n "${extra:-}" ] || [ -z "$type" ] || [ -z "$target" ] || [ -z "$expected" ]; then
        printf '%s\t%s\t%s\t%s\t%s\tinvalid-row\tFAIL\n' \
            "$(date -u +%FT%TZ)" "$name" "$type" "$target" "$expected"
        failures=$((failures + 1))
        continue
    fi

    observed=""
    status="FAIL"
    case "$type" in
        systemd)
            if [[ ! "$target" =~ ^[A-Za-z0-9@_.:-]+$ ]] || [[ ! "$expected" =~ ^(active|inactive)$ ]]; then
                observed="invalid-systemd-check"
            elif ! command -v systemctl >/dev/null 2>&1; then
                observed="systemctl-unavailable"
            else
                observed="$(systemctl is-active "$target" 2>/dev/null || true)"
                [ -n "$observed" ] || observed="unknown"
                [ "$observed" = "$expected" ] && status="PASS"
            fi
            ;;
        tcp)
            host="${target%:*}"
            port="${target##*:}"
            if [ "$host" = "$target" ] || [[ ! "$port" =~ ^[0-9]{1,5}$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
                observed="invalid-tcp-target"
            elif [ "$allow_remote" -ne 1 ] && ! is_loopback_host "$host"; then
                observed="remote-target-refused"
            elif [[ ! "$expected" =~ ^(open|closed)$ ]]; then
                observed="invalid-expected-value"
            elif timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2"' bash "$host" "$port" 2>/dev/null; then
                observed="open"
                [ "$expected" = "open" ] && status="PASS"
            else
                observed="closed"
                [ "$expected" = "closed" ] && status="PASS"
            fi
            ;;
        http)
            host="$(printf '%s' "$target" | sed -E 's#^https?://([^/:]+).*#\1#')"
            if [[ ! "$target" =~ ^https?:// ]] || [ "$host" = "$target" ]; then
                observed="invalid-http-url"
            elif [ "$allow_remote" -ne 1 ] && ! is_loopback_host "$host"; then
                observed="remote-target-refused"
            elif [[ ! "$expected" =~ ^([1-5][0-9]{2}|any)$ ]]; then
                observed="invalid-expected-value"
            elif ! command -v curl >/dev/null 2>&1; then
                observed="curl-unavailable"
            else
                observed="$(curl --silent --show-error --output /dev/null \
                    --max-time 5 --write-out '%{http_code}' "$target" 2>/dev/null || true)"
                [ -n "$observed" ] || observed="000"
                if [ "$expected" = "any" ]; then
                    [ "$observed" != "000" ] && status="PASS"
                else
                    [ "$observed" = "$expected" ] && status="PASS"
                fi
            fi
            ;;
        *)
            observed="unsupported-type"
            ;;
    esac

    [ "$status" = "PASS" ] || failures=$((failures + 1))
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$(date -u +%FT%TZ)" "$name" "$type" "$target" "$expected" "$observed" "$status"
done < "$config"

[ "$failures" -eq 0 ]
