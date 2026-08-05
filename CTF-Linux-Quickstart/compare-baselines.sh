#!/usr/bin/env bash

# Compare two first-touch evidence directories. Makes no changes to either run.
set -uo pipefail
export LC_ALL=C
umask 077

before=""
after=""
output=""

usage() {
    cat <<'EOF'
Usage: compare-baselines.sh BEFORE_DIR AFTER_DIR [--output FILE]

Produces a recursive unified diff while excluding timestamp-specific manifest
and collection-error files. Exit 0 means no differences; exit 1 means differences.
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
        -*)
            printf 'ERROR: unknown argument: %s\n' "$1" >&2
            exit 2
            ;;
        *)
            if [ -z "$before" ]; then
                before="$1"
            elif [ -z "$after" ]; then
                after="$1"
            else
                printf 'ERROR: provide exactly two baseline directories\n' >&2
                exit 2
            fi
            shift
            ;;
    esac
done

[ -d "$before" ] || { printf 'ERROR: invalid BEFORE_DIR: %s\n' "$before" >&2; exit 2; }
[ -d "$after" ] || { printf 'ERROR: invalid AFTER_DIR: %s\n' "$after" >&2; exit 2; }

if [ -n "$output" ]; then
    [ ! -L "$output" ] || { printf 'ERROR: output must not be a symlink: %s\n' "$output" >&2; exit 2; }
    mkdir -p -- "$(dirname -- "$output")"
    exec >"$output" 2>&1
fi

printf '# Baseline comparison\n'
printf 'compared_utc: %s\n' "$(date -u +%FT%TZ)"
printf 'before: %s\n' "$before"
printf 'after: %s\n\n' "$after"

diff -ru \
    --exclude=manifest.txt \
    --exclude=collection-errors.log \
    "$before" "$after"
