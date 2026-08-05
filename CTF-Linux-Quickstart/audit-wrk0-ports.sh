#!/usr/bin/env bash

# Read-only listener audit for celestial-pipeline-wrk0.
set -uo pipefail
export LC_ALL=C

required_external='22 10250'
internal_dependency='8472 9964 9100 10256'
review_count=0

printf 'Host: %s\n' "$(hostname -f 2>/dev/null || hostname)"
printf 'Time (UTC): %s\n\n' "$(date -u +%FT%TZ)"
printf '%-5s %-24s %-7s %-25s %s\n' PROTO LOCAL PORT CLASS PROCESS

while IFS= read -r line; do
    [ -n "$line" ] || continue
    proto="$(awk '{print $1}' <<<"$line")"
    local_endpoint="$(awk '{print $5}' <<<"$line")"
    process="$(awk '{for (i=7; i<=NF; i++) printf "%s%s", $i, (i<NF ? " " : ""); print ""}' <<<"$line")"
    port="${local_endpoint##*:}"
    class='REVIEW'

    case " $required_external " in
        *" $port "*) class='SCORED-EXTERNAL' ;;
    esac

    if [[ "$local_endpoint" == 127.* ]] || [[ "$local_endpoint" == \[::1\]:* ]]; then
        class='LOCAL-ONLY'
    else
        case " $internal_dependency " in
            *" $port "*) class='CLUSTER-INTERNAL' ;;
        esac
    fi

    if [ "$class" = 'REVIEW' ]; then
        review_count=$((review_count + 1))
    fi

    printf '%-5s %-24s %-7s %-25s %s\n' \
        "$proto" "$local_endpoint" "$port" "$class" "${process:--}"
done < <(ss -H -lntup 2>/dev/null)

printf '\nPolicy: expose TCP 22 and 10250 externally. Preserve cluster-internal dependencies.\n'
if [ "$review_count" -eq 0 ]; then
    printf 'Result: no unclassified listeners.\n'
    exit 0
fi

printf 'Result: %d unclassified listener(s); investigate before stopping or blocking.\n' "$review_count"
exit 1
