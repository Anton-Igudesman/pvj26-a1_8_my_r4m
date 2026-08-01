#!/bin/sh
set -eu

: "${PAM_RHOST:?noHST}"
: "${PAM_RUSER:?noUSR}"
: "${PAM_SERVICE:?noSVC}"
: "${PAM_TTY:?noTTY}"
: "${PAM_TYPE:?noTYP}"

sanitize_label() {
  printf '%s' "$1" \
    | tr '[:upper:]' '[:lower:]' \
    | sed -e 's/[^a-z0-9-]/-/g' \
          -e 's/--*/-/g' \
          -e 's/^-//' \
          -e 's/-$//'
}

truncate63() {
  printf '%s' "$1" | cut -c1-63
}

# Client IP (as best-effort; PAM_RHOST may be hostname:port)
CLIENT_IP="$(printf '%s' "$PAM_RHOST" | sed -e 's/:.*$//')"

# Determine local/authenticating server IP that would be used to reach CLIENT_IP.
# Prefer ip route get if available.
get_auth_server_ip() {
  if command -v ip >/dev/null 2>&1; then
    # e.g. "local 192.0.2.10 dev eth0 src 192.0.2.10"
    ip route get "$CLIENT_IP" 2>/dev/null | awk '
      {
        for (i=1; i<=NF; i++) {
          if ($i=="src") { print $(i+1); exit }
          if ($i=="local") { print $(i+1); exit }
        }
      }'
    return 0
  fi

  # Fallback: no good generic way in POSIX sh without ip/route tools.
  return 1
}

AUTH_SERVER_IP="$(get_auth_server_ip || true)"
# If discovery failed, fall back to something non-empty to keep hostname stable.
if [ -z "${AUTH_SERVER_IP}" ]; then
  AUTH_SERVER_IP="unknown"
fi

# If client isn't an IP, this will still work but discovery may fail and leave AUTH_SERVER_IP=unknown.
RUSER_S="$(truncate63 "$(sanitize_label "$PAM_RUSER")")"
CLIENT_S="$(truncate63 "$(sanitize_label "$PAM_RHOST")")"
AUTHIP_S="$(truncate63 "$(sanitize_label "$AUTH_SERVER_IP")")"
SERVICE_S="$(truncate63 "$(sanitize_label "$PAM_SERVICE")")"
TTY_S="$(truncate63 "$(sanitize_label "$PAM_TTY")")"

# New format including authenticating server IP:
# ruser.authserverip.rhost.service.(sanitized pam_tty).team4.blue
HOSTNAME="${RUSER_S}.${CLIENT_S}.${SERVICE_S}.${TTY_S}.${AUTHIP_S}.team4.blue"

dns_try_with_dig() {
  dig +time=2 +tries=1 +short "$HOSTNAME" 2>/dev/null | grep -q '.' >/dev/null 2>&1
}

dns_try_with_host() {
  host "$HOSTNAME" 2>/dev/null | grep -q "has address" >/dev/null 2>&1
}

dns_try_with_nslookup() {
  nslookup "$HOSTNAME" 2>/dev/null | grep -Eq 'Name:|Address:' >/dev/null 2>&1
}

dns_try_with_getent() {
  getent hosts "$HOSTNAME" >/dev/null 2>&1
}

if command -v dig >/dev/null 2>&1; then
  if dns_try_with_dig; then exit 0; fi
elif command -v host >/dev/null 2>&1; then
  if dns_try_with_host; then exit 0; fi
elif command -v nslookup >/dev/null 2>&1; then
  if dns_try_with_nslookup; then exit 0; fi
elif command -v getent >/dev/null 2>&1; then
  if dns_try_with_getent; then exit 0; fi
fi

exit 1

