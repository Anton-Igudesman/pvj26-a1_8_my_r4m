#!/bin/sh
#monitor-dns.sh
# run tcpdump, get output locally
# the filter on this one is for DNS queries A,CNAME,TXT

usage() {
  echo "Usage: $0 [--nosudo] <remote_iface> <ssh_user@remote_host>" >&2
  exit 1
}

nosudo=0
case "${1-}" in
  --nosudo) nosudo=1; shift ;;
esac

[ "$#" -eq 2 ] || usage


IFACE=$1
SSH_HOST=$2
# add sudo here 
SSH_CMD='tcpdump -qnls 0 -i'
FILTERSTR='udp port 53 and udp[10] & 0x80 = 0 and (udp[12:2] = 1 or udp[12:2] = 5 or udp[12:2] = 16)'

esc_FILTERSTR=$(printf '%s\n' "$FILTERSTR" | sed "s/'/'\\\\''/g")

if [ "$nosudo" -eq 0 ]; then
 SSH_CMD="sudo ${SSH_CMD}"
fi

# sudo isn't on pfsense by default.  use the designated account instead (created on day 1)
ssh "${SSH_HOST}" "${SSH_CMD} '${IFACE}' '${esc_FILTERSTR}' 2>/dev/null" | 
   awk '
  {
    req=""; host=""; t=""; prefix="";

    prefix = substr($0, 1, 11);

    if (match($0, /IP [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ >/)) {
      s = substr($0, RSTART, RLENGTH);
      n = split(s, f, /[ .>]/);
      if (n >= 5) req = f[2]"."f[3]"."f[4]"."f[5];
    }

    if ($0 ~ /A\? /) t="A";
    else if ($0 ~ /CNAME\? /) t="C";
    else if ($0 ~ /TXT\? /) t="T";
    else if ($0 ~/Type65\? /)="H";
    else next;

    if (match($0, /(A|CNAME|TXT|Type65)\? [A-Za-z0-9_.-]+\./)) {
      s2 = substr($0, RSTART, RLENGTH);
      sub(/^(A|CNAME|TXT|Type65)\? /, "", s2);
      sub(/\.$/, "", s2);
      host = s2;
    }

    if (req != "" && t != "" && host != "") {
      printf "%-13s %-16s %-2s %s\n", prefix, req, t, host;
      fflush()
    }
  }
'

# output strategies
# pipe to tee
# tee  "dns_$(date +%Y%m%d_%H%M$S).log"
# if things are laggy, check stdbuf (stdbuf -o L -e L tee)
