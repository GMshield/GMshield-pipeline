#!/usr/bin/env bash
# GMshield on roberto-server: filter what the two internet-facing Docker networks may send, and allow SSH
# from the LAN only (security report F2 and F8).
#
#   bash deploy/secure-network.sh plan          changes nothing: each step's state
#   sudo bash deploy/secure-network.sh apply    runs every step that is not done yet
#   sudo bash deploy/secure-network.sh status   the state of every step, the boot unit, the rules
#   sudo bash deploy/secure-network.sh remove   puts back what apply changed
#
# Run it after `bash deploy/stack.sh up`, which creates gmshield-tunnel. Every step checks first whether it
# is already done, so a rerun resumes where a failed run stopped and changes nothing when all is done.
#
# What a container may send afterwards, to anything that is not this server:
#   gmshield-outbound (172.30.6.0/24, the backend and the worker)   TCP 443 and 587 to public addresses, DNS
#   gmshield-tunnel   (172.30.8.0/24, cloudflared alone)            port 7844 (TCP and UDP) to public
#                                                                   addresses, DNS
# Port 7844 is all Cloudflare's "Tunnel with firewall" page requires (read on 2026-12-05). Its optional
# destinations on 443 (update checks) stay closed: step D3 of the launch plan must start cloudflared with
# --no-autoupdate; without those destinations it only logs an error, as that page says. DNS goes to the
# router (DNS_SERVER below), where Docker's resolver forwards from the container's network, and to public
# addresses, in case DHCP ever hands out a public DNS server. Nothing else goes to a private range: a LAN
# device is not reached on port 53 either. apply refuses while this server's DNS server is another private
# address, which would stop the containers' names resolving.
# The rules sit in a chain of their own, GMSHIELD-EGRESS, reached first from Docker's DOCKER-USER chain. A
# boot unit loads them before Docker starts, and Docker keeps them when it restarts. If that unit fails,
# Docker still starts and the two networks are not filtered: `status`, tests/stack_check.sh and the monitor
# (unit.down) show it.
#
# What a container sends to this server itself (a network's gateway, the LAN address) is decided by ufw:
# SSH is allowed from the LAN only, so no Docker subnet and no IPv6 address reaches port 22. The LAN range
# is the constant LAN below, and the router's address the constant DNS_SERVER: change both and run apply
# before the router's range changes.
# Before closing the session that ran apply, open a second one to check that SSH still answers. If it does
# not open: `sudo bash deploy/secure-network.sh remove` from the session still open, or
# `sudo ufw allow 22/tcp` at the server's console.
set -euo pipefail
umask 022

# GMSHIELD_ROOT exists for the tests only: every file path below is taken relative to it.
R=${GMSHIELD_ROOT:-}
p() { printf '%s%s' "$R" "$1"; }

OUT_NET=gmshield-outbound       # created by infra/compose.yaml
OUT_SUBNET=172.30.6.0/24
TUN_NET=gmshield-tunnel
TUN_SUBNET=172.30.8.0/24
PRIVATE=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10)
CHAIN=GMSHIELD-EGRESS
# Refused at once, not dropped: an app that tries a closed port gets an error instead of waiting.
REFUSE="REJECT --reject-with icmp-admin-prohibited"
LAN=192.168.15.0/24             # the home LAN: the only source SSH is allowed from
DNS_SERVER=192.168.15.1         # the router, the one private address DNS may go to (its DHCP names it)
SSH_PORT=22
UFW_COMMENT="GMshield SSH from the LAN"
RULES=/usr/local/sbin/gmshield-egress-rules
UNIT_NAME=gmshield-egress.service
UNIT=/etc/systemd/system/$UNIT_NAME
STATE=/var/lib/gmshield/secure-network
REMOVED=$STATE/ssh-rules.removed      # the SSH rules apply removed, as `ufw show added` wrote them
ADDED=$STATE/ssh-lan-rule.added       # exists when apply added the LAN rule
# The DNS servers Docker's resolver forwards to: systemd-resolved's list of them when there is one (the
# host's own resolv.conf then names only its local stub), the host's resolv.conf otherwise.
RESOLV_FILES=(/run/systemd/resolve/resolv.conf /etc/resolv.conf)
TOOLS=(iptables iptables-restore ufw systemctl docker ip ss)

CMD=""
case ${1:-} in
  plan|apply|status|remove) CMD=$1 ;;
esac
[ -n "$CMD" ] && [ $# -eq 1 ] || { echo "Usage: $0 {plan|apply|status|remove}" >&2; exit 2; }

CUR=""; CUR_NAME=""; TOTAL=0
die() { echo "    $*" >&2; exit 1; }
is_root() { [ "$(id -u)" -eq 0 ]; }
on_exit() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ] && [ -n "$CUR" ]; then echo "FAILED at step $CUR: $CUR_NAME" >&2; fi
  exit "$rc"
}
trap on_exit EXIT

step() {   # step <n> <name> <check> <action>
  CUR=$1; CUR_NAME=$2
  echo "==> $1/$TOTAL $2"
  if $3; then echo "    already done"; return 0; fi
  $4
  $3 || die "the step ran but its check still fails"
}

# ---------- the rules ----------
ipt() { iptables -w 10 "$@"; }
chain_rules() {   # the chain, one rule a line, written the way `iptables -S` prints it
  local n
  # Two containers of one network: Docker's own rules decide.
  echo "-A $CHAIN -s $OUT_SUBNET -d $OUT_SUBNET -j RETURN"
  echo "-A $CHAIN -s $TUN_SUBNET -d $TUN_SUBNET -j RETURN"
  # DNS to the router, the one private address allowed; after the private ranges, DNS to any public one.
  echo "-A $CHAIN -d $DNS_SERVER/32 -p udp -m udp --dport 53 -j RETURN"
  echo "-A $CHAIN -d $DNS_SERVER/32 -p tcp -m tcp --dport 53 -j RETURN"
  for n in "${PRIVATE[@]}"; do echo "-A $CHAIN -d $n -j $REFUSE"; done
  echo "-A $CHAIN -p udp -m udp --dport 53 -j RETURN"
  echo "-A $CHAIN -p tcp -m tcp --dport 53 -j RETURN"
  echo "-A $CHAIN -s $OUT_SUBNET -p tcp -m multiport --dports 443,587 -j RETURN"
  echo "-A $CHAIN -s $TUN_SUBNET -p tcp -m tcp --dport 7844 -j RETURN"
  echo "-A $CHAIN -s $TUN_SUBNET -p udp -m udp --dport 7844 -j RETURN"
  echo "-A $CHAIN -j $REFUSE"
}
jumps() { printf -- "-A DOCKER-USER -s %s -j $CHAIN\n" "$OUT_SUBNET" "$TUN_SUBNET"; }
jump_numbers() {   # the positions of the jumps in DOCKER-USER, the highest first
  ipt -S DOCKER-USER 2>/dev/null | sed 1d | grep -n -- "-j $CHAIN\$" | cut -d: -f1 | sort -rn
}

rules_content() {
  cat <<EOF
#!/bin/sh
# Written by GMshield-pipeline deploy/secure-network.sh (security report F2, F8). Do not edit it here:
# change that script and run \`sudo bash deploy/secure-network.sh apply\`.
# $UNIT_NAME runs it before Docker starts. If it fails, Docker still starts and these networks
# are not filtered: \`secure-network.sh status\`, the stack check and the monitor show it.
#
# What a container on $OUT_NET ($OUT_SUBNET) or $TUN_NET ($TUN_SUBNET) may send to
# anything that is not this server: DNS; from $OUT_NET, TCP 443 and 587; from $TUN_NET,
# Cloudflare's port 7844. Nothing to a private address but DNS to the router $DNS_SERVER. RETURN hands
# the packet back to Docker's own rules; everything else is refused.
set -eu
ipt() { iptables -w 10 "\$@"; }
# Docker keeps a DOCKER-USER chain that already exists, with its rules, and jumps to it first.
ipt -S DOCKER-USER >/dev/null 2>&1 || ipt -N DOCKER-USER
# One transaction: the chain is created, or emptied, and filled at once. It is never half there.
iptables-restore -w 10 --noflush <<'RULES'
*filter
:$CHAIN - [0:0]
$(chain_rules)
COMMIT
RULES
# The two jumps come first in DOCKER-USER, once each. New ones go in above before an older one is
# removed, so there is no moment without them.
want='$(jumps)'
have=\$(ipt -S DOCKER-USER)
if [ "\$(printf '%s\n' "\$have" | sed -n '2,3p')" != "\$want" ] ||
   [ "\$(printf '%s\n' "\$have" | grep -c -- '-j $CHAIN\$')" != 2 ]; then
  ipt -I DOCKER-USER 1 -s $TUN_SUBNET -j $CHAIN
  ipt -I DOCKER-USER 1 -s $OUT_SUBNET -j $CHAIN
  for n in \$(ipt -S DOCKER-USER | sed 1d | grep -n -- '-j $CHAIN\$' | cut -d: -f1 | sort -rn); do
    if [ "\$n" -gt 2 ]; then ipt -D DOCKER-USER "\$n"; fi
  done
fi
EOF
}

unit_content() {
  printf '%s\n' "# Written by GMshield-pipeline deploy/secure-network.sh (security report F2, F8)." \
    "[Unit]" \
    "Description=GMshield: what $OUT_NET and $TUN_NET may send, loaded before Docker starts" \
    "Before=docker.service" "" \
    "[Service]" "Type=oneshot" "RemainAfterExit=yes" "ExecStart=$RULES" "" \
    "[Install]" "WantedBy=multi-user.target docker.service"
}

# ---------- facts ----------
network_ready() {   # network_ready <name> <subnet>: there, routed, IPv4 only (these rules are IPv4 rules)
  local f='{{.Internal}} {{.EnableIPv6}}{{range .IPAM.Config}} {{.Subnet}}{{end}}'
  [ "$(docker network inspect -f "$f" "$1" 2>/dev/null)" = "false false $2" ]
}
ufw_rules() { ufw status 2>/dev/null; }
ufw_active() { local r; r=$(ufw_rules) || return 1; grep -qx "Status: active" <<<"$r"; }
ufw_default_in() { ufw status verbose 2>/dev/null | sed -n 's/^Default: \([a-z]*\) (incoming).*/\1/p'; }
unit_state() { systemctl "$1" "$UNIT_NAME" 2>/dev/null || true; }

ip_number() {   # a dotted IPv4 address as one number; fails on anything else
  local octet='(0|[1-9][0-9]?[0-9]?)' re i a b c d
  re="^$octet\\.$octet\\.$octet\\.$octet\$"
  [[ $1 =~ $re ]] || return 1
  for i in 1 2 3 4; do [ "${BASH_REMATCH[$i]}" -le 255 ] || return 1; done
  a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}; c=${BASH_REMATCH[3]}; d=${BASH_REMATCH[4]}
  echo $((a * 16777216 + b * 65536 + c * 256 + d))
}
in_net() {   # in_net <address> <subnet>: an IPv4 address inside that subnet (an IPv6 address never is)
  local a n size=1 i=${2#*/}
  a=$(ip_number "${1#::ffff:}") || return 1
  n=$(ip_number "${2%/*}")
  while [ "$i" -lt 32 ]; do size=$((size * 2)); i=$((i + 1)); done     # the addresses in one such subnet
  [ $((a / size)) -eq $((n / size)) ]
}
in_lan() { in_net "$1" "$LAN"; }
dns_servers() {   # the IPv4 DNS servers Docker's resolver forwards to, one a line; fails when none is readable
  local f
  for f in "${RESOLV_FILES[@]}"; do
    f=$(p "$f")
    if [ -r "$f" ]; then
      sed -n 's/^[[:space:]]*nameserver[[:space:]]\{1,\}\([0-9.]\{1,\}\)[[:space:]]*$/\1/p' "$f"
      return 0
    fi
  done
  return 1
}
dns_reasons() {   # adds to REASONS each private DNS server the chain would cut off
  local s n servers
  servers=$(dns_servers) || { REASONS+=("cannot read this server's DNS servers (${RESOLV_FILES[*]})"); return 0; }
  for s in $servers; do
    [ "$s" != "$DNS_SERVER" ] || continue
    for n in "${PRIVATE[@]}"; do
      if in_net "$s" "$n"; then
        REASONS+=("this server's DNS server $s is a private address other than the router $DNS_SERVER: the containers' names would stop resolving. Set DNS_SERVER in this script to it, or have the router hand out itself")
        break
      fi
    done
  done
}
server_in_lan() {
  local a
  for a in $(ip -4 -o addr show 2>/dev/null | awk '{ print $4 }'); do
    if in_lan "${a%/*}"; then return 0; fi
  done
  return 1
}
# The address this session's SSH client connects from; empty when this is not an SSH session. sudo does
# not pass SSH_CONNECTION on, so it is read from the processes above this one (root may read them).
client_address() {
  local conn=${SSH_CONNECTION:-} pid=$PPID n=0 dir
  while [ -z "$conn" ] && [ "${pid:-0}" -gt 1 ] && [ "$n" -lt 32 ]; do
    dir=$(p /proc)/$pid
    [ -r "$dir/environ" ] && [ -r "$dir/status" ] || break
    conn=$(tr '\0' '\n' < "$dir/environ" | sed -n 's/^SSH_CONNECTION=//p' | head -n 1)
    pid=$(sed -n 's/^PPid:[[:space:]]*//p' "$dir/status")
    n=$((n + 1))
  done
  printf '%s' "${conn%% *}"
}
# The client address of every established connection to this server's SSH port, one a line. It sees what
# SSH_CONNECTION does not: a session under tmux or screen, a detached job, the other open sessions.
# A line of ss: <recv-q> <send-q> <local address:port> <peer address:port>.
ssh_peers() {
  local out
  out=$(ss -Htn state established "( sport = :$SSH_PORT )") || return 1
  awk 'NF { print $NF }' <<<"$out" | sed -E 's/:[0-9]+$//; s/^\[(.*)\]$/\1/; s/^::ffff://' | sort -u
}
ssh_guard() {   # no lockout: the SSH rules are never changed while the change would cut an SSH session off
  local from peers a
  server_in_lan || die "this server has no address in $LAN: the SSH rules stay as they are"
  from=$(client_address)
  if [ -n "$from" ] && ! in_lan "$from"; then
    die "this session comes from $from, outside $LAN: SSH would be cut off. The SSH rules stay as they are; run apply again from the LAN"
  fi
  peers=$(ssh_peers) || die "cannot list the open SSH connections (ss): the SSH rules stay as they are"
  for a in $peers; do
    in_lan "$a" || die "an open SSH connection comes from $a, outside $LAN: it would be cut off. The SSH rules stay as they are; run apply again once every SSH connection comes from the LAN"
  done
}

LAN_RE=${LAN//./\\.}
LAN_WORDS=(allow from "$LAN" to any port "$SSH_PORT" proto tcp)
LAN_RULE=${LAN_WORDS[*]}              # as `ufw show added` writes it
QUOTE="'"
has_lan_rule() { grep -qE "^$SSH_PORT/tcp +ALLOW( IN)? +$LAN_RE( |\$)"; }                 # ufw status on stdin
# ufw status on stdin: the rules that let SSH in from anywhere but the LAN alone. A rule lets SSH in when it
# allows the port by itself, in a list or in a range, the OpenSSH profile, or every port (ufw writes a rule
# with a protocol and no port as `Anywhere/tcp` or `10.0.0.1/tcp`).
#   other_ssh wide   only the rules that let SSH in from any IPv4 address, to any address, on any interface
#   other_ssh hand   only the rules step 5 cannot remove: they open more than the SSH port
other_ssh() {
  awk -v port="$SSH_PORT" -v lan="$LAN" -v only="${1:-}" '
    function covers(spec,    n, i, item, ends) {
      if (spec ~ /\/udp$/) return 0
      sub(/\/tcp$/, "", spec)
      n = split(spec, item, ",")
      for (i = 1; i <= n; i++) {
        if (split(item[i], ends, ":") == 2) { if (ends[1] + 0 <= port + 0 && port + 0 <= ends[2] + 0) return 1 }
        else if (item[i] == port) return 1
      }
      return 0
    }
    match($0, / +(ALLOW|LIMIT)( IN)? +/) {
      to = substr($0, 1, RSTART - 1); from = substr($0, RSTART + RLENGTH)
      if (from ~ /^(OUT|FWD) /) next
      sub(/ +#.*$/, "", from); sub(/ +$/, "", from)
      if (from ~ /\/udp( \(v6\))?$/) next
      sub(/\/tcp$/, "", from)
      if (from == lan) next
      if (only == "wide" && (from != "Anywhere" || to ~ / /)) next
      sub(/ on [^ ]+$/, "", to); sub(/ \(v6\)$/, "", to)
      n = split(to, word, " "); last = word[n]
      if (last ~ /^[0-9]+([,:][0-9]+)*(\/(tcp|udp))?$/) {
        if (covers(last) && (only != "hand" || (last != port && last != port "/tcp"))) print
        next
      }
      if (last ~ /\/udp$/) next
      sub(/\/tcp$/, "", last)
      if (last == "OpenSSH") { if (only != "hand") print }
      else if (last == "Anywhere") print
      else if (only != "wide" && (last ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ || last ~ /^[0-9a-f]*:[0-9a-f:]*(\/[0-9]+)?$/)) print
    }'
}
# `ufw show added` prints every rule as the command that makes it; one command covers IPv4 and IPv6.
rule_of() { local r=${1#ufw }; printf '%s' "${r%% comment "$QUOTE"*}"; }      # without `ufw` and the comment
comment_of() {
  local c=""
  if [[ $1 == *" comment $QUOTE"* ]]; then c=${1#* comment "$QUOTE"}; c=${c%"$QUOTE"}; fi
  printf '%s' "$c"
}
added_other_ssh() {   # the commands of the rules that let SSH in, the LAN rule left out
  local line rule
  local simple="^(allow|limit)( in)? ($SSH_PORT|$SSH_PORT/tcp|ssh|ssh/tcp|OpenSSH)\$"
  local full="^(allow|limit)( in)?( on [^ ]+)?( log| log-all)?( proto tcp)?( from [^ ]+)? to [^ ]+ (port $SSH_PORT|app OpenSSH)( proto tcp)?\$"
  ufw show added 2>/dev/null | while IFS= read -r line; do
    [[ $line == "ufw "* ]] || continue
    rule=$(rule_of "$line")
    [[ $rule != *" from $LAN "* ]] || continue         # from the LAN alone: it stays
    if [[ $rule =~ $simple ]] || [[ $rule =~ $full ]]; then printf '%s\n' "$line"; fi
  done
}
run_ufw() {   # run_ufw [delete] <a line of `ufw show added`>: the rule again, or its removal
  local del="" rule comment words safe='^[A-Za-z0-9 ./:,_-]+$'
  if [ "$1" = delete ]; then del=delete; shift; fi
  rule=$(rule_of "$1"); comment=$(comment_of "$1")
  [[ $rule =~ $safe ]] || die "cannot read this ufw rule: $1"
  read -r -a words <<<"$rule"
  if [ -n "$del" ]; then ufw delete "${words[@]}"
  elif [ -n "$comment" ]; then ufw "${words[@]}" comment "$comment"
  else ufw "${words[@]}"; fi
}

# ---------- steps of apply ----------
c_script() { [ -x "$(p "$RULES")" ] && [ "$(cat "$(p "$RULES")" 2>/dev/null)" = "$(rules_content)" ]; }
a_script() {
  local f; f=$(p "$RULES")
  mkdir -p "$(dirname "$f")"
  rules_content > "$f.tmp"; chmod 755 "$f.tmp"; mv "$f.tmp" "$f"
}

c_unit() { [ "$(cat "$(p "$UNIT")" 2>/dev/null)" = "$(unit_content)" ] && [ "$(unit_state is-enabled)" = enabled ]; }
a_unit() {
  local f; f=$(p "$UNIT")
  mkdir -p "$(dirname "$f")"
  unit_content > "$f.tmp"; chmod 644 "$f.tmp"; mv "$f.tmp" "$f"
  systemctl daemon-reload
  systemctl reenable "$UNIT_NAME"          # the links of this WantedBy, and none of an older one
}

c_rules() {   # the exact chain, the jumps first and once each, loaded by the unit
  local chain user
  chain=$(ipt -S "$CHAIN" 2>/dev/null) || return 1
  user=$(ipt -S DOCKER-USER 2>/dev/null) || return 1
  [ "$chain" = "$(echo "-N $CHAIN"; chain_rules)" ] &&
    [ "$(sed -n '2,3p' <<<"$user")" = "$(jumps)" ] &&
    [ "$(grep -c -- "-j $CHAIN\$" <<<"$user")" = 2 ] &&
    [ "$(unit_state is-active)" = active ]
}
a_rules() { systemctl restart "$UNIT_NAME" || die "$UNIT_NAME failed: journalctl -u $UNIT_NAME"; }

c_ssh_lan() { local r; r=$(ufw_rules) || return 1; has_lan_rule <<<"$r"; }
a_ssh_lan() {
  ssh_guard
  mkdir -p "$(p "$STATE")"
  # First in ufw's list: a deny that covers the LAN, wherever it sits, never comes before it.
  ufw prepend "${LAN_WORDS[@]}" comment "$UFW_COMMENT"
  : > "$(p "$ADDED")"
}

c_ssh_only() {   # ufw active (inactive, it lists no rule and filters nothing), and no such rule left
  local r; r=$(ufw_rules) || return 1
  grep -qx "Status: active" <<<"$r" && [ -z "$(other_ssh <<<"$r")" ]
}
a_ssh_only() {
  local line left
  ssh_guard
  c_ssh_lan || die "the rule that allows SSH from $LAN is not there: nothing removed"
  mkdir -p "$(p "$STATE")"
  while IFS= read -r line; do
    # Kept first, so that `remove` can put back every rule this step takes away.
    grep -qxF -- "$line" "$(p "$REMOVED")" 2>/dev/null || printf '%s\n' "$line" >> "$(p "$REMOVED")"
    run_ufw delete "$line"
  done < <(added_other_ssh)
  left=$(ufw_rules | other_ssh)
  [ -z "$left" ] || die "ufw still allows SSH through a rule this script cannot remove. Remove it by hand (sudo ufw status numbered, then sudo ufw delete <number>): $left"
}

STEPS=(
  "Install the rule script $RULES|c_script|a_script"
  "Install and enable the boot unit $UNIT_NAME (it runs before Docker)|c_unit|a_unit"
  "Filter what $OUT_SUBNET and $TUN_SUBNET may send (chain $CHAIN, first in DOCKER-USER)|c_rules|a_rules"
  "Allow SSH from the LAN $LAN in ufw|c_ssh_lan|a_ssh_lan"
  "Remove every other ufw rule that allows SSH (any address, IPv6)|c_ssh_only|a_ssh_only"
)

# ---------- steps of remove ----------
c_r_ssh() { [ ! -e "$(p "$REMOVED")" ] && [ ! -e "$(p "$ADDED")" ]; }
a_r_ssh() {
  local line added
  if [ -e "$(p "$REMOVED")" ]; then
    added=$(ufw show added)
    while IFS= read -r line; do
      grep -qxF -- "$line" <<<"$added" || run_ufw "$line"
    done < "$(p "$REMOVED")"
  fi
  if [ -e "$(p "$ADDED")" ]; then
    # Never the last rule that lets SSH in from the LAN: a narrower rule left (one address, one interface)
    # does not replace it.
    if [ -n "$(ufw_rules | other_ssh wide)" ]; then run_ufw delete "ufw $LAN_RULE"
    else echo "    no other rule allows SSH from anywhere: the rule for $LAN stays"; fi
  fi
  rm -f "$(p "$REMOVED")" "$(p "$ADDED")"
  rmdir "$(p "$STATE")" 2>/dev/null || true
}

c_r_unit() { [ ! -e "$(p "$UNIT")" ] && [ "$(unit_state is-enabled)" != enabled ]; }
a_r_unit() {
  systemctl stop "$UNIT_NAME" 2>/dev/null || true       # it holds nothing: the rules go in the next step
  systemctl disable "$UNIT_NAME" 2>/dev/null || true
  rm -f "$(p "$UNIT")"
  systemctl daemon-reload
}

c_r_rules() { ! ipt -S "$CHAIN" >/dev/null 2>&1 && [ -z "$(jump_numbers)" ]; }
a_r_rules() {
  local n
  for n in $(jump_numbers); do ipt -D DOCKER-USER "$n"; done
  if ipt -S "$CHAIN" >/dev/null 2>&1; then ipt -F "$CHAIN"; ipt -X "$CHAIN"; fi
}

c_r_script() { [ ! -e "$(p "$RULES")" ]; }
a_r_script() { rm -f "$(p "$RULES")"; }

REMOVE_STEPS=(
  "Put back the SSH rules apply removed from ufw (at the end of its list)|c_r_ssh|a_r_ssh"
  "Stop, disable and remove the boot unit $UNIT_NAME|c_r_unit|a_r_unit"
  "Remove the jumps from DOCKER-USER and the chain $CHAIN|c_r_rules|a_r_rules"
  "Remove the rule script $RULES|c_r_script|a_r_script"
)

# ---------- commands ----------
preconditions() {   # fills REASONS
  local t
  REASONS=()
  for t in "${TOOLS[@]}"; do command -v "$t" >/dev/null 2>&1 || REASONS+=("missing tool: $t"); done
  network_ready "$OUT_NET" "$OUT_SUBNET" ||
    REASONS+=("the network $OUT_NET ($OUT_SUBNET, routed, IPv4 only) does not exist yet: run bash deploy/stack.sh up first")
  network_ready "$TUN_NET" "$TUN_SUBNET" ||
    REASONS+=("the network $TUN_NET ($TUN_SUBNET, routed, IPv4 only) does not exist yet: run bash deploy/stack.sh up first")
  dns_reasons
  [ "$(docker info -f '{{.FirewallBackend.Driver}}' 2>/dev/null)" = iptables ] ||
    REASONS+=("Docker does not use its iptables driver: these rules would decide nothing")
  if is_root; then
    if ! ufw_active; then
      REASONS+=("ufw is not active: this server's own ports would stay open to the containers")
    else
      case $(ufw_default_in) in
        deny|reject) ;;
        *) REASONS+=("ufw's default for incoming is not deny or reject: removing the SSH rules would close nothing") ;;
      esac
    fi
  fi
}

report_steps() {   # report_steps <step>...
  local i=0 e name check mark
  for e in "$@"; do
    i=$((i + 1)); name=${e%%"|"*}; check=${e#*"|"}; check=${check%%"|"*}
    if $check 2>/dev/null; then mark="done"; else mark="  --"; fi
    printf '  [%s] %d %s\n' "$mark" "$i" "$name"
  done
}
NOT_ROOT="not root: the firewall checks need root and read as not done"
listed() {   # stdin, two spaces in; "none" when it is empty
  local l; l=$(cat)
  if [ -n "$l" ]; then sed 's/^/  /' <<<"$l"; else echo "  none"; fi
}

cmd_plan() {
  local r
  echo "Plan: filter what $OUT_NET and $TUN_NET may send, SSH from the LAN only (nothing is changed by this command)"
  is_root || echo "  ($NOT_ROOT)"
  preconditions
  for r in "${REASONS[@]}"; do echo "  apply would refuse: $r"; done
  report_steps "${STEPS[@]}"
  if is_root && ufw_active; then
    echo "Step 5 would remove these ufw rules (as \`ufw show added\` writes them):"
    added_other_ssh | listed
    echo "These let SSH in too and open more than the SSH port: step 5 stops at them, remove them by hand:"
    ufw_rules | other_ssh hand | listed
  fi
}

cmd_status() {
  local from peers
  is_root || echo "($NOT_ROOT)"
  report_steps "${STEPS[@]}"
  echo "Boot unit $UNIT_NAME: $(unit_state is-enabled | xargs), $(unit_state is-active | xargs)"
  from=$(client_address)
  [ -n "$from" ] || from="none (not an SSH session)"
  echo "This session's SSH client: $from"
  peers=$(ssh_peers | xargs) || peers="unknown (ss failed)"
  echo "Open SSH connections from: ${peers:-none}"
  if is_root; then
    echo "DOCKER-USER:"; ipt -S DOCKER-USER 2>/dev/null | sed 's/^/  /' || true
    echo "$CHAIN:"; ipt -S "$CHAIN" 2>/dev/null | sed 's/^/  /' || true
    echo "ufw rules that let SSH in:"
    { ufw_rules | grep -E "^$SSH_PORT/tcp +ALLOW( IN)? +$LAN_RE( |\$)"; ufw_rules | other_ssh; } | sed 's/^/  /' || true
  fi
}

run_steps() {   # run_steps <step>...
  local e i=0 name rest
  for e in "$@"; do
    i=$((i + 1)); name=${e%%"|"*}; rest=${e#*"|"}
    step "$i" "$name" "${rest%%"|"*}" "${rest#*"|"}"
  done
  CUR=""
}

cmd_apply() {
  local r
  TOTAL=${#STEPS[@]}
  CUR=0; CUR_NAME="Preconditions"
  echo "==> 0/$TOTAL Preconditions"
  is_root || die "not root: run it with sudo"
  preconditions
  if [ "${#REASONS[@]}" -gt 0 ]; then for r in "${REASONS[@]}"; do echo "    refused: $r" >&2; done; exit 1; fi
  echo "    ok"
  run_steps "${STEPS[@]}"
  echo "DONE: $OUT_NET sends TCP 443 and 587, $TUN_NET port 7844, both DNS; SSH answers the LAN $LAN only."
  echo "Before closing this session, open a second one (ssh roberto-server). Then: bash tests/stack_check.sh"
}

cmd_remove() {
  TOTAL=${#REMOVE_STEPS[@]}
  CUR=0; CUR_NAME="Preconditions"
  echo "==> 0/$TOTAL Preconditions"
  is_root || die "not root: run it with sudo"
  echo "    ok"
  run_steps "${REMOVE_STEPS[@]}"
  echo "DONE: the two networks send anything again. The SSH rules apply removed are back, at the end of ufw's list (not where they were)."
}

case $CMD in
  plan) cmd_plan ;;
  status) cmd_status ;;
  apply) cmd_apply ;;
  remove) cmd_remove ;;
esac
