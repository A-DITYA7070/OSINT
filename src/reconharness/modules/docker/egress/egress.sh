#!/bin/sh
# egress.sh setup   - read the policy on stdin, resolve target names, install the firewall
# egress.sh report  - print what was blocked
#
# Policy on stdin, one item per line:
#   profile internet|dns|targets
#   private allow|deny        (deny: private, loopback and link-local ranges are unreachable)
#   cidr <range>              (in-scope range, reachable under the targets profile)
#   host <name-or-ip>         (job input; the addresses it resolves to become reachable)
# Output: "resolved <name> <ip>", "unresolved <name>", then "ok <backend>". Anything else is an error.
set -eu

PRIVATE4="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 224.0.0.0/3"
PRIVATE6="::1/128 fc00::/7 fe80::/10 ff00::/8"

die() { echo "error $*"; exit 1; }

pick_backend() {
  for b in iptables iptables-legacy; do
    if command -v "$b" >/dev/null 2>&1 && "$b" -w -S OUTPUT >/dev/null 2>&1; then echo "$b"; return; fi
  done
  die "no usable iptables in this container (is NET_ADMIN granted?)"
}

has_global_v6() { ip -6 addr show scope global 2>/dev/null | grep -q inet6; }

report() {
  IPT=$(pick_backend)
  pk=$("$IPT" -w -nvxL RH_BLOCK 2>/dev/null | awk 'NR>2 {s+=$1} END {print s+0}')
  pk6=0
  if ip6tables -w -S RH_BLOCK >/dev/null 2>&1; then
    pk6=$(ip6tables -w -nvxL RH_BLOCK | awk 'NR>2 {s+=$1} END {print s+0}')
  fi
  echo "blocked_packets $((pk / 2 + pk6))"
  if [ -r /proc/net/xt_recent/rhblock ]; then
    sed -n 's/^src=\([^ ]*\) .*/blocked_dest \1/p' /proc/net/xt_recent/rhblock | head -n 50
  fi
  echo ok
}

setup() {
  profile=""; private=deny; cidrs=""; hosts=""
  while read -r key value; do
    case "$key" in
      profile) profile=$value ;;
      private) private=$value ;;
      cidr) cidrs="$cidrs $value" ;;
      host) hosts="$hosts $value" ;;
      "") ;;
      *) die "unknown policy line: $key" ;;
    esac
  done
  case "$profile" in internet|dns|targets) ;; *) die "unknown profile: $profile" ;; esac

  # 1. resolve job inputs with the same resolver the tool will use, 48 at a time
  mkdir -p /tmp/rh && : > /tmp/rh/pairs
  if [ "$profile" = targets ]; then
    n=0
    for h in $hosts; do
      n=$((n + 1))
      (
        case "$h" in
          *:*|*[!0-9.]*) ;;
          *) echo "$h $h" > "/tmp/rh/$n"; exit 0 ;;
        esac
        case "$h" in *:*) echo "$h $h" > "/tmp/rh/$n"; exit 0 ;; esac
        getent ahosts "$h" 2>/dev/null | awk -v h="$h" '!seen[$1]++ {print h, $1}' > "/tmp/rh/$n" || true
        [ -s "/tmp/rh/$n" ] || echo "$h -" > "/tmp/rh/$n"
      ) &
      [ $((n % 48)) -eq 0 ] && wait
    done
    wait
    i=1
    while [ "$i" -le "$n" ]; do cat "/tmp/rh/$i" >> /tmp/rh/pairs; i=$((i + 1)); done
  fi

  # 2. firewall. Default: nothing leaves.
  IPT=$(pick_backend)
  "$IPT" -w -N RH_BLOCK
  # remember blocked destinations when the kernel supports it, then refuse quickly so tools do not hang
  "$IPT" -w -A RH_BLOCK -m recent --name rhblock --rdest --set 2>/dev/null || "$IPT" -w -A RH_BLOCK -m comment --comment count
  "$IPT" -w -A RH_BLOCK -j REJECT 2>/dev/null || true
  "$IPT" -w -A RH_BLOCK -j DROP
  "$IPT" -w -A OUTPUT -o lo -j ACCEPT
  "$IPT" -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  # the container's own DNS servers, port 53 only
  for ns in $(awk '$1 == "nameserver" {print $2}' /etc/resolv.conf); do
    case "$ns" in *:*) continue ;; esac
    "$IPT" -w -A OUTPUT -d "$ns" -p udp --dport 53 -j ACCEPT
    "$IPT" -w -A OUTPUT -d "$ns" -p tcp --dport 53 -j ACCEPT
  done
  if [ "$profile" = targets ]; then
    for c in $cidrs; do case "$c" in *:*) ;; *) "$IPT" -w -A OUTPUT -d "$c" -j ACCEPT ;; esac; done
  fi
  if [ "$private" = deny ]; then
    for c in $PRIVATE4; do "$IPT" -w -A OUTPUT -d "$c" -j RH_BLOCK; done
  fi
  case "$profile" in
    internet) "$IPT" -w -A OUTPUT -j ACCEPT ;;
    dns)
      "$IPT" -w -A OUTPUT -p udp --dport 53 -j ACCEPT
      "$IPT" -w -A OUTPUT -p tcp --dport 53 -j ACCEPT ;;
    targets)
      while read -r name ip; do
        case "$ip" in -|*:*) ;; *) "$IPT" -w -A OUTPUT -d "$ip" -j ACCEPT ;; esac
      done < /tmp/rh/pairs ;;
  esac
  "$IPT" -w -A OUTPUT -j RH_BLOCK
  "$IPT" -w -P OUTPUT DROP

  # IPv6: same policy where ip6tables works; where it does not, refuse to run if IPv6 could leave
  if ip6tables -w -S OUTPUT >/dev/null 2>&1; then
    ip6tables -w -N RH_BLOCK
    ip6tables -w -A RH_BLOCK -j DROP
    ip6tables -w -A OUTPUT -o lo -j ACCEPT
    ip6tables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip6tables -w -A OUTPUT -p ipv6-icmp -d fe80::/10 -j ACCEPT
    ip6tables -w -A OUTPUT -p ipv6-icmp -d ff02::/16 -j ACCEPT
    if [ "$profile" = targets ]; then
      for c in $cidrs; do case "$c" in *:*) ip6tables -w -A OUTPUT -d "$c" -j ACCEPT ;; esac; done
    fi
    if [ "$private" = deny ]; then
      for c in $PRIVATE6; do ip6tables -w -A OUTPUT -d "$c" -j RH_BLOCK; done
    fi
    case "$profile" in
      internet) ip6tables -w -A OUTPUT -j ACCEPT ;;
      dns)
        ip6tables -w -A OUTPUT -p udp --dport 53 -j ACCEPT
        ip6tables -w -A OUTPUT -p tcp --dport 53 -j ACCEPT ;;
      targets)
        while read -r name ip; do
          case "$ip" in *:*) ip6tables -w -A OUTPUT -d "$ip" -j ACCEPT ;; esac
        done < /tmp/rh/pairs ;;
    esac
    ip6tables -w -A OUTPUT -j RH_BLOCK
    ip6tables -w -P OUTPUT DROP
  elif has_global_v6; then
    die "this container has IPv6 but ip6tables does not work; refusing to run without an IPv6 firewall"
  fi

  # 3. pin the names to the addresses that were allowed, so the tool and the firewall agree
  while read -r name ip; do
    if [ "$ip" = "-" ]; then echo "unresolved $name"; continue; fi
    echo "resolved $name $ip"
    [ "$name" = "$ip" ] || echo "$ip $name" >> /etc/hosts 2>/dev/null || true
  done < /tmp/rh/pairs
  echo "ok $IPT"
}

case "${1:-}" in
  setup) setup ;;
  report) report ;;
  *) die "usage: egress.sh setup|report" ;;
esac
