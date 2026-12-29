#!/usr/bin/env bash
# M7 demo (SPEC §6.1): with DoH upstreams, no DNS leaves this machine in plaintext.
#
#   sudo bench/vm-encrypted.sh [router-ip]
#
# Run it on a test machine with the Fenrir service installed (deploy/README.md), Fenrir as its own DNS
# server, and DoH servers in [upstream]. It uses the internet. It captures a cold start without a
# gravity file, normal use, an adlist update and an upstream outage, and fails on any packet from or
# to port 53 that isn't on loopback. Traffic with [router-ip] (conditional routes) is listed, not failed.
# Needs tcpdump, dig, iptables.
set -euo pipefail

router=${1:-}
data=/var/lib/fenrir
capture=$(mktemp)
grep -q 'nameserver 127.0.0.1' /etc/resolv.conf || { echo "this machine doesn't use Fenrir" >&2; exit 1; }

tcpdump -i any -n -w "$capture" 'port 53 or port 443 or port 853' 2>/dev/null &
tcpdump=$!
trap 'kill $tcpdump 2>/dev/null || true; iptables -D OUTPUT -p tcp --dport 443 -j DROP 2>/dev/null || true' EXIT
sleep 1

echo "== cold start"
systemctl stop fenrir
rm -rf "$data/gravity.bin" "$data/lists"
systemctl start fenrir
sleep 1
fenrir gravity update

echo "== normal use"
for name in example.com wikipedia.org debian.org rust-lang.org doubleclick.net; do
    echo "$name: $(dig @127.0.0.1 "$name" A +short | tail -1)"
done
getent hosts kernel.org
[[ -z $router ]] || dig @127.0.0.1 -x "$router" +short

echo "== adlist update"
fenrir gravity update

echo "== upstream outage"
iptables -I OUTPUT -p tcp --dport 443 -j DROP
for i in 1 2 3; do
    dig @127.0.0.1 "outage$i.example.com" A +tries=1 +time=6 | grep -oE 'status: [A-Z]+' || true
done
fenrir status | grep Upstream
iptables -D OUTPUT -p tcp --dport 443 -j DROP
for ((i = 1; i <= 90; i++)); do
    dig @127.0.0.1 "back$i.example.com" A +tries=1 +time=5 | grep -q 'status: NXDOMAIN\|status: NOERROR' && break
    sleep 1
done
echo "recovered after about ${i} s"

sleep 1
kill $tcpdump
wait $tcpdump 2>/dev/null || true
outside='not (net 127.0.0.0/8 or host ::1)'
count() { tcpdump -n -r "$capture" "$1" 2>/dev/null | wc -l; }
echo "== capture"
echo "encrypted packets (port 443): $(count "port 443 and $outside")"
if [[ -n $router ]]; then
    echo "to and from the router (port 53): $(count "port 53 and host $router")"
    outside="$outside and not host $router"
fi
leaks=$(count "(port 53 or port 853) and $outside")
echo "plaintext DNS outside this machine: $leaks"
if ((leaks > 0)); then
    tcpdump -n -r "$capture" "(port 53 or port 853) and $outside" 2>/dev/null | head -20
    exit 1
fi
rm -f "$capture"
