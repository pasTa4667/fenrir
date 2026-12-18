#!/usr/bin/env bash
# Repeatable dnsperf load against a running Fenrir (SPEC §9 "Load", M3.8).
#
#   bench/dnsperf.sh <server> <port> <query file> [seconds=30] [qps=20000] [extra dnsperf args…]
#
# One warm-up pass sends every query in the file once (so a cache-hit run measures hits, not
# the first upstream round trips), then the timed run. With FENRIR_PID set, prints the
# daemon's RSS before and after. Examples:
#   bench/dnsperf.sh 127.0.0.1 1053 bench/queries/cached.txt
#   bench/dnsperf.sh 127.0.0.1 1053 bench/queries/m2-blocked.txt 20 20000 -m tcp
#   FENRIR_PID=$(pgrep -f 'fenrir serve') bench/dnsperf.sh 192.168.1.2 53 bench/queries/cached.txt
set -euo pipefail

server=${1:?usage: $0 <server> <port> <query file> [seconds] [qps] [dnsperf args…]}
port=${2:?port}
file=${3:?query file}
seconds=${4:-30}
qps=${5:-20000}
shift $(( $# < 5 ? $# : 5 ))

rss() {
    if [[ -n "${FENRIR_PID:-}" ]]; then
        echo "fenrir RSS ($1): $(ps -o rss= -p "$FENRIR_PID" | tr -d ' ') KiB"
    fi
}

command -v dnsperf >/dev/null || { echo "dnsperf not found (brew install dnsperf)" >&2; exit 1; }
rss before
echo "warm-up: one pass over $file"
dnsperf -s "$server" -p "$port" -d "$file" -n 1 "$@" | grep -E 'Queries (sent|completed)'
echo "run: ${seconds}s at ${qps} QPS $*"
dnsperf -s "$server" -p "$port" -d "$file" -l "$seconds" -Q "$qps" "$@"
rss after
