#!/usr/bin/env bash
# Build Fenrir for the Pi and run it there for the benchmark (M3.9, SPEC §2, §12.2).
#
#   bench/pi-deploy.sh <ssh-target> deploy          # build, copy binary + configs + lists
#   bench/pi-deploy.sh <ssh-target> start [1m]      # start (dev lists, or the 1M gravity)
#   bench/pi-deploy.sh <ssh-target> stats           # RSS, CPU time, uptime of the daemon
#   bench/pi-deploy.sh <ssh-target> stop
#
# <ssh-target> is e.g. pi@fenrir.local. The Pi needs `dig` for `start` (apt install dnsutils).
# Everything lives in ~/fenrir on the Pi; the daemon listens on port 1053 (no root, no change
# to the Pi's own DNS). Load runs from the Mac:
#   bench/dnsperf.sh <pi-ip> 1053 bench/queries/cached.txt 30 10000
# Record the link (Wi-Fi with power saving off, or USB Ethernet) with every result (SPEC §2).
set -euo pipefail

target=${1:?usage: $0 <ssh-target> deploy|start [1m]|stats|stop}
cmd=${2:?command}
triple=aarch64-unknown-linux-musl
bin=target/$triple/release/fenrir
remote=fenrir

case "$cmd" in
deploy)
    cargo zigbuild --release --target "$triple" -p fenrir
    ls -l "$bin"
    mkdir -p target/pi/lists
    cp deploy/lists/dev-block.txt target/pi/lists/
    if [[ ! -f target/pi/lists/synthetic-1m.txt ]]; then
        # The M2 synthetic gravity: 1M names, every 10th an ABP suffix entry.
        python3 -c '
with open("target/pi/lists/synthetic-1m.txt", "w") as f:
    for i in range(1_000_000):
        n = f"host{i}.tracker{i % 5000}.example"
        f.write(f"||{n}^\n" if i % 10 == 0 else n + "\n")'
    fi
    ssh "$target" "mkdir -p $remote/lists"
    scp "$bin" deploy/fenrir.pi.toml deploy/fenrir.pi-1m.toml "$target:$remote/"
    scp target/pi/lists/* "$target:$remote/lists/"
    ssh "$target" "uname -m; cat /proc/device-tree/model 2>/dev/null; echo; free -m | head -2"
    ;;
start)
    config=fenrir.pi.toml
    [[ "${3:-}" == 1m ]] && config=fenrir.pi-1m.toml
    # Startup time: from launch to the first answer on loopback.
    ssh "$target" "cd $remote && (nohup ./fenrir serve --config $config > fenrir.log 2>&1 &) &&
        start=\$(date +%s%N) &&
        until dig @127.0.0.1 -p 1053 +tries=1 +time=1 doubleclick.net A +short 2>/dev/null | grep -q .; do sleep 0.02; done &&
        echo \"startup to first answer: \$(( (\$(date +%s%N) - start) / 1000000 )) ms\" &&
        grep -E 'gravity loaded|forwarding' fenrir.log"
    ;;
stats)
    ssh "$target" 'pid=$(pgrep -f "fenrir serve") && ps -o pid,rss,vsz,etime,time -p "$pid" &&
        grep -E "VmRSS|VmHWM" /proc/"$pid"/status'
    ;;
stop)
    ssh "$target" 'pkill -f "fenrir serve" || true'
    ;;
*)
    echo "unknown command: $cmd" >&2
    exit 1
    ;;
esac
