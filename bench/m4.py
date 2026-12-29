#!/usr/bin/env python3
"""Opt-in native M4 load check. Serve the M4 demo once and wait for its lists first:

    target/release/fenrir serve --config deploy/fenrir.m4.toml &
    target/release/fenrir gravity update --config deploy/fenrir.m4.toml; kill %1

Copies only managed state/gravity into a private temporary directory. Uses a loopback
fake upstream, never sends benchmark DNS traffic to the internet. Rate limiting is
explicitly disabled ONLY in the generated benchmark config. Requires Python 3 + dnsperf.
"""
import argparse
import pathlib
import re
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time


def packet(name):
    return (b"\x12\x34\x01\x00\x00\x01" + b"\0" * 6
            + b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
            + b"\0" + struct.pack("!HH", 1, 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--qps", type=int, default=1000)
    parser.add_argument("--seconds", type=int, default=5)
    args = parser.parse_args()
    if not (1 <= args.qps <= 100000 and 1 <= args.seconds <= 60):
        parser.error("qps must be 1..100000 and seconds 1..60")
    root = pathlib.Path(__file__).resolve().parent.parent
    source = root / "target/fenrir-m4-demo"
    binary = root / "target/release/fenrir"
    if not (source / "gravity.bin").exists():
        parser.error("serve deploy/fenrir.m4.toml first, see --help")
    with tempfile.TemporaryDirectory(prefix="fenrir-m4-bench-") as temporary:
        data = pathlib.Path(temporary)
        with sqlite3.connect(f"file:{source / 'fenrir.db'}?mode=ro", uri=True) as original:
            with sqlite3.connect(data / "fenrir.db") as destination:
                original.backup(destination)
        (data / "gravity.bin").write_bytes((source / "gravity.bin").read_bytes())
        fake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        fake.bind(("127.0.0.1", 0))
        fake.settimeout(.1)
        running = threading.Event()
        running.set()
        exchanges = [0]

        def upstream():
            while running.is_set():
                try:
                    query, peer = fake.recvfrom(4096)
                except TimeoutError:
                    continue
                at = 12
                while at < len(query) and 0 < query[at] <= 63:
                    at += 1 + query[at]
                if at + 5 > len(query) or query[at] != 0:
                    continue
                exchanges[0] += 1
                answer = (query[:2] + b"\x81\x80\x00\x01\x00\x01\0\0\0\0"
                          + query[12:at + 5] + b"\xc0\x0c\x00\x01\x00\x01"
                          + struct.pack("!IH", 300, 4) + bytes([192, 0, 2, 1]))
                fake.sendto(answer, peer)

        thread = threading.Thread(target=upstream)
        thread.start()
        reservation = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        reservation.close()
        with socket.create_server(("127.0.0.1", 0)) as reservation:
            api_port = reservation.getsockname()[1]
        config = data / "bench.toml"
        config.write_text(f"[server]\nlisten=['127.0.0.1:{port}']\nrate_count=0\n"
                          f"[api]\nport={api_port}\n[storage]\ndata_dir='{data}'\n[upstream]\n"
                          f"servers=['127.0.0.1:{fake.getsockname()[1]}']\n")
        log = (data / "serve.log").open("w")
        process = None
        try:
            process = subprocess.Popen([str(binary), "serve", "--config", str(config)], stdout=log, stderr=log)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(.1)
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError("daemon failed: " + (data / "serve.log").read_text())
                    client.sendto(packet("local.test"), ("127.0.0.1", port))
                    try:
                        client.recvfrom(4096)
                        break
                    except TimeoutError:
                        time.sleep(.02)
                else:
                    raise RuntimeError("daemon startup timed out")
            print("RATE LIMIT DISABLED ONLY FOR THIS PRIVATE BENCHMARK; query log enabled", flush=True)
            print("RSS before (KiB):", subprocess.check_output(["ps", "-o", "rss=", "-p", str(process.pid)], text=True).strip(), flush=True)
            for name in ["blocked.test", "local.test", "cache-bench.test"]:
                queries = data / "queries.txt"
                queries.write_text(name + " A\n")
                result = subprocess.run(["dnsperf", "-s", "127.0.0.1", "-p", str(port), "-d", str(queries),
                                         "-l", str(args.seconds), "-Q", str(args.qps)], capture_output=True, text=True,
                                        timeout=args.seconds + 10, check=True)
                print(name + "\n" + result.stdout, flush=True)
                assert re.search(r"Queries lost:\s+0\s+\(0", result.stdout), "DNS query loss"
                assert re.search(r"Response codes:\s+NOERROR \d+ \(100.00%\)", result.stdout), "unexpected DNS status"
            print("RSS after (KiB):", subprocess.check_output(["ps", "-o", "rss=", "-p", str(process.pid)], text=True).strip(), flush=True)
            assert exchanges[0] == 1, f"cache leaked {exchanges[0]} upstream exchanges"
        finally:
            if process is not None and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            log.close()
            running.clear()
            thread.join(timeout=2)
            fake.close()
        assert process.returncode == 0, (data / "serve.log").read_text()
        with sqlite3.connect(data / "queries.db") as db:
            print("Durable rows by status:", db.execute("select status,count(*) from queries group by status").fetchall())
        print("Upstream exchanges:", exchanges[0])
        print("Shutdown counters:", (data / "serve.log").read_text().splitlines()[-1])


if __name__ == "__main__":
    main()
