#!/usr/bin/env python3
"""M5 load check, run as root on the machine that runs the Fenrir service (needs dnsperf).

    sudo python3 m5.py flood     DNS latency while 16 connections hammer the API, and without
    sudo python3 m5.py history   fill a day of the query log with 3 million rows, then search it

`flood` needs `rate_count = 0` in [server]: dnsperf is one client. `history` stops the service
and adds rows to its real query log, so use a test machine.
"""
import http.client
import json
import random
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

DATA = "/var/lib/fenrir"


def api(path, connection=None):
    connection = connection or http.client.HTTPConnection("127.0.0.1", 8053)
    token = open(f"{DATA}/cli.token").read()
    connection.request("GET", path, headers={"Authorization": f"Bearer {token}"})
    reply = connection.getresponse()
    return reply.status, reply.read()


def rss():
    pid = subprocess.check_output(["pidof", "fenrir"], text=True).strip()
    return re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid}/status").read())[1]


def dnsperf(name, qps, seconds=10):
    with tempfile.NamedTemporaryFile("w") as queries:
        queries.write(f"{name} A\n")
        queries.flush()
        out = subprocess.check_output(["dnsperf", "-s", "127.0.0.1", "-d", queries.name, "-l", str(seconds),
                                       "-Q", str(qps), "-O", "latency-histogram"], text=True)
    lost = re.search(r"Queries lost:\s+(\d+)", out)[1]
    codes = re.search(r"Response codes:\s+(.*)", out)[1]
    latency = re.search(r"Average Latency \(s\):\s+(.*)", out)[1]
    print(f"  {name:18} {qps} qps: lost {lost}, {codes}, average {latency}, RSS {rss()} KiB")


def flood():
    running, answers = True, {}

    def client():
        while running:
            try:
                connection = http.client.HTTPConnection("127.0.0.1", 8053, timeout=60)
                while running:
                    path = random.choice(["/api/status", "/api/log?limit=1000", "/api/state", "/api/history"])
                    status, _ = api(path, connection)
                    answers[status] = answers.get(status, 0) + 1
            except (OSError, http.client.HTTPException):
                answers["closed"] = answers.get("closed", 0) + 1

    print("API idle")
    for name in ["doubleclick.net", "example.com"]:
        dnsperf(name, 5000)
    threads = [threading.Thread(target=client) for _ in range(16)]
    for thread in threads:
        thread.start()
    print("API flooded")
    for name in ["doubleclick.net", "example.com"]:
        dnsperf(name, 5000)
    running = False
    for thread in threads:
        thread.join()
    print("  API answers by status:", answers)


def history():
    subprocess.check_call(["systemctl", "stop", "fenrir"])
    now, rows = int(time.time() * 1000), 3_000_000
    with sqlite3.connect(f"{DATA}/queries.db") as db:
        db.executemany(
            "INSERT INTO queries(at_ms,client,domain,qtype,status,rcode,upstream,duration_us,protocol)"
            " VALUES(?,?,?,1,?,0,NULL,50,0)",
            ((now - 86_000_000 + i * 28, f"192.168.1.{i % 50}", f"host{i % 9999}.example.com", i % 3)
             for i in range(rows)))
    subprocess.check_call(["chown", "-R", "fenrir:", DATA])
    subprocess.check_call(["systemctl", "start", "fenrir"])
    time.sleep(1)
    for query in ["domain=host77.", "client=192.168.1.7&blocked=true&limit=100", "domain=nowhere"]:
        start = time.time()
        _, body = api(f"/api/history?{query}")
        page = json.loads(body)
        print(f"  {query}: {len(page['events'])} rows, complete={page['complete']}, {time.time() - start:.2f} s")


if __name__ == "__main__":
    {"flood": flood, "history": history}[sys.argv[1]]()
