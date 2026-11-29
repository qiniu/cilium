# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
"""One-way numbered UDP test traffic. No second control flow to load-balance."""

import collections
import json
import os
import selectors
import socket
import sys
import time


def server():
    sel = selectors.DefaultSelector()
    for port in (9000, 9001):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("", port))
        sel.register(sock, selectors.EVENT_READ)
    totals = collections.Counter()
    last = 0
    while True:
        for key, _ in sel.select(0.1):
            packet = key.fileobj.recv(2048)
            if packet.startswith(b"vq:"):
                totals[packet.split(b"\0", 1)[0][3:].decode()] += len(packet)
        if time.monotonic() - last >= 0.25:
            with open("/tmp/vip-stats.new", "w") as f:
                json.dump(totals, f)
            os.replace("/tmp/vip-stats.new", "/tmp/vip-stats")
            last = time.monotonic()


def send(vip, port, tag, mbps, start, duration):
    # Multiple source ports allow kube-proxy to select more than one backend.
    sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(16)]
    pkt = ("vq:" + tag).encode().ljust(1200, b"\0")
    outside = ("vq:other-" + tag).encode().ljust(1200, b"\0")
    start = float(start)
    duration = float(duration)
    interval = 8 * len(pkt) / (float(mbps) * 1e6)
    if time.time() >= start:
        raise ValueError("client missed start barrier")
    time.sleep(start - time.time())
    t = time.monotonic()
    sent = 0
    # Drain initial burst and keep sending past the final kernel sample.
    while time.monotonic() - t < duration + 6:
        data = pkt if start + 3 <= time.time() < start + 3 + duration else outside
        for _ in range(4):
            sockets[sent % len(sockets)].sendto(data, (vip, int(port)))
            sent += 1
        delay = t + sent * interval - time.monotonic()
        if delay > 0:
            time.sleep(delay)
    print(tag, "offered Mbps", sent * len(pkt) * 8 / (duration + 6) / 1e6)


if sys.argv[1] == "server":
    server()
else:
    send(*sys.argv[2:])
