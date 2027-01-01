#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 EF Mesh contributors.
"""The compat matrix's relay container (stdlib only, runs in efcompat-relay:1, never on the host).

Stock meshtasticd nodes each sit alone on an `internal` Docker network ("link" i, 10.239.<i>.0/24), so
their "Mesh via UDP" multicast can reach nothing but this relay: no host, no LAN, no internet.
The relay
  * receives every datagram a node multicasts (both groups: 224.0.0.69 for 2.6/2.7, 239.0.0.69 for
    2.8) and passes it to the host harness over one TCP connection (port 47000);
  * sends the datagrams the host hands back onto the link they are for, to both groups;
  * forwards TCP 4700+i to node i's phone API (10.239.<i>.10:4403), so the harness can configure it.
Frame on the TCP control stream, both ways: 0xEF, link (u8), length (u16 big-endian), datagram.
"""
import os
import select
import socket
import struct
import threading

GROUPS = ("224.0.0.69", "239.0.0.69")
PORT = 4403
LINKS = [int(x) for x in os.environ.get("LINKS", "0,1").split(",")]


def my_ip(i):
    return f"10.239.{i}.2"


def node_ip(i):
    return f"10.239.{i}.10"


def pipe(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [])
            for s in r:
                d = s.recv(65536)
                if not d:
                    return
                (b if s is a else a).sendall(d)
    except OSError:
        pass
    finally:
        a.close()
        b.close()


def api_forward(i):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 4700 + i))
    srv.listen(4)
    while True:
        c, _ = srv.accept()
        try:
            u = socket.create_connection((node_ip(i), 4403), timeout=5)
            u.settimeout(None)
        except OSError:
            c.close()
            continue
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()


def main():
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    rx.bind(("0.0.0.0", PORT))
    for i in LINKS:
        for g in GROUPS:
            rx.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(g) + socket.inet_aton(my_ip(i)))
    tx = {}
    for i in LINKS:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(my_ip(i)))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        s.bind((my_ip(i), 0))
        tx[i] = s
    src = {node_ip(i): i for i in LINKS}
    for i in LINKS:
        threading.Thread(target=api_forward, args=(i,), daemon=True).start()
    ctl = socket.socket()
    ctl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ctl.bind(("0.0.0.0", 47000))
    ctl.listen(1)
    print("relay ready", LINKS, flush=True)
    while True:
        host, _ = ctl.accept()
        buf = b""
        try:
            while True:
                r, _, _ = select.select([rx, host], [], [])
                if rx in r:
                    d, (ip, _) = rx.recvfrom(2048)
                    i = src.get(ip)
                    if i is not None:  # each node version sends to one group only
                        host.sendall(struct.pack(">BBH", 0xEF, i, len(d)) + d)
                if host in r:
                    d = host.recv(65536)
                    if not d:
                        break
                    buf += d
                    while len(buf) >= 4:
                        magic, i, n = struct.unpack(">BBH", buf[:4])
                        if magic != 0xEF:
                            raise ValueError("bad frame")
                        if len(buf) < 4 + n:
                            break
                        dgram, buf = buf[4:4 + n], buf[4 + n:]
                        if i in tx:
                            for g in GROUPS:
                                tx[i].sendto(dgram, (g, PORT))
        except (OSError, ValueError) as e:
            print("host link closed:", e, flush=True)
        finally:
            host.close()


if __name__ == "__main__":
    main()
