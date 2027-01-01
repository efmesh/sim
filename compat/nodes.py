# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 EF Mesh contributors.
"""Phone-API clients and node processes for the compat matrix (loopback only, no radio, no RF).

* EF nodes: efmesh-firmware ef27 macOS native meshtasticd, SimRadio, under efmesh-app's sim/ef/loopback.sb
  (outbound only to localhost, inbound only on localhost, no Bonjour), `EnableUDP: false`, nice 15.
* Stock nodes: the official meshtastic/meshtasticd Docker images, SimRadio, each alone on an `internal`
  Docker network with the relay container (compat/udprelay.py). 128 MB / 0.5 CPU each.
"""
from __future__ import annotations

import os
import random
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path

from meshtastic.protobuf import admin_pb2, channel_pb2, config_pb2, mesh_pb2, portnums_pb2

START1, START2 = 0x94, 0xC3
BROADCAST = 0xFFFFFFFF
PORT_TEXT, PORT_POS, PORT_NODEINFO, PORT_ADMIN = 1, 3, 4, 6
PORT_SIM = portnums_pb2.PortNum.SIMULATOR_APP


def new_id() -> int:
    return random.randint(1, 0x7FFFFFFF)


class Api:
    """One phone-API TCP client (stream framing 0x94 0xC3 + u16 BE length + FromRadio/ToRadio)."""

    def __init__(self, name: str, port: int, on_packet=None, on_proxy=None):
        self.name, self.port = name, port
        self.on_packet, self.on_proxy = on_packet, on_proxy
        self.sock: socket.socket | None = None
        self.lock = threading.Lock()
        self.rx: list[dict] = []          # decoded packets the node handed its phone (not SimRadio frames)
        self.msgs: list[mesh_pb2.FromRadio] = []
        self.proxy: list = []             # mqttClientProxyMessage
        self.alive = False
        self.my_num = 0
        self.gen = 0
        self.last_text = 0.0

    # -------------------------------------------------- connection
    def connect(self, timeout=60.0):
        t_end = time.time() + timeout
        while time.time() < t_end:
            try:
                s = socket.create_connection(("127.0.0.1", self.port), timeout=3)
                s.settimeout(None)
                self.sock, self.alive = s, True
                self.gen += 1
                threading.Thread(target=self._reader, args=(s, self.gen), daemon=True).start()
                if self.config(timeout=8):
                    return True
                self.close()
            except OSError:
                pass
            time.sleep(1)
        raise RuntimeError(f"{self.name}: no phone API on 127.0.0.1:{self.port}")

    def close(self):
        self.alive = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def _reader(self, s, gen):
        buf = b""
        try:
            while True:
                d = s.recv(65536)
                if not d:
                    break
                buf += d
                while len(buf) >= 4:
                    if buf[0] != START1 or buf[1] != START2:
                        buf = buf[1:]
                        continue
                    n = struct.unpack(">H", buf[2:4])[0]
                    if len(buf) < 4 + n:
                        break
                    raw, buf = buf[4:4 + n], buf[4 + n:]
                    try:
                        fr = mesh_pb2.FromRadio.FromString(raw)
                    except Exception:  # noqa: BLE001
                        continue
                    self._handle(fr)
        except OSError:
            pass
        if gen == self.gen:
            self.alive = False

    def _handle(self, fr):
        which = fr.WhichOneof("payload_variant")
        if which == "packet":
            mp = fr.packet
            if mp.WhichOneof("payload_variant") == "decoded" and mp.decoded.portnum == PORT_SIM:
                if self.on_packet:
                    self.on_packet(self.name, mp)
                return
            if mp.WhichOneof("payload_variant") == "decoded":
                with self.lock:
                    self.rx.append({"t": time.time(), "from": getattr(mp, "from"), "to": mp.to, "id": mp.id,
                                    "ch": mp.channel, "port": mp.decoded.portnum, "payload": mp.decoded.payload,
                                    "pki": mp.pki_encrypted, "hop_limit": mp.hop_limit, "hop_start": mp.hop_start,
                                    "request_id": mp.decoded.request_id, "relay_node": mp.relay_node})
            return
        if which == "mqttClientProxyMessage":
            with self.lock:
                self.proxy.append((time.time(), fr.mqttClientProxyMessage))
            if self.on_proxy:
                self.on_proxy(self.name, fr.mqttClientProxyMessage)
            return
        with self.lock:
            self.msgs.append(fr)

    def send(self, tr: mesh_pb2.ToRadio):
        b = tr.SerializeToString()
        s = self.sock
        if not s:
            raise OSError("not connected")
        s.sendall(bytes([START1, START2]) + struct.pack(">H", len(b)) + b)

    def heartbeat(self):
        try:
            self.send(mesh_pb2.ToRadio(heartbeat=mesh_pb2.Heartbeat()))
        except OSError:
            pass

    # -------------------------------------------------- config download
    def config(self, timeout=20.0):
        nonce = random.randint(1, 0x7FFFFFFF)
        with self.lock:
            self.msgs = []
        try:
            self.send(mesh_pb2.ToRadio(want_config_id=nonce))
        except OSError:
            return None
        t_end = time.time() + timeout
        while time.time() < t_end:
            with self.lock:
                done = any(m.WhichOneof("payload_variant") == "config_complete_id" and m.config_complete_id == nonce
                           for m in self.msgs)
                msgs = list(self.msgs)
            if done:
                break
            if not self.alive:
                return None
            time.sleep(0.1)
        else:
            return None
        out = {"channels": {}, "config": {}, "module": {}, "nodes": {}, "metadata": None}
        for m in msgs:
            w = m.WhichOneof("payload_variant")
            if w == "my_info":
                out["my_num"] = m.my_info.my_node_num
            elif w == "channel":
                out["channels"][m.channel.index] = m.channel
            elif w == "config":
                out["config"][m.config.WhichOneof("payload_variant")] = m.config
            elif w == "moduleConfig":
                out["module"][m.moduleConfig.WhichOneof("payload_variant")] = m.moduleConfig
            elif w == "node_info":
                out["nodes"][m.node_info.num] = m.node_info
            elif w == "metadata":
                out["metadata"] = m.metadata
        self.my_num = out.get("my_num", self.my_num)
        self.last_config = out
        return out

    # -------------------------------------------------- sending
    def packet(self, port, payload, to=BROADCAST, channel=0, want_ack=False, want_response=False, hop_limit=3,
               pki=False, pid=None) -> int:
        pid = pid or new_id()
        if port == PORT_TEXT:   # PhoneAPI refuses a second text within 2 s ("Rate limit portnum 1", 2.8)
            wait = self.last_text + 2.6 - time.time()
            if wait > 0:
                time.sleep(wait)
            self.last_text = time.time()
        mp = mesh_pb2.MeshPacket(to=to, id=pid, channel=channel, want_ack=want_ack, hop_limit=hop_limit,
                                 decoded=mesh_pb2.Data(portnum=port, payload=payload, want_response=want_response))
        if pki:
            mp.pki_encrypted = True
        self.send(mesh_pb2.ToRadio(packet=mp))
        return pid

    def text(self, text, channel=0, to=BROADCAST, want_ack=False, hop_limit=3) -> int:
        # the apps set hop_limit from the node's LoRa config (3 here); 0 would go out as a zero-hop packet
        return self.packet(PORT_TEXT, text.encode(), to=to, channel=channel, want_ack=want_ack, hop_limit=hop_limit)

    def admin(self, msg: admin_pb2.AdminMessage):
        self.packet(PORT_ADMIN, msg.SerializeToString(), to=self.my_num, want_response=False)

    def set_channel(self, index, name, psk, precision=0, role=channel_pb2.Channel.Role.SECONDARY, uplink=False):
        ch = channel_pb2.Channel(index=index, role=role, settings=channel_pb2.ChannelSettings(
            name=name, psk=psk, uplink_enabled=uplink, module_settings=channel_pb2.ModuleSettings(position_precision=precision)))
        self.admin(admin_pb2.AdminMessage(set_channel=ch))

    def wait_rx(self, pred, timeout) -> dict | None:
        t_end = time.time() + timeout
        while time.time() < t_end:
            with self.lock:
                for r in self.rx:
                    if pred(r):
                        return r
            time.sleep(0.1)
        return None

    def await_reboot(self, timeout=30.0):
        """A write that needs a restart: wait for the socket to drop, then reconnect and re-download."""
        t_end = time.time() + 15
        while self.alive and time.time() < t_end:
            time.sleep(0.2)
        self.close()
        time.sleep(2)
        self.connect(timeout=timeout)


# ------------------------------------------------------------------ processes
class EfProc:
    def __init__(self, name, idx, binary: Path, app: Path, base: Path):
        self.name, self.idx, self.bin, self.app = name, idx, binary, app
        self.dir = base / name
        self.port = 4470 + idx
        self.proc: subprocess.Popen | None = None

    def start(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)
        (self.dir / "fs").mkdir(parents=True)
        mac = "02:EF:CC:00:00:%02X" % self.idx
        self.log = open(self.dir / "log", "w")
        self.proc = subprocess.Popen(
            ["nice", "-n", "15", "sandbox-exec", "-f", str(self.app / "sim/ef/loopback.sb"), str(self.bin), "-c",
             str(self.app / "sim/ef/node.yaml"), "-p", str(self.port), "-h", mac, f"--fsdir={self.dir / 'fs'}"],
            stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)

    def logtext(self):
        return (self.dir / "log").read_text(errors="replace")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None


STOCK_YAML = """Lora:
  Module: sim
General:
  MaxNodes: 50
  MaxMessageQueue: 400
  MACAddress: {mac}
Logging:
  LogLevel: debug
"""


def docker(*args, check=True, capture=True):
    return subprocess.run(["docker", *args], check=check, capture_output=capture, text=True)


class Links:
    """The relay container and its per-node internal networks (created once per run)."""
    NETS = ("efcompat-l0", "efcompat-l1")
    EXT = "efcompat-ext"
    RELAY = "efcompat-relay"

    def __init__(self, here: Path):
        self.here = here

    def up(self):
        self.down()
        docker("build", "-q", "-t", "efcompat-relay:1", "-f", str(self.here / "relay/Dockerfile"), str(self.here))
        for i, n in enumerate(self.NETS):
            docker("network", "create", "--internal", "--subnet", f"10.239.{i}.0/24", n)
        docker("network", "create", "--subnet", "10.239.200.0/24", self.EXT)
        docker("create", "--name", self.RELAY, "--network", self.EXT, "--memory", "64m", "--cpus", "0.5",
               "-e", "LINKS=0,1", "-p", "127.0.0.1:47000:47000", "-p", "127.0.0.1:4700:4700", "-p", "127.0.0.1:4701:4701",
               "efcompat-relay:1")
        for i, n in enumerate(self.NETS):
            docker("network", "connect", "--ip", f"10.239.{i}.2", n, self.RELAY)
        docker("start", self.RELAY)
        t_end = time.time() + 20
        while time.time() < t_end:
            if "relay ready" in docker("logs", self.RELAY).stdout:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("relay did not start")
        while time.time() < t_end + 20:   # Colima publishes the port a moment after the container starts
            try:
                s = socket.create_connection(("127.0.0.1", 47000), timeout=3)
                s.settimeout(None)
                self.sock = s
                return s
            except OSError:
                pass
            time.sleep(0.5)
        raise RuntimeError("relay port not reachable")

    def down(self):
        docker("rm", "-f", self.RELAY, check=False)
        for n in (*self.NETS, self.EXT):
            docker("network", "rm", n, check=False)


class StockProc:
    def __init__(self, name, link: int, image: str, base: Path):
        self.name, self.link, self.image = name, link, image
        self.container = f"efcompat-{name.lower()}"
        self.port = 4700 + link
        self.dir = base / name

    def start(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)
        self.dir.mkdir(parents=True)
        # The node number is the MAC's last 4 bytes up to 2.7.15. 00:00:00:0N is below NUM_RESERVED, and firmware then
        # picks a "random" number from the same unseeded generator on every container: Sa and Sb came out as one
        # node 0x19478613 (2.6.11, 2.7.15) and PKI between them and EF broke. Keep the high bytes non-zero.
        (self.dir / "config.yaml").write_text(STOCK_YAML.format(mac="02:5C:5C:00:00:%02X" % (self.link + 1)))
        docker("rm", "-f", self.container, check=False)
        binpath = docker("run", "--rm", "--entrypoint", "sh", self.image, "-c", "command -v meshtasticd").stdout.strip()
        # An internal network has no default route, so the multicast group needs one of its own (else the
        # node's UDP join and sends fail with "network unreachable"). NET_ADMIN only for that route.
        docker("run", "-d", "--name", self.container, "--network", Links.NETS[self.link], "--ip", f"10.239.{self.link}.10",
               "--memory", "128m", "--memory-swap", "128m", "--cpus", "0.5", "--cap-add", "NET_ADMIN",
               "-v", f"{self.dir / 'config.yaml'}:/etc/meshtasticd/config.yaml:ro", "--entrypoint", "sh", self.image, "-c",
               f"ip route add 224.0.0.0/4 dev eth0 && exec {binpath} -c /etc/meshtasticd/config.yaml --fsdir=/var/lib/meshtasticd")

    def logtext(self):
        r = docker("logs", self.container, check=False)
        return (r.stdout or "") + (r.stderr or "")

    def stop(self):
        try:
            (self.dir / "log").write_text(self.logtext())
        except OSError:
            pass
        docker("rm", "-f", self.container, check=False)
