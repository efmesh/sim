#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 EF Mesh contributors.
"""EF firmware x stock Meshtastic compatibility matrix, on simulated radios (loopback only, no RF).

Per stock version four nodes stand in a line, each hearing only its neighbours:

        EFb  ---  Sa  ---  EFa  ---  Sb          EF = efmesh-firmware ef27 (macOS native build)
                                                  S  = official meshtastic/meshtasticd image of that version

The air is this script. Every packet crosses it as LoRa bytes (compat/wire.py: 16-byte header + ciphertext),
so a node only receives what a radio could have carried, and every receiver decrypts for itself:
  * stock 2.6+  transmit and receive over "Mesh via UDP" (the encrypted MeshPacket, exactly what they'd hand
    their LoRa chip) inside an `internal` Docker network shared only with the relay (compat/udprelay.py);
  * EF nodes    hand every transmission to their API as a SimRadio frame. PKI DMs and unknown-channel relays
    come out as the firmware's own ciphertext; channel packets come out decoded and are re-encrypted here
    with the node's own channel key (checked byte for byte against the firmware's own ciphertext in its
    MQTT-proxy uplinks: "fidelity" in the report). They receive through SimRadio as ciphertext and decrypt
    it themselves (SimRadio::unpackAndReceive, UNKNOWN_APP sentinel);
  * stock 2.5   has no UDP mesh and an old SimRadio that only takes plaintext, so its side of the air is
    decrypted here with ITS channel table (hash + successful decode, as Router::perhapsDecode does) and PKI
    DMs to it cannot be carried: reported as n/t, the channel checks are still meaningful in one direction.

Run: compat/run.sh (takes the shared sim lock, waits for load < 12, nice).  Results: out/compat/matrix.json,
out/compat/matrix.md, node logs in out/compat/nodes/.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import struct
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from meshtastic.protobuf import admin_pb2, config_pb2, mesh_pb2, mqtt_pb2  # noqa: E402

import nodes  # noqa: E402
import wire  # noqa: E402
from nodes import BROADCAST, PORT_NODEINFO, PORT_POS, PORT_TEXT  # noqa: E402

ROOT = HERE.parent
OUT = ROOT / "out" / "compat"
EF_BIN = Path(os.environ.get("EF_MESHTASTICD", Path.home() / "code/efmesh-firmware/.pio/build/native-macos/meshtasticd"))
APP = Path(os.environ.get("EFMESH_APP_DIR", Path.home() / "code/efmesh-app"))

# version label, image, transport. Images are the official builds of the GitHub releases named in COMPATIBILITY.md.
VERSIONS = [
    ("2.5.20", "meshtastic/meshtasticd:2.5.20.4c97351-alpine", "tap"),
    ("2.6.11", "meshtastic/meshtasticd:2.6.11.60ec05e-alpine", "udp"),
    ("2.7.15", "meshtastic/meshtasticd:2.7.15.d18f3f7-alpine", "udp"),
    ("2.7.26", "meshtastic/meshtasticd:2.7.26.54e0d8d-alpine", "udp"),
    ("2.8.4", "meshtastic/meshtasticd:2.8.4.f14ced3-alpha-alpine", "udp"),
]

# Channel keys for the run (fixed test values, not any real squad). forest-chat is the EF public key, baked.
FOREST = bytes.fromhex("a14d375bd6fcb34be92f42238412081d9b6e5bfb07ba2dd00e19a568e2df9649")
SQUAD = bytes(range(0x10, 0x30))          # "trail-crew": the squad both sides joined from one invite
EF_ONLY = bytes(range(0x40, 0x60))        # a channel only the EF nodes have
STOCK_ONLY = bytes(range(0x70, 0x90))     # a channel only the stock nodes have
LINE = ["EFb", "Sa", "EFa", "Sb"]
LINKS = {"EFb": ["Sa"], "Sa": ["EFb", "EFa"], "EFa": ["Sa", "Sb"], "Sb": ["EFa"]}
POS = {"EFa": (435245678, -863661234), "Sa": (435301234, -863700000)}


class Air:
    def __init__(self, transport: str):
        self.transport = transport
        self.api: dict[str, nodes.Api] = {}
        self.kind: dict[str, str] = {}
        self.link_of: dict[str, int] = {}
        self.tables: dict[str, dict[int, tuple[str, bytes]]] = {}
        self.lock = threading.Lock()
        self.frames: list[dict] = []
        self.reenc: dict[tuple[int, int], bytes] = {}
        self.fidelity = {"match": 0, "mismatch": 0, "examples": []}
        self.proxied: list = []
        self.counts = {"udp_in": 0, "tap_in": 0, "carried": 0, "reencrypted": 0, "to_ef": 0, "to_udp": 0,
                       "to_tap": 0, "undeliverable": 0}
        self.running = False
        self.relay: socket.socket | None = None

    def set_table(self, name, cfg):
        t = {}
        for i, ch in cfg["channels"].items():
            if ch.role != 0:
                t[i] = (wire.name_of(ch.settings.name), wire.key_of(ch.settings.psk))
        self.tables[name] = t

    # ---------------------------------------------- ingress
    def on_tap(self, name, mp):
        if not self.running or self.kind.get(name) == "udp":
            return                     # a UDP node's SimRadio frames are only its own echo; UDP is its air
        try:
            inner, carried = wire.sim_frame_to_packet(mp)
            if carried:
                enc = inner
                self.counts["carried"] += 1
            else:
                nm, key = self.tables[name][inner.channel]
                enc = mesh_pb2.MeshPacket()
                enc.CopyFrom(inner)
                enc.encrypted = wire.encrypt_data(inner.decoded, key, getattr(inner, "from"), inner.id)
                enc.channel = wire.chash(nm, key)
                self.counts["reencrypted"] += 1
                with self.lock:
                    self.reenc[(getattr(inner, "from"), inner.id)] = enc.encrypted
            frame = wire.to_lora(enc)
        except Exception as e:  # noqa: BLE001
            self.counts["undeliverable"] += 1
            self._log(name, None, f"tap frame not carried: {e!r}")
            return
        self.counts["tap_in"] += 1
        self.deliver(name, frame, inner if not carried else None)

    def on_udp(self, link, datagram):
        name = next((n for n, l in self.link_of.items() if l == link), None)
        if not self.running or name is None:
            return
        try:
            mp = mesh_pb2.MeshPacket.FromString(datagram)
            frame = wire.to_lora(mp)
        except Exception as e:  # noqa: BLE001
            self._log(name, None, f"udp datagram not carried: {e!r}")
            return
        self.counts["udp_in"] += 1
        self.deliver(name, frame, None)

    def on_proxy(self, name, pm):
        """EF MQTT-proxy uplink: the firmware's own ciphertext of its own channel packets."""
        if not pm.data:
            return
        try:
            env = mqtt_pb2.ServiceEnvelope.FromString(pm.data)
        except Exception:  # noqa: BLE001
            return
        p = env.packet
        if p.WhichOneof("payload_variant") != "encrypted":
            return
        if getattr(p, "from") != self.api[name].my_num:
            return     # only its own packets: a relay may legally change what it forwards (see COMPATIBILITY.md)
        with self.lock:   # compared at the end (the tap frame of this packet arrives later, on this same socket)
            self.proxied.append((name, getattr(p, "from"), p.id, p.encrypted))

    def fidelity_check(self):
        with self.lock:
            for name, frm, pid, ct in self.proxied:
                mine = self.reenc.get((frm, pid))
                if mine is None:
                    continue
                ok = mine == ct
                self.fidelity["match" if ok else "mismatch"] += 1
                if not ok and len(self.fidelity["examples"]) < 3:
                    self.fidelity["examples"].append({"node": name, "id": pid, "fw": ct.hex(), "air": mine.hex()})

    # ---------------------------------------------- the air
    def deliver(self, sender, frame, decoded_hint):
        hdr = wire.from_lora(frame)
        rec = {"t": time.time(), "tx": sender, "from": getattr(hdr, "from"), "to": hdr.to, "id": hdr.id,
               "hash": hdr.channel, "hop_limit": hdr.hop_limit, "hop_start": hdr.hop_start, "relay": hdr.relay_node,
               "next_hop": hdr.next_hop, "len": len(frame), "rx": []}
        for r in LINKS.get(sender, []):
            if r not in self.api:
                continue
            k = self.kind[r]
            mp = wire.from_lora(frame)
            try:
                if k == "ef":
                    self.api[r].send(mesh_pb2.ToRadio(packet=wire.sim_inject(mp)))
                    self.counts["to_ef"] += 1
                elif k == "udp":
                    self._relay_send(self.link_of[r], mp.SerializeToString())
                    self.counts["to_udp"] += 1
                else:  # stock 2.5: plaintext on the receiver's own index, only if IT can decrypt
                    got = None
                    for idx, (nm, key) in self.tables[r].items():
                        if wire.chash(nm, key) == mp.channel and mp.channel != 0:
                            d = wire.try_decrypt(mp.encrypted, key, getattr(mp, "from"), mp.id)
                            if d is not None:
                                got = (idx, d)
                                break
                    if got is None:
                        self.counts["undeliverable"] += 1
                        rec["rx"].append(r + ":x")
                        continue
                    mp.decoded.CopyFrom(got[1])
                    self.api[r].send(mesh_pb2.ToRadio(packet=wire.sim_inject_decoded(mp, got[0])))
                    self.counts["to_tap"] += 1
                rec["rx"].append(r)
            except OSError:
                rec["rx"].append(r + ":down")
        with self.lock:
            self.frames.append(rec)

    def _relay_send(self, link, dgram):
        with self.lock:
            self.relay.sendall(struct.pack(">BBH", 0xEF, link, len(dgram)) + dgram)

    def _log(self, name, _x, msg):
        with self.lock:
            self.frames.append({"t": time.time(), "tx": name, "note": msg})

    def frames_of(self, frm, pid):
        with self.lock:
            return [f for f in self.frames if f.get("from") == frm and f.get("id") == pid]


# ================================================================== the run for one version
class Run:
    def __init__(self, label, image, transport, base):
        self.label, self.image, self.transport = label, image, transport
        self.base = base
        self.results: list[dict] = []
        self.notes: list[str] = []

    def check(self, test, direction, ok, detail=""):
        st = ok if isinstance(ok, str) else ("PASS" if ok is True else ("FAIL" if ok is False else "N/T"))
        self.results.append({"test": test, "dir": direction, "result": st, "detail": detail})
        print(f"  {st:4} {test:<28} {direction:<14} {detail}", flush=True)

    def note(self, msg):
        self.notes.append(msg)
        print(f"  NOTE {msg}", flush=True)

    def start(self):
        air = self.air = Air(self.transport)
        air.relay = self.air_relay
        CURRENT["air"] = air
        self.procs = {}
        for i, n in enumerate(("EFa", "EFb")):
            p = nodes.EfProc(n, i + 1, EF_BIN, APP, self.base)
            p.start()
            self.procs[n] = p
            air.kind[n] = "ef"
        for i, n in enumerate(("Sa", "Sb")):
            p = nodes.StockProc(n, i, self.image, self.base)
            p.start()
            self.procs[n] = p
            air.kind[n] = self.transport
            air.link_of[n] = i
        for n, p in self.procs.items():
            a = nodes.Api(n, p.port, on_packet=air.on_tap, on_proxy=air.on_proxy if air.kind[n] == "ef" else None)
            a.connect(90)
            air.api[n] = a

    def stop(self):
        self.air.running = False
        for a in self.air.api.values():
            a.close()
        for p in self.procs.values():
            p.stop()

    # ---------------------------------------------- setup
    def setup_stock(self, n):
        a = self.air.api[n]
        cfg = a.last_config
        lora = config_pb2.Config.LoRaConfig()
        lora.CopyFrom(cfg["config"]["lora"].lora)
        lora.region = config_pb2.Config.LoRaConfig.RegionCode.US
        lora.use_preset = True
        lora.modem_preset = config_pb2.Config.LoRaConfig.ModemPreset.MEDIUM_FAST
        lora.hop_limit = 3
        lora.tx_enabled = True
        a.admin(admin_pb2.AdminMessage(begin_edit_settings=True))
        a.admin(admin_pb2.AdminMessage(set_config=config_pb2.Config(lora=lora)))
        if self.transport == "udp":
            net = config_pb2.Config.NetworkConfig()
            net.CopyFrom(cfg["config"]["network"].network)
            net.enabled_protocols = 1      # UDP_BROADCAST ("Mesh via UDP")
            a.admin(admin_pb2.AdminMessage(set_config=config_pb2.Config(network=net)))
        a.admin(admin_pb2.AdminMessage(commit_edit_settings=True))
        a.await_reboot(60)

    def setup_channels(self):
        # A stock user who joined the EF squad from its invite and added forest-chat: the public primary stays
        # the stock default. EF nodes keep their baked layout; the squad replaces the sample squad on slot 1.
        for n in ("Sa", "Sb"):
            a = self.air.api[n]
            a.set_channel(1, "trail-crew", SQUAD, precision=32)
            a.set_channel(2, "forest-chat", FOREST, precision=19)
            a.set_channel(3, "stock-only", STOCK_ONLY, precision=0)
        for n in ("EFa", "EFb"):
            a = self.air.api[n]
            a.set_channel(1, "trail-crew", SQUAD, precision=32)
            a.set_channel(3, "ef-only", EF_ONLY, precision=0)
        time.sleep(2)
        for n, a in self.air.api.items():
            cfg = a.config(20)
            self.air.set_table(n, cfg)

    # ---------------------------------------------- helpers
    def nums(self):
        return {n: a.my_num for n, a in self.air.api.items()}

    def text_test(self, test, src, dst, ch, hops=None, expect=True, note_hops=False, hop_limit=3):
        a, b = self.air.api[src], self.air.api[dst]
        msg = f"{test}:{src}->{dst}:{time.time():.3f}"
        pid = a.text(msg, channel=ch, hop_limit=hop_limit)
        r = b.wait_rx(lambda r: r["port"] == PORT_TEXT and r["payload"] == msg.encode(), 20 if expect else 12)
        det = ""
        if r:
            det = f"ch {r['ch']}, hops {r['hop_start'] - r['hop_limit']} (limit {r['hop_limit']}/start {r['hop_start']})"
        if expect:
            ok = r is not None and (hops is None or r["hop_start"] - r["hop_limit"] == hops)
        else:
            ok = r is None
            det = det or "not received (as expected)"
        self.check(test, f"{src}->{dst}", ok, det or "not received")
        return r

    def dm_test(self, test, src, dst, want_pki):
        a, b = self.air.api[src], self.air.api[dst]
        msg = f"{test}:{src}->{dst}:{time.time():.3f}"
        rx_pat = re.compile(r"Rejecting legacy DM")
        rx0 = len(rx_pat.findall(self.procs[dst].logtext()))
        a.text(msg, channel=0, to=b.my_num, want_ack=True)
        r = b.wait_rx(lambda r: r["port"] == PORT_TEXT and r["payload"] == msg.encode(), 25)
        if r is None:
            rejected = len(rx_pat.findall(self.procs[dst].logtext())) > rx0
            if rejected and src.startswith("S") and self.label.split(".")[:2] in (["2", "5"], ["2", "6"]):
                # Router.cpp up to 2.6: "Don't use PKC with simulator" (radioType != SIM_RADIO). A real 2.5/2.6 radio
                # sends this DM with PKI; on a simulated radio it goes out legacy and EF (>= 2.7.15 rule) drops it.
                self.check(test, f"{src}->{dst}", None, "stock <= 2.6 never uses PKI on a simulated radio (sim limit)")
            else:
                self.check(test, f"{src}->{dst}", False, "not received")
            return None
        ok = bool(r["pki"]) == want_pki
        # the sender's ack (routing reply) back: proves the reverse path/next-hop too
        ack = a.wait_rx(lambda x: x["port"] == 5 and x["from"] == b.my_num, 15)
        self.check(test, f"{src}->{dst}", ok, f"pki_encrypted={r['pki']}, ack {'back' if ack else 'missing'}")
        return r

    def dm_before_key(self, src, dst):
        """First DM before a key exchange. Outcomes seen in practice (all upstream rules, not EF changes):
        sender >= 2.7.26 refuses to send a legacy DM without the key; receiver >= 2.7.15 drops a legacy text DM
        ("Rejecting legacy DM"); a sender that already has the key sends PKI."""
        a, b = self.air.api[src], self.air.api[dst]
        tx_pat = re.compile(r"refuse legacy DM|refusing to send legacy DM")
        rx_pat = re.compile(r"Rejecting legacy DM")
        uk_pat = re.compile(r"PKI packet from unknown node")
        tx0 = len(tx_pat.findall(self.procs[src].logtext()))
        rx0 = len(rx_pat.findall(self.procs[dst].logtext()))
        uk0 = len(uk_pat.findall(self.procs[dst].logtext()))
        msg = f"dm_before_key:{src}->{dst}:{time.time():.3f}"
        pid = a.text(msg, channel=0, to=b.my_num, want_ack=True)
        r = b.wait_rx(lambda r: r["port"] == PORT_TEXT and r["payload"] == msg.encode(), 20)
        refused = len(tx_pat.findall(self.procs[src].logtext())) > tx0
        rejected = len(rx_pat.findall(self.procs[dst].logtext())) > rx0
        unknown = len(uk_pat.findall(self.procs[dst].logtext())) > uk0
        pki_on_air = any(f.get("hash") == 0 for f in self.air.frames_of(a.my_num, pid))
        t, d = "dm_before_key_exchange", f"{src}->{dst}"
        if r is not None:
            self.check(t, d, True, "legacy (channel-encrypted) DM delivered" if not r["pki"] else "delivered PKI (key already learned)")
        elif refused:
            self.check(t, d, "KNOWN", "sender refuses a legacy DM until it has the key (stock >= 2.7.26 too)")
        elif rejected:
            self.check(t, d, "KNOWN", "receiver drops a legacy text DM: 'Rejecting legacy DM' (stock >= 2.7.15 too)")
        elif unknown:
            self.check(t, d, "KNOWN", "sent PKI, but the receiver has no key for the sender yet: it answers PKI_UNKNOWN_PUBKEY "
                       "and the nodes swap NodeInfo (upstream rule)")
        elif pki_on_air and self.air.kind[dst] == "tap":
            self.check(t, d, None, "sent PKI (key already learned); 2.5 SimRadio can't take ciphertext (sim limit)")
        else:
            self.check(t, d, False, "lost: not refused by the sender, not rejected by the receiver, not received")

    def exchange_keys(self, x, y, timeout=100):
        """Ask for NodeInfo both ways the way the apps do (NODEINFO_APP with our own User, want_response) until each
        node's DB holds the other's public key. Returns seconds taken or None."""
        A = self.air.api
        t0 = time.time()
        while time.time() - t0 < timeout:
            for src, dst in ((x, y), (y, x)):
                cfg = A[src].config(20) or {}
                me = cfg.get("nodes", {}).get(A[src].my_num)
                user = mesh_pb2.User()
                if me:
                    user.CopyFrom(me.user)
                sec = cfg.get("config", {}).get("security")
                if sec is not None and len(sec.security.public_key) == 32:
                    if user.public_key and user.public_key != sec.security.public_key:
                        self.note(f"{src}: own node-DB entry holds a different public key than config.security")
                    user.public_key = sec.security.public_key   # the key the node really decrypts with
                A[src].packet(PORT_NODEINFO, user.SerializeToString(), to=A[dst].my_num, channel=0, want_response=True)
            t1 = time.time()
            while time.time() - t1 < 15:
                a, b = self.knows(x, y), self.knows(y, x)
                if a and b and len(a.user.public_key) == 32 and len(b.user.public_key) == 32:
                    return time.time() - t0
                time.sleep(3)
        return None

    def knows(self, who, other):
        cfg = self.air.api[who].config(20) or {}
        ni = cfg.get("nodes", {}).get(self.air.api[other].my_num)
        return ni

    # ---------------------------------------------- the scenarios
    def scenarios(self):
        A, air = self.air.api, self.air
        air.running = True
        t0 = time.time()
        # 1. DMs before either side knows the other's key (the boot NodeInfos went out before the air ran).
        #    Up to 2.7 the sender falls back to a legacy channel-encrypted DM; from 2.8 (and so the EF build) the
        #    sender refuses it ("refuse legacy DM", PKI_SEND_FAIL_PUBLIC_KEY) until it has the key.
        k1, k2 = self.knows("EFa", "Sa"), self.knows("Sa", "EFa")
        if (k1 and k1.user.public_key) or (k2 and k2.user.public_key):
            self.note("a node already knew the other's key before the no-key DM test")
        self.dm_before_key("Sa", "EFa")
        self.dm_before_key("EFa", "Sa")
        # 2. broadcasts on the three shared channels, both ways (direct neighbours EFa <-> Sa)
        for test, ch in (("public_primary_text", 0), ("forest_chat_text", 2), ("squad_text", 1)):
            self.text_test(test, "EFa", "Sa", ch, hops=0)
            self.text_test(test, "Sa", "EFa", ch, hops=0)
        # 3. NodeInfo both ways (names and public keys), asked for the way the apps do
        took = self.exchange_keys("EFa", "Sa")
        self.note(f"EFa<->Sa key exchange: {'%.0f s' % took if took is not None else 'did not complete'}")
        for who, other in (("Sa", "EFa"), ("EFa", "Sa")):
            ni = self.knows(who, other)
            ok = bool(ni and ni.HasField("user") and ni.user.id and len(ni.user.public_key) == 32)
            self.check("nodeinfo_seen", f"{other}->{who}", ok,
                       f"user {ni.user.long_name!r}, key {len(ni.user.public_key)} B" if ni and ni.HasField("user") else "unknown")
        # 4. PKI DMs both ways (2.5 can't receive carried ciphertext in this sim: n/t that direction)
        if self.transport == "tap":   # 2.5's SimRadio neither takes nor hands over PKI ciphertext
            self.check("dm_pki", "EFa->Sa", None, "2.5 SimRadio can't take ciphertext (sim limit)")
            self.check("dm_pki", "Sa->EFa", None, "2.5 SimRadio can't hand over its PKI ciphertext (sim limit)")
        else:
            self.dm_test("dm_pki", "EFa", "Sa", want_pki=True)
            self.dm_test("dm_pki", "Sa", "EFa", want_pki=True)
        # 5. positions: each side pins a fixed position (the firmware sends it itself)
        for n in ("EFa", "Sa"):
            lat, lon = POS[n]
            A[n].admin(admin_pb2.AdminMessage(set_fixed_position=mesh_pb2.Position(latitude_i=lat, longitude_i=lon, altitude=250)))
        self.position_checks()
        self.stock_primary_position()
        # 6. relays: a stock node relays EF traffic (EFb -> Sa -> EFa), an EF node relays stock (Sb -> EFa -> Sa)
        for test, ch in (("relay_primary", 0), ("relay_forest_chat", 2), ("relay_squad", 1)):
            self.text_test(test + "_by_stock", "EFb", "EFa", ch, hops=1)
            self.text_test(test + "_by_ef", "Sb", "Sa", ch, hops=1)
        # a channel the relay does not have: relayed as ciphertext (rebroadcast mode ALL)
        if self.transport == "tap":
            self.check("relay_unknown_channel_by_stock", "EFb->EFa", None, "2.5 SimRadio can't take ciphertext it has no key for (sim limit)")
        else:
            self.text_test("relay_unknown_channel_by_stock", "EFb", "EFa", 3, hops=1)
        self.text_test("relay_unknown_channel_by_ef", "Sb", "Sa", 3, hops=1)
        # 7. hop limit: a stock node configured for 7 hops; what arrives at the far side through the EF relay
        r = self.text_test("stock_hop_limit_7", "Sb", "Sa", 2, hop_limit=7)
        if r:
            self.note(f"stock 7-hop packet after EF relay: hop_limit {r['hop_limit']}, hop_start {r['hop_start']}")
        # 8. multi-hop PKI DM end to end across both versions (Sb -> EFa -> Sa -> EFb and back, 3 hops)
        took = self.exchange_keys("EFb", "Sb")
        self.note(f"EFb<->Sb (3 hops) key exchange: {'%.0f s' % took if took is not None else 'did not complete'}")
        if self.transport == "tap":
            self.check("dm_pki_3_hops", "EFb->Sb", None, "2.5: sim limit")
            self.check("dm_pki_3_hops", "Sb->EFb", None, "2.5: sim limit")
        else:
            self.dm_test("dm_pki_3_hops", "EFb", "Sb", want_pki=True)
            self.dm_test("dm_pki_3_hops", "Sb", "EFb", want_pki=True)
        self.note(f"scenarios took {time.time() - t0:.0f} s")

    def position_checks(self):
        A = self.air.api
        ea, sa = A["EFa"], A["Sa"]

        def pos_from(api, frm, ch=None):
            out = []
            with api.lock:
                for r in api.rx:
                    if r["port"] == PORT_POS and r["from"] == frm and (ch is None or r["ch"] == ch):
                        try:
                            out.append((r["ch"], mesh_pb2.Position.FromString(r["payload"])))
                        except Exception:  # noqa: BLE001
                            pass
            return out

        time.sleep(20)
        # EF -> stock: the squad gets the exact fix, forest-chat a 19-bit copy, the public primary nothing
        got = pos_from(sa, ea.my_num)
        sq = [p for c, p in got if c == 1]
        fc = [p for c, p in got if c == 2]
        pr = [p for c, p in got if c == 0]
        lat, lon = POS["EFa"]
        self.check("position_squad", "EFa->Sa", any(p.latitude_i == lat and p.longitude_i == lon for p in sq),
                   f"{len(sq)} on squad" + (f", precision {sq[-1].precision_bits}" if sq else ""))
        self.check("position_forest_chat", "EFa->Sa", any(p.precision_bits == 19 for p in fc),
                   f"{len(fc)} on forest-chat" + (f", precision {fc[-1].precision_bits}" if fc else ""))
        self.check("no_position_on_primary", "EFa->Sa", not pr, f"{len(pr)} on the public primary")
        # stock -> EF: wherever the stock firmware sends it (its first channel with a precision), EF must take it
        got = pos_from(ea, sa.my_num)
        lat, lon = POS["Sa"]
        chans = sorted({c for c, _ in got})
        ok = any(abs(p.latitude_i - lat) < 2 ** (32 - max(p.precision_bits, 1)) + 1 for _, p in got)
        dropped = "Drop coordinate packet on event" in self.procs["EFa"].logtext()
        if not ok and dropped:
            ok = "KNOWN"   # stock <= 2.6 broadcasts its position on the primary only; EF drops that by design
        self.check("position_stock_to_ef", "Sa->EFa", ok,
                   f"{len(got)} received on ch {chans}" + (f", precision {got[-1][1].precision_bits}" if got else "")
                   + ("; EF dropped stock position(s) sent on the primary (event channel)" if dropped else ""))
        a, b = self.knows("EFa", "Sa"), self.knows("Sa", "EFa")
        self.note(f"node DB positions sent to the phone: EFa has Sa at lat {a.position.latitude_i if a else None}, "
                  f"Sa has EFa at lat {b.position.latitude_i if b else None}")

    def stock_primary_position(self):
        """A stock node with default settings shares its position on the primary channel. EF nodes (event mode,
        USERPREFS_BLOCK_POSITION_ON_EVENT_CHANNEL, upstream code) drop coordinate packets on that channel: they don't
        show, store, relay or publish them. Sb's only neighbour is EFa, so Sa hearing it would mean EFa relayed it."""
        A = self.air.api
        sb, ea, sa = A["Sb"], A["EFa"], A["Sa"]
        lat, lon = 435000000, -863000000
        pos = mesh_pb2.Position(latitude_i=lat, longitude_i=lon, altitude=250, precision_bits=32, time=int(time.time()))
        pid = sb.packet(PORT_POS, pos.SerializeToString(), to=BROADCAST, channel=0, hop_limit=3)
        def hit(api):
            return api.wait_rx(lambda r: r["port"] == PORT_POS and r["from"] == sb.my_num and r["id"] == pid, 15)
        e, s2 = hit(ea), hit(sa)
        blocked = e is None and s2 is None
        self.check("stock_position_on_primary", "Sb->EFa->Sa", "KNOWN" if blocked else False,
                   "dropped by EF: not shown, not relayed (event-mode position block, by design)" if blocked else
                   f"EFa showed it: {e is not None}, relayed to Sa: {s2 is not None} (expected dropped)")

    # ---------------------------------------------- radio settings each node actually uses
    def radio_checks(self):
        seen = {}
        for n, p in self.procs.items():
            log = p.logtext()
            freq = re.findall(r"frequency: ([0-9.]+)", log)
            slot = re.findall(r"channel_num: (\d+)", log)
            name = re.findall(r"Set radio: region=(\w+), name=([^,]+), config=(\d+)", log)
            seen[n] = (freq[-1] if freq else None, slot[-1] if slot else None, name[-1] if name else None)
        ef = seen["EFa"]
        for n in ("Sa", "Sb"):
            s = seen[n]
            self.check("radio_settings", f"{n} vs EFa", s[0] is not None and s[:2] == ef[:2] and (s[2] or ef[2])[0] == "US",
                       f"stock {s}, EF {ef}")


CURRENT: dict = {"air": None}


def relay_reader(sock):
    """The relay's stream: datagrams stock nodes multicast, tagged with their link."""
    buf = b""
    while True:
        try:
            d = sock.recv(65536)
        except OSError:
            return
        if not d:
            return
        buf += d
        while len(buf) >= 4:
            _, link, n = struct.unpack(">BBH", buf[:4])
            if len(buf) < 4 + n:
                break
            dg, buf = buf[4:4 + n], buf[4 + n:]
            air = CURRENT["air"]
            if air:
                air.on_udp(link, dg)


def run_version(label, image, transport, base, relay_sock):
    print(f"== stock {label} ({image}, air: {transport})", flush=True)
    r = Run(label, image, transport, base / label)
    try:
        r.air_relay = relay_sock
        r.start()
        for n in ("Sa", "Sb"):
            r.setup_stock(n)
        r.setup_channels()
        r.radio_checks()
        r.scenarios()
        r.air.fidelity_check()
        f = r.air.fidelity
        ok = f["mismatch"] == 0 and f["match"] > 0
        r.check("air_fidelity", "EF ciphertext", ok,
                f"{f['match']} re-encrypted EF packets equal the firmware's own MQTT ciphertext, {f['mismatch']} differ")
        r.note("air counts: " + json.dumps(r.air.counts))
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        r.check("harness", "-", False, f"run aborted: {e!r}")
    finally:
        try:
            with (base / label / "frames.json").open("w") as fh:
                json.dump([{k: (v if not isinstance(v, bytes) else v.hex()) for k, v in fr.items()} for fr in r.air.frames],
                          fh, indent=0)
        except Exception:  # noqa: BLE001
            pass
        r.stop()
    return {"version": label, "image": image, "air": transport, "results": r.results, "notes": r.notes,
            "fidelity": r.air.fidelity, "counts": r.air.counts}


def markdown(report):
    vers = [v["version"] for v in report["versions"]]
    tests = []
    for v in report["versions"]:
        for x in v["results"]:
            k = (x["test"], x["dir"])
            if k not in tests:
                tests.append(k)
    cell = {(v["version"], x["test"], x["dir"]): x["result"] for v in report["versions"] for x in v["results"]}
    lines = ["| test | direction | " + " | ".join(vers) + " |", "|---|---|" + "---|" * len(vers)]
    for t, d in tests:
        lines.append(f"| {t} | {d} | " + " | ".join(cell.get((v, t, d), "-") for v in vers) + " |")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--versions", default=",".join(v[0] for v in VERSIONS))
    args = ap.parse_args()
    want = args.versions.split(",")
    import signal
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))   # so every node and container is still stopped
    if not EF_BIN.exists():
        sys.exit(f"no EF meshtasticd at {EF_BIN} (efmesh-firmware ef27: pio run -e native-macos)")
    OUT.mkdir(parents=True, exist_ok=True)
    base = OUT / "nodes"
    links = nodes.Links(HERE)
    relay = links.up()
    report = {"started": time.strftime("%Y-%m-%d %H:%M"), "ef_binary": str(EF_BIN.name), "versions": []}
    try:
        threading.Thread(target=relay_reader, args=(relay,), daemon=True).start()
        for label, image, transport in VERSIONS:
            if label not in want:
                continue
            res = run_version(label, image, transport, base, relay)
            CURRENT["air"] = None
            report["versions"].append(res)
            (OUT / "matrix.json").write_text(json.dumps(report, indent=1))
    finally:
        links.down()
    (OUT / "matrix.md").write_text(markdown(report))
    print(markdown(report))
    fails = sum(1 for v in report["versions"] for x in v["results"] if x["result"] == "FAIL")
    st = OUT / "static.json"
    if st.exists():
        report["static"] = "see static.json"
    print(f"{fails} FAIL")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
