# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 EF Mesh contributors.
"""The compat matrix's air (compat/wire.py): LoRa header layout, channel hashes, crypto, SimRadio framing.
No nodes, no Docker: these pin the values the EF firmware and every stock release share on the wire."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))

from meshtastic.protobuf import mesh_pb2  # noqa: E402

import wire  # noqa: E402
from efmesh_ingest import crypto  # noqa: E402

DEFAULT_KEY = wire.key_of(bytes([1]))
FOREST = bytes.fromhex("a14d375bd6fcb34be92f42238412081d9b6e5bfb07ba2dd00e19a568e2df9649")


def test_header_layout_and_flags():
    mp = mesh_pb2.MeshPacket(to=0xFFFFFFFF, id=0x11223344, channel=0x71, hop_limit=2, hop_start=3, want_ack=True,
                             via_mqtt=False, next_hop=0x00, relay_node=0xED, encrypted=b"\x01\x02")
    setattr(mp, "from", 0xAABBCCDD)
    f = wire.to_lora(mp)
    assert f[:16] == bytes.fromhex("ffffffff" "ddccbbaa" "44332211") + bytes([0x02 | 0x08 | (3 << 5), 0x71, 0x00, 0xED])
    back = wire.from_lora(f)
    assert (back.hop_limit, back.hop_start, back.want_ack, back.relay_node, back.encrypted) == (2, 3, True, 0xED, b"\x01\x02")
    assert getattr(back, "from") == 0xAABBCCDD


def test_frame_size_limit():
    mp = mesh_pb2.MeshPacket(to=1, id=1, encrypted=b"x" * (wire.MAX_LORA_PAYLOAD_LEN - wire.HEADER_LEN + 1))
    try:
        wire.to_lora(mp)
    except ValueError:
        return
    raise AssertionError("a 256-byte frame must be refused")


def test_ef_channel_hashes():
    # blank primary = the preset name; the EF layout's hashes as the firmware logs them ("Use channel N (hash 0x..)")
    assert wire.chash(wire.name_of(""), DEFAULT_KEY) == 0x1F
    assert wire.chash("forest-chat", FOREST) == 0x71
    # the EF firmware stores the primary as the full 16-byte default key, stock as the 1-byte alias "AQ==": same key
    assert wire.key_of(bytes.fromhex("d4f1bb3a20290759f0bcffabcf4e6901")) == DEFAULT_KEY


def test_nonce_layout():
    # id (u32 LE) | extraNonce (0 for channel packets) | from (u32 LE) | 0: every release 2.5 -> 2.8 and the EF tree
    assert crypto.nonce(0xAABBCCDD, 0x11223344).hex() == "4433221100000000ddccbbaa00000000"


def test_encrypt_roundtrip_and_sim_framing():
    d = mesh_pb2.Data(portnum=1, payload=b"hi forest", bitfield=1)
    ct = wire.encrypt_data(d, FOREST, 0xAABBCCDD, 0x11223344)
    assert wire.try_decrypt(ct, FOREST, 0xAABBCCDD, 0x11223344) == d
    assert wire.try_decrypt(ct, DEFAULT_KEY, 0xAABBCCDD, 0x11223344) != d
    mp = mesh_pb2.MeshPacket(to=0xFFFFFFFF, id=0x11223344, channel=0x71, encrypted=ct)
    setattr(mp, "from", 0xAABBCCDD)
    inj = wire.sim_inject(mp)
    inner, carried = wire.sim_frame_to_packet(inj)
    assert carried and inner.encrypted == ct and inner.channel == 0x71
