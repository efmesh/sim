# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 EF Mesh contributors.
"""What actually goes over LoRa, as the compat matrix carries it (no firmware here, no I/O).

A LoRa frame is a 16-byte header plus the ciphertext. The header (RadioInterface.h `PacketHeader`, the same
from 2.5 to 2.8) is:
    to u32 LE | from u32 LE | id u32 LE | flags u8 | channel u8 | next_hop u8 | relay_node u8
    flags: hop_limit bits 0-2, want_ack 0x08, via_mqtt 0x10, hop_start bits 5-7
`channel` is the channel HASH (xor of the name's bytes ^ xor of the key's bytes), or 0 for a PKI DM.
The matrix squeezes every packet through `to_lora()` / `from_lora()`, so a node only ever receives what a
radio could have carried: nothing a phone API or UDP datagram adds on top reaches the other side.
Channel crypto is the real efmesh-ingest code (AES-CTR, nonce = id u64 LE + from u32 LE + 4 zero bytes).
"""
from __future__ import annotations

import base64
import struct

from meshtastic.protobuf import mesh_pb2, portnums_pb2

from efmesh_ingest import crypto

HEADER_LEN = 16
MAX_LORA_PAYLOAD_LEN = 255
HOP_LIMIT_MASK, WANT_ACK_MASK, VIA_MQTT_MASK, HOP_START_MASK, HOP_START_SHIFT = 0x07, 0x08, 0x10, 0xE0, 5
PORT_SIM = portnums_pb2.PortNum.SIMULATOR_APP
PORT_UNKNOWN = portnums_pb2.PortNum.UNKNOWN_APP


def to_lora(mp: mesh_pb2.MeshPacket) -> bytes:
    """An encrypted MeshPacket -> the bytes a LoRa radio sends (header + ciphertext)."""
    if mp.WhichOneof("payload_variant") != "encrypted":
        raise ValueError("to_lora needs an encrypted packet")
    flags = (mp.hop_limit & HOP_LIMIT_MASK) | (WANT_ACK_MASK if mp.want_ack else 0) | \
        (VIA_MQTT_MASK if mp.via_mqtt else 0) | ((mp.hop_start << HOP_START_SHIFT) & HOP_START_MASK)
    frame = struct.pack("<IIIBBBB", mp.to, getattr(mp, "from"), mp.id, flags, mp.channel & 0xFF,
                        mp.next_hop & 0xFF, mp.relay_node & 0xFF) + mp.encrypted
    if len(frame) > MAX_LORA_PAYLOAD_LEN:
        raise ValueError(f"frame {len(frame)} > {MAX_LORA_PAYLOAD_LEN} bytes")
    return frame


def from_lora(frame: bytes) -> mesh_pb2.MeshPacket:
    """LoRa bytes -> the encrypted MeshPacket a receiving radio reconstructs (RadioLibInterface::handleReceiveInterrupt)."""
    if len(frame) < HEADER_LEN:
        raise ValueError("short frame")
    to, frm, pid, flags, ch, nh, rn = struct.unpack("<IIIBBBB", frame[:HEADER_LEN])
    mp = mesh_pb2.MeshPacket()
    mp.to, mp.id, mp.channel = to, pid, ch
    setattr(mp, "from", frm)
    mp.hop_limit = flags & HOP_LIMIT_MASK
    mp.want_ack = bool(flags & WANT_ACK_MASK)
    mp.via_mqtt = bool(flags & VIA_MQTT_MASK)
    mp.hop_start = (flags & HOP_START_MASK) >> HOP_START_SHIFT
    mp.next_hop, mp.relay_node = nh, rn
    mp.encrypted = frame[HEADER_LEN:]
    return mp


def key_of(psk: bytes) -> bytes:
    """A channel's PSK as stored (0, 1, 16 or 32 bytes) -> the AES key the firmware uses."""
    return crypto.expand_psk(base64.b64encode(psk).decode())


def name_of(name: str, preset_name: str = "MediumFast") -> str:
    """Channels::getName(): a blank channel name means the modem preset's display name."""
    return name or preset_name


def chash(name: str, key: bytes) -> int:
    return crypto.channel_hash(name, key)


def encrypt_data(data: mesh_pb2.Data, key: bytes, frm: int, pid: int) -> bytes:
    return crypto.aes_ctr(key, frm, pid, data.SerializeToString())


def try_decrypt(ct: bytes, key: bytes, frm: int, pid: int) -> mesh_pb2.Data | None:
    """What Router::perhapsDecode does per candidate channel: decrypt, parse Data, portnum must be set."""
    try:
        d = mesh_pb2.Data.FromString(crypto.aes_ctr(key, frm, pid, ct))
    except Exception:  # noqa: BLE001  a wrong key gives garbage protobuf
        return None
    return d if d.portnum != 0 else None


def sim_frame_to_packet(mp: mesh_pb2.MeshPacket) -> tuple[mesh_pb2.MeshPacket, bool]:
    """A SimRadio tap frame (a SIMULATOR_APP packet a node handed its API) -> (inner packet, carried_ciphertext).

    New SimRadio (upstream develop, the EF fork) carries ciphertext verbatim (Compressed.portnum UNKNOWN_APP)
    when it couldn't or shouldn't decode (PKI DMs, unknown channels); otherwise it hands over the decoded
    Data with `channel` = the sender's channel INDEX. Old SimRadio (2.5-2.8 releases) always decodes.
    """
    c = mesh_pb2.Compressed.FromString(mp.decoded.payload)
    out = mesh_pb2.MeshPacket()
    out.CopyFrom(mp)
    if c.portnum == PORT_UNKNOWN:
        out.encrypted = c.data          # switches the oneof away from decoded
        return out, True
    out.decoded.portnum = c.portnum
    out.decoded.payload = c.data
    return out, False


def sim_inject(mp: mesh_pb2.MeshPacket) -> mesh_pb2.MeshPacket:
    """An encrypted packet -> the SIMULATOR_APP frame SimRadio::unpackAndReceive() takes as a LoRa reception
    (ciphertext carried, needs a SimRadio that knows the UNKNOWN_APP sentinel: upstream develop / EF fork)."""
    out = mesh_pb2.MeshPacket()
    out.CopyFrom(mp)
    out.decoded.portnum = PORT_SIM
    out.decoded.payload = mesh_pb2.Compressed(portnum=PORT_UNKNOWN, data=mp.encrypted).SerializeToString()
    return out


def sim_inject_decoded(mp: mesh_pb2.MeshPacket, channel_index: int) -> mesh_pb2.MeshPacket:
    """A decoded packet -> an old-style SIMULATOR_APP frame (plaintext on the receiver's channel index).
    Only for stock 2.5, whose SimRadio can't take ciphertext and which has no UDP mesh."""
    out = mesh_pb2.MeshPacket()
    out.CopyFrom(mp)
    out.channel = channel_index
    out.decoded.CopyFrom(mesh_pb2.Data(portnum=PORT_SIM, payload=mesh_pb2.Compressed(
        portnum=mp.decoded.portnum, data=mp.decoded.payload).SerializeToString()))
    # keep the other Data fields (want_response, request_id, bitfield, ...) SimRadio would keep
    for f in ("want_response", "dest", "source", "request_id", "reply_id", "emoji", "bitfield"):
        if mp.decoded.HasField(f) if f == "bitfield" else getattr(mp.decoded, f):
            setattr(out.decoded, f, getattr(mp.decoded, f))
    return out
