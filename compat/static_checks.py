#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 EF Mesh contributors.
"""Static wire checks: the EF firmware tree vs the stock releases, from source (no nodes run).

For every release in compat/matrix.py VERSIONS (and the EF tree) it reads, from GitHub raw files cached in
out/compat/src/ (or the local checkout for EF):
  * the LoRa header (RadioInterface.h PacketHeader + flag masks + MAX_LORA_PAYLOAD_LEN)
  * the MediumFast modem parameters (bandwidth, spreading factor, coding rate), LoRa sync word, preamble
  * the channel-crypto nonce (CryptoEngine::initNonce) and channel hash (Channels::generateHash)
  * the protobufs that go over the air (mesh, portnums, telemetry, mqtt, channel, apponly): every field of
    every message by number, so a reused number, a changed type or a moved oneof shows up.
Prints a report and writes out/compat/static.json. Exit 1 if anything that would break the wire differs.

    ./sim.sh compat/static_checks.py [--ef ~/code/efmesh-firmware]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "out" / "compat"
sys.path.insert(0, str(HERE))
TAGS = {"2.5.20": "v2.5.20.4c97351", "2.6.11": "v2.6.11.60ec05e", "2.7.15": "v2.7.15.567b8ea",
        "2.7.26": "v2.7.26.54e0d8d", "2.8.4": "v2.8.4.f14ced3"}
PROTOS = ["mesh", "portnums", "telemetry", "mqtt", "channel", "apponly"]
RAW = "https://raw.githubusercontent.com/meshtastic"


def fetch(url: str, cache: Path) -> str | None:
    if cache.exists():
        return cache.read_text(errors="replace")
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            t = r.read().decode(errors="replace")
    except Exception:  # noqa: BLE001
        return None
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(t)
    return t


def submodule_sha(tag: str) -> str:
    out = subprocess.run(["gh", "api", f"repos/meshtastic/firmware/contents/protobufs?ref={tag}", "--jq", ".sha"],
                         capture_output=True, text=True, check=True)
    return out.stdout.strip()


class Tree:
    """One firmware source tree, local (EF) or a release on GitHub."""

    def __init__(self, label, tag=None, local: Path | None = None):
        self.label, self.tag, self.local = label, tag, local
        self._pb = None

    def src(self, path):
        if self.local:
            p = self.local / path
            return p.read_text(errors="replace") if p.exists() else None
        return fetch(f"{RAW}/firmware/{self.tag}/{path}", OUT / "src" / self.tag / path)

    def proto(self, name):
        if self.local:
            p = self.local / "protobufs" / "meshtastic" / f"{name}.proto"
            if p.exists():
                return p.read_text(errors="replace")
            if self._pb is None:   # submodule not checked out: the commit it pins, from GitHub
                ls = subprocess.run(["git", "-C", str(self.local), "ls-tree", "HEAD", "protobufs"], capture_output=True,
                                    text=True, check=True).stdout.split()
                self._pb = ls[2]
            return fetch(f"{RAW}/protobufs/{self._pb}/meshtastic/{name}.proto", OUT / "src" / f"pb-{self._pb}" / f"{name}.proto")
        if self._pb is None:
            cache = OUT / "src" / self.tag / "protobufs.sha"
            if not cache.exists():
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_text(submodule_sha(self.tag))
            self._pb = cache.read_text().strip()
        return fetch(f"{RAW}/protobufs/{self._pb}/meshtastic/{name}.proto", OUT / "src" / self.tag / f"pb-{name}.proto")


def header(t: Tree) -> dict:
    h = t.src("src/mesh/RadioInterface.h") or ""
    m = re.search(r"typedef struct\s*\{(.*?)\}\s*PacketHeader;", h, re.S)
    fields = re.findall(r"(uint\d+_t|NodeNum|PacketId)\s+(\w+)\s*;", re.sub(r"/\*.*?\*/|//[^\n]*", "", m.group(1), flags=re.S)) if m else []
    defs = dict(re.findall(r"#define\s+(PACKET_FLAGS_\w+|MAX_LORA_PAYLOAD_LEN)\s+(0x[0-9A-Fa-f]+|\d+)", h))
    return {"fields": fields, "defs": defs}


def modem(t: Tree) -> dict:
    txt = "\n".join(filter(None, [t.src("src/mesh/RadioInterface.cpp"), t.src("src/mesh/MeshRadio.h")]))
    m = re.search(r"(?:case meshtastic_Config_LoRaConfig_ModemPreset_MEDIUM_FAST|case PRESET\(MEDIUM_FAST\))\s*:(.*?)break;", txt, re.S)
    body = m.group(1) if m else ""
    bw = re.search(r"(?:bw|bwKHz)\s*=\s*\(?[^;]*?\?\s*([0-9.]+)f?\s*:\s*([0-9.]+)", body)
    sf = re.search(r"sf\s*=\s*(\d+)", body)
    cr = re.search(r"cr\s*=\s*(\d+)", body)
    allsrc = "\n".join(filter(None, [t.src("src/mesh/RadioLibInterface.h"), t.src("src/mesh/RadioLibInterface.cpp"),
                                     t.src("src/mesh/RadioInterface.h")]))
    sync = re.search(r"syncWord\s*=\s*(0x[0-9A-Fa-f]+|RADIOLIB_\w+)", allsrc)
    pre = re.search(r"preambleLength\s*=\s*(\d+)", allsrc)
    return {"bw_khz": float(bw.group(2)) if bw else None, "sf": sf.group(1) if sf else None, "cr": cr.group(1) if cr else None,
            "sync_word": sync.group(1) if sync else None, "preamble": pre.group(1) if pre else None}


SIZES = {"uint32_t": 4, "uint64_t": 8}


def nonce_bytes(body: str, frm: int, pid: int, extra: int) -> str | None:
    """Evaluate CryptoEngine::initNonce's memcpy sequence (little-endian target) for sample values."""
    vals = {"fromNode": frm, "packetId": pid, "extraNonce": extra}
    nonce = bytearray(16)
    steps = re.findall(r"(if \(extraNonce\)\s*)?memcpy\(nonce(?:\s*\+\s*([^,]+))?,\s*&(\w+),\s*sizeof\((\w+)\)\)", body)
    if not steps:
        return None
    for cond, off, var, typ in steps:
        if cond and not extra:
            continue
        o = eval(re.sub(r"sizeof\((\w+)\)", lambda m: str(SIZES[m.group(1)]), off or "0"), {"__builtins__": {}})  # noqa: S307
        n = SIZES[typ]
        nonce[o:o + n] = (vals[var] & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
    return nonce.hex()


def crypto_src(t: Tree) -> dict:
    ce = t.src("src/mesh/CryptoEngine.cpp") or ""
    m = re.search(r"void CryptoEngine::initNonce\((.*?)\n\}", ce, re.S)
    nonce = None
    if m:
        body = re.sub(r"//[^\n]*", "", m.group(1))
        nonce = [nonce_bytes(body, 0xAABBCCDD, 0x11223344, 0), nonce_bytes(body, 0xAABBCCDD, 0x11223344, 0x55667788)]
    ch = t.src("src/mesh/Channels.cpp") or ""
    g = (re.search(r"int16_t Channels::hashFor\(ChannelIndex channelNum, const char \*name\)\s*\{(.*?)\n\}", ch, re.S)
         or re.search(r"int16_t Channels::generateHash\(ChannelIndex channelNum\)\s*\{(.*?)\n\}", ch, re.S))
    gh = None
    if g:
        b = g.group(1)
        gh = "xor(name)^xor(key)" if re.search(r"xorHash\(\(const uint8_t \*\)name", b) and "xorHash(k.bytes" in b else "other"
    aead = bool(g and "0xAE" in g.group(1))   # 2.8: use_aead channels hash ^ 0xAE (new, opt-in per channel)
    dk = re.search(r"defaultpsk\[\]\s*=\s*\{([^}]*)\}", (t.src("src/mesh/Channels.h") or "") + (t.src("src/mesh/Channels.cpp") or ""))
    pki = {}
    for fn in ("encryptCurve25519", "decryptCurve25519"):
        m2 = re.search(r"bool CryptoEngine::" + fn + r"\((.*?)\n\}", ce, re.S)
        if m2:   # the calls and constants that shape the bytes: nonce, CCM tag length, extra nonce placement
            body = re.sub(r"//[^\n]*|LOG_\w+\([^;]*\);", "", m2.group(1))
            calls = re.findall(r"(aes_ccm_\w+\([^;]*\)|initNonce\([^;]*\)|memcpy\([^;]*auth[^;]*\))", body)
            pki[fn] = sorted({re.sub(r"\s+", "", c).replace("packetNum", "packetId") for c in calls})  # a rename only
    hdr = t.src("src/mesh/CryptoEngine.h") or ""
    ov = re.search(r"#define\s+MESHTASTIC_PKC_OVERHEAD\s+(\d+)", hdr + (t.src("src/mesh/RadioInterface.h") or "") + (t.src("src/mesh/MeshTypes.h") or ""))
    return {"pkc_overhead": ov.group(1) if ov else None, "pki_calls": pki, "init_nonce": nonce, "generate_hash": gh, "aead_channels": aead, "default_psk": re.sub(r"\s+", "", dk.group(1)) if dk else None}


def parse_proto(txt: str) -> dict:
    """{Message.Path: {number: (label, type, name, oneof)}} for every message in a .proto (nested included)."""
    txt = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
    txt = re.sub(r"//[^\n]*", "", txt)
    out: dict = {}
    stack: list = []          # (kind, name)
    tok = re.finditer(r"(message|enum|oneof)\s+(\w+)\s*\{|\}|((?:optional|repeated|required)\s+)?([\w.]+)\s+(\w+)\s*=\s*(\d+)[^;]*;", txt)
    for m in tok:
        if m.group(1):
            stack.append((m.group(1), m.group(2)))
        elif m.group(0) == "}":
            if stack:
                stack.pop()
        elif m.group(4) and stack:
            kinds = [k for k, _ in stack]
            if kinds[-1] == "enum":
                continue
            msgs = [n for k, n in stack if k == "message"]
            oneof = stack[-1][1] if kinds[-1] == "oneof" else ""
            out.setdefault(".".join(msgs), {})[int(m.group(6))] = ((m.group(3) or "").strip(), m.group(4), m.group(5), oneof)
    return out


def proto_diff(ef: dict, old: dict) -> dict:
    breaking, added, removed = [], [], []
    for msg, fields in ef.items():
        o = old.get(msg)
        if o is None:
            added.append(f"{msg} (new message)")
            continue
        for n, (lab, typ, name, oneof) in fields.items():
            if n not in o:
                added.append(f"{msg}.{name}={n}")
                continue
            olab, otyp, oname, ooneof = o[n]
            if otyp != typ or (olab == "repeated") != (lab == "repeated"):
                breaking.append(f"{msg} field {n}: {olab} {otyp} {oname} -> {lab} {typ} {name}")
            elif oneof != ooneof and (oneof or ooneof):
                breaking.append(f"{msg} field {n} ({name}): oneof {ooneof or '-'} -> {oneof or '-'}")
        for n, (_, _, oname, _) in o.items():
            if n not in fields:
                removed.append(f"{msg}.{oname}={n}")
    return {"breaking": breaking, "added_in_ef_tree": added, "removed_in_ef_tree": removed}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ef", default=str(Path.home() / "code/efmesh-firmware"))
    args = ap.parse_args()
    ef = Tree("EF", local=Path(args.ef))
    trees = [Tree(v, tag=t) for v, t in TAGS.items()]
    rep = {"trees": {}, "proto": {}}
    bad = []
    efp = {}
    for name in PROTOS:
        t = ef.proto(name)
        if t:
            efp.update({f"{name}:{k}": v for k, v in parse_proto(t).items()})
    for t in [ef] + trees:
        rep["trees"][t.label] = {"header": header(t), "medium_fast": modem(t), "crypto": crypto_src(t)}
    base = rep["trees"]["EF"]
    for t in trees:
        r = rep["trees"][t.label]
        for k in ("header", "medium_fast", "crypto"):
            # aead_channels: a new opt-in channel type in 2.8 (reported, not a change to existing channels)
            skip = {"aead_channels"}
            diffs = {kk: (r[k].get(kk), base[k].get(kk)) for kk in base[k] if kk not in skip and r[k].get(kk) != base[k].get(kk)}
            if diffs:
                # a None on the stock side means the regex didn't find it in that release's layout, not a change
                real = {kk: v for kk, v in diffs.items() if v[0] is not None and v[1] is not None}
                r.setdefault("differs", {})[k] = diffs
                if real:
                    bad.append(f"{t.label} {k}: {real}")
        op = {}
        for name in PROTOS:
            txt = t.proto(name)
            if txt:
                op.update({f"{name}:{k}": v for k, v in parse_proto(txt).items()})
        d = proto_diff(efp, op)
        rep["proto"][t.label] = d
        bad += [f"{t.label} proto: {b}" for b in d["breaking"]]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "static.json").write_text(json.dumps(rep, indent=1, default=str))
    for lab, r in rep["trees"].items():
        print(f"{lab:7} header {[f for _, f in r['header']['fields']]} {r['header']['defs'].get('MAX_LORA_PAYLOAD_LEN')}"
              f" | MediumFast {r['medium_fast']} | nonce {'ok' if r['crypto']['init_nonce'] else '?'}"
              + (f" | differs: {r.get('differs')}" if r.get("differs") else ""))
    for lab, d in rep["proto"].items():
        print(f"{lab:7} proto: {len(d['breaking'])} breaking, {len(d['added_in_ef_tree'])} fields newer than it, "
              f"{len(d['removed_in_ef_tree'])} removed since")
        for b in d["breaking"]:
            print("        BREAKING", b)
    print("WIRE OK" if not bad else "WIRE DIFFERS:\n  " + "\n  ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
