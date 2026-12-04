"""Decode Govee H5086 traffic from an Android btsnoop_hci.log.

Parses the BTSnoop file, reassembles ATT Write Command (0x52) / Write Request (0x12)
and Handle Value Notification (0x1b) PDUs, tracks the e701 handshake per connection to
recover each session key, and prints decrypted plaintext frames.

Usage:
    python research/ble/snoop_decode.py btsnoop_hci.log [--since SECONDS] [--mac D0:C9:..]
                                         [--raw] [--no-poll]

Output columns: t(s relative to first record)  dir(W=app->plug, N=plug->app)  mac  plaintext
--no-poll hides the app's ~2 s aa01 poll and its reply.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from govee_h5086 import protocol as p  # noqa: E402

BTSNOOP_EPOCH_DELTA = 0x00DCDDB30F2F8000  # us between 0000-01-01 and 1970-01-01


def records(path: Path):
    data = path.read_bytes()
    if data[:8] != b"btsnoop\0":
        raise SystemExit("not a btsnoop file")
    off = 16
    while off + 24 <= len(data):
        orig, incl, flags, _drops, ts = struct.unpack(">IIIIq", data[off : off + 24])
        off += 24
        pkt = data[off : off + incl]
        off += incl
        yield flags, (ts - BTSNOOP_EPOCH_DELTA) / 1e6, pkt


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("log", type=Path)
    ap.add_argument("--since", type=float, default=0.0, help="unix seconds; skip earlier records")
    ap.add_argument("--mac", default=None)
    ap.add_argument("--raw", action="store_true", help="also show ciphertext")
    ap.add_argument("--no-poll", action="store_true")
    args = ap.parse_args()

    handle_mac: dict[int, str] = {}
    sess: dict[int, bytes] = {}       # conn handle -> session key
    acl_buf: dict[int, bytearray] = {}
    t0 = None
    for flags, ts, pkt in records(args.log):
        if not pkt:
            continue
        ptype = pkt[0]
        # HCI event: LE Meta (0x3e) -> Connection Complete (0x01) / Enhanced (0x0a)
        if ptype == 0x04 and len(pkt) > 3 and pkt[1] == 0x3E:
            sub = pkt[3]
            if sub in (0x01, 0x0A) and pkt[4] == 0:
                h = struct.unpack("<H", pkt[5:7])[0] & 0x0FFF
                mac = ":".join(f"{b:02x}" for b in reversed(pkt[9:15]))
                handle_mac[h] = mac
                sess.pop(h, None)
            continue
        if ptype != 0x02 or len(pkt) < 5:
            continue
        hdr = struct.unpack("<H", pkt[1:3])[0]
        h, pb = hdr & 0x0FFF, (hdr >> 12) & 0x3
        payload = pkt[5:]
        if pb in (0x0, 0x2):  # start of L2CAP PDU
            acl_buf[h] = bytearray(payload)
        else:
            acl_buf.setdefault(h, bytearray()).extend(payload)
        buf = acl_buf[h]
        if len(buf) < 4:
            continue
        l2len, cid = struct.unpack("<HH", buf[:4])
        if len(buf) < 4 + l2len:
            continue
        att = bytes(buf[4 : 4 + l2len])
        acl_buf[h] = bytearray()
        if cid != 0x0004 or not att:
            continue
        op = att[0]
        if op not in (0x52, 0x12, 0x1B) or len(att) != 3 + 20:
            continue
        raw = att[3:]
        mac = handle_mac.get(h, f"h{h:03x}")
        if args.mac and mac.lower() != args.mac.lower():
            continue
        if ts < args.since:
            # still track handshakes so keys are right
            pass
        direction = "N" if op == 0x1B else "W"
        key = sess.get(h)
        pt = None
        # handshake frames are PSK-encrypted
        psk_pt = p.decrypt(raw, p.PSK)
        if psk_pt[:2] in (p.OP_HANDSHAKE1, p.OP_HANDSHAKE2) and p.frame_valid(psk_pt):
            pt = psk_pt
            if direction == "N" and psk_pt[:2] == p.OP_HANDSHAKE1:
                sess[h] = psk_pt[2:18]
        elif key is not None:
            cand = p.decrypt(raw, key)
            if p.frame_valid(cand):
                pt = cand
        if pt is None and p.frame_valid(raw):
            pt = raw  # plaintext (BT-only provisioning state)
        if ts < args.since:
            continue
        if t0 is None:
            t0 = ts
        if args.no_poll and pt is not None and pt[:3] in (b"\xaa\x01\x00", b"\xaa\x01\x01") and not any(pt[3:19]):
            continue
        if pt is None and key is not None:
            shown = "!" + p.decrypt(raw, key).hex()  # session-decrypted, bad checksum
        else:
            shown = pt.hex() if pt is not None else "??" + raw.hex()
        extra = f"  raw={raw.hex()}" if args.raw else ""
        att_h = int.from_bytes(att[1:3], "little")
        print(f"{ts - t0:9.3f} {direction} {mac} {shown}{extra}" + (f"  [handle 0x{att_h:04x}]" if att_h not in (0x17, 0x1a) else ""))


if __name__ == "__main__":
    main()
