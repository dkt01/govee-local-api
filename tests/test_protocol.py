"""Golden-frame tests for the pure protocol layer.

Frames and checksums here were captured from real H5086 plugs (see docs/protocol.md).
"""

from __future__ import annotations

import os

import pytest

from govee_h5086 import protocol as p


# ---- crypto -------------------------------------------------------------------
def test_encrypt_decrypt_roundtrip():
    key = bytes.fromhex("b3e10e3b6896c3f01e4b78a6d3002d5b")
    plain = p.build_frame(b"\x33\x01\x01")
    assert len(plain) == 20
    enc = p.encrypt(plain, key)
    assert len(enc) == 20
    assert p.decrypt(enc, key) == plain


def test_decrypt_real_captured_state_frame():
    # plug "4" session poll: raw cipher + session key -> aa01 00 (state OFF), checksum ab
    key = bytes.fromhex("b3e10e3b6896c3f01e4b78a6d3002d5b")
    raw = bytes.fromhex("22fa6217fa362c614f47f958f66c3e1d529cdb2a")
    pt = p.decrypt(raw, key)
    assert pt.hex() == "aa010000000000000000000000000000000000ab"
    assert p.frame_valid(pt)
    assert p.parse_state(pt) is False


def test_checksum_is_xor_of_first_19():
    plain = p.build_frame(b"\x33\x01\x01")
    assert plain[19] == 0x33  # captured ON frame checksum
    assert p.build_frame(b"\x33\x01\x00")[19] == 0x32  # captured OFF frame checksum
    assert p.frame_valid(plain)


# ---- command encoders vs captured golden frames -------------------------------
@pytest.mark.parametrize(
    "frame,expected_hex",
    [
        (p.encode_power(True), "3301010000000000000000000000000000000033"),
        (p.encode_power(False), "3301000000000000000000000000000000000032"),
        (p.encode_indicator(enabled=True, always_on=True), "3316010000173b01000000000000000000000009"),
        (p.encode_indicator(enabled=True, always_on=False), "3316010000173b00000000000000000000000008"),
        (p.encode_auto_countdown(True, 1), "33b0010001000000000000000000000000000083"),
    ],
)
def test_encoder_golden(frame, expected_hex):
    assert frame.hex() == expected_hex


def test_childlock_golden_full():
    assert p.encode_child_lock(True).hex() == "331f0201000000000000000000000000000000" + "2f"
    assert p.encode_child_lock(False).hex() == "331f0200000000000000000000000000000000" + "2e"


def test_timer_golden_mon_wed_fri():
    # On, 00:00, Mon/Wed/Fri  (captured: 33 b4 00 81 00 00 95 ... checksum 93)
    frame = p.encode_timer(slot=0, turn_on=True, hour=0, minute=0, days={0, 2, 4})
    assert frame[:7].hex() == "33b4008100009" + "5"  # 33 b4 00 81 00 00 95
    assert frame.hex() == "33b4008100009500000000000000000000000093"


def test_timer_daymask():
    assert p.days_to_mask({0, 2, 4}) == 0x95  # enable + Mon + Wed + Fri
    assert p.days_to_mask(set()) == 0x80
    assert p.days_to_mask({6}) == 0x80 | 0x40  # Sun
    assert p.mask_to_days(0x95) == {0, 2, 4}


def test_timesync_bigendian():
    # 2026-ish unix ts, every multi-byte field in this protocol is big-endian
    frame = p.encode_timesync(0x6B1107D4)
    assert frame[:6].hex() == "33b56b1107d4"


# ---- reply decoders -----------------------------------------------------------
def test_parse_power_ee19():
    pt = bytes.fromhex("ee190000540000002f2f000000000000000000a3")
    r = p.parse_power(pt)
    assert r.uptime_s == 84
    assert r.energy_wh == 0.0
    assert r.voltage == 120.79
    assert r.current == 0.0
    assert r.power == 0.0
    assert r.power_factor == 0
    assert r.has_load is False  # ON but no load draws 0 — not the on/off state


def test_parse_power_aa19_with_voltage():
    pt = bytes.fromhex("aa1900003c0000002ef400000000000000000011")
    r = p.parse_power(pt)
    assert r.uptime_s == 60
    assert r.voltage == 120.20


def test_parse_power_under_real_load():
    # captured from a grow-light plug drawing ~16 W (confirms current/power /100 scaling)
    pt = bytes.fromhex("aa1900014900000f2e840011000664520000007f")
    assert p.frame_valid(pt)
    r = p.parse_power(pt)
    assert r.uptime_s == 329
    assert r.energy_wh == 1.5           # [5:8]=0x0f=15, /10
    assert r.voltage == 119.08          # [8:10]=0x2e84=11908, /100
    assert r.current == 0.17            # [10:12]=0x0011=17, /100
    assert r.power == 16.36             # [12:15]=0x000664=1636, /100
    assert r.power_factor == 82         # [15]=0x52
    assert r.has_load is True
    # V x I x pf ~= P confirms the /100 divisors (a /1000 current would be 10x too small)
    assert abs(r.voltage * r.current * r.power_factor / 100 - r.power) < 1.0


def test_parse_indicator():
    pt = bytes.fromhex("aa16010000173b01000000000000000000000090")
    ind = p.parse_indicator(pt)
    assert ind.enabled is True
    assert ind.always_on is True
    assert ind.start == (0, 0)
    assert ind.end == (23, 59)


def test_parse_child_lock():
    assert p.parse_child_lock(bytes.fromhex("aa1f0000000000000000000000000000000000b5")) is False
    assert p.parse_child_lock(bytes.fromhex("aa1f0100000000000000000000000000000000b4")) is True


def test_parse_version_ascii():
    pt = bytes.fromhex("aa06312e30302e3433000000000000000000009a")
    assert p.parse_version(pt) == "1.00.43"


# ---- handshake ----------------------------------------------------------------
def test_session_key_roundtrip():
    sess = os.urandom(16)
    # device response = PSK-encrypted (e701 + session_key + pad)
    resp_plain = p.build_frame(p.OP_HANDSHAKE1 + sess + b"\x00")
    resp = p.encrypt(resp_plain, p.PSK)
    assert p.session_key_from_response(resp) == sess


# ---- advertisement ------------------------------------------------------------
def test_advertisement_state():
    # state byte is payload index 4, for either company-id / provisioning state
    assert p.parse_advertisement_state({0x8843: bytes.fromhex("ec0002010100")}) is True
    assert p.parse_advertisement_state({0x8843: bytes.fromhex("ec0002010000")}) is False
    assert p.parse_advertisement_state({0x8803: bytes.fromhex("ec0001010100")}) is True
    assert p.parse_advertisement_state({0x8803: bytes.fromhex("ec0001010000")}) is False
    assert p.parse_advertisement_state({0x004c: b"\x01\x02"}) is None
