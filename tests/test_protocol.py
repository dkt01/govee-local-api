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
        # auto-on 0h01 (app capture), auto-on 1h02, auto-off 2h01, cancel
        (p.encode_countdown(True, 0, 1), "33b0010001000000000000000000000000000083"),
        (p.encode_countdown(True, 1, 2), "33b0010102000000000000000000000000000081"),
        (p.encode_countdown(False, 2, 1), "33b0000201000000000000000000000000000080"),
        (p.encode_countdown(False, 0, 0), "33b0000000000000000000000000000000000083"),
        (p.encode_power_alert(1, enabled=True, watts=1212), "3328010104bc00000000000000000000000000a3"),
        (p.encode_power_alert(2, enabled=True, watts=1222), "3328020104c600000000000000000000000000da"),
        (p.encode_power_alert(p.POWER_ALERT_ALARM, enabled=False), "33280100ffff000000000000000000000000001a"),
        (p.encode_monitor_start(4, 0x266C), "331a0100040000266c0000000000000000000066"),
        (p.encode_clear_energy(), "3317010000000000000000000000000000000025"),
        (p.encode_timer_delete(1), "3315010000000000000000000000000000000027"),
        (p.encode_timesync(0x6B1107D4, -6), "33b56b1107d401fa0000000000000000000000d4"),
        (p.encode_identify(), "aab100000000000000000000000000000000001b"),  # app capture
        (p.encode_history_request(0x6B11F470, 0x6B121090), "33016b11f4706b12109000000000000000000035"),
    ],
)
def test_encoder_golden(frame, expected_hex):
    assert frame.hex() == expected_hex


def test_childlock_golden_full():
    assert p.encode_child_lock(True).hex() == "331f0201000000000000000000000000000000" + "2f"
    assert p.encode_child_lock(False).hex() == "331f0200000000000000000000000000000000" + "2e"


def test_timer_golden_mon_wed_fri():
    # On, 00:00, Mon/Wed/Fri  (captured: 33 b4 00 81 00 00 95 ... checksum 93)
    frame = p.encode_timer(index=0, turn_on=True, hour=0, minute=0, days={0, 2, 4})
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
    assert r.runtime_today_s == 84
    assert r.energy_wh == 0.0
    assert r.voltage == 120.79
    assert r.current == 0.0
    assert r.power == 0.0
    assert r.power_factor == 0
    assert r.has_load is False  # ON but no load draws 0 — not the on/off state


def test_parse_power_aa19_with_voltage():
    pt = bytes.fromhex("aa1900003c0000002ef400000000000000000011")
    r = p.parse_power(pt)
    assert r.runtime_today_s == 60
    assert r.voltage == 120.20


def test_parse_power_under_real_load():
    # captured from a grow-light plug drawing ~16 W (confirms current/power /100 scaling)
    pt = bytes.fromhex("aa1900014900000f2e840011000664520000007f")
    assert p.frame_valid(pt)
    r = p.parse_power(pt)
    assert r.runtime_today_s == 329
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
    # live capture after 331f 02 01: lock flag is byte 3
    assert p.parse_child_lock(bytes.fromhex("aa1f0001000000000000000000000000000000b4")) is True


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


# ---- 2026-12-03 pass 4 captures (app HCI snoop + laptop live tests) -------------
def test_timer_golden_app_captures():
    # app: OFF 02:04 Mon/Fri/Sun at index 0 ; ON 01:01 Tue/Sat at index 1
    assert p.encode_timer(index=0, turn_on=False, hour=2, minute=4, days={0, 4, 6}).hex() == (
        "33b400800204d1000000000000000000000000d0")
    assert p.encode_timer(index=1, turn_on=True, hour=1, minute=1, days={1, 5}).hex() == (
        "33b401810101a2000000000000000000000000a5")
    # app toggled index 0 off: enabled bit cleared in the ACTION byte, day mask kept
    assert p.encode_timer(index=0, turn_on=False, hour=2, minute=4, days={0, 4, 6}, enabled=False).hex() == (
        "33b400000204d100000000000000000000000050")
    # one-shot (no repeat days): day mask = 0x80 only
    assert p.encode_timer(index=2, turn_on=False, hour=2, minute=0).hex() == (
        "33b4028002008000000000000000000000000087")


def test_parse_timer_aa13_and_list():
    t = p.parse_timer(bytes.fromhex("aa1305811227ff000000000000000000000000f7"))
    assert (t.index, t.enabled, t.turn_on, t.hour, t.minute) == (5, True, True, 18, 39)
    assert t.days == frozenset(range(7))
    asm = p.RecordAssembler()
    assert not asm.feed(bytes.fromhex("ac0002000c0113000204d18002008000121680e1"))
    assert asm.feed(bytes.fromhex("acff81121a88811225ff81001fff00000000007a"))
    timers = p.parse_timer_list(asm.data)
    assert len(timers) == 6
    assert timers[0] == p.Timer(0, False, False, 2, 4, frozenset({0, 4, 6}))
    assert timers[1].one_shot and timers[1].enabled and not timers[1].turn_on
    assert timers[5].hour == 0 and timers[5].minute == 31


def test_record_assembler_three_frames_and_single():
    asm = p.RecordAssembler()
    for h in ("ac0003000b011300030080000301800003028036",
              "ac010003038000030480000305800003068000a9",
              "acff0307800003088000030980000000000000d6"):
        asm.feed(bytes.fromhex(h))
    assert asm.done and len(p.parse_timer_list(asm.data)) == 10
    empty = p.RecordAssembler()
    assert empty.feed(bytes.fromhex("ac000100000113000000000000000000000000bf"))
    assert p.parse_timer_list(empty.data) == []


def test_parse_last_hour_buckets():
    # desk grow light ~16 W: six 10-minute buckets from 17:10
    asm = p.RecordAssembler()
    asm.feed(bytes.fromhex("ac0002000a010d6b11f6c80a001b0a001c0a00e1"))
    asm.feed(bytes.fromhex("acff1c0a001c0a001c0a001c0000000000000059"))
    b = p.parse_last_hour(asm.data)
    assert len(b) == 6
    assert b[0].start_ts == 0x6B11F6C8 and b[0].runtime_min == 10 and b[0].energy_wh == 2.7
    assert b[5].start_ts == 0x6B11F6C8 + 5 * 600 and b[5].energy_wh == 2.8
    # cleared plug: all 0xff -> no buckets
    asm = p.RecordAssembler()
    asm.feed(bytes.fromhex("ac0002000a010d6b11f6c8ffffffffffffffffec"))
    asm.feed(bytes.fromhex("acffffffffffffffffffffff0000000000000053"))
    assert p.parse_last_hour(asm.data) == []


def test_parse_history_frames():
    start = 0x6B11F470  # 17:00
    recs = p.parse_history_frame(bytes.fromhex("000000003c00a5ffffffffffffffffffffffff99"), start)
    assert recs == [p.EnergyBucket(start, 3600, 60, 16.5)]
    recs = p.parse_history_frame(bytes.fromhex("000100000a001cffffffffffffffffffffffff17"), start)
    assert recs == [p.EnergyBucket(start + 3600, 3600, 10, 2.8)]
    # plug "3": five packed hours per frame, index = hours since start
    recs = p.parse_history_frame(bytes.fromhex("1f9500003200003c00003c00003b00003c0000bf"), 0x6954BBE0)
    assert [r.runtime_min for r in recs] == [50, 60, 60, 59, 60]
    assert recs[0].start_ts == 0x6954BBE0 + 0x1F95 * 3600


def test_parse_countdown_power_alert_monitor():
    c = p.parse_countdown(bytes.fromhex("aab0010102000e55000000000000000000000043"))
    assert (c.turn_on, c.hours, c.minutes, c.remaining_s, c.active) == (True, 1, 2, 3669, True)
    c = p.parse_countdown(bytes.fromhex("aab000000000000000000000000000000000001a"))
    assert not c.active
    a = p.parse_power_alert(bytes.fromhex("ee27010004bc010104c6000000000000000000b2"))
    assert a.alarm == p.PowerAlert(True, False, 1212)
    assert a.shutdown == p.PowerAlert(True, True, 1222)
    d = p.parse_power_alert(bytes.fromhex("aa2700000708000007080000000000000000008d"))
    assert d.alarm.watts == 1800 and not d.alarm.enabled  # factory default
    m = p.parse_monitor(bytes.fromhex("aa1a0000123401000500012c00000000000000bf"))
    assert (m.session_id, m.status, m.minutes, m.value, m.running) == (0x1234, p.MONITOR_RUNNING, 5, 300, True)
    m = p.parse_monitor(bytes.fromhex("ee1a0000266c02000400000000000000000000b8"))
    assert m.status == p.MONITOR_COMPLETED and m.minutes == 4


def test_runtime_today_and_alias():
    # desk grow light: 10h31m45s on today, 172.0 Wh today (app: "0.1720 kWh", "10h 31min")
    r = p.parse_power(bytes.fromhex("aa190094110006b82e62001100065d52000000dc"))
    assert r.runtime_today_s == 37905 and r.uptime_s == 37905
    assert r.energy_wh == 172.0


def test_unsolicited_state_push_zero_checksum_accepted():
    push = bytes.fromhex("aa01010000000000000000000000000000000000")
    assert not p.frame_valid(push)
    assert p.frame_acceptable(push)
    assert not p.frame_acceptable(bytes.fromhex("aa19010000000000000000000000000000000000"))


def test_wifi_mac_and_ascii():
    assert p.parse_wifi_mac(bytes.fromhex("aa14d0c90793c782000000000000000000000076")) == "D0:C9:07:93:C7:82"
    assert p.parse_ascii(bytes.fromhex("aa20312e30322e303000000000000000000000b9")) == "1.02.00"
