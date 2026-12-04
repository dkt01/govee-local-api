"""Pure, I/O-free protocol layer for the Govee H5086 smart plug (local BLE).

Everything here is deterministic and unit-testable with golden frames captured from
the device / the Govee app. No bleak, no async — just bytes in, bytes out.

Frame format (20 bytes):
    bytes[0:16]  = AES-128-ECB(key)         over the plaintext head
    bytes[16:20] = plaintext XOR RC4(key)[:4]  (same key feeds AES and RC4)
Plaintext layout (before encryption):
    [0:2]   opcode
    [2:19]  payload (zero-padded)
    [19]    XOR checksum of bytes[0:19]

Two GATT channels carry frames (both use the same session key):
    control  service ...1910: write ...2b11 (write-without-response), notify ...2b10
    history  service 494e5445-...: write+notify ...2014 (write WITH response), notify ...2015
             (only used for the hourly energy-history bulk transfer)

Session:
    write  e701 + 17 random bytes   (encrypted with the pre-shared key, PSK)
    notify e701 + <16-byte session key> ...   -> SESSION_KEY = decrypt_psk(resp)[2:18]
    write  e702 + 17 random bytes   (PSK)
    thereafter every command/query is encrypted with SESSION_KEY.

The pre-shared key is the ASCII string ``MakingLifeSmarte``.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PSK: bytes = b"MakingLifeSmarte"
FRAME_LEN = 20

WRITE_CHAR = "00010203-0405-0607-0809-0a0b0c0d2b11"
NOTIFY_CHAR = "00010203-0405-0607-0809-0a0b0c0d2b10"
SERVICE_UUID = "00010203-0405-0607-0809-0a0b0c0d1910"
# history (bulk-transfer) channel
HISTORY_SERVICE_UUID = "494e5445-4c4c-495f-524f-434b535f4857"
HISTORY_CTRL_CHAR = "494e5445-4c4c-495f-524f-434b535f2014"   # write (with response) + notify
HISTORY_DATA_CHAR = "494e5445-4c4c-495f-524f-434b535f2015"   # notify: raw record frames

# Govee company IDs seen in the manufacturer-specific advertisement data.
GOVEE_COMPANY_IDS = (0x8843, 0x8803)

# ---- opcodes (first two plaintext bytes) --------------------------------------
# power / state
OP_POWER = b"\x33\x01"           # set power          33 01 <01|00>
OP_STATE = b"\xaa\x01"           # query/report state aa 01 -> <01|00>
OP_POWER_QUERY = b"\xaa\x19"     # query power/energy
OP_POWER_PUSH = b"\xee\x19"      # pushed power/energy
# identity
OP_FW = b"\xaa\x06"              # firmware version (ascii)
OP_HW = b"\xaa\x07"              # hw info: aa07 10 -> 10 <wifi-mac LE 6> ...
OP_CONFIG = b"\xaa\x08"          # opaque capability/config block
OP_WIFI_MAC = b"\xaa\x14"        # wifi MAC (big-endian, = BLE MAC - 1)
OP_MCU_VERSION = b"\xaa\x20"     # ascii, e.g. 1.02.00
OP_WIFI_VERSION = b"\xaa\x21"    # ascii, e.g. 1.00.43
# settings
OP_INDICATOR_GET = b"\xaa\x16"
OP_INDICATOR_SET = b"\x33\x16"
OP_CHILDLOCK_GET = b"\xaa\x1f"
OP_CHILDLOCK_SET = b"\x33\x1f"
OP_IDENTIFY = b"\xaa\xb1"        # flash LED ~30 s (app "Pairing" step) -> aab1 00 <8 opaque B>
# timers (weekly schedule, on-device, max 10)
OP_TIMER_SET = b"\x33\xb4"       # 33 b4 <idx> <action> <hh> <mm> <days>
OP_TIMER_DELETE = b"\x33\x15"    # 33 15 <idx>  (array compacts)
OP_TIMER_COUNT = b"\xaa\x12"     # -> <count>
OP_TIMER_GET = b"\xaa\x13"       # aa13 <idx> -> <idx> <action> <hh> <mm> <days>
# countdowns (auto-on / auto-off)
OP_COUNTDOWN_SET = b"\x33\xb0"   # 33 b0 <01 on|00 off> <hh> <mm>   (hh=mm=0 cancels)
OP_COUNTDOWN_GET = b"\xaa\xb0"   # aa b0 <01|00> -> <act> <hh> <mm> <remaining_s u24>
# clock
OP_TIMESYNC = b"\x33\xb5"        # 33 b5 <u32 unix s> <01> <tz hours int8>
# power alert (alarm / auto-shutdown thresholds)
OP_POWER_ALERT_SET = b"\x33\x28"   # 33 28 <01 alarm|02 shutdown> <en> <watts u16>
OP_POWER_ALERT_GET = b"\xaa\x27"   # -> 2 x (<configured> <en> <watts u16>)
OP_POWER_ALERT_PUSH = b"\xee\x27"
# timed monitoring
OP_MONITOR_SET = b"\x33\x1a"     # 33 1a 01 <minutes u16> <id u32> | 33 1a 00 (cancel)
OP_MONITOR_GET = b"\xaa\x1a"     # -> <id u32> <status> <minutes u16> <u24>
OP_MONITOR_PUSH = b"\xee\x1a"    # pushed on completion
# energy statistics
OP_CLEAR_ENERGY = b"\x33\x17"    # 33 17 01: reset today's counters + history
OP_RECORDS = b"\xac\x01"         # ac01 <type> -> multi-frame ac00 / ac01.. / acff
RECORD_LAST_HOUR = 0x0D          # 6 x 10-minute buckets
RECORD_TIMERS = 0x13             # all timers (4 bytes each)
# history channel (2014/2015)
OP_HIST_PREPARE = b"\x33\x02"
OP_HIST_REQUEST = b"\x33\x01"    # on the HISTORY channel: 33 01 <start u32> <end u32>
OP_HIST_BEGIN = b"\xee\x02"
OP_HIST_END = b"\xee\x01"        # ee01 <frame count u16>
# session
OP_AUTH = b"\x33\xb2"            # app-stored 8-byte key; not required
OP_HANDSHAKE1 = b"\xe7\x01"
OP_HANDSHAKE2 = b"\xe7\x02"
OP_ACK = b"\xee\xaa"

# Backwards-compatible aliases (pre-0.2 names)
OP_TIMER_CLEAR = OP_TIMER_DELETE
OP_AUTO_COUNTDOWN = OP_COUNTDOWN_SET

MAX_TIMERS = 10
ACTION_ENABLED_BIT = 0x80        # timer action byte: 0x80 enabled, 0x01 turn ON
DAYMASK_FLAG = 0x80              # always set by the app in the day-mask byte
# kept for compatibility
DAY_ENABLED_BIT = DAYMASK_FLAG

POWER_ALERT_ALARM = 0x01
POWER_ALERT_SHUTDOWN = 0x02
POWER_ALERT_MAX_W = 1800

MONITOR_IDLE = 0x00
MONITOR_RUNNING = 0x01
MONITOR_COMPLETED = 0x02
MONITOR_STOPPED = 0x03           # aborted, e.g. plug was off


# ---- primitives ---------------------------------------------------------------
def rc4_keystream(key: bytes, length: int) -> bytes:
    """Standard RC4 keystream of ``length`` bytes."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(length)
    i = j = 0
    for n in range(length):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _aes_block(block: bytes, key: bytes, encrypt: bool) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    ctx = cipher.encryptor() if encrypt else cipher.decryptor()
    return ctx.update(block) + ctx.finalize()


def xor_checksum(data: bytes) -> int:
    x = 0
    for c in data:
        x ^= c
    return x


def build_frame(opcode_payload: bytes) -> bytes:
    """2-byte opcode + payload -> 19-byte body + XOR checksum = 20-byte plaintext."""
    if len(opcode_payload) > 19:
        raise ValueError("opcode+payload must be <= 19 bytes")
    body = (opcode_payload + bytes(19))[:19]
    return body + bytes([xor_checksum(body)])


def encrypt(plain20: bytes, key: bytes) -> bytes:
    if len(plain20) != FRAME_LEN:
        raise ValueError("frame must be 20 bytes")
    head = _aes_block(plain20[:16], key, True)
    tail = bytes(a ^ b for a, b in zip(plain20[16:], rc4_keystream(key, 4), strict=True))
    return head + tail


def decrypt(raw20: bytes, key: bytes) -> bytes:
    if len(raw20) != FRAME_LEN:
        raise ValueError("frame must be 20 bytes")
    head = _aes_block(raw20[:16], key, False)
    tail = bytes(a ^ b for a, b in zip(raw20[16:], rc4_keystream(key, 4), strict=True))
    return head + tail


def frame_valid(plain20: bytes) -> bool:
    """True if the 20-byte plaintext has a correct trailing XOR checksum."""
    return len(plain20) == FRAME_LEN and xor_checksum(plain20[:19]) == plain20[19]


def frame_acceptable(plain20: bytes) -> bool:
    """Checksum-valid, OR an unsolicited ``aa01`` state push.

    Firmware quirk (1.00.43): the state frame the plug pushes on its own when the
    relay changes carries a checksum byte of ``0x00`` instead of the XOR. Replies to
    an explicit ``aa01`` query are checksummed normally.
    """
    if frame_valid(plain20):
        return True
    return (
        len(plain20) == FRAME_LEN
        and plain20[:2] == OP_STATE
        and plain20[2] in (0, 1)
        and plain20[19] == 0
        and not any(plain20[3:19])
    )


# ---- handshake ----------------------------------------------------------------
def handshake1(key: bytes = PSK, nonce: bytes | None = None) -> bytes:
    """Encrypted e701 frame (step 1), PSK by default."""
    nonce = nonce if nonce is not None else os.urandom(17)
    return encrypt(build_frame(OP_HANDSHAKE1 + nonce), key)


def handshake2(key: bytes = PSK, nonce: bytes | None = None) -> bytes:
    """Encrypted e702 frame (step 2)."""
    nonce = nonce if nonce is not None else os.urandom(17)
    return encrypt(build_frame(OP_HANDSHAKE2 + nonce), key)


def session_key_from_response(raw20: bytes, key: bytes = PSK) -> bytes | None:
    """Given the device's e701 notify, return the 16-byte session key (or None)."""
    pt = decrypt(raw20, key)
    if pt[:2] == OP_HANDSHAKE1:
        return pt[2:18]
    return None


# ---- command encoders (return 20-byte PLAINTEXT; caller encrypts with sess key)-
def encode_query(opcode: bytes, *args: int) -> bytes:
    """Generic query frame: opcode + optional argument bytes."""
    return build_frame(opcode + bytes(args))


def encode_power(on: bool) -> bytes:
    return build_frame(OP_POWER + bytes([1 if on else 0]))


def encode_state_query() -> bytes:
    return build_frame(OP_STATE)


def encode_power_query() -> bytes:
    return build_frame(OP_POWER_QUERY)


def encode_version_query() -> bytes:
    return build_frame(OP_FW)


def encode_child_lock(lock: bool) -> bytes:
    # 33 1f 02 <01 lock | 00 unlock>
    return build_frame(OP_CHILDLOCK_SET + bytes([0x02, 1 if lock else 0]))


def encode_child_lock_query() -> bytes:
    return build_frame(OP_CHILDLOCK_GET)


def encode_identify() -> bytes:
    """``aab1``: the plug flashes its LED for ~30 s. The flash stops early if the BLE link drops."""
    return build_frame(OP_IDENTIFY)


def encode_countdown(turn_on: bool, hours: int, minutes: int) -> bytes:
    """Auto-on (``turn_on=True``) / auto-off countdown. ``hours=minutes=0`` cancels.

    33 b0 <01 on | 00 off> <hh> <mm>. The two countdowns are independent and can run
    at the same time. Verified to fire locally (no WiFi/cloud needed).
    """
    if not 0 <= hours <= 23 or not 0 <= minutes <= 59:
        raise ValueError("countdown must be 0..23 h and 0..59 min")
    return build_frame(OP_COUNTDOWN_SET + bytes([1 if turn_on else 0, hours, minutes]))


def encode_countdown_query(turn_on: bool) -> bytes:
    return build_frame(OP_COUNTDOWN_GET + bytes([1 if turn_on else 0]))


def encode_timesync(epoch_seconds: int, tz_offset_hours: int | None = None) -> bytes:
    """33 b5 <u32 BE unix seconds> [01 <tz offset hours, int8>].

    The app always appends ``01`` + the local UTC offset in whole hours (``01 fa`` for
    UTC-6). Timers use plug-local time, so pass the offset (``None`` omits it).
    """
    body = OP_TIMESYNC + (epoch_seconds & 0xFFFFFFFF).to_bytes(4, "big")
    if tz_offset_hours is not None:
        if not -12 <= tz_offset_hours <= 14:
            raise ValueError("tz offset out of range")
        body += bytes([0x01, tz_offset_hours & 0xFF])
    return build_frame(body)


def local_tz_offset_hours(epoch_seconds: float | None = None) -> int:
    """The host's current UTC offset in whole hours (DST-aware)."""
    t = time.localtime(epoch_seconds)
    return round((t.tm_gmtoff or 0) / 3600)


def days_to_mask(days: set[int] | list[int] | tuple[int, ...]) -> int:
    """weekdays (0=Mon .. 6=Sun) -> device day-mask byte (0x80 flag always set).

    An empty set means a one-shot timer (fires once at the next occurrence, then the
    plug clears its enabled bit).
    """
    mask = DAYMASK_FLAG
    for d in days:
        if not 0 <= d <= 6:
            raise ValueError("weekday must be 0..6 (Mon..Sun)")
        mask |= 1 << d
    return mask


def mask_to_days(mask: int) -> set[int]:
    return {d for d in range(7) if mask & (1 << d)}


def encode_timer(
    *,
    index: int,
    turn_on: bool,
    hour: int,
    minute: int,
    days: set[int] | list[int] | tuple[int, ...] = (),
    enabled: bool = True,
) -> bytes:
    """33 b4 <idx> <action> <hh> <mm> <daymask>.

    The plug keeps a compact array of up to 10 timers. ``index`` < count overwrites
    that entry; ``index == count`` appends; writes past 10 are acked but dropped.
    action = 0x80 (enabled) | 0x01 (turn on). Times are plug-local (see timesync).
    """
    if not 0 <= index < MAX_TIMERS:
        raise ValueError(f"timer index must be 0..{MAX_TIMERS - 1}")
    if not 0 <= hour <= 23 or not 0 <= minute <= 59:
        raise ValueError("invalid time")
    action = (ACTION_ENABLED_BIT if enabled else 0) | (0x01 if turn_on else 0x00)
    return build_frame(OP_TIMER_SET + bytes([index, action, hour, minute, days_to_mask(days)]))


def encode_timer_delete(index: int) -> bytes:
    """33 15 <idx> — delete one timer; later entries shift down by one."""
    if not 0 <= index < MAX_TIMERS:
        raise ValueError(f"timer index must be 0..{MAX_TIMERS - 1}")
    return build_frame(OP_TIMER_DELETE + bytes([index]))


def encode_clear_schedule() -> bytes:
    """Deprecated: deletes timer index 0 only. Use encode_timer_delete()."""
    return encode_timer_delete(0)


def encode_indicator(
    *,
    enabled: bool,
    always_on: bool,
    start: tuple[int, int] = (0, 0),
    end: tuple[int, int] = (23, 59),
) -> bytes:
    # 33 16 <EN> <sh> <sm> <eh> <em> <mode:01 always / 00 period>
    sh, sm = start
    eh, em = end
    mode = 0x01 if always_on else 0x00
    return build_frame(OP_INDICATOR_SET + bytes([1 if enabled else 0, sh, sm, eh, em, mode]))


def encode_indicator_query() -> bytes:
    return build_frame(OP_INDICATOR_GET)


def encode_power_alert(kind: int, *, enabled: bool, watts: int | None = None) -> bytes:
    """33 28 <01 alarm | 02 shutdown> <en> <watts u16 BE>. Disable sends watts=0xffff
    (as the app does) unless ``watts`` is given."""
    if kind not in (POWER_ALERT_ALARM, POWER_ALERT_SHUTDOWN):
        raise ValueError("kind must be POWER_ALERT_ALARM or POWER_ALERT_SHUTDOWN")
    if watts is None:
        if enabled:
            raise ValueError("watts required when enabling")
        watts = 0xFFFF
    elif not 0 <= watts <= POWER_ALERT_MAX_W:
        raise ValueError(f"watts must be 0..{POWER_ALERT_MAX_W}")
    return build_frame(OP_POWER_ALERT_SET + bytes([kind, 1 if enabled else 0]) + watts.to_bytes(2, "big"))


def encode_monitor_start(minutes: int, session_id: int | None = None) -> bytes:
    """33 1a 01 <minutes u16> <id u32>. ``session_id`` is an opaque tag echoed back."""
    if not 1 <= minutes <= 23 * 60 + 59:
        raise ValueError("minutes must be 1..1439")
    sid = int.from_bytes(os.urandom(2), "big") if session_id is None else session_id
    return build_frame(OP_MONITOR_SET + b"\x01" + minutes.to_bytes(2, "big") + (sid & 0xFFFFFFFF).to_bytes(4, "big"))


def encode_monitor_cancel() -> bytes:
    return build_frame(OP_MONITOR_SET + b"\x00")


def encode_clear_energy() -> bytes:
    return build_frame(OP_CLEAR_ENERGY + b"\x01")


def encode_records_query(record_type: int) -> bytes:
    return build_frame(OP_RECORDS + bytes([record_type]))


def encode_history_prepare() -> bytes:
    return build_frame(OP_HIST_PREPARE)


def encode_history_request(start_ts: int, end_ts: int) -> bytes:
    """History-channel range request: 33 01 <start u32> <end u32> (unix seconds; the
    app aligns both to whole hours)."""
    return build_frame(OP_HIST_REQUEST + start_ts.to_bytes(4, "big") + end_ts.to_bytes(4, "big"))


# ---- reply decoders -----------------------------------------------------------
@dataclass(frozen=True)
class PowerReading:
    """One ``aa19``/``ee19`` record.

    ``runtime_today_s`` and ``energy_wh`` are TODAY's counters: they reset at local
    midnight (plug clock, set by time-sync) and on ``clear_energy()``. Expose energy
    to Home Assistant as ``total_increasing`` (HA handles the daily reset).
    """

    runtime_today_s: int
    energy_wh: float
    voltage: float
    current: float
    power: float
    power_factor: int

    @property
    def uptime_s(self) -> int:
        """Deprecated alias of ``runtime_today_s`` (this field was mis-identified as uptime)."""
        return self.runtime_today_s

    @property
    def has_load(self) -> bool:
        """True if the plug is drawing current/power right now. NOTE: an ON plug with
        nothing plugged in draws 0 — this is NOT the on/off state. Use get_state()
        (aa01) for authoritative on/off."""
        return self.power > 0 or self.current > 0


@dataclass(frozen=True)
class IndicatorConfig:
    enabled: bool
    always_on: bool
    start: tuple[int, int]
    end: tuple[int, int]


@dataclass(frozen=True)
class Countdown:
    turn_on: bool          # True = auto-on countdown, False = auto-off
    hours: int             # as set
    minutes: int           # as set
    remaining_s: int       # 0 when idle / expired

    @property
    def active(self) -> bool:
        return self.remaining_s > 0


@dataclass(frozen=True)
class Timer:
    index: int
    enabled: bool
    turn_on: bool
    hour: int
    minute: int
    days: frozenset[int]   # 0=Mon .. 6=Sun; empty = one-shot

    @property
    def one_shot(self) -> bool:
        return not self.days


@dataclass(frozen=True)
class PowerAlert:
    configured: bool
    enabled: bool
    watts: int


@dataclass(frozen=True)
class PowerAlertConfig:
    alarm: PowerAlert       # notify-only threshold (the app raises the alert)
    shutdown: PowerAlert    # plug turns itself off above this power


@dataclass(frozen=True)
class MonitorStatus:
    session_id: int
    status: int            # MONITOR_* constant
    minutes: int           # set duration while running; elapsed minutes when done
    value: int             # running: remaining seconds; completed: energy (unverified)

    @property
    def running(self) -> bool:
        return self.status == MONITOR_RUNNING


@dataclass(frozen=True)
class EnergyBucket:
    start_ts: int          # unix seconds, bucket start
    duration_s: int
    runtime_min: int       # minutes the relay was ON in this bucket
    energy_wh: float


def parse_state(pt: bytes) -> bool:
    if pt[:2] != OP_STATE:
        raise ValueError("not an aa01 frame")
    return bool(pt[2])


def parse_power(pt: bytes) -> PowerReading:
    if pt[:2] not in (OP_POWER_QUERY, OP_POWER_PUSH):
        raise ValueError("not an aa19/ee19 frame")
    return PowerReading(
        runtime_today_s=int.from_bytes(pt[2:5], "big"),
        energy_wh=int.from_bytes(pt[5:8], "big") / 10,
        voltage=int.from_bytes(pt[8:10], "big") / 100,
        current=int.from_bytes(pt[10:12], "big") / 100,
        power=int.from_bytes(pt[12:15], "big") / 100,
        power_factor=pt[15],
    )


def parse_ascii(pt: bytes) -> str:
    return pt[2:19].split(b"\x00", 1)[0].decode("ascii", "replace")


def parse_version(pt: bytes) -> str:
    if pt[:2] != OP_FW:
        raise ValueError("not an aa06 frame")
    return parse_ascii(pt)


def parse_wifi_mac(pt: bytes) -> str:
    if pt[:2] != OP_WIFI_MAC:
        raise ValueError("not an aa14 frame")
    return ":".join(f"{b:02X}" for b in pt[2:8])


def parse_child_lock(pt: bytes) -> bool:
    """``aa1f 00 <lock>`` - the lock flag is at byte 3 (byte 2 has always read 0)."""
    if pt[:2] != OP_CHILDLOCK_GET:
        raise ValueError("not an aa1f frame")
    return bool(pt[3])


def parse_indicator(pt: bytes) -> IndicatorConfig:
    if pt[:2] != OP_INDICATOR_GET:
        raise ValueError("not an aa16 frame")
    return IndicatorConfig(
        enabled=bool(pt[2]),
        start=(pt[3], pt[4]),
        end=(pt[5], pt[6]),
        always_on=bool(pt[7]),
    )


def parse_countdown(pt: bytes) -> Countdown:
    if pt[:2] != OP_COUNTDOWN_GET:
        raise ValueError("not an aab0 frame")
    return Countdown(
        turn_on=bool(pt[2]),
        hours=pt[3],
        minutes=pt[4],
        remaining_s=int.from_bytes(pt[5:8], "big"),
    )


def parse_timer_entry(index: int, entry4: bytes) -> Timer:
    """4-byte entry ``<action> <hh> <mm> <daymask>``."""
    action, hh, mm, mask = entry4[:4]
    return Timer(
        index=index,
        enabled=bool(action & ACTION_ENABLED_BIT),
        turn_on=bool(action & 0x01),
        hour=hh,
        minute=mm,
        days=frozenset(mask_to_days(mask)),
    )


def parse_timer(pt: bytes) -> Timer:
    """``aa13`` reply: aa13 <idx> <action> <hh> <mm> <daymask>."""
    if pt[:2] != OP_TIMER_GET:
        raise ValueError("not an aa13 frame")
    return parse_timer_entry(pt[2], pt[3:7])


def parse_timer_count(pt: bytes) -> int:
    if pt[:2] != OP_TIMER_COUNT:
        raise ValueError("not an aa12 frame")
    return pt[2]


def parse_timer_list(data: bytes) -> list[Timer]:
    """Payload of an ``ac01 13`` multi-frame reply -> timers in index order."""
    return [parse_timer_entry(i, data[o : o + 4]) for i, o in enumerate(range(0, len(data) - 3, 4))]


def parse_power_alert(pt: bytes) -> PowerAlertConfig:
    if pt[:2] not in (OP_POWER_ALERT_GET, OP_POWER_ALERT_PUSH, b"\xaa\x28"):
        raise ValueError("not an aa27/ee27 frame")

    def one(o: int) -> PowerAlert:
        watts = int.from_bytes(pt[o + 2 : o + 4], "big")
        return PowerAlert(configured=bool(pt[o]), enabled=bool(pt[o + 1]), watts=watts)

    return PowerAlertConfig(alarm=one(2), shutdown=one(6))


def parse_monitor(pt: bytes) -> MonitorStatus:
    if pt[:2] not in (OP_MONITOR_GET, OP_MONITOR_PUSH):
        raise ValueError("not an aa1a/ee1a frame")
    return MonitorStatus(
        session_id=int.from_bytes(pt[2:6], "big"),
        status=pt[6],
        minutes=int.from_bytes(pt[7:9], "big"),
        value=int.from_bytes(pt[9:12], "big"),
    )


# ---- multi-frame record replies (ac00 / ac01.. / acff) -------------------------
class RecordAssembler:
    """Reassemble an ``ac01 <type>`` reply.

    first frame : ac 00 <n_frames u8> <last_len u16 BE> 01 <type> <data[7:19]>
    middle      : ac <seq 01..>  <data[2:19]>
    last        : ac ff          <data[2:2+last_len]>
    With a single frame, data = first[7:7+last_len].
    """

    def __init__(self) -> None:
        self.record_type: int | None = None
        self.n_frames = 0
        self.last_len = 0
        self._parts: list[bytes] = []
        self.done = False

    def feed(self, pt: bytes) -> bool:
        """Feed one decrypted frame; returns True when the record is complete."""
        if pt[0] != 0xAC:
            return False
        if pt[1] == 0x00:
            self.n_frames = pt[2]
            self.last_len = int.from_bytes(pt[3:5], "big")
            self.record_type = pt[6]
            if self.n_frames <= 1:
                self._parts = [pt[7 : 7 + self.last_len]]
                self.done = True
            else:
                self._parts = [pt[7:19]]
        elif pt[1] == 0xFF:
            self._parts.append(pt[2 : 2 + self.last_len])
            self.done = True
        else:
            self._parts.append(pt[2:19])
        return self.done

    @property
    def data(self) -> bytes:
        return b"".join(self._parts)


def parse_last_hour(data: bytes, bucket_s: int = 600) -> list[EnergyBucket]:
    """Payload of ``ac01 0d``: <start u32> then 3-byte buckets <runtime_min> <energy u16 0.1Wh>.

    Buckets whose bytes are 0xff (no data yet / cleared) are skipped.
    """
    if len(data) < 4:
        return []
    start = int.from_bytes(data[:4], "big")
    out: list[EnergyBucket] = []
    for i, o in enumerate(range(4, len(data) - 2, 3)):
        rt, e = data[o], int.from_bytes(data[o + 1 : o + 3], "big")
        if rt == 0xFF or e == 0xFFFF:
            continue
        out.append(EnergyBucket(start + i * bucket_s, bucket_s, rt, e / 10))
    return out


def parse_history_frame(raw_pt: bytes, start_ts: int) -> list[EnergyBucket]:
    """One hourly-history data frame (from the HISTORY_DATA_CHAR, decrypted).

    Layout: <hour index u16 (hours since the request's start_ts)> <00 00>
            then up to 5 x <runtime_min u8> <energy u16, 0.1 Wh>; 0xff pads.
    """
    idx = int.from_bytes(raw_pt[:2], "big")
    out: list[EnergyBucket] = []
    for k, o in enumerate(range(4, 19, 3)):
        rt, e = raw_pt[o], int.from_bytes(raw_pt[o + 1 : o + 3], "big")
        if rt == 0xFF or e == 0xFFFF:
            break
        out.append(EnergyBucket(start_ts + (idx + k) * 3600, 3600, rt, e / 10))
    return out


# ---- advertisement (passive, connectionless) ----------------------------------
def parse_advertisement_state(mfr_data: dict[int, bytes]) -> bool | None:
    """Passive power state from manufacturer-specific advertisement data.

    Payload index 4 carries the power state (0x01 on / 0x00 off). Returns None if no
    Govee manufacturer record is present or it is too short.
    """
    for cid in GOVEE_COMPANY_IDS:
        data = mfr_data.get(cid)
        if data and len(data) >= 5:
            return bool(data[4])
    return None
