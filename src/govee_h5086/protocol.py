"""Pure, I/O-free protocol layer for the Govee H5086 smart plug (local BLE).

Everything here is deterministic and unit-testable with golden frames captured from
the device / the Govee app. No bleak, no async — just bytes in, bytes out.

Frame format (20 bytes on characteristic ...2b11 write / ...2b10 notify):
    bytes[0:16]  = AES-128-ECB(key)         over the plaintext head
    bytes[16:20] = plaintext XOR RC4(key)[:4]  (same key feeds AES and RC4)
Plaintext layout (before encryption):
    [0:2]   opcode
    [2:19]  payload (zero-padded)
    [19]    XOR checksum of bytes[0:19]

Session:
    write  e701 + 17 random bytes   (encrypted with the pre-shared key, PSK)
    notify e701 + <16-byte session key> ...   -> SESSION_KEY = decrypt_psk(resp)[2:18]
    write  e702 + 17 random bytes   (PSK)
    thereafter every command/query is encrypted with SESSION_KEY.

The pre-shared key is the ASCII string ``MakingLifeSmarte``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PSK: bytes = b"MakingLifeSmarte"
FRAME_LEN = 20

WRITE_CHAR = "00010203-0405-0607-0809-0a0b0c0d2b11"
NOTIFY_CHAR = "00010203-0405-0607-0809-0a0b0c0d2b10"
SERVICE_UUID = "00010203-0405-0607-0809-0a0b0c0d1910"

# Govee company IDs seen in the manufacturer-specific advertisement data.
GOVEE_COMPANY_IDS = (0x8843, 0x8803)

# ---- opcodes (first two plaintext bytes) --------------------------------------
OP_POWER = b"\x33\x01"          # set power          33 01 <01|00>
OP_STATE = b"\xaa\x01"          # query/report state aa 01 -> <01|00>
OP_POWER_QUERY = b"\xaa\x19"    # query power/energy
OP_POWER_PUSH = b"\xee\x19"     # pushed power/energy
OP_FW = b"\xaa\x06"             # firmware version (ascii)
OP_HW = b"\xaa\x07"             # hw/sku
OP_INDICATOR_GET = b"\xaa\x16"
OP_INDICATOR_SET = b"\x33\x16"
OP_CHILDLOCK_GET = b"\xaa\x1f"
OP_CHILDLOCK_SET = b"\x33\x1f"
OP_TIMER_SET = b"\x33\xb4"
OP_TIMER_CLEAR = b"\x33\x15"
OP_TIMER_LIST = b"\xab\x02"
OP_AUTO_COUNTDOWN = b"\x33\xb0"
OP_TIMESYNC = b"\x33\xb5"
OP_AUTH = b"\x33\xb2"
OP_HANDSHAKE1 = b"\xe7\x01"
OP_HANDSHAKE2 = b"\xe7\x02"
OP_ACK = b"\xee\xaa"

# weekday bit positions in the timer day-mask (Mon = bit 0 ... Sun = bit 6)
DAY_ENABLED_BIT = 0x80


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


def encode_auto_countdown(enable: bool, minutes: int) -> bytes:
    # 33 b0 <EN> <minutes big-endian u16>
    if not 0 <= minutes <= 0xFFFF:
        raise ValueError("minutes out of range")
    return build_frame(OP_AUTO_COUNTDOWN + bytes([1 if enable else 0]) + minutes.to_bytes(2, "big"))


def encode_timesync(epoch_seconds: int) -> bytes:
    # 33 b5 <u32 big-endian unix seconds>
    return build_frame(OP_TIMESYNC + (epoch_seconds & 0xFFFFFFFF).to_bytes(4, "big"))


def encode_clear_schedule() -> bytes:
    return build_frame(OP_TIMER_CLEAR + bytes([0]))


def encode_timer_list_query() -> bytes:
    return build_frame(OP_TIMER_LIST + bytes([0x02, 0x00, 0x02]))


def days_to_mask(days: set[int] | list[int] | tuple[int, ...], *, enabled: bool = True) -> int:
    """weekdays (0=Mon .. 6=Sun) -> device day-mask byte."""
    mask = DAY_ENABLED_BIT if enabled else 0
    for d in days:
        if not 0 <= d <= 6:
            raise ValueError("weekday must be 0..6 (Mon..Sun)")
        mask |= 1 << d
    return mask


def mask_to_days(mask: int) -> set[int]:
    return {d for d in range(7) if mask & (1 << d)}


def encode_timer(
    *,
    slot: int,
    turn_on: bool,
    hour: int,
    minute: int,
    days: set[int] | list[int] | tuple[int, ...],
    enabled: bool = True,
) -> bytes:
    # 33 b4 <slot> <action> <hh> <mm> <daymask>
    if not 0 <= hour <= 23 or not 0 <= minute <= 59:
        raise ValueError("invalid time")
    action = DAY_ENABLED_BIT | (0x01 if turn_on else 0x00)
    daymask = days_to_mask(days, enabled=enabled)
    return build_frame(OP_TIMER_SET + bytes([slot & 0xFF, action, hour, minute, daymask]))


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


# ---- reply decoders -----------------------------------------------------------
@dataclass(frozen=True)
class PowerReading:
    uptime_s: int
    energy_wh: float
    voltage: float
    current: float
    power: float
    power_factor: int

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
class ScheduleEntry:
    slot: int
    turn_on: bool
    hour: int
    minute: int
    days: set[int] = field(default_factory=set)
    enabled: bool = True


def parse_state(pt: bytes) -> bool:
    if pt[:2] != OP_STATE:
        raise ValueError("not an aa01 frame")
    return bool(pt[2])


def parse_power(pt: bytes) -> PowerReading:
    if pt[:2] not in (OP_POWER_QUERY, OP_POWER_PUSH):
        raise ValueError("not an aa19/ee19 frame")
    return PowerReading(
        uptime_s=int.from_bytes(pt[2:5], "big"),
        energy_wh=int.from_bytes(pt[5:8], "big") / 10,
        voltage=int.from_bytes(pt[8:10], "big") / 100,
        current=int.from_bytes(pt[10:12], "big") / 100,
        power=int.from_bytes(pt[12:15], "big") / 100,
        power_factor=pt[15],
    )


def parse_version(pt: bytes) -> str:
    if pt[:2] != OP_FW:
        raise ValueError("not an aa06 frame")
    return pt[2:19].split(b"\x00", 1)[0].decode("ascii", "replace")


def parse_child_lock(pt: bytes) -> bool:
    if pt[:2] != OP_CHILDLOCK_GET:
        raise ValueError("not an aa1f frame")
    return bool(pt[2])


def parse_indicator(pt: bytes) -> IndicatorConfig:
    if pt[:2] != OP_INDICATOR_GET:
        raise ValueError("not an aa16 frame")
    return IndicatorConfig(
        enabled=bool(pt[2]),
        start=(pt[3], pt[4]),
        end=(pt[5], pt[6]),
        always_on=bool(pt[7]),
    )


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
