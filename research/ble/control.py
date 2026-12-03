"""Phase 2: FULL local control of the H5086 over BLE (handshake + session key).

Protocol (recovered from app capture + SoloUnity/govee-ble-purifiers):
  frame = AES-128-ECB(bytes[0:16]) + RC4-keystream-XOR(bytes[16:20]), same key.
  checksum = XOR(bytes[0:19]) at byte 19.
  Handshake: write e701+rand (PSK) -> recv e701 resp -> session_key = psk_dec(resp)[2:18];
             write e702+rand (PSK); then write 3301 01/00 encrypted with session_key.

    .venv\\Scripts\\python research\\ble\\control.py on
    .venv\\Scripts\\python research\\ble\\control.py off
    .venv\\Scripts\\python research\\ble\\control.py cycle   # off, on, off, on (demo)
"""

from __future__ import annotations

import argparse
import asyncio
import os

from bleak import BleakClient, BleakScanner
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TARGET = "D0:C9:07:A2:93:C1"
WRITE = "00010203-0405-0607-0809-0a0b0c0d2b11"
NOTIFY = "00010203-0405-0607-0809-0a0b0c0d2b10"
PSK = b"MakingLifeSmarte"


def rc4(key: bytes, length: int) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(length)
    i = j = 0
    for o in range(length):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[o] = s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _aes(block: bytes, key: bytes, enc: bool) -> bytes:
    c = Cipher(algorithms.AES(key), modes.ECB())
    ctx = c.encryptor() if enc else c.decryptor()
    return ctx.update(block) + ctx.finalize()


def checksum(b19: bytes) -> int:
    x = 0
    for c in b19:
        x ^= c
    return x


def build_plain(opcode_payload: bytes) -> bytes:
    """2-byte opcode + payload -> 19 bytes + 1 checksum byte = 20-byte plaintext frame."""
    body = (opcode_payload + bytes(19))[:19]
    return body + bytes([checksum(body)])


def encrypt(plain20: bytes, key: bytes) -> bytes:
    head = _aes(plain20[:16], key, True)
    tail = bytes(a ^ b for a, b in zip(plain20[16:], rc4(key, 4)))
    return head + tail


def decrypt(raw20: bytes, key: bytes) -> bytes:
    head = _aes(raw20[:16], key, False)
    tail = bytes(a ^ b for a, b in zip(raw20[16:], rc4(key, 4)))
    return head + tail


class Plug:
    def __init__(self, client: BleakClient) -> None:
        self.c = client
        self.session_key: bytes | None = None
        self._e701 = asyncio.Event()
        self.state: int | None = None

    def _on(self, _h, data) -> None:  # noqa: ANN001
        raw = bytes(data)
        if len(raw) != 20:
            return
        pt = decrypt(raw, PSK)
        if pt[:2] == b"\xe7\x01":
            self.session_key = pt[2:18]
            self._e701.set()
        elif pt[:2] == b"\xaa\x01":
            self.state = pt[2]
            print(f"    [state notify] {'ON' if pt[2] else 'OFF'}")
        elif pt[:2] == b"\xee\x19":
            v = int.from_bytes(pt[8:10], "big") / 100
            p = int.from_bytes(pt[12:15], "big") / 100
            print(f"    [power notify] {v} V, {p} W")

    async def handshake(self) -> None:
        await self.c.start_notify(NOTIFY, self._on)
        self._e701.clear()
        await self.c.write_gatt_char(WRITE, encrypt(build_plain(b"\xe7\x01" + os.urandom(17)), PSK), response=False)
        await asyncio.wait_for(self._e701.wait(), timeout=5)
        await self.c.write_gatt_char(WRITE, encrypt(build_plain(b"\xe7\x02" + os.urandom(17)), PSK), response=False)
        await asyncio.sleep(0.2)
        assert self.session_key is not None
        print(f"  session key = {self.session_key.hex()}")

    async def set_power(self, on: bool) -> None:
        if not self.session_key:
            await self.handshake()
        frame = encrypt(build_plain(bytes([0x33, 0x01, 1 if on else 0])), self.session_key)
        print(f"  -> {'ON' if on else 'OFF'}  frame={frame.hex()}")
        await self.c.write_gatt_char(WRITE, frame, response=False)
        await asyncio.sleep(1.5)


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["on", "off", "cycle"])
    ap.add_argument("--address", default=TARGET)
    args = ap.parse_args()

    dev = await BleakScanner.find_device_by_address(args.address, timeout=20)
    if not dev:
        raise SystemExit("device not found")
    async with BleakClient(dev) as client:
        plug = Plug(client)
        await plug.handshake()
        if args.action == "cycle":
            for on in (False, True, False, True):
                await plug.set_power(on)
                await asyncio.sleep(1.5)
        else:
            await plug.set_power(args.action == "on")
        await asyncio.sleep(1.0)


if __name__ == "__main__":
    asyncio.run(main())
