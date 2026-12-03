"""Phase 2: does a correctly-encrypted 3301 on/off work WITHOUT any handshake?

Hypothesis: the AES key (MakingLifeSmarte) is itself the authorization, so an
encrypted `3301 01` (on) / `3301 00` (off) written to 2b11 switches the plug with
no button/aab1 step. We try a few trailer variants since the outgoing trailer tag
is unconfirmed. Watch the plug's LED / a plugged-in lamp.

NO button press needed. Nothing here can reset or harm the plug.
    .venv\\Scripts\\python research\\ble\\enc_direct.py
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt

from bleak import BleakClient, BleakScanner
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TARGET = "D0:C9:07:A2:93:C1"
WRITE = "00010203-0405-0607-0809-0a0b0c0d2b11"
NOTIFY = "00010203-0405-0607-0809-0a0b0c0d2b10"
PSK = b"MakingLifeSmarte"

TRAILERS = [
    ("tag00", bytes.fromhex("68ee4000")),
    ("tag5f", bytes.fromhex("68ee405f")),
    ("zeros", bytes.fromhex("00000000")),
]


def enc(inner_hex: str) -> bytes:
    b = (bytes.fromhex(inner_hex) + bytes(16))[:16]
    e = Cipher(algorithms.AES(PSK), modes.ECB()).encryptor()
    return e.update(b) + e.finalize()


def dec(raw: bytes) -> bytes:
    d = Cipher(algorithms.AES(PSK), modes.ECB()).decryptor()
    return d.update(raw[:16]) + d.finalize()


def ts() -> str:
    return dt.datetime.now().strftime("%H:%M:%S.%f")[:-3]


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--address", default=TARGET)
    args = ap.parse_args()
    dev = await BleakScanner.find_device_by_address(args.address, timeout=20)
    if not dev:
        raise SystemExit("device not found")

    def on(_h, data) -> None:  # noqa: ANN001
        raw = bytes(data)
        pt = dec(raw) if len(raw) == 20 else raw
        tag = ""
        if len(raw) == 20 and pt[:2] == b"\xaa\x01":
            tag = f"  STATE={'ON' if pt[2] else 'OFF'}"
        print(f"[{ts()}] <<< dec={pt.hex()}{tag}")

    async with BleakClient(dev) as client:
        await client.start_notify(NOTIFY, on)
        print(f"[{ts()}] connected. Trying encrypted 3301 on/off (watch the LED/lamp).")
        for name, tr in TRAILERS:
            for op, word in (("330101", "ON"), ("330100", "OFF")):
                if not client.is_connected:
                    print(f"[{ts()}] disconnected; stopping.")
                    return
                fr = enc(op) + tr
                print(f"[{ts()}] >>> 3301 {word} / trailer {name}  frame={fr.hex()}")
                try:
                    await client.write_gatt_char(WRITE, fr, response=False)
                except Exception as e:  # noqa: BLE001
                    print(f"[{ts()}] write failed: {e}")
                    return
                await asyncio.sleep(3)
        print(f"[{ts()}] done. Did the plug switch at any point? which trailer?")
        await asyncio.sleep(3)


if __name__ == "__main__":
    asyncio.run(main())
