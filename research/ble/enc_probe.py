"""Phase 2: send ENCRYPTED frames and listen, to test on-demand reads / control.

Builds a frame = AES-128-ECB(key=MakingLifeSmarte, inner16) + 4-byte trailer, where
inner16 = opcode+payload (padded to 16). Tries several trailer variants because the
device's trailer semantics (plaintext tag vs RC4 vs checksum) are not yet pinned down.

    .venv\\Scripts\\python research\\ble\\enc_probe.py query     # encrypted aa01 state query
    .venv\\Scripts\\python research\\ble\\enc_probe.py send aa01 aa00 aa06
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

# candidate trailers to try for an outgoing frame
TRAILERS = {
    "obs_aa": bytes.fromhex("68ee405f"),   # observed on aa01 notifications
    "zeros": bytes.fromhex("00000000"),
}


def enc(inner_hex: str) -> bytes:
    b = bytes.fromhex(inner_hex)
    b = (b + bytes(16))[:16]
    e = Cipher(algorithms.AES(PSK), modes.ECB()).encryptor()
    return e.update(b) + e.finalize()


def dec(raw: bytes) -> bytes:
    d = Cipher(algorithms.AES(PSK), modes.ECB()).decryptor()
    return d.update(raw[:16]) + d.finalize()


def legacy_tail(inner_hex: str) -> bytes:
    """Legacy bytes16-19: payload[14..16] then XOR checksum over bytes0..18."""
    b = bytes.fromhex(inner_hex)
    full = (b + bytes(19))[:19]
    x = 0
    for c in full:
        x ^= c
    return full[16:19] + bytes([x])


def ts() -> str:
    return dt.datetime.now().strftime("%H:%M:%S.%f")[:-3]


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["query", "send"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--address", default=TARGET)
    args = ap.parse_args()

    dev = await BleakScanner.find_device_by_address(args.address, timeout=20)
    if not dev:
        raise SystemExit("device not found")

    def on(_h, data) -> None:  # noqa: ANN001
        raw = bytes(data)
        pt = dec(raw).hex() if len(raw) == 20 else "(len!=20)"
        print(f"[{ts()}] <<< cipher={raw.hex()}  decrypted={pt}")

    async with BleakClient(dev) as client:
        print(f"[{ts()}] connected mtu={client.mtu_size}")
        await client.start_notify(NOTIFY, on)
        await asyncio.sleep(0.5)

        async def shoot(inner_hex: str, trailer: bytes, label: str) -> None:
            fr = enc(inner_hex) + trailer
            print(f"[{ts()}] >>> {label}: inner={inner_hex} trailer={trailer.hex()} frame={fr.hex()}")
            await client.write_gatt_char(WRITE, fr, response=False)
            await asyncio.sleep(2.5)

        if args.cmd == "query":
            # try aa01 state query with several trailers
            for name, tr in TRAILERS.items():
                await shoot("aa01", tr, f"aa01/{name}")
            await shoot("aa01", legacy_tail("aa01"), "aa01/legacy_tail")
            # also try aa00 (power) and aa06 (fw) with observed trailer
            for op in ("aa00", "aa06"):
                await shoot(op, TRAILERS["obs_aa"], f"{op}/obs_aa")
        else:
            for h in args.args:
                await shoot(h, TRAILERS["obs_aa"], h)

        print(f"[{ts()}] listening 8s more for async responses...")
        await asyncio.sleep(8)


if __name__ == "__main__":
    asyncio.run(main())
