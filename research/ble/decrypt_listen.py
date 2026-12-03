"""Phase 2: connect, listen for the plug's encrypted notifications, decrypt + parse.

Read path (no pairing): the H5086 pushes an AES-128-ECB encrypted 20-byte frame
on 2b10 every ~5 s. Key = b"MakingLifeSmarte", applied to bytes 0-15. Known frames:
  ee19 ...  -> power/energy report (voltage/current/power/pf/energy/uptime)
  aa01 XX   -> on/off state (00 off / 01 on)

    .venv\\Scripts\\python research\\ble\\decrypt_listen.py --seconds 25
Toggle the plug in the app during the run to also catch an aa01 state frame.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt

from bleak import BleakClient, BleakScanner
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TARGET = "D0:C9:07:A2:93:C1"
NOTIFY = "00010203-0405-0607-0809-0a0b0c0d2b10"
INTEL_RW = "494e5445-4c4c-495f-524f-434b535f2014"
INTEL_RO = "494e5445-4c4c-495f-524f-434b535f2015"
PSK = b"MakingLifeSmarte"


def decrypt_block(raw: bytes) -> bytes:
    d = Cipher(algorithms.AES(PSK), modes.ECB()).decryptor()
    return d.update(raw[:16]) + d.finalize()


def parse(pt: bytes, trailer: bytes) -> str:
    op = pt[:2]
    if op == b"\xee\x19":
        time_on = int.from_bytes(pt[2:5], "big")
        accum = int.from_bytes(pt[5:8], "big") / 10
        volt = int.from_bytes(pt[8:10], "big") / 100
        curr = int.from_bytes(pt[10:12], "big") / 100
        power = int.from_bytes(pt[12:15], "big") / 100
        pf = pt[15]
        return (f"POWER  on={time_on}s energy={accum}Wh V={volt} I={curr}A P={power}W pf={pf}%")
    if op == b"\xaa\x01":
        return f"STATE  {'ON' if pt[2] else 'OFF'} (byte={pt[2]:#04x})"
    return f"OTHER  op={op.hex()} pt={pt.hex()} trailer={trailer.hex()}"


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--address", default=TARGET)
    ap.add_argument("--seconds", type=float, default=25)
    args = ap.parse_args()

    dev = await BleakScanner.find_device_by_address(args.address, timeout=20)
    if not dev:
        raise SystemExit("device not found")
    seen = 0

    def cb(tag: str):  # noqa: ANN202
        def h(_h, data) -> None:  # noqa: ANN001
            nonlocal seen
            seen += 1
            raw = bytes(data)
            ts = dt.datetime.now().strftime("%H:%M:%S.%f")[:-3]
            if len(raw) == 20:
                pt = decrypt_block(raw)
                print(f"[{ts}] {tag} cipher={raw[:16].hex()} trailer={raw[16:].hex()}")
                print(f"           decrypted={pt.hex()}  -> {parse(pt, raw[16:])}")
            else:
                print(f"[{ts}] {tag} raw={raw.hex()} (len {len(raw)})")
        return h

    async with BleakClient(dev) as client:
        print(f"connected mtu={client.mtu_size}; listening {args.seconds}s (toggle in app to see state)")
        for u, t in ((NOTIFY, "2b10"), (INTEL_RW, "2014"), (INTEL_RO, "2015")):
            try:
                await client.start_notify(u, cb(t))
            except Exception as e:  # noqa: BLE001
                print("notify fail", t, e)
        await asyncio.sleep(args.seconds)
    print(f"\n{seen} notifications received.")


if __name__ == "__main__":
    asyncio.run(main())
