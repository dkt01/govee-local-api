"""Phase-2 discovery helper: open a session and fire a batch of READ/query opcodes.

Universal path: do the e701/e702 handshake to get a session key (works on BOTH the
encrypted "3" variant and the plaintext-capable "4" variant), then send each opcode
encrypted with the session key and decrypt replies. Falls back to printing anything
that decrypts cleanly under the session key or the PSK.

    .venv\\Scripts\\python research\\ble\\query.py --address D0:C9:07:93:C7:83 aa06 aa07 aa01 aa19 aa16 aa1f
    .venv\\Scripts\\python research\\ble\\query.py --address D0:C9:07:A2:93:C1 aa06 aa07   # plug "3"
"""

from __future__ import annotations

import argparse
import asyncio
import os

from bleak import BleakClient, BleakScanner

from control import PSK, build_plain, decrypt, encrypt  # type: ignore

WRITE = "00010203-0405-0607-0809-0a0b0c0d2b11"
NOTIFY = "00010203-0405-0607-0809-0a0b0c0d2b10"


def chk_ok(pt: bytes) -> bool:
    x = 0
    for c in pt[:19]:
        x ^= c
    return x == pt[19]


class Session:
    def __init__(self, client: BleakClient) -> None:
        self.c = client
        self.key: bytes | None = None
        self._e701 = asyncio.Event()
        self.replies: list[bytes] = []

    def _on(self, _h, data) -> None:  # noqa: ANN001
        raw = bytes(data)
        if len(raw) != 20:
            return
        # try session key, then PSK, then plaintext
        for k in [x for x in (self.key, PSK) if x]:
            pt = decrypt(raw, k)
            if pt[:2] == b"\xe7\x01" and self.key is None:
                self.key = pt[2:18]
                self._e701.set()
                return
            if chk_ok(pt):
                self.replies.append(pt)
                print(f"    <<< {pt[:2].hex()}  {pt.hex()}")
                return
        if chk_ok(raw):  # plaintext
            self.replies.append(raw)
            print(f"    <<< {raw[:2].hex()}  {raw.hex()} (plaintext)")

    async def handshake(self) -> None:
        await self.c.start_notify(NOTIFY, self._on)
        await self.c.write_gatt_char(WRITE, encrypt(build_plain(b"\xe7\x01" + os.urandom(17)), PSK), response=False)
        await asyncio.wait_for(self._e701.wait(), timeout=5)
        await self.c.write_gatt_char(WRITE, encrypt(build_plain(b"\xe7\x02" + os.urandom(17)), PSK), response=False)
        await asyncio.sleep(0.2)
        print(f"  session key = {self.key.hex()}")  # type: ignore[union-attr]

    async def query(self, opcode_hex: str) -> None:
        assert self.key is not None
        frame = encrypt(build_plain(bytes.fromhex(opcode_hex)), self.key)
        print(f"  >>> {opcode_hex}")
        await self.c.write_gatt_char(WRITE, frame, response=False)
        await asyncio.sleep(1.2)


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("opcodes", nargs="+")
    ap.add_argument("--address", required=True)
    args = ap.parse_args()

    dev = await BleakScanner.find_device_by_address(args.address, timeout=20)
    if not dev:
        raise SystemExit("device not found")
    async with BleakClient(dev) as client:
        s = Session(client)
        await s.handshake()
        for op in args.opcodes:
            await s.query(op)
        await asyncio.sleep(1.0)


if __name__ == "__main__":
    asyncio.run(main())
