"""Open an encrypted session to an H5086 and send raw opcodes; print every reply.

Subscribes to the control notify char (2b10) AND the INTELL_ROCKS chars (2014/2015,
used for the hourly-history bulk transfer). Every frame is decrypted with the session key.

Usage:
    python research/ble/session_probe.py ADDR aa19 aa17 "ac01 0d" "@hist 6b11f470 6b121090"
      - a hex string is sent on the control channel (2b11), padded + checksummed
      - "@hist <start> <end>" sends 3302 then 3301<start><end> on the 2014 channel
      - "@sleep N" waits N seconds
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from bleak import BleakClient, BleakScanner

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from govee_h5086 import protocol as p  # noqa: E402

INTEL_RW = "494e5445-4c4c-495f-524f-434b535f2014"
INTEL_RO = "494e5445-4c4c-495f-524f-434b535f2015"


async def main(addr: str, cmds: list[str]) -> None:
    dev = await BleakScanner.find_device_by_address(addr, timeout=20)
    if dev is None:
        raise SystemExit("not found")
    key: dict[str, bytes] = {}
    got = asyncio.Event()
    loop = asyncio.get_running_loop()

    def mk(tag: str):
        def cb(_c, data: bytearray) -> None:
            raw = bytes(data)
            def handle() -> None:
                if "s" not in key:
                    k = p.session_key_from_response(raw)
                    if k:
                        key["s"] = k
                        got.set()
                        return
                    pt = p.decrypt(raw, p.PSK)
                else:
                    pt = p.decrypt(raw, key["s"])
                ok = "" if p.frame_valid(pt) else " (bad chk)"
                print(f"  <{tag} {pt.hex()}{ok}", flush=True)
            loop.call_soon_threadsafe(handle)
        return cb

    async with BleakClient(dev, timeout=20) as c:
        await c.start_notify(p.NOTIFY_CHAR, mk("2b10"))
        for u, t in ((INTEL_RW, "2014"), (INTEL_RO, "2015")):
            try:
                await c.start_notify(u, mk(t))
            except Exception as e:  # noqa: BLE001
                print("notify fail", t, e)
        await c.write_gatt_char(p.WRITE_CHAR, p.handshake1(), response=False)
        await asyncio.wait_for(got.wait(), 5)
        await c.write_gatt_char(p.WRITE_CHAR, p.handshake2(), response=False)
        await asyncio.sleep(0.3)
        sk = key["s"]
        for cmd in cmds:
            parts = cmd.split()
            if parts[0] == "@sleep":
                await asyncio.sleep(float(parts[1]))
                continue
            if parts[0] == "@hist":
                print(f"> 2014 3302 ; 3301 {parts[1]} {parts[2]}")
                await c.write_gatt_char(INTEL_RW, p.encrypt(p.build_frame(bytes.fromhex("3302")), sk), response=True)
                await asyncio.sleep(0.2)
                await c.write_gatt_char(
                    INTEL_RW, p.encrypt(p.build_frame(bytes.fromhex("3301" + parts[1] + parts[2])), sk), response=True
                )
                await asyncio.sleep(3)
                continue
            body = bytes.fromhex(cmd.replace(" ", ""))
            print(f"> {body.hex()}")
            await c.write_gatt_char(p.WRITE_CHAR, p.encrypt(p.build_frame(body), sk), response=False)
            await asyncio.sleep(0.6)
        await asyncio.sleep(1)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2:]))
