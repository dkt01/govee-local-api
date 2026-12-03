"""Phase 2 recon: connect to the plug and enumerate its full GATT table.

Prints every service, characteristic (with properties/handles) and descriptor,
and reads every readable characteristic. Read-only: nothing is written.

    .venv\\Scripts\\python research\\ble\\gatt_dump.py --address D0:C9:07:A2:93:C1
"""

from __future__ import annotations

import argparse
import asyncio

from bleak import BleakClient, BleakScanner

TARGET = "D0:C9:07:A2:93:C1"


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--address", default=TARGET)
    ap.add_argument("--timeout", type=float, default=20)
    args = ap.parse_args()

    print(f"finding {args.address} ...")
    dev = await BleakScanner.find_device_by_address(args.address, timeout=args.timeout)
    if not dev:
        raise SystemExit("device not found in scan; is it advertising / in range?")
    print(f"connecting to {dev.address} ({dev.name}) ...")
    async with BleakClient(dev) as client:
        print(f"connected={client.is_connected}  mtu={client.mtu_size}\n")
        for svc in client.services:
            print(f"[service] {svc.uuid}  ({svc.description})")
            for ch in svc.characteristics:
                props = ",".join(ch.properties)
                print(f"  [char] {ch.uuid}  handle={ch.handle}  props={props}")
                if "read" in ch.properties:
                    try:
                        val = await client.read_gatt_char(ch)
                        print(f"        value={val.hex()}  ascii={val!r}")
                    except Exception as e:  # noqa: BLE001
                        print(f"        (read failed: {e})")
                for d in ch.descriptors:
                    try:
                        dv = await client.read_gatt_descriptor(d.handle)
                        print(f"        [desc] {d.uuid} handle={d.handle} value={dv.hex()}")
                    except Exception as e:  # noqa: BLE001
                        print(f"        [desc] {d.uuid} handle={d.handle} (read failed: {e})")
        print("\ndone.")


if __name__ == "__main__":
    asyncio.run(main())
