"""Phase 2 recon: scan for the H5086 over BLE and dump its advertisements.

No pairing, fully passive. Prints every device seen, highlights likely Govee
plugs, and tracks the last byte of the manufacturer data over time (documented
to carry power state: 0x00 off / 0x01 on). Toggle the plug in the app while this
runs to confirm which byte moves.

    .venv\\Scripts\\python research\\ble\\scan.py --seconds 20
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt

from bleak import BleakScanner

NAME_HINTS = ("h5086", "ihoment", "govee", "gv")


def fmt_mfr(mfr: dict[int, bytes]) -> str:
    return " ".join(f"{cid:#06x}:{data.hex()}" for cid, data in mfr.items())


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=20)
    ap.add_argument("--all", action="store_true", help="print every device, not just Govee-like ones")
    args = ap.parse_args()

    seen: dict[str, dict] = {}

    def cb(device, adv) -> None:  # noqa: ANN001
        name = (adv.local_name or device.name or "").strip()
        is_govee = any(h in name.lower() for h in NAME_HINTS) or any(
            0x0001 <= cid <= 0xFFFF and b"\x88\xec" in bytes([cid & 0xFF, cid >> 8]) for cid in adv.manufacturer_data
        )
        rec = seen.setdefault(device.address, {"name": name, "mfr_tail": [], "rssi": adv.rssi, "svc": set()})
        rec["name"] = name or rec["name"]
        rec["rssi"] = adv.rssi
        rec["svc"].update(adv.service_uuids or [])
        for cid, data in adv.manufacturer_data.items():
            tail = (cid, data[-1] if data else None, data.hex())
            if not rec["mfr_tail"] or rec["mfr_tail"][-1][:2] != tail[:2]:
                rec["mfr_tail"].append(tail)
                ts = dt.datetime.now().strftime("%H:%M:%S")
                if is_govee or args.all:
                    print(f"[{ts}] {device.address} rssi={adv.rssi:4} name={name!r} "
                          f"mfr={fmt_mfr(adv.manufacturer_data)} svc={list(adv.service_uuids or [])}")

    scanner = BleakScanner(detection_callback=cb)
    print(f"scanning {args.seconds}s... (toggle the plug in the app to spot the power byte)")
    await scanner.start()
    await asyncio.sleep(args.seconds)
    await scanner.stop()

    print("\n==== summary ====")
    for addr, rec in sorted(seen.items(), key=lambda kv: kv[1]["rssi"], reverse=True):
        govee = any(h in rec["name"].lower() for h in NAME_HINTS)
        if govee or args.all:
            print(f"{addr}  rssi={rec['rssi']}  name={rec['name']!r}")
            print(f"    services: {sorted(rec['svc'])}")
            for cid, last, full in rec["mfr_tail"][-6:]:
                print(f"    mfr {cid:#06x} last_byte={last} full={full}")


if __name__ == "__main__":
    asyncio.run(main())
