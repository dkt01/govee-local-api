"""Phase 2: attempt authenticated on/off control of the H5086 over encrypted BLE.

Flow (legacy egold555 auth, now AES-128-ECB wrapped with key MakingLifeSmarte):
  1. Listen briefly (catch any ee19 power / aa01 state push).
  2. AUTH: while you HOLD the plug's button, send encrypted `aab1` repeatedly and
     watch for a decrypted reply `aab1 01 <8-byte key> ...` (flag 01 = valid key).
  3. Send encrypted `33b2 <key>` to authenticate the session.
  4. Send encrypted `3301 00` (off), observe; then `3301 01` (on), observe.
     State is confirmed by the plug's own `aa01` push.

Outgoing trailer (bytes 16-19) semantics are unconfirmed; we try the observed
`68ee40xx` tag and fall back to zeros. Nothing here can harm the plug — worst case
the frames are ignored. Have a load you can watch (lamp) if possible.

    .venv\\Scripts\\python research\\ble\\enc_control.py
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
TAG = bytes.fromhex("68ee40")  # observed trailer magic


def enc(inner_hex_or_bytes) -> bytes:  # noqa: ANN001
    b = bytes.fromhex(inner_hex_or_bytes) if isinstance(inner_hex_or_bytes, str) else inner_hex_or_bytes
    b = (b + bytes(16))[:16]
    e = Cipher(algorithms.AES(PSK), modes.ECB()).encryptor()
    return e.update(b) + e.finalize()


def dec(raw: bytes) -> bytes:
    d = Cipher(algorithms.AES(PSK), modes.ECB()).decryptor()
    return d.update(raw[:16]) + d.finalize()


def ts() -> str:
    return dt.datetime.now().strftime("%H:%M:%S.%f")[:-3]


class Ctl:
    def __init__(self, client: BleakClient) -> None:
        self.c = client
        self.last: dict[bytes, bytes] = {}  # opcode -> latest decrypted plaintext

    def on(self, _h, data) -> None:  # noqa: ANN001
        raw = bytes(data)
        if len(raw) != 20:
            print(f"[{ts()}] <<< raw={raw.hex()}")
            return
        pt = dec(raw)
        self.last[pt[:2]] = pt
        tag = ""
        if pt[:2] == b"\xaa\x01":
            tag = f"  STATE={'ON' if pt[2] else 'OFF'}"
        elif pt[:2] == b"\xaa\xb1":
            tag = f"  AUTHKEY valid={pt[2]} key={pt[3:11].hex()}"
        elif pt[:2] == b"\xee\x19":
            tag = f"  POWER V={int.from_bytes(pt[8:10],'big')/100} P={int.from_bytes(pt[12:15],'big')/100}W"
        print(f"[{ts()}] <<< dec={pt.hex()}{tag}")

    async def send(self, inner, trailer: bytes = TAG + b"\x00", wait: float = 2.0, label: str = "") -> None:  # noqa: ANN001
        fr = enc(inner) + trailer
        print(f"[{ts()}] >>> {label or (inner if isinstance(inner,str) else inner.hex())} frame={fr.hex()}")
        await self.c.write_gatt_char(WRITE, fr, response=False)
        await asyncio.sleep(wait)


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--address", default=TARGET)
    ap.add_argument("--auth-seconds", type=float, default=30)
    args = ap.parse_args()

    dev = await BleakScanner.find_device_by_address(args.address, timeout=20)
    if not dev:
        raise SystemExit("device not found")
    async with BleakClient(dev) as client:
        ctl = Ctl(client)
        await client.start_notify(NOTIFY, ctl.on)
        print(f"[{ts()}] connected. Listening 6s for any push...")
        await asyncio.sleep(6)

        print(f"\n[{ts()}] === AUTH: HOLD DOWN the plug's physical button now ===")
        key = None
        deadline = asyncio.get_event_loop().time() + args.auth_seconds
        while asyncio.get_event_loop().time() < deadline:
            await ctl.send("aab1", wait=1.2, label="aab1 (get key)")
            got = ctl.last.get(b"\xaa\xb1")
            if got and got[2] == 0x01:
                key = got[3:11]
                print(f"[{ts()}] *** VALID KEY: {key.hex()} ***")
                break
            if got and got[2] == 0x00:
                print(f"[{ts()}] got key frame but flag=00 (keep holding button; invalid so far)")
        if not key:
            print(f"[{ts()}] no valid key — cannot authenticate. (button not held, or differs)")
            return

        print(f"\n[{ts()}] === authenticate with 33b2 + key ===")
        await ctl.send(b"\x33\xb2" + key, wait=2.0, label="33b2 auth")

        print(f"\n[{ts()}] === try switching: OFF then ON ===")
        await ctl.send("330100", wait=3.0, label="3301 00 (OFF)")
        off_state = ctl.last.get(b"\xaa\x01")
        await ctl.send("330101", wait=3.0, label="3301 01 (ON)")
        on_state = ctl.last.get(b"\xaa\x01")
        print(f"\n[{ts()}] result: after OFF -> {off_state.hex() if off_state else None}; "
              f"after ON -> {on_state.hex() if on_state else None}")
        print("Did the plug physically click / change? (watch the LED or a plugged-in lamp)")
        await asyncio.sleep(3)


if __name__ == "__main__":
    asyncio.run(main())
