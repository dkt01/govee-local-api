"""Phase 2: interactive-ish BLE probe + fuzzer for the H5086.

Frame format (egold555): 20 bytes = 2-byte opcode + 17-byte payload (zero-padded)
+ 1-byte XOR checksum over the first 19 bytes. This tool appends the checksum for
you: give the first bytes (opcode + any payload) as hex.

Channels enumerated on this device:
  write  00010203-0405-0607-0809-0a0b0c0d2b11  (write-without-response)
  notify 00010203-0405-0607-0809-0a0b0c0d2b10
  intel  494e5445-4c4c-495f-524f-434b535f2014  (read/notify/write)
         494e5445-4c4c-495f-524f-434b535f2015  (read/notify)

Subcommands:
  send <hex> [<hex> ...]       send one or more frames, log all notifications
  read                         send known read opcodes (aa00 power, aa01 state,
                               aa06/aa20/aa21 fw, aa07 hw) -- no auth needed
  sweep-aa [--start 0 --end 255]   sweep aaXX read family, log responders (SAFE)
  sweep-33 --key <hex>         sweep 33XX after auth, benign payload (SETTERS: risky)
  auth                         poll aab1 while you press the plug button; prints key

All traffic is logged to research/data/captures/ble-<stamp>.log.
Examples:
  .venv\\Scripts\\python research\\ble\\probe.py read
  .venv\\Scripts\\python research\\ble\\probe.py sweep-aa
  .venv\\Scripts\\python research\\ble\\probe.py send aa01 aa00
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import pathlib

from bleak import BleakClient, BleakScanner

TARGET = "D0:C9:07:A2:93:C1"
WRITE_UUID = "00010203-0405-0607-0809-0a0b0c0d2b11"
NOTIFY_UUID = "00010203-0405-0607-0809-0a0b0c0d2b10"
INTEL_RW = "494e5445-4c4c-495f-524f-434b535f2014"
INTEL_RO = "494e5445-4c4c-495f-524f-434b535f2015"

_log_f = None


def log(msg: str) -> None:
    line = f"{dt.datetime.now().strftime('%H:%M:%S.%f')[:-3]}  {msg}"
    print(line, flush=True)
    if _log_f:
        _log_f.write(line + "\n")
        _log_f.flush()


def xor(b: bytes) -> int:
    x = 0
    for c in b:
        x ^= c
    return x


def frame(hexstr: str) -> bytes:
    b = bytes.fromhex(hexstr.replace(" ", ""))
    if len(b) > 19:
        raise ValueError("opcode+payload must be <= 19 bytes")
    b = b + bytes(19 - len(b))
    return b + bytes([xor(b)])


class Probe:
    def __init__(self, client: BleakClient) -> None:
        self.c = client
        self.rx: asyncio.Queue[tuple[str, bytes]] = asyncio.Queue()

    async def subscribe(self) -> None:
        for uuid, tag in ((NOTIFY_UUID, "2b10"), (INTEL_RW, "2014"), (INTEL_RO, "2015")):
            try:
                await self.c.start_notify(uuid, lambda _h, data, t=tag: self._on(t, bytes(data)))
                log(f"subscribed {tag}")
            except Exception as e:  # noqa: BLE001
                log(f"subscribe {tag} failed: {e}")

    def _on(self, tag: str, data: bytes) -> None:
        log(f"  <<< [{tag}] {data.hex()}  (chk_ok={len(data)==20 and xor(data[:19])==data[19]})  ascii={data!r}")
        self.rx.put_nowait((tag, data))

    async def send(self, hexstr: str, wait: float = 1.2) -> list[tuple[str, bytes]]:
        f = frame(hexstr)
        log(f">>> {f[:2].hex()} payload={f[2:19].hex()} chk={f[19]:02x}")
        while not self.rx.empty():
            self.rx.get_nowait()
        await self.c.write_gatt_char(WRITE_UUID, f, response=False)
        out: list[tuple[str, bytes]] = []
        try:
            end = asyncio.get_event_loop().time() + wait
            while True:
                remaining = end - asyncio.get_event_loop().time()
                if remaining <= 0:
                    break
                out.append(await asyncio.wait_for(self.rx.get(), timeout=remaining))
        except asyncio.TimeoutError:
            pass
        return out


async def connect(address: str, timeout: float) -> BleakClient:
    dev = await BleakScanner.find_device_by_address(address, timeout=timeout)
    if not dev:
        raise SystemExit("device not found")
    client = BleakClient(dev)
    await client.connect()
    log(f"connected to {address} mtu={client.mtu_size}")
    return client


async def main() -> None:
    global _log_f
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["send", "read", "sweep-aa", "sweep-33", "auth", "listen"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--address", default=TARGET)
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--start", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--end", type=lambda x: int(x, 0), default=255)
    ap.add_argument("--key", default=None)
    args = ap.parse_args()

    out_dir = pathlib.Path("research/data/captures")
    out_dir.mkdir(parents=True, exist_ok=True)
    _log_f = (out_dir / f"ble-{dt.datetime.now():%Y%m%d-%H%M%S}-{args.cmd}.log").open("w", encoding="utf-8")

    client = await connect(args.address, args.timeout)
    try:
        p = Probe(client)
        await p.subscribe()
        await asyncio.sleep(0.5)

        if args.cmd == "send":
            for h in args.args:
                await p.send(h)

        elif args.cmd == "listen":
            secs = int(args.args[0]) if args.args else 30
            log(f"LISTENING {secs}s on all notify channels. Also polling INTEL 2014 read.")
            log(">>> ACTIONS: press the plug's physical button, and toggle it in the Govee app.")
            end = asyncio.get_event_loop().time() + secs
            while asyncio.get_event_loop().time() < end:
                try:
                    v = await client.read_gatt_char(INTEL_RW)
                    log(f"  poll 2014 read = {v.hex()}")
                except Exception as e:  # noqa: BLE001
                    log(f"  poll 2014 read failed: {e}")
                await asyncio.sleep(2)

        elif args.cmd == "read":
            for op in ("aa00", "aa01", "aa05", "aa06", "aa07", "aa20", "aa21", "aab1"):
                log(f"--- {op}")
                await p.send(op)

        elif args.cmd == "sweep-aa":
            responders = []
            for op in range(args.start, args.end + 1):
                got = await p.send(f"aa{op:02x}", wait=0.6)
                if got:
                    responders.append((op, got[0][1].hex()))
            log(f"\n==== aa sweep responders ({len(responders)}) ====")
            for op, resp in responders:
                log(f"  aa{op:02x} -> {resp}")

        elif args.cmd == "auth":
            log("Press and hold the plug's button now; polling aab1 for up to 30s...")
            key = None
            for _ in range(30):
                got = await p.send("aab1", wait=1.0)
                for _tag, data in got:
                    if data[:2] == b"\xaa\xb1" and data[2] == 0x01:
                        key = data[3:11].hex()
                        log(f"*** VALID KEY: {key} ***")
                        break
                if key:
                    break
            if not key:
                log("no valid key captured (button not pressed, or model differs)")

        elif args.cmd == "sweep-33":
            if not args.key:
                raise SystemExit("sweep-33 needs --key <hex> from auth")
            log(f"authenticating with key {args.key} ...")
            await p.send(f"33b2{args.key}")
            log("WARNING: sweeping 33xx setters with payload 00. Watch device behaviour.")
            responders = []
            for op in range(args.start, args.end + 1):
                got = await p.send(f"33{op:02x}", wait=0.6)
                if got:
                    responders.append((op, got[0][1].hex()))
            log(f"\n==== 33 sweep responders ({len(responders)}) ====")
            for op, resp in responders:
                log(f"  33{op:02x} -> {resp}")
    finally:
        await asyncio.sleep(0.3)
        await client.disconnect()
        log("disconnected")
        if _log_f:
            _log_f.close()


if __name__ == "__main__":
    asyncio.run(main())
