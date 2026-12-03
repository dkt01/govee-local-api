"""Command-line interface: ``python -m govee_h5086 <cmd>``.

Commands:
    scan                         list nearby H5086 plugs (+ passive on/off state)
    state   --address ADDR       read on/off
    on      --address ADDR
    off     --address ADDR
    power   --address ADDR       read voltage/current/power/energy
    info    --address ADDR       firmware + indicator + child-lock
    monitor --address ADDR [-n]  stream pushed power reports
    schedule-set --address ADDR --on|--off --at HH:MM --days mon,wed,fri   (experimental)
    schedule-clear --address ADDR                                           (experimental)
"""

from __future__ import annotations

import argparse
import asyncio

from .device import GoveeH5086, connect_by_address, discover

_DAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


async def _cmd_scan() -> None:
    plugs = await discover()
    if not plugs:
        print("no H5086 plugs found")
        return
    for d in plugs:
        s = "?" if d.state is None else ("ON" if d.state else "OFF")
        rssi = f"{d.rssi:>4} dBm" if d.rssi is not None else ""
        print(f"{d.address}  {d.ble_name:14}  state={s:3}  {rssi}")


async def _with_plug(address: str, fn) -> None:  # noqa: ANN001
    plug = await connect_by_address(address)
    try:
        await fn(plug)
    finally:
        await plug.disconnect()


async def _cmd_state(a: str) -> None:
    await _with_plug(a, lambda p: _print_state(p))


async def _print_state(plug: GoveeH5086) -> None:
    print("ON" if await plug.get_state() else "OFF")


async def _cmd_power(a: str) -> None:
    async def go(plug: GoveeH5086) -> None:
        r = await plug.get_power()
        print(f"{r.voltage:.2f} V  {r.current:.2f} A  {r.power:.2f} W  "
              f"energy={r.energy_wh:.1f} Wh  pf={r.power_factor}%  uptime={r.uptime_s}s")

    await _with_plug(a, go)


async def _cmd_onoff(a: str, on: bool) -> None:
    async def go(plug: GoveeH5086) -> None:
        await plug.set_power(on)
        print("ON" if on else "OFF")

    await _with_plug(a, go)


async def _cmd_info(a: str) -> None:
    async def go(plug: GoveeH5086) -> None:
        fw = await plug.get_firmware()
        ind = await plug.get_indicator()
        lock = await plug.get_child_lock()
        print(f"firmware   : {fw}")
        print(f"state      : {'ON' if await plug.get_state() else 'OFF'}")
        print(f"child-lock : {'on' if lock else 'off'}")
        print(f"indicator  : enabled={ind.enabled} always_on={ind.always_on} "
              f"period={ind.start[0]:02d}:{ind.start[1]:02d}-{ind.end[0]:02d}:{ind.end[1]:02d}")

    await _with_plug(a, go)


async def _cmd_monitor(a: str, count: int) -> None:
    async def go(plug: GoveeH5086) -> None:
        got = 0
        done = asyncio.Event()

        def on_power(r) -> None:  # noqa: ANN001
            nonlocal got
            got += 1
            print(f"{r.voltage:.2f} V  {r.current:.2f} A  {r.power:.2f} W  energy={r.energy_wh:.1f} Wh")
            if count and got >= count:
                done.set()

        plug.add_power_callback(on_power)
        await plug.get_power()  # prime an immediate reading
        await asyncio.wait_for(done.wait(), timeout=count * 10 + 30 if count else 3600)

    await _with_plug(a, go)


async def _cmd_schedule_set(a: str, on: bool, at: str, days: str) -> None:
    hh, mm = (int(x) for x in at.split(":"))
    day_set = {_DAYS[d.strip().lower()] for d in days.split(",") if d.strip()}

    async def go(plug: GoveeH5086) -> None:
        await plug.sync_time()
        await plug.set_schedule(turn_on=on, hour=hh, minute=mm, days=day_set)
        print(f"schedule set: {'ON' if on else 'OFF'} at {hh:02d}:{mm:02d} days={sorted(day_set)}")

    await _with_plug(a, go)


async def _cmd_schedule_clear(a: str) -> None:
    async def go(plug: GoveeH5086) -> None:
        await plug.clear_schedule()
        print("schedule cleared")

    await _with_plug(a, go)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="govee_h5086")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("scan")
    for name in ("state", "on", "off", "power", "info"):
        sp = sub.add_parser(name)
        sp.add_argument("--address", required=True)
    mp = sub.add_parser("monitor")
    mp.add_argument("--address", required=True)
    mp.add_argument("-n", "--count", type=int, default=0, help="stop after N readings (0=forever)")

    ss = sub.add_parser("schedule-set")
    ss.add_argument("--address", required=True)
    g = ss.add_mutually_exclusive_group(required=True)
    g.add_argument("--on", action="store_true")
    g.add_argument("--off", action="store_true")
    ss.add_argument("--at", required=True, help="HH:MM (24h)")
    ss.add_argument("--days", required=True, help="comma list e.g. mon,wed,fri")

    sc = sub.add_parser("schedule-clear")
    sc.add_argument("--address", required=True)

    args = ap.parse_args(argv)

    if args.cmd == "scan":
        asyncio.run(_cmd_scan())
    elif args.cmd == "state":
        asyncio.run(_cmd_state(args.address))
    elif args.cmd in ("on", "off"):
        asyncio.run(_cmd_onoff(args.address, args.cmd == "on"))
    elif args.cmd == "power":
        asyncio.run(_cmd_power(args.address))
    elif args.cmd == "info":
        asyncio.run(_cmd_info(args.address))
    elif args.cmd == "monitor":
        asyncio.run(_cmd_monitor(args.address, args.count))
    elif args.cmd == "schedule-set":
        asyncio.run(_cmd_schedule_set(args.address, args.on, args.at, args.days))
    elif args.cmd == "schedule-clear":
        asyncio.run(_cmd_schedule_clear(args.address))


if __name__ == "__main__":
    main()
