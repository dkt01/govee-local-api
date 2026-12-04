"""Command-line interface: ``python -m govee_h5086 <cmd>``.

Commands (all but ``scan`` take ``--address ADDR``):
    scan                         list nearby H5086 plugs (+ passive on/off state)
    state | on | off             read / set on-off
    power                        voltage/current/power + today's energy/runtime
    identify [--seconds N]       flash the LED for N s (default 30, plug max ~30) to find the plug
    info                         versions, wifi MAC, child-lock, indicator, alerts, countdowns
    monitor [-n N]               stream pushed power reports
    timers                       list on-device timers
    timer-add --on|--off --at HH:MM [--days mon,wed,fri]   (no --days = one-shot)
    timer-del INDEX | timer-clear
    countdown --on|--off MINUTES     auto-on / auto-off (0 cancels)
    alert --alarm|--shutdown WATTS   power alert threshold (0 disables)
    childlock on|off  /  indicator on|off|always
    lasthour                     last hour in 10-minute buckets
    history [--hours N]          hourly runtime/energy for the last N hours
    clear-energy                 reset today's counters + history (irreversible)
"""

from __future__ import annotations

import argparse
import asyncio
import time
from collections.abc import Awaitable, Callable
from datetime import datetime

from . import protocol as p
from .device import GoveeH5086, connect_by_address, discover

_DAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}
_DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


async def _cmd_scan() -> None:
    plugs = await discover()
    if not plugs:
        print("no H5086 plugs found")
        return
    for d in plugs:
        s = "?" if d.state is None else ("ON" if d.state else "OFF")
        rssi = f"{d.rssi:>4} dBm" if d.rssi is not None else ""
        print(f"{d.address}  {d.ble_name:14}  state={s:3}  {rssi}")


async def _with_plug(address: str, fn: Callable[[GoveeH5086], Awaitable[None]]) -> None:
    plug = await connect_by_address(address)
    try:
        await fn(plug)
    finally:
        await plug.disconnect()


def _fmt_power(r: p.PowerReading) -> str:
    h, m = divmod(r.runtime_today_s // 60, 60)
    return (f"{r.voltage:.2f} V  {r.current:.2f} A  {r.power:.2f} W  pf={r.power_factor}%  "
            f"today: {r.energy_wh:.1f} Wh, on {h}h{m:02d}m")


def _fmt_timer(t: p.Timer) -> str:
    days = "once" if t.one_shot else ",".join(_DAY_NAMES[d] for d in sorted(t.days))
    return (f"[{t.index}] {t.hour:02d}:{t.minute:02d} {'ON ' if t.turn_on else 'OFF'} "
            f"{days:28} {'enabled' if t.enabled else 'disabled'}")


async def _info(plug: GoveeH5086) -> None:
    v = await plug.get_versions()
    ind = await plug.get_indicator()
    alert = await plug.get_power_alert()
    print(f"versions   : fw {v['firmware']}  mcu {v['mcu']}  wifi {v['wifi']}")
    print(f"wifi MAC   : {await plug.get_wifi_mac()}")
    print(f"state      : {'ON' if await plug.get_state() else 'OFF'}")
    print(f"child-lock : {'on' if await plug.get_child_lock() else 'off'}")
    print(f"indicator  : enabled={ind.enabled} always_on={ind.always_on} "
          f"period={ind.start[0]:02d}:{ind.start[1]:02d}-{ind.end[0]:02d}:{ind.end[1]:02d}")
    for label, a in (("alarm", alert.alarm), ("shutdown", alert.shutdown)):
        print(f"{label:11}: {'enabled' if a.enabled else 'disabled'} {a.watts} W")
    for on in (True, False):
        c = await plug.get_countdown(on)
        what = "auto-on " if on else "auto-off"
        print(f"{what}   : " + (f"{c.remaining_s}s left of {c.hours}h{c.minutes:02d}m" if c.active else "idle"))
    print(f"timers     : {await plug.get_timer_count()} / {p.MAX_TIMERS}")


def main(argv: list[str] | None = None) -> None:  # noqa: C901 - flat dispatcher
    ap = argparse.ArgumentParser(prog="govee_h5086")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scan")

    def cmd(name: str) -> argparse.ArgumentParser:
        sp = sub.add_parser(name)
        sp.add_argument("--address", required=True)
        return sp

    for name in ("state", "on", "off", "power", "info", "timers", "timer-clear", "lasthour", "clear-energy"):
        cmd(name)
    cmd("monitor").add_argument("-n", "--count", type=int, default=0, help="stop after N readings (0=forever)")
    ta = cmd("timer-add")
    g = ta.add_mutually_exclusive_group(required=True)
    g.add_argument("--on", action="store_true")
    g.add_argument("--off", action="store_true")
    ta.add_argument("--at", required=True, help="HH:MM (24h, plug-local)")
    ta.add_argument("--days", default="", help="comma list e.g. mon,wed,fri (omit = one-shot)")
    cmd("timer-del").add_argument("index", type=int)
    cd = cmd("countdown")
    g = cd.add_mutually_exclusive_group(required=True)
    g.add_argument("--on", action="store_true", help="auto-on")
    g.add_argument("--off", action="store_true", help="auto-off")
    cd.add_argument("minutes", type=int, help="0 cancels")
    al = cmd("alert")
    g = al.add_mutually_exclusive_group(required=True)
    g.add_argument("--alarm", action="store_true")
    g.add_argument("--shutdown", action="store_true")
    al.add_argument("watts", type=int, help="0 disables")
    cmd("childlock").add_argument("value", choices=["on", "off"])
    cmd("indicator").add_argument("value", choices=["on", "off", "always"])
    cmd("history").add_argument("--hours", type=int, default=24)
    cmd("identify").add_argument("--seconds", type=float, default=30.0,
                                 help="seconds to keep the link open. The plug stops after ~30 s.")

    a = ap.parse_args(argv)
    if a.cmd == "scan":
        asyncio.run(_cmd_scan())
        return

    async def go(plug: GoveeH5086) -> None:  # noqa: C901
        c = a.cmd
        if c == "state":
            print("ON" if await plug.get_state() else "OFF")
        elif c in ("on", "off"):
            await plug.set_power(c == "on")
            print(c.upper())
        elif c == "power":
            print(_fmt_power(await plug.get_power()))
        elif c == "info":
            await _info(plug)
        elif c == "identify":
            await plug.identify()
            print(f"flashing for {a.seconds:g} s")
            await asyncio.sleep(a.seconds)  # disconnect (on return) stops the flash
        elif c == "monitor":
            got = 0
            done = asyncio.Event()

            def on_power(r: p.PowerReading) -> None:
                nonlocal got
                got += 1
                print(_fmt_power(r))
                if a.count and got >= a.count:
                    done.set()

            plug.add_power_callback(on_power)
            await plug.get_power()
            await asyncio.wait_for(done.wait(), timeout=a.count * 10 + 30 if a.count else 3600)
        elif c == "timers":
            timers = await plug.get_timers()
            print("\n".join(_fmt_timer(t) for t in timers) or "no timers")
        elif c == "timer-add":
            hh, mm = (int(x) for x in a.at.split(":"))
            days = {_DAYS[d.strip().lower()] for d in a.days.split(",") if d.strip()}
            idx = await plug.add_timer(turn_on=a.on, hour=hh, minute=mm, days=days)
            print("added", _fmt_timer(await plug.get_timer(idx)))
        elif c == "timer-del":
            await plug.delete_timer(a.index)
            print("deleted", a.index)
        elif c == "timer-clear":
            await plug.clear_timers()
            print("all timers deleted")
        elif c == "countdown":
            if a.minutes:
                await plug.set_countdown(a.on, a.minutes)
            else:
                await plug.cancel_countdown(a.on)
            cdn = await plug.get_countdown(a.on)
            print(f"{'auto-on' if a.on else 'auto-off'}: " + (f"{cdn.remaining_s}s left" if cdn.active else "idle"))
        elif c == "alert":
            kind = p.POWER_ALERT_ALARM if a.alarm else p.POWER_ALERT_SHUTDOWN
            await plug.set_power_alert(kind, enabled=a.watts > 0, watts=a.watts or None)
            print(await plug.get_power_alert())
        elif c == "childlock":
            await plug.set_child_lock(a.value == "on")
            print("child-lock", "on" if await plug.get_child_lock() else "off")
        elif c == "indicator":
            await plug.set_indicator(enabled=a.value != "off", always_on=a.value != "on")
            print(await plug.get_indicator())
        elif c == "lasthour":
            for b in await plug.get_last_hour():
                print(f"{datetime.fromtimestamp(b.start_ts):%H:%M}  on {b.runtime_min:2d} min  {b.energy_wh:.1f} Wh")
        elif c == "history":
            now = int(time.time())
            for b in await plug.get_history(now - a.hours * 3600, now + 3600):
                print(f"{datetime.fromtimestamp(b.start_ts):%Y-%m-%d %H:00}  on {b.runtime_min:2d} min  "
                      f"{b.energy_wh:.1f} Wh")
        elif c == "clear-energy":
            await plug.clear_energy()
            print("energy counters and history cleared")

    asyncio.run(_with_plug(a.address, go))


if __name__ == "__main__":
    main()
