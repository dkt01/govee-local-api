"""Live end-to-end test of every library API against a real plug. Restores settings.

    python research/ble/live_test.py D0:C9:07:93:C7:83 [--clear-energy]

Toggles the relay (restores the original state), writes and deletes timers, sets and
cancels countdowns, power alerts, child-lock, indicator and timed monitoring.
Do NOT point this at a plug whose load must stay powered.
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from govee_h5086 import POWER_ALERT_ALARM, POWER_ALERT_SHUTDOWN, connect_by_address  # noqa: E402

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    results.append((name, ok, str(detail)))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


async def main(addr: str, clear_energy: bool) -> int:
    plug = await connect_by_address(addr)
    pushes: list[bool] = []
    plug.add_state_callback(pushes.append)
    try:
        orig_state = await plug.get_state()
        check("get_state", orig_state in (True, False), orig_state)
        r = await plug.get_power()
        check("get_power", 90 < r.voltage < 140, r)
        v = await plug.get_versions()
        check("get_versions", v["firmware"].count(".") == 2, v)
        mac = await plug.get_wifi_mac()
        check("get_wifi_mac", mac[:8] == addr[:8].upper(), mac)

        # power toggle (+ unsolicited push quirk)
        await plug.set_power(not orig_state)
        await asyncio.sleep(1.0)
        check("set_power flip", await plug.get_state() == (not orig_state))
        await plug.set_power(orig_state)
        await asyncio.sleep(1.0)
        check("set_power restore", await plug.get_state() == orig_state)

        # child lock
        lock0 = await plug.get_child_lock()
        await plug.set_child_lock(not lock0)
        check("child_lock set", await plug.get_child_lock() == (not lock0))
        await plug.set_child_lock(lock0)
        check("child_lock restore", await plug.get_child_lock() == lock0)

        # indicator
        ind0 = await plug.get_indicator()
        await plug.set_indicator(enabled=True, always_on=False, start=(7, 30), end=(21, 15))
        ind = await plug.get_indicator()
        check("indicator set", (ind.always_on, ind.start, ind.end) == (False, (7, 30), (21, 15)), ind)
        await plug.set_indicator(enabled=ind0.enabled, always_on=ind0.always_on, start=ind0.start, end=ind0.end)
        check("indicator restore", await plug.get_indicator() == ind0)

        # power alert
        pa0 = await plug.get_power_alert()
        await plug.set_power_alert(POWER_ALERT_ALARM, enabled=True, watts=1500)
        await plug.set_power_alert(POWER_ALERT_SHUTDOWN, enabled=True, watts=1700)
        pa = await plug.get_power_alert()
        check("power_alert set", (pa.alarm.enabled, pa.alarm.watts, pa.shutdown.enabled, pa.shutdown.watts)
              == (True, 1500, True, 1700), pa)
        for kind, a in ((POWER_ALERT_ALARM, pa0.alarm), (POWER_ALERT_SHUTDOWN, pa0.shutdown)):
            if a.enabled:
                await plug.set_power_alert(kind, enabled=True, watts=a.watts)
            else:
                await plug.set_power_alert(kind, enabled=False)
        pa = await plug.get_power_alert()
        check("power_alert restore", (pa.alarm.enabled, pa.shutdown.enabled) == (pa0.alarm.enabled,
                                                                                   pa0.shutdown.enabled), pa)

        # countdowns
        for on in (True, False):
            await plug.set_countdown(on, 75)
            c = await plug.get_countdown(on)
            check(f"countdown {'on' if on else 'off'} set", c.active and (c.hours, c.minutes) == (1, 15)
                  and 4400 < c.remaining_s <= 4500, c)
            await plug.cancel_countdown(on)
            check(f"countdown {'on' if on else 'off'} cancel", not (await plug.get_countdown(on)).active)

        # timers
        before = await plug.get_timers()
        n0 = len(before)
        i1 = await plug.add_timer(turn_on=True, hour=6, minute=45, days={0, 1, 2, 3, 4})
        i2 = await plug.add_timer(turn_on=False, hour=23, minute=5)
        ts = await plug.get_timers()
        check("add_timer x2", len(ts) == n0 + 2 and ts[i1].days == frozenset(range(5)) and ts[i2].one_shot, ts[n0:])
        await plug.set_timer_enabled(i1, False)
        check("set_timer_enabled", (await plug.get_timer(i1)).enabled is False)
        await plug.delete_timer(i1)
        t = await plug.get_timer(i1)
        check("delete_timer compacts", (t.hour, t.minute) == (23, 5), t)
        await plug.delete_timer(i1)
        check("timers restored", await plug.get_timers() == before)

        # timed monitoring
        sid = await plug.start_monitor(30)
        m = await plug.get_monitor()
        check("monitor start", m.session_id == sid and m.minutes == 30 and m.status in (1, 3), m)
        await plug.cancel_monitor()
        check("monitor cancel", (await plug.get_monitor()).status != 1)

        # statistics
        lh = await plug.get_last_hour()
        check("get_last_hour", len(lh) <= 6, [(b.runtime_min, b.energy_wh) for b in lh])
        now = int(time.time())
        hist = await plug.get_history(now - 48 * 3600, now + 3600)
        check("get_history", isinstance(hist, list), f"{len(hist)} records, last={hist[-1:]}")
        if clear_energy:
            await plug.clear_energy()
            r2 = await plug.get_power()
            check("clear_energy", r2.runtime_today_s < 30 and r2.energy_wh == 0, r2)

        # keepalive: idle 15 s (plug drops idle links after ~10 s)
        await asyncio.sleep(15)
        check("keepalive (15 s idle)", plug.is_connected and await plug.get_state() == orig_state)
        check("state callback fired", len(pushes) > 0, pushes[:6])
    finally:
        await plug.disconnect()
    fails = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(fails)}/{len(results)} passed" + (f"; FAILED: {fails}" if fails else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], "--clear-energy" in sys.argv)))
