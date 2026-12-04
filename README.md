# govee-h5086

Local **Bluetooth LE** control and **energy monitoring** for the Govee **H5086**
energy-monitoring smart plug — no cloud, no internet. Built to back a Home Assistant
integration: it is async, [`bleak`](https://github.com/hbldh/bleak)-based, and accepts
an injected `BLEDevice` so it can run through a Home Assistant Bluetooth proxy (the HA
host need not be in BLE range of the plug).

The BLE protocol was reverse-engineered from live captures; see
[`docs/protocol.md`](docs/protocol.md) for the full opcode map and frame format.

## Features

| Capability | API | Status |
|---|---|---|
| Read on/off state (also passively from the advertisement) | `get_state`, `discover` | ✅ verified |
| Turn on / off | `turn_on`, `turn_off`, `set_power` | ✅ verified |
| Live V / A / W / power factor (pushed every ~5 s while connected) | `get_power`, `add_power_callback` | ✅ verified |
| Today's energy (Wh) and on-time (reset at local midnight) | `get_power` | ✅ verified |
| Last hour in 10-minute buckets | `get_last_hour` | ✅ verified |
| Hourly energy/runtime history (since last boot/clear) | `get_history` | ✅ verified |
| Clear energy data | `clear_energy` | ✅ verified |
| Weekly timers / one-shot timers (10 on-device slots, read back) | `get_timers`, `add_timer`, `set_timer`, `delete_timer`, `clear_timers` | ✅ verified (see note) |
| Auto-on / auto-off countdowns (with remaining time) | `set_countdown`, `get_countdown`, `cancel_countdown` | ✅ verified |
| Power alert: alarm and auto-shutdown thresholds | `set_power_alert`, `get_power_alert` | ✅ set/read verified |
| Timed monitoring | `start_monitor`, `get_monitor`, `cancel_monitor` | 🧪 energy result field unverified |
| Child lock (Safety Lock) | `get_child_lock`, `set_child_lock` | ✅ verified |
| Indicator LED (off / always / time window) | `get_indicator`, `set_indicator` | ✅ verified |
| Versions, WiFi MAC | `get_versions`, `get_wifi_mac` | ✅ verified |
| Clock sync (automatic on connect) | `sync_time` | ✅ verified |

Every API above was live-tested on two plugs (`research/ble/live_test.py`).

> **Timers** run on the plug, with no app or cloud needed. One-shot and weekly timers
> switched a WiFi-connected plug at the set minute. A plug that was **not** joined to
> WiFi stored and evaluated its timers but did not switch the relay. If you depend on
> timers, keep the plug provisioned on WiFi, or drive schedules from Home Assistant.
> Countdowns fire on every plug. Schedules made in the Govee app's *Smart / Auto Run*
> section are cloud automations, not on-device timers.

> **Connection:** the plug drops a BLE link after about 10 s with no traffic. While
> connected, the library sends a keepalive poll every 4 s (`keepalive=None` turns it
> off, for connect-poll-disconnect use).

> **Device names:** the friendly names you set in the Govee app ("3", "Desk grow
> light") are stored in your Govee **cloud account**, not on the plug. Over local BLE
> only the advertised name `GVH5086xxxx` (last 4 = MAC tail) is available. See
> *Device names & selection* below.

## Install

```bash
pip install -e ".[dev]"        # for development
pip install -e ".[ha]"         # adds bleak-retry-connector for robust proxy use
```

Requires Python 3.10+, `bleak`, `cryptography`. For Home Assistant / Bluetooth-proxy
use, install the `ha` extra — the library will then connect via
`bleak-retry-connector` (backoff + busy-device handling) automatically if it's present.

## Library usage

```python
import asyncio
from govee_h5086 import GoveeH5086, discover

async def main():
    # 1) discover plugs — rich records for selection (address, BLE name, state, rssi)
    plugs = await discover()
    for d in plugs:
        print(d.address, d.ble_name, d.state, d.rssi)

    # 2) connect and control (pass a DiscoveredDevice or a BLEDevice from HA's helpers)
    async with GoveeH5086(plugs[0]) as plug:
        await plug.turn_on()
        r = await plug.get_power()
        print(f"{r.voltage} V  {r.power} W  today {r.energy_wh} Wh")

        # on-device schedule: weekdays 06:45 on, one-shot 23:05 off
        await plug.add_timer(turn_on=True, hour=6, minute=45, days={0, 1, 2, 3, 4})
        await plug.add_timer(turn_on=False, hour=23, minute=5)
        print(await plug.get_timers())

        await plug.set_countdown(False, 90)        # auto-off in 90 min
        print(await plug.get_last_hour())          # 10-minute energy buckets

        # live energy stream (the plug pushes ~every 5 s)
        plug.add_power_callback(lambda r: print("push:", r.power, "W"))
        await asyncio.sleep(15)

asyncio.run(main())
```

## CLI

```bash
python -m govee_h5086 scan
A=--address=D0:C9:07:93:C7:83
python -m govee_h5086 state $A          # / on / off
python -m govee_h5086 power $A          # V A W pf + today's energy and on-time
python -m govee_h5086 info $A           # versions, MAC, lock, LED, alerts, countdowns
python -m govee_h5086 monitor $A -n 5   # stream pushed power reports
python -m govee_h5086 timers $A
python -m govee_h5086 timer-add $A --on --at 06:45 --days mon,tue,wed,thu,fri
python -m govee_h5086 timer-del $A 0    # / timer-clear
python -m govee_h5086 countdown $A --off 90     # 0 cancels
python -m govee_h5086 alert $A --shutdown 1500  # 0 disables
python -m govee_h5086 childlock $A on
python -m govee_h5086 indicator $A always       # on (time window) / off
python -m govee_h5086 lasthour $A
python -m govee_h5086 history $A --hours 24
```

## Research tools

- `research/ble/snoop_decode.py`: decodes an Android `btsnoop_hci.log`. It recovers
  each connection's session key and prints plaintext frames for both GATT channels.
- `research/ble/session_probe.py ADDR aa19 "ac01 0d" "@hist <start> <end>"`: opens a
  session and sends raw opcodes.
- `research/ble/live_test.py ADDR`: end-to-end test of every API. It restores the
  plug's settings, but it toggles the relay.

## Device names & selection

Local BLE cannot see your Govee account's friendly names. For selection, the library
gives you, per plug: the **BLE address**, the **advertised name** `GVH5086xxxx`, the
passive on/off **state**, and the **RSSI**. Map those to your own friendly labels
(e.g. a config dict keyed by MAC) in the app / integration layer. If a future firmware
exposes an on-device name opcode it will be added here.

## How it works

Each plug speaks a 20-byte framed protocol on a GATT service. Frames are
AES-128-ECB (bytes 0–15) + an RC4 keystream XOR (bytes 16–19) under one key, with an
XOR checksum. A short `e701`/`e702` handshake negotiates a per-connection session key,
and the library always uses that session path. (Some plugs briefly accept un-encrypted
frames while in a BT-only/unprovisioned advertisement state, but that's a transient
*provisioning state*, not a hardware revision — the session path works everywhere, so
the library never relies on it.) Full details in [`docs/protocol.md`](docs/protocol.md).

## Development

```bash
pytest          # golden-frame unit tests (no hardware needed)
ruff check .
```

## Credits & prior work

This library stands on community reverse-engineering. Huge thanks to:

- **[egold555/Govee-Reverse-Engineering](https://github.com/egold555/Govee-Reverse-Engineering)**
  — the central reference for Govee's BLE opcodes and the H5080/`ee19` power-record
  layout that the H5086 reuses. Our expanded H5086 notes in
  [`docs/protocol.md`](docs/protocol.md) are intended to be contributed back here.
  (Mirror/fork: [mpalczew/Govee-Reverse-Engineering](https://github.com/mpalczew/Govee-Reverse-Engineering).)
- **[haileyok/govee-h5086-homeassistant](https://github.com/haileyok/govee-h5086-homeassistant)**
  — published the fixed pre-shared key **`MakingLifeSmarte`** and that the first 16 bytes
  of each H5086 frame are AES-128-ECB, with plaintext following the H5080 power format.
  This is the insight that unlocked reading/decrypting H5086 traffic.
- **[MillerTechnologyPeru/Govee (PR #8)](https://github.com/MillerTechnologyPeru/Govee/pull/8)**
  — a clean implementation of the Govee "v1" frame scheme (AES-128-ECB on bytes 0–15 +
  a per-frame RC4 keystream on bytes 16–19) with known-answer tests, and the
  `e701`/`e702` session-handshake description we build on.
- **[lasswellt/govee-homeassistant #200](https://github.com/lasswellt/govee-homeassistant/issues/200)**
  — community discussion of H5086 power-monitoring readings.
- **[Bluetooth-Devices/govee-ble](https://github.com/Bluetooth-Devices/govee-ble)**
  — reference for parsing Govee BLE advertisements.

Our own contribution on top of the above: the full H5086 **control** path (the
`e701`/`e702` session + `3301` on/off verified against app captures), the complete
write/read opcode map (timers `33b4`/`3315`/`ac01 13`, countdowns `33b0`/`aab0`, power
alert `3328`, timed monitoring `331a`, child-lock `331f`, indicator `3316`, time-sync
`33b5`, energy statistics `ac01 0d` and the hourly-history channel), the advertisement power-state byte, the finding that
plaintext-vs-encrypted is a provisioning *state* (not a hardware revision), and this
async, proxy-friendly Python library — all in [`docs/protocol.md`](docs/protocol.md).

Built with [`bleak`](https://github.com/hbldh/bleak) and
[`cryptography`](https://github.com/pyca/cryptography).

## License

MIT

> Trademarks: "Govee" is a trademark of its respective owner. This is an independent,
> unofficial project for interoperability with hardware the user owns.
