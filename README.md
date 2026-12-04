# govee-local-api

A Python library for local **Bluetooth LE** control and **energy monitoring** of the
Govee **H5086** smart plug. It needs no cloud and no internet.

The library is for a Home Assistant integration. It is async and uses
[`bleak`](https://github.com/hbldh/bleak). You can give it a `BLEDevice`, so it can
operate through a Home Assistant Bluetooth proxy. The HA host does not need to be in
BLE range of the plug.

We reverse-engineered the BLE protocol from live captures. For the full opcode map
and frame format, see [`docs/protocol.md`](docs/protocol.md).

## Features

| Capability | API | Status |
|---|---|---|
| Read on/off state (also from the advertisement, with no connection) | `get_state`, `discover` | ✅ verified |
| Turn on / off | `turn_on`, `turn_off`, `set_power` | ✅ verified |
| Live V / A / W / power factor (pushed about every 5 s while connected) | `get_power`, `add_power_callback` | ✅ verified |
| Today's energy (Wh) and on-time (reset at local midnight) | `get_power` | ✅ verified |
| Last hour in 10-minute buckets | `get_last_hour` | ✅ verified |
| Hourly energy and runtime history (since the last boot or clear) | `get_history` | ✅ verified |
| Clear energy data | `clear_energy` | ✅ verified |
| Weekly and one-shot timers (10 slots on the plug, with read-back) | `get_timers`, `add_timer`, `set_timer`, `delete_timer`, `clear_timers` | ✅ verified (see note) |
| Auto-on / auto-off countdowns (with remaining time) | `set_countdown`, `get_countdown`, `cancel_countdown` | ✅ verified |
| Power alert: alarm and auto-shutdown thresholds | `set_power_alert`, `get_power_alert` | ✅ set/read verified |
| Timed monitoring | `start_monitor`, `get_monitor`, `cancel_monitor` | 🧪 energy result field not verified |
| Child lock (Safety Lock) | `get_child_lock`, `set_child_lock` | ✅ verified |
| Indicator LED (off / always on / time window) | `get_indicator`, `set_indicator` | ✅ verified |
| Versions, WiFi MAC | `get_versions`, `get_wifi_mac` | ✅ verified |
| Identify: flash the LED to find a plug (the same flash as the app's "Pairing" step) | `identify` | ✅ verified |
| Clock sync (automatic on connect) | `sync_time` | ✅ verified |

We tested every API above live on two plugs with `research/ble/live_test.py`.

> **Timers** run on the plug. They do not need the app or the cloud. On a plug that is
> connected to WiFi, one-shot and weekly timers switched the relay at the set minute.
> On a plug that was **not** joined to WiFi, the plug stored and evaluated its timers,
> but the relay did not switch. If you depend on timers, keep the plug on WiFi, or run
> the schedule from Home Assistant. Countdowns operate on all plugs. Schedules that you
> make in the *Smart / Auto Run* section of the Govee app are cloud automations. They
> are not timers on the plug.

> **Connection:** the plug drops a BLE link after about 10 s with no traffic. While the
> library is connected, it sends a keepalive poll every 4 s. To connect, poll and
> disconnect instead, set `keepalive=None`.

> **Identify:** `identify()` makes the plug flash its LED. The relay and the settings do
> not change. The plug stops the flash after about 30 s. The flash also stops when the
> BLE link drops. To flash for a shorter time, disconnect early. Use this command to
> find the physical plug that has a given address.

> **Device names:** your Govee **cloud account** keeps the names that you set in the
> app ("3", "Desk grow light"). The plug does not keep them. Over local BLE, only the
> advertised name `GVH5086xxxx` is available (the last 4 characters come from the MAC).
> See *Device names and selection* below.

## Install

```bash
pip install -e ".[dev]"        # for development
pip install -e ".[ha]"         # adds bleak-retry-connector for use through a proxy
```

You need Python 3.10 or later, `bleak` and `cryptography`. For Home Assistant or a
Bluetooth proxy, install the `ha` extra. When `bleak-retry-connector` is installed,
the library uses it to connect, with backoff and busy-device handling.

## Library usage

```python
import asyncio
from govee_h5086 import GoveeH5086, discover

async def main():
    # 1) find plugs: address, BLE name, state and RSSI for each
    plugs = await discover()
    for d in plugs:
        print(d.address, d.ble_name, d.state, d.rssi)

    # 2) connect and control (give a DiscoveredDevice, or a BLEDevice from HA)
    async with GoveeH5086(plugs[0]) as plug:
        await plug.turn_on()
        r = await plug.get_power()
        print(f"{r.voltage} V  {r.power} W  today {r.energy_wh} Wh")

        # timers on the plug: weekdays 06:45 on, one-shot 23:05 off
        await plug.add_timer(turn_on=True, hour=6, minute=45, days={0, 1, 2, 3, 4})
        await plug.add_timer(turn_on=False, hour=23, minute=5)
        print(await plug.get_timers())

        await plug.set_countdown(False, 90)        # auto-off in 90 min
        print(await plug.get_last_hour())          # 10-minute energy buckets

        # live power reports (the plug pushes about every 5 s)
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
python -m govee_h5086 identify $A --seconds 10  # flash the LED to find the plug
python -m govee_h5086 monitor $A -n 5   # print pushed power reports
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

- `research/ble/snoop_decode.py` decodes an Android `btsnoop_hci.log`. It finds the
  session key of each connection and prints the plaintext frames for both GATT
  channels.
- `research/ble/session_probe.py ADDR aa19 "ac01 0d" "@hist <start> <end>"` opens a
  session and sends raw opcodes.
- `research/ble/live_test.py ADDR` tests every API on a real plug. It restores the
  plug settings, but it switches the relay off and on.

## Device names and selection

Local BLE cannot read the names in your Govee account. To help you select a plug, the
library gives these values for each plug:

- the **BLE address**
- the **advertised name** `GVH5086xxxx`
- the on/off **state** from the advertisement
- the **RSSI**

Map these values to your own names in the application or integration, for example
with a config dict keyed by MAC. If a later firmware has an opcode for a name on the
plug, we will add it here.

## How it works

Each plug uses 20-byte frames on a GATT service. One key encrypts each frame:
AES-128-ECB for bytes 0–15 and an RC4 keystream XOR for bytes 16–19. The frame ends
with an XOR checksum. A short `e701`/`e702` handshake gives a session key for each
connection, and the library always uses this session.

Some plugs accept plaintext frames for a short time while they advertise a BT-only
(not provisioned) state. This is a provisioning state, not a hardware revision. The
session works on all plugs, so the library does not use plaintext. For full details,
see [`docs/protocol.md`](docs/protocol.md).

## Development

```bash
pip install -e ".[dev]"
pre-commit install   # runs ruff, pytest and file checks before each commit
pytest               # golden-frame unit tests (no hardware needed)
ruff check .
```

## Credits and prior work

This library uses reverse-engineering work from the community. Thank you to:

- **[egold555/Govee-Reverse-Engineering](https://github.com/egold555/Govee-Reverse-Engineering)**:
  the main reference for Govee BLE opcodes, and for the H5080 `ee19` power-record
  layout that the H5086 also uses. We plan to contribute our H5086 notes in
  [`docs/protocol.md`](docs/protocol.md) to this repository.
  (Mirror: [mpalczew/Govee-Reverse-Engineering](https://github.com/mpalczew/Govee-Reverse-Engineering).)
- **[haileyok/govee-h5086-homeassistant](https://github.com/haileyok/govee-h5086-homeassistant)**:
  published the fixed pre-shared key **`MakingLifeSmarte`**. It also showed that the
  first 16 bytes of each H5086 frame are AES-128-ECB and that the plaintext uses the
  H5080 power format. With this information we could decrypt H5086 traffic.
- **[MillerTechnologyPeru/Govee (PR #8)](https://github.com/MillerTechnologyPeru/Govee/pull/8)**:
  an implementation of the Govee "v1" frame scheme (AES-128-ECB on bytes 0–15 and an
  RC4 keystream on bytes 16–19) with known-answer tests. It also describes the
  `e701`/`e702` session handshake that we use.
- **[lasswellt/govee-homeassistant #200](https://github.com/lasswellt/govee-homeassistant/issues/200)**:
  community discussion of H5086 power readings.
- **[Bluetooth-Devices/govee-ble](https://github.com/Bluetooth-Devices/govee-ble)**:
  reference for how to parse Govee BLE advertisements.

This project adds these items to the work above:

- the H5086 **control** path: the `e701`/`e702` session and `3301` on/off, checked
  against app captures
- the write and read opcode map: timers `33b4`/`3315`/`ac01 13`, countdowns
  `33b0`/`aab0`, power alert `3328`, timed monitoring `331a`, child lock `331f`,
  indicator `3316`, time sync `33b5`, energy statistics `ac01 0d` and the
  hourly-history channel
- the power-state byte in the advertisement
- the finding that plaintext versus encrypted is a provisioning state, not a hardware
  revision
- this async Python library, which can operate through a proxy

All of it is in [`docs/protocol.md`](docs/protocol.md).

The library uses [`bleak`](https://github.com/hbldh/bleak) and
[`cryptography`](https://github.com/pyca/cryptography).

## License

[BSD](LICENSE)

> Trademarks: "Govee" is a trademark of its owner. This is an independent, unofficial
> project. Its purpose is interoperability with hardware that the user owns.
