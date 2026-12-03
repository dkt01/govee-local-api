# govee-h5086

Local **Bluetooth LE** control and **energy monitoring** for the Govee **H5086**
energy-monitoring smart plug — no cloud, no internet. Built to back a Home Assistant
integration: it is async, [`bleak`](https://github.com/hbldh/bleak)-based, and accepts
an injected `BLEDevice` so it can run through a Home Assistant Bluetooth proxy (the HA
host need not be in BLE range of the plug).

The BLE protocol was reverse-engineered from live captures; see
[`docs/protocol.md`](docs/protocol.md) for the full opcode map and frame format.

## Features

| Capability | Status |
|---|---|
| Read on/off state | ✅ stable |
| Turn on / off | ✅ stable |
| Energy monitoring (V / A / W / Wh / power-factor) | ✅ stable |
| Firmware / version info | ✅ stable |
| Passive on/off state from advertisement (no connection) | ✅ stable |
| Discover plugs on-air | ✅ stable |
| Child-lock (Safety Lock) read/set | 🧪 beta |
| Indicator-light read/set | 🧪 beta |
| Weekly schedule set / clear | ⚠️ acked but unverified (no read-back; likely cloud-managed) |
| Auto on/off countdown | 🧪 experimental |

> **Schedules:** `set_schedule`/`clear_schedule` (opcode `33b4`/`3315`) are accepted and
> acked by the plug, but there is **no BLE read-back** of timers (all mirror-read opcodes
> return empty), so local persistence/firing is unverified — Govee likely manages weekly
> schedules in the cloud. Use with that caveat. See [`docs/protocol.md`](docs/protocol.md).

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
        print(f"{r.voltage} V  {r.power} W  {r.energy_wh} Wh")

        # live energy stream (the plug pushes ~every 5 s)
        plug.add_power_callback(lambda r: print("push:", r.power, "W"))
        await asyncio.sleep(15)

asyncio.run(main())
```

## CLI

```bash
python -m govee_h5086 scan
python -m govee_h5086 state  --address D0:C9:07:93:C7:83
python -m govee_h5086 on     --address D0:C9:07:93:C7:83
python -m govee_h5086 power  --address D0:C9:07:93:C7:83
python -m govee_h5086 info   --address D0:C9:07:93:C7:83
python -m govee_h5086 monitor --address D0:C9:07:93:C7:83 -n 5
```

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
write/read opcode map (timer `33b4`, child-lock `331f`, indicator `3316`, auto-countdown
`33b0`, time-sync `33b5`), the advertisement power-state byte, the finding that
plaintext-vs-encrypted is a provisioning *state* (not a hardware revision), and this
async, proxy-friendly Python library — all in [`docs/protocol.md`](docs/protocol.md).

Built with [`bleak`](https://github.com/hbldh/bleak) and
[`cryptography`](https://github.com/pyca/cryptography).

## License

MIT

> Trademarks: "Govee" is a trademark of its respective owner. This is an independent,
> unofficial project for interoperability with hardware the user owns.
