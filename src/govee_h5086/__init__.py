"""Local BLE control library for the Govee H5086 energy-monitoring smart plug.

Public API:

    from govee_h5086 import GoveeH5086, discover, PowerReading

    async with GoveeH5086(ble_device) as plug:   # ble_device may be a bleak BLEDevice
        await plug.turn_on()
        print(await plug.get_power())            # voltage / current / power / energy

The library is async and bleak-based; it accepts an injected ``BLEDevice`` so it can
run through a Home Assistant Bluetooth proxy.
"""

from __future__ import annotations

from .device import (
    DiscoveredDevice,
    GoveeH5086,
    connect_by_address,
    discover,
    find_device,
)
from .exceptions import (
    CommandTimeoutError,
    DeviceNotFoundError,
    GoveeH5086Error,
    HandshakeError,
    NotConnectedError,
)
from .protocol import (
    IndicatorConfig,
    PowerReading,
    ScheduleEntry,
    parse_advertisement_state,
)

__version__ = "0.1.0"

__all__ = [
    "GoveeH5086",
    "DiscoveredDevice",
    "PowerReading",
    "IndicatorConfig",
    "ScheduleEntry",
    "discover",
    "find_device",
    "connect_by_address",
    "parse_advertisement_state",
    "GoveeH5086Error",
    "NotConnectedError",
    "HandshakeError",
    "CommandTimeoutError",
    "DeviceNotFoundError",
    "__version__",
]
