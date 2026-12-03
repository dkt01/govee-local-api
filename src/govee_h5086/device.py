"""Async BLE device wrapper for the Govee H5086 smart plug.

Accepts an injected ``BLEDevice`` so it works through a Home Assistant Bluetooth
proxy (the HA host need not be in BLE range of the plug). All device commands run
inside an ``e701``/``e702`` session whose key is negotiated on connect.

Concurrency notes:
- bleak may deliver notifications on a non-loop thread (e.g. the WinRT backend), so
  every notification is marshalled onto the event loop with ``call_soon_threadsafe``
  before any ``Future``/``Event`` is touched.
- Commands are serialized with a lock — the plug speaks strict request/response on a
  single GATT channel, so one in-flight request at a time keeps the opcode→future
  matching unambiguous.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice

from . import protocol as p
from .exceptions import (
    CommandTimeoutError,
    DeviceNotFoundError,
    HandshakeError,
    NotConnectedError,
)

try:  # optional: better reliability through HA Bluetooth proxies
    from bleak_retry_connector import establish_connection
except ImportError:  # pragma: no cover
    establish_connection = None  # type: ignore[assignment]

StateCallback = Callable[[bool], Any]
PowerCallback = Callable[[p.PowerReading], Any]

_DEFAULT_TIMEOUT = 8.0
_ECHO_TIMEOUT = 3.0  # how long set_power waits for the (best-effort) 3301 echo


@dataclass(frozen=True)
class DiscoveredDevice:
    """A plug seen on-air, with everything available for selection locally.

    The user-facing friendly name set in the Govee app (e.g. "Desk grow light") lives
    in the Govee cloud account and is NOT available over local BLE; only ``ble_name``
    (``GVH5086xxxx``) is. Map ``address`` to your own labels in the app/integration
    layer.
    """

    device: BLEDevice
    address: str
    ble_name: str                 # advertised name, e.g. "GVH5086C783"
    state: bool | None            # passive on/off from advertisement, if present
    rssi: int | None = None

    @property
    def mac_suffix(self) -> str:
        """Last 4 hex of the name / MAC — a stable short id (e.g. "C783")."""
        return self.ble_name[-4:] if self.ble_name.upper().startswith("GVH5086") else self.address[-5:].replace(":", "")

    def __str__(self) -> str:
        s = "?" if self.state is None else ("ON" if self.state else "OFF")
        return f"{self.ble_name} [{self.address}] state={s}"


class GoveeH5086:
    """A single H5086 plug reachable over BLE."""

    def __init__(self, device: BLEDevice | DiscoveredDevice | str, *, name: str | None = None) -> None:
        if isinstance(device, DiscoveredDevice):
            name = name or device.ble_name
            device = device.device
        self._device = device
        self.name = name or (device.name if isinstance(device, BLEDevice) else str(device))
        self._client: BleakClient | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._session_key: bytes | None = None
        self._handshake_done = asyncio.Event()
        self._pending: dict[bytes, asyncio.Future[bytes]] = {}
        self._req_lock = asyncio.Lock()
        self._state: bool | None = None
        self._last_power: p.PowerReading | None = None
        self._state_cbs: list[StateCallback] = []
        self._power_cbs: list[PowerCallback] = []

    # -- properties -------------------------------------------------------------
    @property
    def is_connected(self) -> bool:
        return self._client is not None and self._client.is_connected and self._session_key is not None

    @property
    def state(self) -> bool | None:
        """Last known on/off state (None until first read/push)."""
        return self._state

    @property
    def last_power(self) -> p.PowerReading | None:
        return self._last_power

    @property
    def address(self) -> str:
        return self._device.address if isinstance(self._device, BLEDevice) else str(self._device)

    # -- callbacks --------------------------------------------------------------
    def add_state_callback(self, cb: StateCallback) -> None:
        """Register an on/off callback. Must be sync and non-blocking, or a coroutine
        function (it will be scheduled on the loop)."""
        self._state_cbs.append(cb)

    def add_power_callback(self, cb: PowerCallback) -> None:
        """Register a power-report callback (fires on every ee19 push). Sync+non-blocking
        or a coroutine function."""
        self._power_cbs.append(cb)

    # -- connection -------------------------------------------------------------
    async def __aenter__(self) -> GoveeH5086:
        await self.connect()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.disconnect()

    async def connect(self, timeout: float = 20.0) -> None:
        if self._client is not None and self._client.is_connected:
            return  # idempotent; avoid leaking a previous client
        self._loop = asyncio.get_running_loop()
        try:
            if establish_connection is not None and isinstance(self._device, BLEDevice):
                self._client = await establish_connection(
                    BleakClient, self._device, self.name, disconnected_callback=self._on_disconnect
                )
            else:
                self._client = BleakClient(
                    self._device, timeout=timeout, disconnected_callback=self._on_disconnect
                )
                await self._client.connect()
            await self._client.start_notify(p.NOTIFY_CHAR, self._on_notify)
            await self._do_handshake()
        except Exception:
            # never leak a half-open GATT link (A1): tear down before re-raising
            await self.disconnect()
            raise

    async def disconnect(self) -> None:
        self._fail_pending(NotConnectedError("disconnected"))
        if self._client is not None:
            with contextlib.suppress(Exception):
                await self._client.disconnect()
        self._client = None
        self._session_key = None
        self._handshake_done.clear()

    async def _do_handshake(self) -> None:
        self._handshake_done.clear()
        self._session_key = None
        await self._write(p.handshake1())
        try:
            await asyncio.wait_for(self._handshake_done.wait(), timeout=5.0)
        except asyncio.TimeoutError as exc:
            raise HandshakeError("no e701 session-key response") from exc
        await self._write(p.handshake2())
        await asyncio.sleep(0.15)

    # -- low-level I/O ----------------------------------------------------------
    async def _write(self, frame20: bytes) -> None:
        if self._client is None:
            raise NotConnectedError("not connected")
        await self._client.write_gatt_char(p.WRITE_CHAR, frame20, response=False)

    def _on_notify(self, _characteristic: object, data: bytearray) -> None:
        """bleak notification callback — may run on a non-loop thread. Marshal only."""
        raw = bytes(data)
        if len(raw) != p.FRAME_LEN:
            return
        loop = self._loop
        if loop is not None:
            loop.call_soon_threadsafe(self._handle_frame, raw)

    def _on_disconnect(self, _client: object) -> None:
        """bleak disconnect callback — may run on a non-loop thread. Marshal only."""
        loop = self._loop
        if loop is not None:
            loop.call_soon_threadsafe(self._handle_disconnect)

    # -- loop-thread handlers (safe to touch Futures/Events) --------------------
    def _handle_disconnect(self) -> None:
        self._session_key = None
        self._handshake_done.clear()
        self._fail_pending(NotConnectedError("device disconnected"))

    def _handle_frame(self, raw: bytes) -> None:
        # handshake response is PSK-encrypted; everything else uses the session key
        if self._session_key is None:
            key = p.session_key_from_response(raw)
            if key is not None:
                self._session_key = key
                self._handshake_done.set()
            return
        pt = p.decrypt(raw, self._session_key)
        if not p.frame_valid(pt):
            return
        self._dispatch(pt)

    def _dispatch(self, pt: bytes) -> None:
        opcode = pt[:2]
        if opcode == p.OP_STATE:
            self._state = bool(pt[2])
            for cb in self._state_cbs:
                self._invoke(cb, self._state)
        elif opcode in (p.OP_POWER_PUSH, p.OP_POWER_QUERY):
            reading = p.parse_power(pt)
            self._last_power = reading
            for cb in self._power_cbs:
                self._invoke(cb, reading)
        fut = self._pending.pop(opcode, None)
        if fut is not None and not fut.done():
            fut.set_result(pt)

    def _fail_pending(self, exc: Exception) -> None:
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending.clear()

    def _invoke(self, cb: Callable[..., Any], *args: object) -> None:
        try:
            result = cb(*args)
        except Exception:  # noqa: BLE001 - a user callback must never break the notify loop
            return
        if asyncio.iscoroutine(result) and self._loop is not None:
            self._loop.create_task(result)

    # -- request / response -----------------------------------------------------
    async def _request(self, plain_frame: bytes, expect: bytes, timeout: float = _DEFAULT_TIMEOUT) -> bytes:
        if not self.is_connected:
            raise NotConnectedError("session not established")
        async with self._req_lock:  # one in-flight request per channel (A3)
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[bytes] = loop.create_future()
            self._pending[expect] = fut
            try:
                await self._write(p.encrypt(plain_frame, self._session_key))  # type: ignore[arg-type]
                return await asyncio.wait_for(fut, timeout=timeout)
            except asyncio.TimeoutError as exc:
                raise CommandTimeoutError(f"no reply for {expect.hex()}") from exc
            finally:
                self._pending.pop(expect, None)

    async def _command(self, plain_frame: bytes) -> None:
        """Fire-and-forget write (still encrypted), serialized with requests."""
        if not self.is_connected:
            raise NotConnectedError("session not established")
        async with self._req_lock:
            await self._write(p.encrypt(plain_frame, self._session_key))  # type: ignore[arg-type]

    async def _request_tolerant(self, plain_frame: bytes, expect: bytes, timeout: float = _DEFAULT_TIMEOUT) -> bool:
        """Like _request but a missing ack is not fatal (returns False)."""
        try:
            await self._request(plain_frame, expect, timeout=timeout)
            return True
        except CommandTimeoutError:
            return False

    # -- high-level API ---------------------------------------------------------
    async def get_state(self) -> bool:
        pt = await self._request(p.encode_state_query(), p.OP_STATE)
        return p.parse_state(pt)

    async def set_power(self, on: bool) -> None:
        # The plug echoes 3301; await it when possible. A missing echo is NOT fatal
        # (the proven path is fire-and-forget) — we still update cached state.
        await self._request_tolerant(p.encode_power(on), p.OP_POWER, timeout=_ECHO_TIMEOUT)
        self._state = on

    async def turn_on(self) -> None:
        await self.set_power(True)

    async def turn_off(self) -> None:
        await self.set_power(False)

    async def toggle(self) -> bool:
        new = not (await self.get_state())
        await self.set_power(new)
        return new

    async def get_power(self) -> p.PowerReading:
        pt = await self._request(p.encode_power_query(), p.OP_POWER_QUERY)
        return p.parse_power(pt)

    async def get_firmware(self) -> str:
        pt = await self._request(p.encode_version_query(), p.OP_FW)
        return p.parse_version(pt)

    async def get_child_lock(self) -> bool:
        pt = await self._request(p.encode_child_lock_query(), p.OP_CHILDLOCK_GET)
        return p.parse_child_lock(pt)

    async def set_child_lock(self, lock: bool) -> None:
        await self._request(p.encode_child_lock(lock), p.OP_CHILDLOCK_SET)

    async def get_indicator(self) -> p.IndicatorConfig:
        pt = await self._request(p.encode_indicator_query(), p.OP_INDICATOR_GET)
        return p.parse_indicator(pt)

    async def set_indicator(
        self,
        *,
        enabled: bool = True,
        always_on: bool = True,
        start: tuple[int, int] = (0, 0),
        end: tuple[int, int] = (23, 59),
    ) -> None:
        await self._request(
            p.encode_indicator(enabled=enabled, always_on=always_on, start=start, end=end),
            p.OP_INDICATOR_SET,
        )

    async def sync_time(self, epoch_seconds: int | None = None) -> bool:
        """Push the current Unix time (the plug acks 33b5). Best-effort: returns False
        if no ack arrives. Needed for schedules to fire at the right local time."""
        ts = int(epoch_seconds if epoch_seconds is not None else time.time())
        return await self._request_tolerant(p.encode_timesync(ts), p.OP_TIMESYNC)

    async def set_schedule(
        self,
        *,
        slot: int = 0,
        turn_on: bool,
        hour: int,
        minute: int,
        days: set[int] | list[int] | tuple[int, ...],
        enabled: bool = True,
    ) -> None:
        await self._request(
            p.encode_timer(slot=slot, turn_on=turn_on, hour=hour, minute=minute, days=days, enabled=enabled),
            p.OP_TIMER_SET,
        )

    async def clear_schedule(self) -> None:
        await self._request(p.encode_clear_schedule(), p.OP_TIMER_CLEAR)

    async def set_auto_countdown(self, *, enable: bool, minutes: int) -> None:
        await self._request(p.encode_auto_countdown(enable, minutes), p.OP_AUTO_COUNTDOWN)


# ---- discovery helpers --------------------------------------------------------
async def discover(timeout: float = 10.0) -> list[DiscoveredDevice]:
    """Scan for H5086 plugs and return rich, selectable records.

    Each result carries the BLE address, advertised name (``GVH5086xxxx``), passive
    on/off state, and signal strength. Pass a result straight to ``GoveeH5086(...)``.
    """
    found: dict[str, DiscoveredDevice] = {}
    devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
    for dev, adv in devices.values():
        name = (adv.local_name or dev.name or "")
        if not name.upper().startswith("GVH5086"):
            continue
        found[dev.address] = DiscoveredDevice(
            device=dev,
            address=dev.address,
            ble_name=name,
            state=p.parse_advertisement_state(adv.manufacturer_data),
            rssi=adv.rssi,
        )
    return list(found.values())


async def find_device(address: str, timeout: float = 20.0) -> BLEDevice:
    dev = await BleakScanner.find_device_by_address(address, timeout=timeout)
    if dev is None:
        raise DeviceNotFoundError(address)
    return dev


async def connect_by_address(address: str, *, scan_timeout: float = 20.0) -> GoveeH5086:
    dev = await find_device(address, timeout=scan_timeout)
    plug = GoveeH5086(dev)
    await plug.connect()
    return plug
