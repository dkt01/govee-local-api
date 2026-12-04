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
- The plug drops a GATT link that has been idle for ~10 s. While connected, a
  keepalive task polls ``aa01`` (default every 4 s) so the session survives; set
  ``keepalive=None`` for connect-poll-disconnect use.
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
FrameCallback = Callable[[bytes], Any]

_DEFAULT_TIMEOUT = 8.0
_ECHO_TIMEOUT = 3.0  # how long set_power waits for the (best-effort) 3301 echo
_HISTORY_TIMEOUT = 15.0
DEFAULT_KEEPALIVE = 4.0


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

    def __init__(
        self,
        device: BLEDevice | DiscoveredDevice | str,
        *,
        name: str | None = None,
        keepalive: float | None = DEFAULT_KEEPALIVE,
    ) -> None:
        if isinstance(device, DiscoveredDevice):
            name = name or device.ble_name
            device = device.device
        self._device = device
        self.name = name or (device.name if isinstance(device, BLEDevice) else str(device))
        self._keepalive_interval = keepalive
        self._keepalive_task: asyncio.Task[None] | None = None
        self._last_tx = 0.0
        self._client: BleakClient | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._session_key: bytes | None = None
        self._handshake_done = asyncio.Event()
        self._pending: dict[bytes, asyncio.Future[bytes]] = {}
        self._req_lock = asyncio.Lock()
        self._assembler: p.RecordAssembler | None = None
        self._assembler_fut: asyncio.Future[bytes] | None = None
        self._history_subscribed = False
        self._history_frames: list[bytes] | None = None
        self._history_end: asyncio.Future[int] | None = None
        self._state: bool | None = None
        self._last_power: p.PowerReading | None = None
        self._state_cbs: list[StateCallback] = []
        self._power_cbs: list[PowerCallback] = []
        self._frame_cbs: list[FrameCallback] = []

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
        """Register an on/off callback (fires on aa01 replies and relay-change pushes).
        Must be sync and non-blocking, or a coroutine function (scheduled on the loop)."""
        self._state_cbs.append(cb)

    def add_power_callback(self, cb: PowerCallback) -> None:
        """Register a power-report callback (fires on every ee19 push / aa19 reply)."""
        self._power_cbs.append(cb)

    def add_frame_callback(self, cb: FrameCallback) -> None:
        """Register a raw callback receiving every decrypted control-channel frame
        (20-byte plaintext). Useful for ``ee27`` power-alert / ``ee1a`` monitor pushes."""
        self._frame_cbs.append(cb)

    # -- connection -------------------------------------------------------------
    async def __aenter__(self) -> GoveeH5086:
        await self.connect()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.disconnect()

    async def connect(self, timeout: float = 20.0, *, sync_clock: bool = True) -> None:
        """Connect, open the encrypted session and (by default) push the host clock +
        UTC offset to the plug, as the Govee app does on every connect. A correct
        plug clock is what makes on-device timers fire at the right local time and
        the daily energy counters roll over at local midnight."""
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
            if sync_clock:
                await self.sync_time()
        except Exception:
            # never leak a half-open GATT link (A1): tear down before re-raising
            await self.disconnect()
            raise
        if self._keepalive_interval:
            self._keepalive_task = self._loop.create_task(self._keepalive())

    async def disconnect(self) -> None:
        task, self._keepalive_task = self._keepalive_task, None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._fail_pending(NotConnectedError("disconnected"))
        if self._client is not None:
            with contextlib.suppress(Exception):
                await self._client.disconnect()
        self._client = None
        self._session_key = None
        self._history_subscribed = False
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

    async def _keepalive(self) -> None:
        interval = self._keepalive_interval or DEFAULT_KEEPALIVE
        while self.is_connected:
            await asyncio.sleep(max(0.5, interval - (time.monotonic() - self._last_tx)))
            if not self.is_connected:
                return
            if time.monotonic() - self._last_tx >= interval:
                with contextlib.suppress(Exception):
                    await self._request(p.encode_state_query(), p.OP_STATE, timeout=3.0)

    # -- low-level I/O ----------------------------------------------------------
    async def _write(self, frame20: bytes, char: str = p.WRITE_CHAR, *, response: bool = False) -> None:
        if self._client is None:
            raise NotConnectedError("not connected")
        self._last_tx = time.monotonic()
        await self._client.write_gatt_char(char, frame20, response=response)

    def _on_notify(self, _characteristic: object, data: bytearray) -> None:
        """bleak notification callback — may run on a non-loop thread. Marshal only."""
        self._marshal(bytes(data), "ctrl")

    def _on_history_ctrl(self, _characteristic: object, data: bytearray) -> None:
        self._marshal(bytes(data), "ctrl")

    def _on_history_data(self, _characteristic: object, data: bytearray) -> None:
        self._marshal(bytes(data), "data")

    def _marshal(self, raw: bytes, channel: str) -> None:
        if len(raw) != p.FRAME_LEN:
            return
        loop = self._loop
        if loop is not None:
            loop.call_soon_threadsafe(self._handle_frame, raw, channel)

    def _on_disconnect(self, _client: object) -> None:
        """bleak disconnect callback — may run on a non-loop thread. Marshal only."""
        loop = self._loop
        if loop is not None:
            loop.call_soon_threadsafe(self._handle_disconnect)

    # -- loop-thread handlers (safe to touch Futures/Events) --------------------
    def _handle_disconnect(self) -> None:
        self._session_key = None
        self._history_subscribed = False
        self._handshake_done.clear()
        self._fail_pending(NotConnectedError("device disconnected"))

    def _handle_frame(self, raw: bytes, channel: str = "ctrl") -> None:
        # handshake response is PSK-encrypted; everything else uses the session key
        if self._session_key is None:
            key = p.session_key_from_response(raw)
            if key is not None:
                self._session_key = key
                self._handshake_done.set()
            return
        pt = p.decrypt(raw, self._session_key)
        if channel == "data":
            if p.frame_valid(pt) and self._history_frames is not None:
                self._history_frames.append(pt)
            return
        if not p.frame_acceptable(pt):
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
        elif opcode == p.OP_HIST_END and self._history_end is not None and not self._history_end.done():
            self._history_end.set_result(int.from_bytes(pt[2:4], "big"))
        elif pt[0] == 0xAC and self._assembler is not None:
            if self._assembler.feed(pt) and self._assembler_fut is not None and not self._assembler_fut.done():
                self._assembler_fut.set_result(self._assembler.data)
        for cb in self._frame_cbs:
            self._invoke(cb, pt)
        fut = self._pending.pop(opcode, None)
        if fut is not None and not fut.done():
            fut.set_result(pt)

    def _fail_pending(self, exc: Exception) -> None:
        futs = list(self._pending.values()) + [self._assembler_fut, self._history_end]
        for fut in futs:
            if fut is not None and not fut.done():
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

    async def _request_records(self, record_type: int, timeout: float = _DEFAULT_TIMEOUT) -> bytes:
        """``ac01 <type>`` → reassembled multi-frame payload."""
        if not self.is_connected:
            raise NotConnectedError("session not established")
        async with self._req_lock:
            self._assembler = p.RecordAssembler()
            self._assembler_fut = asyncio.get_running_loop().create_future()
            try:
                await self._write(p.encrypt(p.encode_records_query(record_type), self._session_key))  # type: ignore[arg-type]
                return await asyncio.wait_for(self._assembler_fut, timeout=timeout)
            except asyncio.TimeoutError as exc:
                raise CommandTimeoutError(f"no records for type {record_type:#04x}") from exc
            finally:
                self._assembler = None
                self._assembler_fut = None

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

    # -- high-level API: power --------------------------------------------------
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
        """Live V / A / W / power-factor plus TODAY's runtime and energy."""
        pt = await self._request(p.encode_power_query(), p.OP_POWER_QUERY)
        return p.parse_power(pt)

    # -- identity -----------------------------------------------------------------
    async def get_firmware(self) -> str:
        pt = await self._request(p.encode_version_query(), p.OP_FW)
        return p.parse_version(pt)

    async def get_versions(self) -> dict[str, str]:
        """{'firmware': aa06, 'mcu': aa20, 'wifi': aa21} ascii version strings."""
        out = {"firmware": await self.get_firmware()}
        for key, op in (("mcu", p.OP_MCU_VERSION), ("wifi", p.OP_WIFI_VERSION)):
            out[key] = p.parse_ascii(await self._request(p.encode_query(op), op))
        return out

    async def get_wifi_mac(self) -> str:
        pt = await self._request(p.encode_query(p.OP_WIFI_MAC), p.OP_WIFI_MAC)
        return p.parse_wifi_mac(pt)

    async def identify(self) -> None:
        """Flash the plug's LED to help a person find the plug.

        This is the same flash as the "Pairing" step in the app. The plug flashes for
        about 30 s and then stops. ``disconnect()`` stops the flash early. Keep the
        connection open for as long as the flash must continue. The relay and the
        settings do not change.
        """
        await self._request(p.encode_identify(), p.OP_IDENTIFY)

    # -- settings -------------------------------------------------------------------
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

    async def sync_time(self, epoch_seconds: int | None = None, tz_offset_hours: int | None = None) -> bool:
        """Push Unix time + UTC offset (defaults: host clock and host timezone).
        Best-effort: returns False if no ack arrives."""
        ts = int(epoch_seconds if epoch_seconds is not None else time.time())
        tz = p.local_tz_offset_hours(ts) if tz_offset_hours is None else tz_offset_hours
        return await self._request_tolerant(p.encode_timesync(ts, tz), p.OP_TIMESYNC, timeout=3.0)

    # -- timers (weekly schedule) -------------------------------------------------
    async def get_timers(self) -> list[p.Timer]:
        """All on-device timers (compact array, index order)."""
        return p.parse_timer_list(await self._request_records(p.RECORD_TIMERS))

    async def get_timer_count(self) -> int:
        return p.parse_timer_count(await self._request(p.encode_query(p.OP_TIMER_COUNT), p.OP_TIMER_COUNT))

    async def get_timer(self, index: int) -> p.Timer:
        return p.parse_timer(await self._request(p.encode_query(p.OP_TIMER_GET, index), p.OP_TIMER_GET))

    async def set_timer(
        self,
        index: int,
        *,
        turn_on: bool,
        hour: int,
        minute: int,
        days: set[int] | list[int] | tuple[int, ...] = (),
        enabled: bool = True,
    ) -> None:
        """Overwrite timer ``index`` (or append when ``index`` == current count).
        ``days`` 0=Mon..6=Sun; empty = one-shot. Times are plug-local."""
        await self._request(
            p.encode_timer(index=index, turn_on=turn_on, hour=hour, minute=minute, days=days, enabled=enabled),
            p.OP_TIMER_SET,
        )

    async def add_timer(
        self,
        *,
        turn_on: bool,
        hour: int,
        minute: int,
        days: set[int] | list[int] | tuple[int, ...] = (),
        enabled: bool = True,
    ) -> int:
        """Append a timer; returns its index. Raises ValueError when 10 already exist."""
        index = await self.get_timer_count()
        if index >= p.MAX_TIMERS:
            raise ValueError(f"plug already has {p.MAX_TIMERS} timers")
        await self.set_timer(index, turn_on=turn_on, hour=hour, minute=minute, days=days, enabled=enabled)
        return index

    async def set_timer_enabled(self, index: int, enabled: bool) -> None:
        t = await self.get_timer(index)
        await self.set_timer(index, turn_on=t.turn_on, hour=t.hour, minute=t.minute, days=t.days, enabled=enabled)

    async def delete_timer(self, index: int) -> None:
        """Delete one timer. Entries after it shift down by one index."""
        await self._request(p.encode_timer_delete(index), p.OP_TIMER_DELETE)

    async def clear_timers(self) -> None:
        for _ in range(await self.get_timer_count()):
            await self.delete_timer(0)

    # deprecated aliases (0.1 API)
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
        await self.set_timer(slot, turn_on=turn_on, hour=hour, minute=minute, days=days, enabled=enabled)

    async def clear_schedule(self, slot: int = 0) -> None:
        await self.delete_timer(slot)

    # -- countdowns (auto-on / auto-off) -----------------------------------------
    async def get_countdown(self, turn_on: bool) -> p.Countdown:
        pt = await self._request(p.encode_countdown_query(turn_on), p.OP_COUNTDOWN_GET)
        return p.parse_countdown(pt)

    async def set_countdown(self, turn_on: bool, minutes: int) -> None:
        """Start the auto-on (``turn_on=True``) or auto-off countdown, 1..1439 minutes.
        Runs on the plug; fires without any connection."""
        if not 1 <= minutes <= 23 * 60 + 59:
            raise ValueError("minutes must be 1..1439")
        await self._request(p.encode_countdown(turn_on, minutes // 60, minutes % 60), p.OP_COUNTDOWN_SET)

    async def cancel_countdown(self, turn_on: bool) -> None:
        await self._request(p.encode_countdown(turn_on, 0, 0), p.OP_COUNTDOWN_SET)

    # -- power alert ----------------------------------------------------------------
    async def get_power_alert(self) -> p.PowerAlertConfig:
        pt = await self._request(p.encode_query(p.OP_POWER_ALERT_GET), p.OP_POWER_ALERT_GET)
        return p.parse_power_alert(pt)

    async def set_power_alert(self, kind: int, *, enabled: bool, watts: int | None = None) -> None:
        """kind = protocol.POWER_ALERT_ALARM (notify) or POWER_ALERT_SHUTDOWN (plug turns
        itself off above ``watts``). 0..1800 W."""
        await self._request(p.encode_power_alert(kind, enabled=enabled, watts=watts), p.OP_POWER_ALERT_SET)

    # -- timed monitoring ---------------------------------------------------------
    async def start_monitor(self, minutes: int, session_id: int | None = None) -> int:
        frame = p.encode_monitor_start(minutes, session_id)
        await self._request(frame, p.OP_MONITOR_SET)
        return int.from_bytes(frame[5:9], "big")

    async def cancel_monitor(self) -> None:
        await self._request(p.encode_monitor_cancel(), p.OP_MONITOR_SET)

    async def get_monitor(self) -> p.MonitorStatus:
        pt = await self._request(p.encode_query(p.OP_MONITOR_GET), p.OP_MONITOR_GET)
        return p.parse_monitor(pt)

    # -- energy statistics --------------------------------------------------------
    async def clear_energy(self) -> None:
        """Reset today's runtime/energy counters and the stored history (the app's
        "Clear Data")."""
        await self._request(p.encode_clear_energy(), p.OP_CLEAR_ENERGY)

    async def get_last_hour(self) -> list[p.EnergyBucket]:
        """The last hour as 10-minute buckets (runtime minutes + Wh each)."""
        return p.parse_last_hour(await self._request_records(p.RECORD_LAST_HOUR))

    async def get_history(self, start_ts: int, end_ts: int | None = None) -> list[p.EnergyBucket]:
        """Hourly runtime/energy records between ``start_ts`` and ``end_ts`` (unix s,
        aligned down to whole hours). Uses the second GATT service (494e5445-...). The
        plug only keeps history since it last booted/was cleared."""
        if not self.is_connected:
            raise NotConnectedError("session not established")
        start = int(start_ts) // 3600 * 3600
        end = int(end_ts if end_ts is not None else time.time() + 3600) // 3600 * 3600
        async with self._req_lock:
            if not self._history_subscribed:
                await self._client.start_notify(p.HISTORY_CTRL_CHAR, self._on_history_ctrl)  # type: ignore[union-attr]
                await self._client.start_notify(p.HISTORY_DATA_CHAR, self._on_history_data)  # type: ignore[union-attr]
                self._history_subscribed = True
            key = self._session_key
            self._history_frames = []
            self._history_end = asyncio.get_running_loop().create_future()
            try:
                await self._write(p.encrypt(p.encode_history_prepare(), key), p.HISTORY_CTRL_CHAR, response=True)  # type: ignore[arg-type]
                await self._write(  # type: ignore[arg-type]
                    p.encrypt(p.encode_history_request(start, end), key), p.HISTORY_CTRL_CHAR, response=True
                )
                await asyncio.wait_for(self._history_end, timeout=_HISTORY_TIMEOUT)
                await asyncio.sleep(0.1)  # data notifications can trail the end marker slightly
                frames = list(self._history_frames)
            except asyncio.TimeoutError as exc:
                raise CommandTimeoutError("history transfer did not finish") from exc
            finally:
                self._history_frames = None
                self._history_end = None
        out: list[p.EnergyBucket] = []
        for f in frames:
            out.extend(p.parse_history_frame(f, start))
        return sorted(out, key=lambda b: b.start_ts)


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


async def connect_by_address(
    address: str, *, scan_timeout: float = 20.0, keepalive: float | None = DEFAULT_KEEPALIVE
) -> GoveeH5086:
    dev = await find_device(address, timeout=scan_timeout)
    plug = GoveeH5086(dev, keepalive=keepalive)
    await plug.connect()
    return plug
