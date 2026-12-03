"""Async-layer tests for device.py using a fake bleak client + notify injector.

These exercise the request/response matching, notify dispatch, handshake key
extraction, timeout and disconnect paths — the logic that golden-frame protocol
tests don't reach.
"""

from __future__ import annotations

import asyncio

import pytest

from govee_h5086 import protocol as p
from govee_h5086.device import GoveeH5086
from govee_h5086.exceptions import CommandTimeoutError, NotConnectedError

KEY = bytes.fromhex("b3e10e3b6896c3f01e4b78a6d3002d5b")

# canned plaintext replies keyed by the query opcode we see on the wire
_REPLIES = {
    p.OP_STATE: p.build_frame(p.OP_STATE + b"\x01"),                       # state ON
    # uptime 60 s, V=120.20 (0x2ef4); build_frame fills the correct checksum
    p.OP_POWER_QUERY: p.build_frame(bytes.fromhex("aa1900003c0000002ef4")),
    p.OP_POWER: p.encode_power(True),                                      # 3301 echo
}


class FakeClient:
    """Minimal stand-in for BleakClient: echoes canned encrypted replies."""

    def __init__(self) -> None:
        self.is_connected = True
        self.loop: asyncio.AbstractEventLoop | None = None
        self.on_frame = None            # plug._handle_frame
        self.replies: dict[bytes, bytes] = dict(_REPLIES)
        self.drop: set[bytes] = set()   # opcodes to NOT answer (simulate no echo)
        self.writes: list[bytes] = []

    async def write_gatt_char(self, _char: object, data: bytes, response: bool = False) -> None:
        self.writes.append(data)
        pt = p.decrypt(data, KEY)
        opcode = pt[:2]
        if opcode in self.drop:
            return
        reply = self.replies.get(opcode)
        if reply is not None and self.loop is not None and self.on_frame is not None:
            self.loop.call_soon(self.on_frame, p.encrypt(reply, KEY))

    async def disconnect(self) -> None:
        self.is_connected = False


def _wire(plug: GoveeH5086, fake: FakeClient) -> None:
    """Attach a fake client as if connect()+handshake had succeeded."""
    plug._loop = asyncio.get_running_loop()
    plug._client = fake  # type: ignore[assignment]
    plug._session_key = KEY
    fake.loop = plug._loop
    fake.on_frame = plug._handle_frame


@pytest.fixture
async def plug_and_fake():
    plug = GoveeH5086("AA:BB:CC:DD:EE:FF")
    fake = FakeClient()
    _wire(plug, fake)
    return plug, fake


async def test_get_state_request_response(plug_and_fake):
    plug, _ = plug_and_fake
    assert await plug.get_state() is True


async def test_get_power_fields(plug_and_fake):
    plug, _ = plug_and_fake
    r = await plug.get_power()
    assert r.voltage == 120.20
    assert r.uptime_s == 60


async def test_concurrent_same_opcode_both_resolve(plug_and_fake):
    # A3 regression: two in-flight get_power() must both get a reply, not one timeout.
    plug, _ = plug_and_fake
    r1, r2 = await asyncio.gather(plug.get_power(), plug.get_power())
    assert r1.voltage == r2.voltage == 120.20


async def test_timeout_when_no_reply(plug_and_fake):
    plug, fake = plug_and_fake
    fake.drop.add(p.OP_POWER_QUERY)
    with pytest.raises(CommandTimeoutError):
        await plug._request(p.encode_power_query(), p.OP_POWER_QUERY, timeout=0.2)


async def test_disconnect_fails_pending(plug_and_fake):
    plug, fake = plug_and_fake
    fake.drop.add(p.OP_POWER_QUERY)

    async def do_request():
        return await plug._request(p.encode_power_query(), p.OP_POWER_QUERY, timeout=5.0)

    task = asyncio.create_task(do_request())
    await asyncio.sleep(0.05)  # let it register in _pending
    await plug.disconnect()
    with pytest.raises(NotConnectedError):
        await task


async def test_set_power_tolerant_of_missing_echo(plug_and_fake):
    # B1: a plug that doesn't echo 3301 must NOT make turn_on hang/fail.
    plug, fake = plug_and_fake
    fake.drop.add(p.OP_POWER)
    # shrink the tolerant echo wait so the test is fast
    import govee_h5086.device as dev
    orig = dev._ECHO_TIMEOUT
    dev._ECHO_TIMEOUT = 0.2
    try:
        await plug.set_power(True)
    finally:
        dev._ECHO_TIMEOUT = orig
    assert plug.state is True


async def test_handshake_key_extraction():
    plug = GoveeH5086("AA:BB:CC:DD:EE:FF")
    plug._loop = asyncio.get_running_loop()
    sess = bytes(range(16))
    resp = p.encrypt(p.build_frame(p.OP_HANDSHAKE1 + sess + b"\x00"), p.PSK)
    plug._handle_frame(resp)
    assert plug._session_key == sess
    assert plug._handshake_done.is_set()


async def test_push_updates_cache_and_fires_callback(plug_and_fake):
    plug, _ = plug_and_fake
    seen: list[float] = []
    plug.add_power_callback(lambda r: seen.append(r.voltage))
    push = bytes.fromhex("ee190000540000002f2f000000000000000000a3")
    plug._handle_frame(p.encrypt(push, KEY))
    assert plug.last_power is not None
    assert plug.last_power.voltage == 120.79
    assert seen == [120.79]


async def test_state_push_updates_state_and_callback(plug_and_fake):
    plug, _ = plug_and_fake
    seen: list[bool] = []
    plug.add_state_callback(seen.append)
    plug._handle_frame(p.encrypt(p.build_frame(p.OP_STATE + b"\x01"), KEY))
    assert plug.state is True
    assert seen == [True]


async def test_request_raises_when_not_connected():
    plug = GoveeH5086("AA:BB:CC:DD:EE:FF")
    with pytest.raises(NotConnectedError):
        await plug.get_state()
