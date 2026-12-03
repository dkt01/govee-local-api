"""Exceptions for the govee_h5086 library."""

from __future__ import annotations


class GoveeH5086Error(Exception):
    """Base error."""


class NotConnectedError(GoveeH5086Error):
    """Operation attempted before the BLE session was established."""


class HandshakeError(GoveeH5086Error):
    """The e701/e702 session handshake did not complete."""


class CommandTimeoutError(GoveeH5086Error):
    """No matching reply arrived from the plug in time."""


class DeviceNotFoundError(GoveeH5086Error):
    """The plug could not be found while scanning by address."""
