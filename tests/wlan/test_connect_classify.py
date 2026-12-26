"""WlanInterface.connect turns a fixable "can't open the card" failure into BringUpPermissionsError,
and a card another program has open into BringUpInUseError.

Drivers wrap the libusb open/claim error in BringUpError (sometimes through an IOError), so the
classifier walks the cause/context chain rather than the top exception. A genuine bring-up fault
(firmware/init) and an unrelated USBError (e.g. a timeout) must pass through unchanged.
"""
import sys

import usb.backend
import usb.core
import pytest

from wifit3.errors import (
    BringUpError, BringUpInUseError, BringUpPermissionsError, is_permission_error,
)
from wifit3.wlan.interface import WlanInterface


class _Driver:
    def __init__(self, exc=None, ok=True):
        self._exc, self._ok = exc, ok

    def register_rx_callback(self, cb):
        pass

    def register_disconnect_callback(self, cb):
        pass

    async def connect(self, progress_cb=None):
        if self._exc is not None:
            raise self._exc
        return self._ok


def _iface(exc=None, ok=True):
    return WlanInterface(_Driver(exc, ok), "wlan0", "Test card", vid=0x1, pid=0x2)


def _pyusb_notimplemented() -> NotImplementedError:
    try:
        usb.backend.IBackend().is_kernel_driver_active(None, 0)
    except NotImplementedError as e:
        return e
    raise AssertionError("IBackend stub did not raise")


async def test_pyusb_notimplemented_becomes_permissions():
    with pytest.raises(BringUpPermissionsError):
        await _iface(_pyusb_notimplemented()).connect()


async def test_driver_notimplemented_stays_bringup_error():
    try:
        raise NotImplementedError("8188e SMIC/I-cut TX-power-track tables not ported")
    except NotImplementedError as inner:
        be = BringUpError("bring-up", str(inner))
        be.__cause__ = inner
    with pytest.raises(BringUpError) as ei:
        await _iface(be).connect()
    assert not isinstance(ei.value, BringUpPermissionsError)


async def test_eacces_usberror_becomes_permissions_on_linux(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(BringUpPermissionsError):
        await _iface(usb.core.USBError("access denied", errno=13)).connect()


@pytest.mark.parametrize("platform, code, errno", [("win32", -3, 13), ("linux", -6, 16)])
async def test_in_use_by_another_program(monkeypatch, platform, code, errno):
    monkeypatch.setattr(sys, "platform", platform)
    usb_error = usb.core.USBError("x", code, errno)
    with pytest.raises(BringUpInUseError):
        await _iface(usb_error).connect()
    wrapped = BringUpError("bring-up", "claim failed")
    wrapped.__cause__ = usb_error
    with pytest.raises(BringUpInUseError):
        await _iface(wrapped).connect()


async def test_no_winusb_is_not_in_use(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(BringUpPermissionsError):
        await _iface(_pyusb_notimplemented()).connect()


async def test_double_wrapped_through_ioerror(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    inner = usb.core.USBError("access", errno=13)
    mid = IOError("set_configuration failed")
    mid.__cause__ = inner
    be = BringUpError("bring-up", "open failed")
    be.__cause__ = mid
    with pytest.raises(BringUpPermissionsError):
        await _iface(be).connect()


async def test_double_wrapped_through_runtimeerror(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    # mt76x0u shape: the transport wraps the claim EACCES in a RuntimeError, the driver wraps that
    # in a BringUpError.
    inner = usb.core.USBError("access", errno=13)
    mid = RuntimeError("claim failed")
    mid.__cause__ = inner
    be = BringUpError("reset/claim", "claim failed")
    be.__cause__ = mid
    with pytest.raises(BringUpPermissionsError):
        await _iface(be).connect()


async def test_permissions_error_keeps_stage_and_detail():
    be = BringUpError("bring-up", "usbfs node not writable")
    be.__cause__ = usb.core.USBError("access", -3)
    with pytest.raises(BringUpPermissionsError) as ei:
        await _iface(be).connect()
    assert ei.value.stage == "bring-up" and ei.value.detail == "usbfs node not writable"


async def test_real_bringup_error_stays():
    with pytest.raises(BringUpError) as ei:
        await _iface(BringUpError("firmware", "FW_READY timeout")).connect()
    assert not isinstance(ei.value, BringUpPermissionsError)


async def test_timeout_usberror_passes_through():
    with pytest.raises(usb.core.USBError):
        await _iface(usb.core.USBError("operation timed out", errno=110)).connect()


async def test_success_returns_true():
    assert await _iface(ok=True).connect() is True


def test_is_permission_error_direct():
    assert is_permission_error(_pyusb_notimplemented())
    assert not is_permission_error(NotImplementedError())
    assert is_permission_error(usb.core.USBError("x", -3))
    assert is_permission_error(usb.core.USBError("x", errno=16))
    assert not is_permission_error(usb.core.USBError("x", errno=110))
    assert not is_permission_error(BringUpError("firmware", "y"))
