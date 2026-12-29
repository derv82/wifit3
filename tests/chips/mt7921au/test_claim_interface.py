"""MT7921AU firmware-loader bring-up edges: the bulk-EP clear-halt on claim, and
the cold-boot chip-id liveness message.

Both are Linux-onboarding fixes (see MT7921AU.md): on Linux the two bulk-OUT
clear_halt calls each block ~5 s and fail anyway, so they are skipped there; and
the chip-id failure guidance must name the right cause per platform rather than
always pointing at Windows.
"""
import errno
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import usb.core

from wifit3.chips.mt7921au import firmware as fw_mod
from wifit3.chips.mt7921au.constants import (
    EP_IN_BULK, EP_IN_MCU, EP_OUT_FW, EP_OUT_MCU,
)
from wifit3.chips.mt7921au.firmware import MT7921AUFirmwareLoader


def _vendor_interface():
    intf = MagicMock()
    intf.bInterfaceClass = 0xFF
    intf.bInterfaceNumber = 3
    return intf


def _loader_with_vendor_iface():
    """A loader whose device exposes one vendor-specific interface and reports no
    kernel driver bound (the Linux cold-replug path)."""
    dev = MagicMock()
    dev.get_active_configuration.return_value = [_vendor_interface()]
    dev.is_kernel_driver_active.return_value = False
    transport = MagicMock()
    transport.dev = dev
    return MT7921AUFirmwareLoader(transport, Path("/nonexistent")), transport


@patch("usb.util.claim_interface")
def test_claim_clears_bulk_halts_off_linux(_claim, monkeypatch):
    monkeypatch.setattr(fw_mod.sys, "platform", "win32")
    loader, transport = _loader_with_vendor_iface()

    assert loader._claim_vendor_interface(clear_halts=True) == 3

    cleared = {c.args[0] for c in transport.clear_halt.call_args_list}
    assert cleared == {EP_OUT_FW, EP_OUT_MCU, EP_IN_BULK, EP_IN_MCU}


@patch("usb.util.claim_interface")
def test_claim_skips_bulk_halts_on_linux(_claim, monkeypatch):
    monkeypatch.setattr(fw_mod.sys, "platform", "linux")
    loader, transport = _loader_with_vendor_iface()

    assert loader._claim_vendor_interface(clear_halts=True) == 3

    transport.clear_halt.assert_not_called()


@patch("usb.util.claim_interface")
def test_claim_never_clears_halts_when_disabled(_claim, monkeypatch):
    monkeypatch.setattr(fw_mod.sys, "platform", "win32")
    loader, transport = _loader_with_vendor_iface()

    assert loader._claim_vendor_interface(clear_halts=False) == 3

    transport.clear_halt.assert_not_called()


@pytest.mark.asyncio
async def test_cold_boot_chip_id_failure_message_is_platform_correct(monkeypatch, caplog):
    """On Linux the chip-id liveness failure must not blame Windows: it points at the
    kernel driver / a wedged chip and asks for setup + a replug."""
    monkeypatch.setattr(fw_mod.sys, "platform", "linux")
    loader, transport = _loader_with_vendor_iface()
    monkeypatch.setattr(loader, "_claim_vendor_interface", lambda *a, **k: 3)
    transport.read_reg32.side_effect = usb.core.USBError("gone", errno=errno.ENODEV)

    with caplog.at_level(logging.ERROR, logger="wifit3.chips.mt7921au.firmware"):
        assert await loader.power_on() is False

    msg = caplog.text
    assert "on Windows" not in msg
    assert "replug" in msg.lower()


@pytest.mark.asyncio
async def test_cold_boot_chip_id_failure_message_names_windows_on_windows(monkeypatch, caplog):
    monkeypatch.setattr(fw_mod.sys, "platform", "win32")
    loader, transport = _loader_with_vendor_iface()
    monkeypatch.setattr(loader, "_claim_vendor_interface", lambda *a, **k: 3)
    transport.read_reg32.side_effect = usb.core.USBError("timeout", errno=errno.ETIMEDOUT)

    with caplog.at_level(logging.ERROR, logger="wifit3.chips.mt7921au.firmware"):
        assert await loader.power_on() is False

    assert "replug" in caplog.text.lower()
