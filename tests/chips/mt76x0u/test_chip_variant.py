"""Runtime EEPROM/strap discriminators for mt76x0u (cross-card generalization).

The captured reference is a 0x7650 dual-band die with no USB quirk, so every
gate defaults to it and its wire is byte-identical. The two live discriminators:

  - is_mt7630 (ASIC_VERSION >> 16 == 0x7630, the 2.4G+BT combo strap) gates:
      * eeprom decode: has_5ghz masked off        [SRC] mt76x0/eeprom.c:62-65
      * RF(5,2) patch value 0x1d (vs 0x0c)         [SRC] mt76x0/phy.c:1143-1146
      * phy_calibrate skipped entirely             [SRC] mt76x0/phy.c:866-867
  - no_2ghz (Archer T1U USB driver_info=1) gates:
      * eeprom decode: has_2ghz masked off         [SRC] mt76x0/eeprom.c:57-60
"""
import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from wifit3.chips.driver import Driver
from wifit3.chips.mt76x0u import driver as driver_mod
from wifit3.chips.mt76x0u.constants import (
    MT76X0_EEPROM_SIZE,
    MT_EE_NIC_CONF_0,
    MT_MCU_MEMMAP_RF,
    MT_RF,
)
from wifit3.chips.mt76x0u.driver import MT76x0UDriver
from wifit3.chips.mt76x0u.eeprom import EEPROMCache, decode_chip_cap
from wifit3.chips.mt76x0u.phy import (
    MT76x02Calibration,
    _apply_rf_patch_override,
    phy_calibrate,
    rf_patch_reg_array,
)
from wifit3.chips.mt76x0u.transport import MT76x0UTransport
from wifit3.device.manager import resolve_driver
from wifit3.errors import SetChannelError
from wifit3.models.device_id import DeviceID

from .test_init_hardware import FakeTransport


def _dual_band_cache() -> EEPROMCache:
    """512-byte EEPROM, NIC_CONF_0 = rx_path=1/tx_path=1/board_type=0 → dual-band."""
    data = bytearray(MT76X0_EEPROM_SIZE)
    data[MT_EE_NIC_CONF_0:MT_EE_NIC_CONF_0 + 2] = (0x0011).to_bytes(2, "little")
    return EEPROMCache(bytes(data))


# ---------------------------------------------------------------------------
# decode_chip_cap — band masks
# ---------------------------------------------------------------------------
def test_decode_cap_reference_is_dual_band():
    """Default (0x7650, no quirk): board-type fall-through keeps both bands."""
    cap = decode_chip_cap(_dual_band_cache())
    assert cap["has_2ghz"] is True
    assert cap["has_5ghz"] is True
    assert cap["tx_path"] == 1 and cap["rx_path"] == 1


def test_decode_cap_mt7630_masks_5ghz():
    """is_mt7630 combo strap: 5 GHz masked off, 2.4 GHz kept."""
    cap = decode_chip_cap(_dual_band_cache(), is_mt7630=True)
    assert cap["has_2ghz"] is True
    assert cap["has_5ghz"] is False


def test_decode_cap_no_2ghz_masks_2ghz():
    """Archer T1U no_2ghz quirk: 2.4 GHz masked off, 5 GHz kept."""
    cap = decode_chip_cap(_dual_band_cache(), no_2ghz=True)
    assert cap["has_2ghz"] is False
    assert cap["has_5ghz"] is True


# ---------------------------------------------------------------------------
# _apply_rf_patch_override — RF(5,2) is the one USB-live strap branch
# ---------------------------------------------------------------------------
def test_rf_patch_rf52_reference_is_0x0c():
    assert _apply_rf_patch_override(MT_RF(5, 2), 0xAB) == 0x0C
    assert _apply_rf_patch_override(MT_RF(5, 2), 0xAB, is_mt7630=False) == 0x0C


def test_rf_patch_rf52_mt7630_is_0x1d():
    assert _apply_rf_patch_override(MT_RF(5, 2), 0xAB, is_mt7630=True) == 0x1D


def test_rf_patch_mmio_only_regs_are_usb_constant():
    """RF(0,3) and RF(0,21) split on mmio-only straps → constant on USB for
    every chip incl. 0x7630 (0x73 / 0x12)."""
    for is7630 in (False, True):
        assert _apply_rf_patch_override(MT_RF(0, 3), 0xAB, is_mt7630=is7630) == 0x73
        assert _apply_rf_patch_override(MT_RF(0, 21), 0xAB, is_mt7630=is7630) == 0x12


class _FakeMCU:
    def __init__(self):
        self.writes: list[tuple[int, int]] = []
        self.calibrations: list[tuple[int, int]] = []

    def random_write(self, base, pairs):
        assert base == MT_MCU_MEMMAP_RF
        self.writes.extend(pairs)

    def calibrate(self, kind, val):
        self.calibrations.append((kind, val))


def test_rf_patch_reg_array_threads_strap():
    """rf_patch_reg_array flips the RF(5,2) byte on the wire per is_mt7630."""
    table = [(MT_RF(0, 3), 0x00), (MT_RF(5, 2), 0x00)]

    ref = _FakeMCU()
    rf_patch_reg_array(ref, table)
    assert (MT_RF(5, 2), 0x0C) in ref.writes

    combo = _FakeMCU()
    rf_patch_reg_array(combo, table, is_mt7630=True)
    assert (MT_RF(5, 2), 0x1D) in combo.writes


# ---------------------------------------------------------------------------
# phy_calibrate — is_mt7630 short-circuits the whole routine
# ---------------------------------------------------------------------------
class _FakeTransport:
    def __init__(self):
        self.reads: list[int] = []
        self.writes: list[tuple[int, int]] = []
        self.regs: dict[int, int] = {}

    def read32(self, addr):
        self.reads.append(addr)
        return self.regs.get(addr, 0)

    def write32(self, addr, val):
        self.writes.append((addr, val))
        self.regs[addr] = val


def test_phy_calibrate_reference_runs(monkeypatch):
    """Default (not 7630): the CAL_FULL/CAL_LC/CAL_RXDCOC chain executes."""
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t, mcu = _FakeTransport(), _FakeMCU()
    phy_calibrate(t, mcu, MT76x02Calibration(), channel=6, power_on=False)
    assert mcu.calibrations, "reference card must run calibration"
    assert t.writes, "reference card must touch ALC/IBI regs"


def test_phy_calibrate_mt7630_skips(monkeypatch):
    """is_mt7630: return before any register or MCU op."""
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t, mcu = _FakeTransport(), _FakeMCU()
    phy_calibrate(t, mcu, MT76x02Calibration(), channel=6, power_on=False, is_mt7630=True)
    assert mcu.calibrations == []
    assert t.writes == []
    assert t.reads == []


# ---------------------------------------------------------------------------
# Device coverage: bands from the EEPROM cap, 7392:b711, the combo interface
# ---------------------------------------------------------------------------
class _NoRxDrainer:
    def __init__(self, *_a, **_kw):
        pass

    async def start(self):
        pass

    async def stop(self):
        pass


async def test_no_2ghz_offers_only_5ghz_and_brings_up_on_36(monkeypatch):
    # mt76_register_device registers only has_5ghz's band (mac80211.c:757-767); dflt_chandef is its first channel
    efuse_full = SimpleNamespace(
        version=1, fae=0, mac_address="00:11:22:33:44:55", mac_bytes=bytes.fromhex("001122334455"),
        tx_path=1, rx_path=1, has_2ghz=False, has_5ghz=True, freq_offset=0, temp_offset=0,
        nic_conf_0=0, nic_conf_1=0)
    monkeypatch.setattr(driver_mod, "clear_shared_keys", lambda transport: None)
    monkeypatch.setattr(driver_mod, "clear_wcids", lambda transport: None)
    monkeypatch.setattr(driver_mod, "read_efuse_full", lambda *_a, **_kw: efuse_full)
    monkeypatch.setattr("wifit3.chips.mt76x0u.rx.RxDrainer", _NoRxDrainer)
    d = MT76x0UDriver(MagicMock(), DeviceID(0x2357, 0x0105, "MT7610U"))
    d.transport = FakeTransport({})
    d._uploader = MagicMock()
    d._connect_probe = lambda: None
    d._connect_upload_fw = d._connect_init_mac = lambda: True
    d._connect_init_phy = lambda: True
    d._periodic_mac_work = d._periodic_calibrate = asyncio.Event().wait
    tuned = []
    d._set_channel_sync = lambda channel, scan: tuned.append(channel)
    await d._bringup()
    assert tuned == [36]
    assert d.SUPPORTED_CHANNELS == Driver.CHANNELS_5G + Driver.CHANNELS_DFS
    with pytest.raises(SetChannelError):
        await d.set_channel(1)
    d._cal_task.cancel()


@pytest.mark.parametrize("asic_version, key", [(0x76100044, "mt76x0u"), (0x76120044, "mt76x2u")])
def test_7392_b711_resolves_by_asic_version(asic_version, key):
    # 7392:b711 is in mt76x0/usb.c:19 and mt76x2/usb.c:18; each probe rejects the other's ASIC
    dev = MagicMock()
    dev.ctrl_transfer.return_value = asic_version.to_bytes(4, "little")
    assert resolve_driver(0x7392, 0xB711, dev)[1] == key


def test_mt7650u_claims_the_ff_02_ff_interface(monkeypatch):
    # USB_DEVICE_AND_INTERFACE_INFO(0x0E8D, 0x7650, 0xff, 0x2, 0xff) [SRC] mt76x0/usb.c:42
    bluetooth = SimpleNamespace(bInterfaceNumber=0, bAlternateSetting=0, bInterfaceClass=0xE0,
                                bInterfaceSubClass=0x01, bInterfaceProtocol=0x01)
    wifi = SimpleNamespace(bInterfaceNumber=2, bAlternateSetting=0, bInterfaceClass=0xFF,
                           bInterfaceSubClass=0x02, bInterfaceProtocol=0xFF)
    dev = MagicMock(idVendor=0x0E8D, idProduct=0x7650, bMaxPacketSize0=64, speed=3)
    dev.get_active_configuration.return_value = [bluetooth, wifi]
    dev.is_kernel_driver_active.return_value = False
    claimed = []
    monkeypatch.setattr("usb.util.claim_interface", lambda _dev, n: claimed.append(n))
    transport = MT76x0UTransport(dev)
    transport.claim()
    assert claimed == [2]
    assert transport.usb_intf is wifi
