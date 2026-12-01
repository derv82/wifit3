"""mt76x0u_init_hardware / mt76x0u_start (mt76x0/usb.c:102-175, init.c:171-212) and their helpers."""
import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import usb.core

from wifit3.chips.mt76x0u import SUPPORTED_IDS
from wifit3.chips.mt76x0u import driver as driver_mod
from wifit3.chips.mt76x0u import eeprom, mac, phy
from wifit3.chips.mt76x0u.constants import (
    MT76X0_EEPROM_SIZE,
    MT_BCN_BYPASS_MASK,
    MT_BCN_OFFSET,
    MT_BEACON_TIME_CFG,
    MT_CH_BUSY,
    MT_CMB_CTRL,
    MT_COEXCFG0,
    MT_COEXCFG3,
    MT_CSR_EE_CFG1,
    MT_EE_ANTENNA,
    MT_EE_CFG1_INIT,
    MT_EE_NIC_CONF_1_TX_ALC_EN,
    MT_EE_PHYSICAL_READ,
    MT_EE_READ,
    MT_EFUSE_CTRL,
    MT_EFUSE_CTRL_AIN_MASK,
    MT_EFUSE_CTRL_AIN_SHIFT,
    MT_EFUSE_CTRL_KICK,
    MT_EFUSE_CTRL_MODE_MASK,
    MT_EFUSE_CTRL_MODE_SHIFT,
    MT_EFUSE_DATA_BASE,
    MT_MAC_STATUS,
    MT_MAC_SYS_CTRL,
    MT_MAC_SYS_CTRL_ENABLE_RX,
    MT_MAC_SYS_CTRL_ENABLE_TX,
    MT_RX_FILTR_CFG,
    MT_RX_STAT_0,
    MT_SKEY,
    MT_TX_AGG_CNT,
    MT_TX_STAT_FIFO,
    MT_US_CYC_CFG,
    MT_WCID_ADDR,
    MT_WPDMA_GLO_CFG,
    MT_WLAN_FUN_CTRL,
    MT_WPDMA_GLO_CFG_TX_DMA_BUSY,
)
from wifit3.chips.mt76x0u.driver import MT76x0UDriver
from wifit3.chips.mt76x0u.phy import phy_ant_select
from wifit3.chips.mt76x0u.transport import MT76x0UTransport


class FakeTransport:
    def __init__(self, regs: dict[int, int], fail_read: int | None = None):
        self.regs = regs
        self.fail_read = fail_read
        self.ops: list[tuple] = []

    def read32(self, addr: int) -> int:
        self.ops.append(("rd", addr))
        if addr == self.fail_read:
            raise usb.core.USBError("pipe")
        return self.regs.get(addr, 0)

    def write32(self, addr: int, val: int) -> None:
        self.ops.append(("wr", addr, val))

    def clear_bits(self, addr: int, mask: int) -> int:
        val = self.read32(addr) & ~mask
        self.write32(addr, val)
        return val

    def set_bits(self, addr: int, mask: int) -> int:
        val = self.read32(addr) | mask
        self.write32(addr, val)
        return val

    def rmw32(self, addr: int, mask: int, val: int) -> int:
        val |= self.read32(addr) & ~mask
        self.write32(addr, val)
        return val


def _driver(monkeypatch, t: FakeTransport) -> MT76x0UDriver:
    d = MT76x0UDriver(object(), SUPPORTED_IDS[0])
    d.transport = t
    d._uploader = MagicMock()
    d.mcu = MagicMock()
    monkeypatch.setattr(driver_mod, "init_mac_registers", lambda transport, mcu: None)
    monkeypatch.setattr(driver_mod, "init_bbp", lambda transport, mcu: 0)
    monkeypatch.setattr(driver_mod, "phy_init", lambda *args, **kwargs: None)
    return d


def _copy_transport(data_len: int) -> tuple[MagicMock, MT76x0UTransport]:
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = lambda **kw: (
        bytes(4) if kw["bmRequestType"] & 0x80 else len(kw["data_or_wLength"]))
    transport = MT76x0UTransport(dev)
    transport.data_len = data_len
    return dev, transport


def _ctrl_writes_at(dev: MagicMock, start: int, end: int) -> list[tuple]:
    return [(c.kwargs["wValue"], c.kwargs["wIndex"], bytes(c.kwargs["data_or_wLength"]))
            for c in dev.ctrl_transfer.call_args_list
            if c.kwargs["bmRequestType"] == 0x40 and start <= c.kwargs["wIndex"] < end]


def test_wait_for_wpdma_reads_101_times_for_1000_us_without_sleeping(monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(mac.time, "sleep", sleeps.append)
    t = FakeTransport({MT_WPDMA_GLO_CFG: MT_WPDMA_GLO_CFG_TX_DMA_BUSY})
    assert not mac.wait_for_wpdma(t, timeout_us=1000)
    assert t.ops.count(("rd", MT_WPDMA_GLO_CFG)) == 101
    assert sleeps == []


def test_init_hardware_reads_no_register_the_c_does_not_and_sends_no_random_read(monkeypatch):
    t = FakeTransport({})
    d = _driver(monkeypatch, t)
    assert d._connect_init_mac()
    assert [op for op in t.ops if op[0] == "rd"] == [
        ("rd", MT_WPDMA_GLO_CFG), ("rd", MT_MAC_STATUS), ("rd", MT_RX_FILTR_CFG),
    ]
    d.mcu.random_read.assert_not_called()


def test_phy_init_is_followed_by_init_beacon_config_then_us_cyc_cfg(monkeypatch):
    # mt76x0/usb.c:169 -> mt76x02_beacon.c:205-213; 5 slots of 1600 bytes, offset / 64 per byte
    t = FakeTransport({MT_BEACON_TIME_CFG: 0x001F0640}, fail_read=MT_US_CYC_CFG)
    d = _driver(monkeypatch, t)
    assert not d._connect_init_phy()
    assert t.ops == [
        ("rd", MT_BEACON_TIME_CFG), ("wr", MT_BEACON_TIME_CFG, 0x00060640),
        ("rd", MT_BEACON_TIME_CFG), ("wr", MT_BEACON_TIME_CFG, 0x001F0640 | 0x00060000),
        ("wr", MT_BCN_BYPASS_MASK, 0xFFFF),
        ("wr", MT_BCN_OFFSET(0), 0x4B321900), ("wr", MT_BCN_OFFSET(1), 0x64),
        ("wr", MT_BCN_OFFSET(2), 0), ("wr", MT_BCN_OFFSET(3), 0),
        ("rd", MT_US_CYC_CFG),
    ]
    d.mcu.random_read.assert_not_called()


class WpdmaBusyAfterEnableRx(FakeTransport):
    def write32(self, addr: int, val: int) -> None:
        super().write32(addr, val)
        if addr == MT_MAC_SYS_CTRL and val & MT_MAC_SYS_CTRL_ENABLE_RX:
            self.regs[MT_WPDMA_GLO_CFG] = MT_WPDMA_GLO_CFG_TX_DMA_BUSY


def _start_driver(monkeypatch, t: FakeTransport, has_5ghz: bool = True,
                  has_2ghz: bool = True, nic_conf_1: int = 0) -> tuple[MT76x0UDriver, list]:
    d = _driver(monkeypatch, t)
    d.efuse_full = SimpleNamespace(has_2ghz=has_2ghz, has_5ghz=has_5ghz, mac_bytes=bytes(6), cache=None,
                                   nic_conf_1=nic_conf_1)
    calibrations: list = []

    def phy_calibrate(*args, **kwargs):
        calibrations.append(kwargs)
        t.ops.append(("phy_calibrate", kwargs["channel"]))

    monkeypatch.setattr(phy, "phy_calibrate", phy_calibrate)
    monkeypatch.setattr(driver_mod, "mt76x0_chan_max_power", lambda cache, channel: channel)
    monkeypatch.setattr(driver_mod, "mt76x0_phy_set_txpower", lambda transport, cache, channel, txpower_conf:
                        t.ops.append(("set_txpower", channel, txpower_conf)))
    return d, calibrations


def test_mac_start_resets_the_counters_before_enable_tx(monkeypatch):
    t = FakeTransport({})
    d, _ = _start_driver(monkeypatch, t)
    assert d._connect_init_phy()
    enable_tx = t.ops.index(("wr", MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX))
    counters = t.ops.index(("rd", MT_RX_STAT_0))
    assert t.ops[counters:enable_tx] == [
        ("rd", MT_RX_STAT_0 + 4 * i) for i in range(6)] + [
        ("rd", MT_TX_AGG_CNT(i)) for i in range(16)] + [("rd", MT_TX_STAT_FIFO)] * 16


def test_mac_start_second_wpdma_timeout_fails_bring_up(monkeypatch):
    t = WpdmaBusyAfterEnableRx({})
    d, calibrations = _start_driver(monkeypatch, t)
    assert not d._connect_init_phy()
    assert t.ops[-1] == ("rd", MT_WPDMA_GLO_CFG)
    assert calibrations == []


@pytest.mark.parametrize("has_5ghz, channel", [(True, 36), (False, 1)])
@pytest.mark.parametrize("nic_conf_1, tssi_enabled", [(0xFFFF & ~MT_EE_NIC_CONF_1_TX_ALC_EN, False),
                                                      (MT_EE_NIC_CONF_1_TX_ALC_EN, True)])
def test_power_on_calibrate_runs_on_the_last_registered_bands_first_channel_with_nic_conf_1_tx_alc_en(
        monkeypatch, has_5ghz, channel, nic_conf_1, tssi_enabled):
    d, calibrations = _start_driver(monkeypatch, FakeTransport({}), has_5ghz, nic_conf_1=nic_conf_1)
    assert d._connect_init_phy()
    assert calibrations == [{"channel": channel, "power_on": True, "is_mt7630": False, "tssi_enabled": tssi_enabled}]


async def test_set_channel_cancels_mac_work_and_does_not_restart_it(monkeypatch):
    d = _driver(monkeypatch, FakeTransport({}))
    monkeypatch.setattr(d, "_set_channel_sync", lambda channel, scan: None)
    d._mac_work_task = task = asyncio.create_task(d._periodic_mac_work())
    await d.set_channel(1)
    assert task.cancelled()
    assert d._mac_work_task is None
    await d.set_channel(6)
    assert d._mac_work_task is None


def test_mac_work_reads_survey_aggregation_counters_and_mac_error_status():
    t = FakeTransport({})
    mac.mt76x02_mac_work(t)
    assert t.ops == [("rd", MT_CH_BUSY)] + [("rd", MT_TX_AGG_CNT(i)) for i in range(16)] + [("rd", 0x10F4)]


def test_mt76u_copy_sends_one_multi_write_per_data_len_batch():
    # usb.c:158-188: len rounded up to 4, MULTI_WRITE wValue 0 / wIndex offset + i per data_len batch
    dev, transport = _copy_transport(32)
    data = bytes(range(70))
    transport.mt76u_copy(0xAC00, data)
    padded = data + bytes(2)
    assert _ctrl_writes_at(dev, 0, 0x10000) == [
        (0, 0xAC00, padded[0:32]), (0, 0xAC20, padded[32:64]), (0, 0xAC40, padded[64:72]),
    ]


def test_shared_key_clear_is_one_32_byte_copy_per_key():
    dev, transport = _copy_transport(64)
    mac.clear_shared_keys(transport)
    assert _ctrl_writes_at(dev, MT_SKEY(0, 0), MT_SKEY(0, 1)) == [(0, MT_SKEY(0, 0), bytes(32))]


def test_wcid_addr_clear_is_one_8_byte_copy_per_wcid():
    dev, transport = _copy_transport(64)
    mac.clear_wcids(transport)
    assert _ctrl_writes_at(dev, MT_WCID_ADDR(0), MT_WCID_ADDR(1)) == [(0, MT_WCID_ADDR(0), bytes(8))]


def _efuse_reads(t: FakeTransport) -> list[tuple[int, int]]:
    return [((v & MT_EFUSE_CTRL_AIN_MASK) >> MT_EFUSE_CTRL_AIN_SHIFT,
             (v & MT_EFUSE_CTRL_MODE_MASK) >> MT_EFUSE_CTRL_MODE_SHIFT)
            for op, addr, *rest in t.ops if op == "wr" and addr == MT_EFUSE_CTRL for v in rest]


def test_efuse_kick_poll_reads_101_times_10_ms_apart_and_does_not_sleep_for_udelay_2(monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(eeprom.time, "sleep", sleeps.append)
    t = FakeTransport({MT_EFUSE_CTRL: MT_EFUSE_CTRL_KICK})
    with pytest.raises(eeprom.EEPROMError):
        eeprom.efuse_read_block(t, 0)
    assert t.ops.count(("rd", MT_EFUSE_CTRL)) == 1 + 101
    assert sleeps == [0.010] * 101

    sleeps.clear()
    eeprom.efuse_read_block(FakeTransport({}), 0)
    assert sleeps == []


def test_load_eeprom_runs_the_physical_size_check_first_and_rejects_a_default_eeprom():
    data_words = {MT_EFUSE_DATA_BASE + 4 * i: 0xFFFFFFFF for i in range(4)}
    t = FakeTransport(data_words)
    eeprom.load_full_eeprom(t)
    reads = _efuse_reads(t)
    assert reads[:3] == [(0x1E0, MT_EE_PHYSICAL_READ), (0x1F0, MT_EE_PHYSICAL_READ), (0x000, MT_EE_READ)]
    assert len(reads) == 2 + MT76X0_EEPROM_SIZE // 16

    blank = FakeTransport({})
    with pytest.raises(eeprom.EEPROMError, match="default EEPROM"):
        eeprom.load_full_eeprom(blank)
    assert _efuse_reads(blank) == [(0x1E0, MT_EE_PHYSICAL_READ), (0x1F0, MT_EE_PHYSICAL_READ)]


def test_eeprom_init_accepts_an_mt7630_efuse_chip_id():
    t = FakeTransport({MT_EFUSE_DATA_BASE: 0xFFFF7630,
                       **{MT_EFUSE_DATA_BASE + 4 * i: 0xFFFFFFFF for i in range(1, 4)}})
    info = eeprom.read_efuse_full(t, is_mt7630=True)
    assert info.cache.get_u16(0) == 0x7630


def test_phy_ant_select_writes_cmb_ctrl_csr_ee_cfg1_and_clears_coexcfg0_bit_2():
    raw = bytearray(MT76X0_EEPROM_SIZE)
    raw[MT_EE_ANTENNA:MT_EE_ANTENNA + 2] = (0x5000).to_bytes(2, "little")
    raw[MT_EE_CFG1_INIT:MT_EE_CFG1_INIT + 2] = (0x1234).to_bytes(2, "little")
    t = FakeTransport({MT_CMB_CTRL: 0xABCD5555, MT_CSR_EE_CFG1: 0xFFFF0000, MT_COEXCFG0: 0xFF})
    phy_ant_select(t, has_2ghz=True, has_5ghz=True, efuse_cache=eeprom.EEPROMCache(bytes(raw)),
                   is_mt7630=True)
    assert t.ops == [
        ("rd", MT_WLAN_FUN_CTRL), ("rd", MT_COEXCFG3),
        ("wr", MT_WLAN_FUN_CTRL, 0),
        ("rd", MT_CMB_CTRL), ("wr", MT_CMB_CTRL, 0xABCD4800),   # BIT(14) | BIT(11): is_mt7630
        ("rd", MT_CSR_EE_CFG1), ("wr", MT_CSR_EE_CFG1, 0xFFFF1234),
        ("rd", MT_COEXCFG0), ("wr", MT_COEXCFG0, 0xFB),
        ("wr", MT_COEXCFG3, 0x18),
    ]
