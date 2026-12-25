"""mt76x2u_config on the first ieee80211_hw_conf_init; mt76_update_survey and the mac_work cancel before each tune."""
import asyncio
from unittest.mock import MagicMock

import pytest

from wifit3.chips.mt76x2u import driver as driver_mod
from wifit3.chips.mt76x2u.constants import (
    MT_ASIC_VERSION,
    MT_CH_BUSY,
    MT_RX_FILTR_CFG,
    MT_RX_FILTR_CFG_PROMISC,
)
from wifit3.chips.driver import Driver
from wifit3.chips.mt76x2u.driver import MT76x2UDriver
from wifit3.errors import SetChannelError


class _IdleRxDrainer:
    def __init__(self, *args, **kwargs):
        pass

    async def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass


async def _noop(*_args, **_kwargs):
    return True


def _driver(monkeypatch, board_type: int) -> tuple[MT76x2UDriver, list]:
    ops: list = []
    eeprom = bytearray(512)
    eeprom[0x035] = board_type << 4   # MT_EE_NIC_CONF_0_BOARD_TYPE, GENMASK(13, 12)

    def read32(reg: int) -> int:
        ops.append(("rd", reg))
        return 0x76120044 if reg == MT_ASIC_VERSION else 0

    def phy_set_txpower(_transport, rate_power, power_info, txpower_conf):
        ops.append(("set_txpower", power_info["channel"], rate_power["band_2g"], txpower_conf))

    async def set_channel_20mhz(_transport, _mcu, channel, *_args, **_kwargs):
        ops.append(("set_channel_20mhz", channel))
        return True

    monkeypatch.setattr(driver_mod, "RxDrainer", _IdleRxDrainer)
    monkeypatch.setattr(driver_mod, "read_eeprom", lambda _t: bytes(eeprom))
    monkeypatch.setattr(driver_mod, "mac_start", _noop)
    monkeypatch.setattr(driver_mod, "read_rate_power",
                        lambda _ee, band_2g: {"band_2g": band_2g})
    monkeypatch.setattr(driver_mod, "read_power_info",
                        lambda _ee, channel, **_kw: {"channel": channel})
    monkeypatch.setattr(driver_mod, "channel_txpower_conf",
                        lambda _rate_power, power_info: power_info["channel"] * 2 - 6)
    monkeypatch.setattr(driver_mod, "phy_set_txpower", phy_set_txpower)
    monkeypatch.setattr(driver_mod, "mac_stop_txrx", lambda _t: ops.append(("mac_stop_txrx",)))
    monkeypatch.setattr(driver_mod, "set_channel_20mhz", set_channel_20mhz)
    monkeypatch.setattr(driver_mod, "mac_cc_reset", lambda _t: None)
    monkeypatch.setattr(driver_mod, "mac_resume", lambda _t: None)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport = MagicMock()
    d.transport.read32 = read32
    d.transport.write32 = lambda reg, val: ops.append(("wr", reg, val))
    monkeypatch.setattr(d, "_init_hardware", _noop)
    monkeypatch.setattr(d, "_periodic_mac_work", _noop)
    monkeypatch.setattr(d, "_periodic_calibrate", _noop)
    monkeypatch.setattr(d, "_ext_pa_for", lambda _channel: False)
    monkeypatch.setattr(d, "_high_gain_for", lambda _channel: (0, 0))
    return d, ops


@pytest.mark.parametrize(("board_type", "dflt_chandef_chan", "mphy_chandef_chan"), [
    (0, 1, 36),   # both bands
    (1, 1, 1),    # BOARD_TYPE_2GHZ
    (2, 36, 36),  # BOARD_TYPE_5GHZ
])
async def test_bringup_runs_conf_change_power_before_the_first_tune(
        monkeypatch, board_type, dflt_chandef_chan, mphy_chandef_chan):
    d, ops = _driver(monkeypatch, board_type)
    await d._bringup()

    rx_filter_writes = [i for i, op in enumerate(ops) if op[:2] == ("wr", MT_RX_FILTR_CFG)]
    monitor = rx_filter_writes[1]
    assert not ops[monitor][2] & MT_RX_FILTR_CFG_PROMISC
    assert ops[monitor + 1] == ("set_txpower", mphy_chandef_chan, mphy_chandef_chan < 36,
                                dflt_chandef_chan * 2 - 6)
    assert ops[monitor + 2] == ("wr", MT_RX_FILTR_CFG, ops[monitor][2])
    assert ops[monitor + 3:monitor + 6] == [
        ("rd", MT_CH_BUSY), ("mac_stop_txrx",), ("set_channel_20mhz", dflt_chandef_chan)]


@pytest.mark.parametrize(("board_type", "channels", "first_tune"), [
    (0, Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS, 1),   # both bands
    (1, Driver.CHANNELS_2G, 1),                                              # BOARD_TYPE_2GHZ
    (2, Driver.CHANNELS_5G + Driver.CHANNELS_DFS, 36),                       # BOARD_TYPE_5GHZ
])
async def test_bringup_registers_only_the_board_type_bands(monkeypatch, board_type, channels, first_tune):
    """mt76x02_eeprom.c:72-88, mac80211.c:757-767: the board's bands only; dflt_chandef is the first."""
    d, ops = _driver(monkeypatch, board_type)
    await d._bringup()
    assert d.SUPPORTED_CHANNELS == channels
    assert MT76x2UDriver.SUPPORTED_CHANNELS == Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS
    assert [op for op in ops if op[0] == "set_channel_20mhz"] == [("set_channel_20mhz", first_tune)]
    assert d.current_channel == first_tune


async def test_set_channel_refuses_5ghz_on_a_2ghz_board_without_touching_the_radio(monkeypatch):
    d, ops = _driver(monkeypatch, 1)
    await d._bringup()
    ops.clear()
    with pytest.raises(SetChannelError):
        await d.set_channel(36)
    assert ops == []
    assert d.current_channel == 1


async def test_set_channel_reads_ch_busy_before_mac_stop_txrx(monkeypatch):
    d, ops = _driver(monkeypatch, 0)
    await d.set_channel(36)
    assert ops[:3] == [("rd", MT_CH_BUSY), ("mac_stop_txrx",), ("set_channel_20mhz", 36)]


async def test_set_channel_cancels_mac_work_for_good(monkeypatch):
    d, ops = _driver(monkeypatch, 0)
    monkeypatch.delattr(d, "_periodic_mac_work")

    async def mt76x02_mac_work(_transport):
        ops.append(("mac_work",))
    monkeypatch.setattr(driver_mod, "mt76x02_mac_work", mt76x02_mac_work)
    monkeypatch.setattr(driver_mod, "MT_MAC_WORK_INTERVAL_S", 0.01)
    d._mac_work_task = asyncio.create_task(d._periodic_mac_work())   # usb_main.c:18
    await asyncio.sleep(0.1)
    await d.set_channel(36)
    await asyncio.sleep(0.1)

    tune = ops.index(("set_channel_20mhz", 36))
    assert ("mac_work",) in ops[:tune]
    assert ("mac_work",) not in ops[tune:]
