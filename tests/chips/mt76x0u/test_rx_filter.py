"""dev->mt76.rxfilter through mt76x02u_mac_start, mt76x02_configure_filter and mt76x0_config; mac_setaddr."""
import pytest

from wifit3.chips.mt76x0u import mac
from wifit3.chips.mt76x0u.constants import (
    FIF_CONTROL,
    FIF_FCSFAIL,
    FIF_OTHER_BSS,
    FIF_PLCPFAIL,
    FIF_PSPOLL,
    MT_MAC_ADDR_DW1,
    MT_MAC_BSSID_DW1,
    MT_MAC_SYS_CTRL,
    MT_MAC_SYS_CTRL_ENABLE_RX,
    MT_MAC_SYS_CTRL_ENABLE_TX,
    MT_RX_FILTR_CFG,
)

from .test_init_hardware import FakeTransport, _driver, _start_driver

_INITVAL = 0x00017F97   # mt76x0/initvals_init.h:20, read back at init.c:196


def test_configure_filter_monitor_flags_keep_ack_bit():
    t = FakeTransport({})
    rxfilter = mac.mt76x02_configure_filter(t, _INITVAL, FIF_CONTROL | FIF_PSPOLL | FIF_OTHER_BSS)
    # C: CFACK/CFEND/ACK/CTS/BA/CTRL_RSV and PSPOLL cleared -> 0x1097; ACK (BIT(10)) kept set
    assert rxfilter == 0x1097 | (1 << 10)
    assert t.ops == [("wr", MT_RX_FILTR_CFG, rxfilter)]


def test_configure_filter_no_flags_sets_every_drop_bit():
    assert mac.mt76x02_configure_filter(FakeTransport({}), _INITVAL, 0) == 0x17F97


def test_configure_filter_fcsfail_plcpfail_admit_errors():
    assert mac.mt76x02_configure_filter(FakeTransport({}), _INITVAL, FIF_FCSFAIL | FIF_PLCPFAIL) == 0x17F94


def test_mac_start_writes_the_rxfilter_read_at_init(monkeypatch):
    t = FakeTransport({})
    d, _ = _start_driver(monkeypatch, t)
    d.rxfilter = _INITVAL
    assert d._connect_init_phy()
    enable_tx = t.ops.index(("wr", MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX))
    enable_rx = t.ops.index(("wr", MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX | MT_MAC_SYS_CTRL_ENABLE_RX))
    assert [op for op in t.ops[enable_tx + 1:enable_rx] if op[0] == "wr"] == [("wr", MT_RX_FILTR_CFG, _INITVAL)]


def test_start_keeps_mac_setaddr_values_in_addr_and_bssid_dw1(monkeypatch):
    t = FakeTransport({})
    d, _ = _start_driver(monkeypatch, t)
    assert d._connect_init_phy()
    assert not [op for op in t.ops if op[0] == "wr" and op[1] in (MT_MAC_ADDR_DW1, MT_MAC_BSSID_DW1)]


# set_txpower: mphy->chandef (the last band's channels[0]) with dflt_chandef's (the first band's) max_power * 2;
# the stub max_power is the channel number.
@pytest.mark.parametrize("has_2ghz, has_5ghz, set_txpower", [
    (True, True, ("set_txpower", 36, 2)),
    (False, True, ("set_txpower", 36, 72)),
    (True, False, ("set_txpower", 1, 2)),
])
def test_first_config_after_power_on_cal_is_filter_power_then_monitor(monkeypatch, has_2ghz, has_5ghz,
                                                                       set_txpower):
    t = FakeTransport({})
    d, _ = _start_driver(monkeypatch, t, has_5ghz=has_5ghz, has_2ghz=has_2ghz)
    d.rxfilter = _INITVAL
    assert d._connect_init_phy()
    calibrate = t.ops.index(("phy_calibrate", 36 if has_5ghz else 1))
    assert t.ops[calibrate + 1:] == [
        ("wr", MT_RX_FILTR_CFG, 0x1497),   # configure_filter, ACK kept set
        set_txpower,                       # CONF_CHANGE_POWER
        ("wr", MT_RX_FILTR_CFG, 0x1493),   # CONF_CHANGE_MONITOR: PROMISC clear
        ("wr", MT_RX_FILTR_CFG, 0x1493),   # reconfig_filter
    ]
    assert d.rxfilter == 0x1493


async def test_enter_and_exit_active_monitor_rerun_mac_setaddr(monkeypatch):
    t = FakeTransport({})
    d = _driver(monkeypatch, t)
    d.mac_address = "02:00:00:00:00:02"
    await d.enter_active_monitor(bytes.fromhex("020000000001"))
    await d.exit_active_monitor()

    expected = FakeTransport({})
    mac.mac_setaddr(expected, bytes.fromhex("020000000001"))
    mac.mac_setaddr(expected, bytes.fromhex("020000000002"))
    assert t.ops == expected.ops
