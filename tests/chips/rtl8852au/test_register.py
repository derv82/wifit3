"""rtl8852au registration paths the captures don't reach: EFUSE country codes (regd.c:301, 738), other GPIO8 and GPIO9
settings (led.c:21, core.c:7425) and the coex defaults (coex.c:1161, 9369)."""
import pytest

from wifit3.chips.rtl8852au.constants import (
    CXST_E2G, CXST_W1, RTW89_BAND_2G, RTW89_BAND_5G, RTW89_CHILE, RTW89_ETSI, RTW89_FCC, RTW89_FLAG_PROBE_DONE,
    RTW89_MEXICO, RTW89_WW,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.regd import rtw89_regd_get
from wifit3.chips.rtl8852au.tables import rtw89_btc_fbtc_slot

from .test_power_on import Card

GPIO8_15_FUNC_SEL, GPIO_EXT_CTRL_2 = 0x02D4, 0x0062


@pytest.fixture(autouse=True)
def _register_only(monkeypatch):
    async def _chip_info_setup(driver, progress_cb):
        pass
    monkeypatch.setattr(RTL8852AUDriver, "_chip_info_setup", _chip_info_setup)


@pytest.mark.parametrize("country_code, regd_2g, regd_5g", [
    (b"US", RTW89_FCC, RTW89_FCC), (b"DE", RTW89_ETSI, RTW89_ETSI), (b"MX", RTW89_MEXICO, RTW89_MEXICO),
    (b"CL", RTW89_CHILE, RTW89_CHILE), (b"00", RTW89_WW, RTW89_WW), (b"\xff\xff", RTW89_WW, RTW89_WW),
    (b"us", RTW89_WW, RTW89_WW),
])
async def test_the_efuse_country_picks_the_tx_power_limits(country_code, regd_2g, regd_5g):
    card = Card()
    card.driver.rtwdev.efuse.country_code = country_code
    await card.driver._bringup()
    assert rtw89_regd_get(card.driver.rtwdev, RTW89_BAND_2G) == regd_2g
    assert rtw89_regd_get(card.driver.rtwdev, RTW89_BAND_5G) == regd_5g


@pytest.mark.parametrize("before, func_sel, ext_ctrl, led_func_sel, led_ext_ctrl", [
    (0x00, 0x00F0, 0x0000, 0x000000FF, 0x0000), (0xFF, 0xFFFF, 0xFDFD, 0x0000FFFF, 0xFCFC)])
async def test_gpio9_becomes_the_rfkill_input_gpio8_the_led_and_other_pins_keep_their_setting(
        before, func_sel, ext_ctrl, led_func_sel, led_ext_ctrl):
    card = Card()
    card.regs |= {addr: before for addr in (0x2D4, 0x2D5, 0x62, 0x63)}
    await card.driver._bringup()
    assert card.writes == [(GPIO8_15_FUNC_SEL, func_sel.to_bytes(2, "little")),
                           (GPIO_EXT_CTRL_2, ext_ctrl.to_bytes(2, "little")),
                           (GPIO8_15_FUNC_SEL, led_func_sel.to_bytes(4, "little")),
                           (GPIO_EXT_CTRL_2, led_ext_ctrl.to_bytes(2, "little"))]


async def test_the_probe_leaves_the_mac_address_and_the_coex_defaults():
    card = Card()
    card.driver.rtwdev.efuse.addr = bytes([2, 0, 0, 0, 0xAB, 1])
    await card.driver._bringup()
    btc = card.driver.rtwdev.btc
    assert card.driver.mac_address == "02:00:00:00:ab:01"
    assert card.driver.rtwdev.flags == {RTW89_FLAG_PROBE_DONE}
    assert btc.cx.wl.status.init_ok
    assert btc.cx.bt0.link_info.bt_txpwr_desc.br_dbm == btc.cx.bt0.link_info_56g.bt_txpwr_desc.le_dbm == 10
    assert (btc.cx.bt0.ant_iso_to_wl, btc.cx.bt1.ant_iso_to_wl) == (10, 0)      # bt1 is in the else of bt0
    assert (btc.cx.bt_ext.max_tx_pwr, btc.cx.bt_ext.ant_iso_to_wl) == (10, 10)
    assert btc.dm.slot == btc.dm.slot_now and btc.dm.slot is not btc.dm.slot_now
    assert btc.dm.slot[CXST_W1] == rtw89_btc_fbtc_slot(dur=70, cxtbl=0xEA5A5A5A, cxtype=1)
    assert btc.dm.slot[CXST_E2G].dur == 5
    assert (btc.dm.wl_tx_limit.tx_time, btc.dm.wl_tx_limit.tx_retry) == (5280, 31)
    assert (btc.dm.sir_thres, btc.dm.wl_btg_rx_rb, btc.dm.wl_pre_agc_rb) == (51, 3, 3)
    assert (btc.dm.run_reason, btc.dm.run_action) == (0, 100)
    assert (btc.ctrl.trace_step, btc.mdinfo.ant.isolation) == (50, 10)
