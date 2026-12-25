"""rtl8852au TX power of a tune (rtw8852a.c:1617) for the countries and values the captures don't have: their card has no
country in its EFUSE, and the shipped tables have no negative value."""
import pytest

from wifit3.chips.rtl8852au import core
from wifit3.chips.rtl8852au.chan import rtw89_chan_create
from wifit3.chips.rtl8852au.firmware import rtw89_fw_recognize, rtw89_fw_recognize_elements
from wifit3.chips.rtl8852au.regd import rtw89_regd_init_hint

from .test_power_on import Card

BY_RATE, OFST_CTRL, LMT, RU_LMT = 0xD2C0, 0xD204, 0xD2EC, 0xD33C
ALL_63 = [0, 0, 0, 0, 63, 0, 63, 0], [0, 0, 0, 0, 63, 0, 63, 63], [63] * 3, [63] * 3


@pytest.fixture
def card():
    card = Card()
    rtwdev = card.driver.rtwdev
    rtwdev.hal.cv, rtwdev.efuse.rfe_type = 2, 1
    assert rtw89_fw_recognize(rtwdev) == rtw89_fw_recognize_elements(rtwdev) == 0
    core.rtw89_core_setup_rfe_parms(rtwdev)
    return card


def _set_txpwr(card, channel):
    card.writes.clear()
    core.rtw8852a_set_txpwr(card.driver.rtwdev, rtw89_chan_create(channel, int(channel > 14)))
    assert [addr for addr, _ in card.writes] == [
        *range(BY_RATE, BY_RATE + 44, 4), OFST_CTRL, *range(LMT, LMT + 80, 4), *range(RU_LMT, RU_LMT + 48, 4)]
    return b"".join(data for _, data in card.writes)


# Printed by the C's code compiled with gcc. In 0.5 dBm, for 1 and 2 TX: CCK, CCK at 40 MHz, OFDM and MCS, each without
# and with beamforming; then RU 26, 52 and 106. The table has 63 (no limit) where the country doesn't allow the channel.
# Thailand has no rows of its own: it gets the worldwide ones, whose 0 on channel 14 stays 0 dBm.
@pytest.mark.parametrize("country_code, channel, limits", [
    (b"US", 6, ([38, 0, 30, 0, 39, 0, 38, 0], [38, 0, 29, 0, 39, 0, 38, 38], [39, 39, 39], [39, 39, 39])),
    (b"US", 144, ([0, 0, 0, 0, 38, 0, 38, 0], [0, 0, 0, 0, 34, 0, 34, 34], [24, 31, 37], [18, 23, 29])),
    (b"DE", 6, ([28, 0, 29, 0, 29, 0, 29, 0], [22, 0, 23, 0, 23, 0, 23, 17], [16, 21, 26], [10, 15, 20])),
    (b"DE", 144, ALL_63),
    (b"DE", 165, ([0, 0, 0, 0, 14, 0, 14, 0], [0, 0, 0, 0, 8, 0, 8, 2], [14, 14, 14], [8, 8, 8])),
    (b"JP", 14, ([38, 0, 63, 0, 63, 0, 63, 0], [32, 0, 63, 0, 63, 0, 63, 63], [63] * 3, [63] * 3)),
    (b"JP", 144, ([0, 0, 0, 0, 38, 0, 38, 0], [0, 0, 0, 0, 35, 0, 35, 35], [22, 29, 35], [16, 23, 29])),
    (b"JP", 165, ALL_63),
    (b"TH", 14, ([38, 0, 0, 0, 0, 0, 0, 0], [32, 0, 0, 0, 0, 0, 0, 0], [0, 0, 0], [0, 0, 0])),
    (b"TH", 144, ([0, 0, 0, 0, 27, 0, 27, 0], [0, 0, 0, 0, 21, 0, 21, 15], [22, 27, 27], [16, 21, 21])),
])
def test_the_limits_of_a_country(country_code, channel, limits, card):
    card.driver.rtwdev.efuse.country_code = country_code
    rtw89_regd_init_hint(card.driver.rtwdev)
    lmt_1tx, lmt_2tx, ru_1tx, ru_2tx = limits
    assert list(_set_txpwr(card, channel)[48:]) == [
        *lmt_1tx, *[0] * 32, *lmt_2tx, *[0] * 32, *(v for ru in ru_1tx + ru_2tx for v in (ru, *[0] * 7))]


def test_negative_powers_round_down_and_stay_in_their_field(card):
    card.regs |= {OFST_CTRL + 2: 0xF0, OFST_CTRL + 3: 0xFF}     # above the mask
    byr = card.driver.rtwdev.byr[0][0]
    byr.cck = [-1, 3, -128, 127]
    byr.offset = [-3, 2, -16, 15, -1, 0, 0, 0]
    data = _set_txpwr(card, 6)
    assert data[:4] == bytes([0xFF, 0x01, 0xC0, 0x3F])
    assert data[44:48] == (0xFFFF781E).to_bytes(4, "little")
