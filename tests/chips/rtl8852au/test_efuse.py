"""rtl8852au EFUSE map, phycap map and firmware phycap branches the captured card doesn't take (efuse.c:208-380,
rtw8852a.c:672-867, mac.c:3177-3345, fw.c:9782-9888, core.c:7240-7256)."""
import time

import pytest

from wifit3.chips.rtl8852au.constants import (
    CHIP_CAV, CHIP_CBV, CHIP_CCV, RF_B, RTW89_QUIRK_1ANT, RTW89_QUIRK_THERMAL_PROT_110C,
    RTW89_QUIRK_THERMAL_PROT_120C,
)
from wifit3.chips.rtl8852au.core import rtw89_core_setup_phycap
from wifit3.chips.rtl8852au.state import rtw89_efuse, rtw89_power_trim_info
from wifit3.errors import BringUpError

from .test_fw_download import (
    AUTOLOAD_SUS, C2HREG_CTRL, CODE, H2CREG_CTRL, READ, SYS_WL_EFUSE_CTRL, FwCard, _section, _suit_v0,
)

MAC = bytes.fromhex("020000123456")
BLANK_TRIM = [0xFF, 0xFF, 0, 0]


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    now = iter(range(10**9))
    monkeypatch.setattr(time, "perf_counter", lambda: next(now) / 100)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)


def _card(efuse=None, phycap=None):
    """efuse: physical address -> byte; every other byte is blank (0xFF)."""
    card = FwCard(_suit_v0(_section(CODE, b"code")))
    card.efuse |= efuse or {}
    if phycap is not None:
        card.phycap = phycap
    return card


def _block(blk_idx, words):
    """A header and the words (index 0-3 -> 2 bytes) of one 8-byte logical block."""
    word_en = 0xF & ~sum(1 << i for i in words)
    return bytes([blk_idx >> 4, (blk_idx & 0xF) << 4 | word_en]) + b"".join(words[i] for i in sorted(words))


def _physical(*blocks):
    """The map starts after the 4 bytes of sec_ctrl_efuse_size."""
    return dict(enumerate(b"".join(blocks), start=4))


def _logical(fields):
    """The physical map that programs fields (logical address -> bytes), whole words at a time."""
    log_map = {addr + i: byte for addr, data in fields.items() for i, byte in enumerate(data)}
    blocks = {}
    for word in sorted({addr & ~1 for addr in log_map}):
        data = bytes([log_map.get(word, 0xFF), log_map.get(word + 1, 0xFF)])
        blocks.setdefault(word >> 3, {})[(word & 7) >> 1] = data
    return _physical(*(_block(blk_idx, words) for blk_idx, words in blocks.items()))


async def test_the_efuse_fields_come_from_their_logical_addresses():
    card = _card(_logical({
        0x210: bytes([0x01, 0x80, 0x7F, 4, 5, 6]), 0x216: bytes([0xFE, 8, 9, 10, 11]), 0x222: bytes(range(20, 34)),
        0x23A: bytes([0xF0, 1, 2, 3, 4, 5]), 0x240: bytes([6, 7, 8, 9, 0x81]), 0x24C: bytes(range(40, 54)),
        0x2B9: b"\x4a", 0x2CA: b"\x33", 0x2CB: b"JP", 0x2D0: b"\x21\x22", 0x400: b"\x02PCIe!", 0x438: MAC,
    }))
    await card.driver._bringup()
    rtwdev = card.driver.rtwdev
    assert rtwdev.efuse == rtw89_efuse(xtal_cap=0x4A, addr=MAC, rfe_type=0x33, country_code=b"JP")
    assert rtwdev.tssi.thermal == [0x21, 0x22, 0, 0]
    assert rtwdev.tssi.tssi_cck[:2] == [[1, -128, 127, 4, 5, 6], [-16, 1, 2, 3, 4, 5]]
    assert rtwdev.tssi.tssi_mcs[:2] == [[-2, 8, 9, 10, 11, *range(20, 34)], [6, 7, 8, 9, -127, *range(40, 54)]]


async def test_a_blank_efuse_reads_ff_and_leaves_the_trims_off():
    card = _card()
    await card.driver._bringup()
    rtwdev = card.driver.rtwdev
    assert rtwdev.efuse == rtw89_efuse(xtal_cap=0xFF, addr=b"\xff" * 6, rfe_type=0xFF, country_code=b"\xff\xff")
    assert rtwdev.tssi.thermal == [0xFF, 0xFF, 0, 0]
    assert rtwdev.tssi.tssi_cck[:2] == [[-1] * 6] * 2
    assert rtwdev.tssi.tssi_mcs[:2] == [[-1] * 19] * 2
    assert rtwdev.tssi.tssi_trim[:2] == [[0] * 8] * 2
    assert rtwdev.pwr_trim == rtw89_power_trim_info(False, False, BLANK_TRIM, BLANK_TRIM)


async def test_a_failed_autoload_warns_and_the_map_is_still_read(caplog):
    card = _card(_logical({0x2CA: b"\x05"}))
    card.regs[SYS_WL_EFUSE_CTRL] = 0xFF & ~AUTOLOAD_SUS
    await card.driver._bringup()
    assert "failed to check efuse autoload" in caplog.text
    assert card.driver.rtwdev.efuse.rfe_type == 5


async def test_a_later_block_replaces_only_the_words_it_programs():
    """Block 0x59 holds logical 0x2C8-0x2CF: rfe_type (0x2CA) in word 1, the country code in words 1 and 2."""
    card = _card(_physical(_block(0x59, {1: b"\x01U", 2: b"S\x00"}), _block(0x59, {1: b"\x0bC"})))
    await card.driver._bringup()
    assert card.driver.rtwdev.efuse.rfe_type == 0x0B
    assert card.driver.rtwdev.efuse.country_code == b"CS"


@pytest.mark.parametrize("header", [b"\x05\xff", b"\xff\x90"])
async def test_a_header_with_an_ff_byte_ends_the_map(header):
    rfe_type = _block(0x59, {1: b"\x05U"})
    card = _card(_physical(rfe_type, header, _block(0x59, {1: b"\x0bC"})))
    await card.driver._bringup()
    assert card.driver.rtwdev.efuse.rfe_type == 5


FOUR_WORDS = _block(0, dict.fromkeys(range(4), b"\x00\x00"))


async def test_a_map_may_fill_the_efuse_up_to_its_last_4_bytes():
    """1216 - 4 = 1212: 120 blocks of 10 bytes end at 1204, a header and 3 words at 1212."""
    card = _card(_physical(*[FOUR_WORDS] * 120, _block(0x59, {0: b"\x00\x00", 1: b"\x05U", 2: b"S\x00"})))
    await card.driver._bringup()
    assert card.driver.rtwdev.efuse.rfe_type == 5


@pytest.mark.parametrize("blocks", [
    pytest.param([FOUR_WORDS] * 121, id="past the physical map"),
    pytest.param([_block(1536 >> 3, {0: b"\x00\x00"})], id="past the logical map"),
])
async def test_a_block_outside_the_maps_fails(blocks, caplog):
    card = _card(_physical(*blocks))
    with pytest.raises(BringUpError, match="EINVAL"):
        await card.driver._bringup()
    assert "failed to dump efuse logical map" in caplog.text


async def test_an_efuse_that_stays_unreadable_fails(caplog):
    """5 tries each: the secure-boot bytes at power-on, then the map."""
    card = _card()
    card.efuse_not_ready_dumps = 10
    with pytest.raises(BringUpError, match="EBUSY"):
        await card.driver._bringup()
    assert "failed to dump efuse physical map" in caplog.text


async def test_the_tssi_trims_are_read_downwards_and_kept_when_one_is_programmed():
    card = _card({0x5D6: 0x05, 0x5CF: 0x80, 0x5AB: 0xFB, 0x5AA: 0x7F})
    await card.driver._bringup()
    assert card.driver.rtwdev.tssi.tssi_trim[:2] == [[5, -1, -1, -1, -1, -1, -1, -128], [-5, 127] + [-1] * 6]


@pytest.mark.parametrize("efuse, pwr_trim", [
    ({0x5DF: 0x23}, rtw89_power_trim_info(True, False, [0x23, 0xFF, 0, 0], BLANK_TRIM)),
    ({0x5DC: 0x20}, rtw89_power_trim_info(True, False, [0xFF, 0x20, 0, 0], BLANK_TRIM)),
    ({0x5DE: 0x03}, rtw89_power_trim_info(False, True, BLANK_TRIM, [0x03, 0xFF, 0, 0])),
    ({0x5DB: 0x22}, rtw89_power_trim_info(False, True, BLANK_TRIM, [0xFF, 0x22, 0, 0])),
])
async def test_a_power_trim_on_one_path_counts_as_programmed(efuse, pwr_trim):
    card = _card(efuse)
    await card.driver._bringup()
    assert card.driver.rtwdev.pwr_trim == pwr_trim


def _phy_cap(tx_nss, rx_nss, tx_ant, rx_ant, c2h_id=3):
    return rx_nss << 16 | 3 << 8 | c2h_id, 3 << 8 | tx_nss, 0, rx_ant << 16 | tx_ant << 8


@pytest.mark.parametrize("phycap, quirks, tx_nss, rx_nss, antenna_tx, antenna_rx, tx_path_diversity", [
    pytest.param(_phy_cap(0, 0, 0, 0), 0, 2, 2, 0, 0, False, id="not reported"),
    pytest.param(_phy_cap(4, 3, 2, 2), 0, 2, 2, 0, 0, False, id="more than the chip has"),
    pytest.param(_phy_cap(1, 1, 1, 1), 0, 1, 1, RF_B, RF_B, False, id="1T1R, 1 antenna"),
    pytest.param(_phy_cap(1, 2, 2, 2), 0, 1, 2, RF_B, 0, True, id="1T2R, 2 antennas"),
    pytest.param(_phy_cap(1, 2, 2, 1), 0, 1, 2, 0, RF_B, False, id="1 RX antenna"),
    pytest.param(_phy_cap(2, 2, 1, 2), 0, 2, 2, RF_B, 0, False, id="1 TX antenna"),
    pytest.param(_phy_cap(1, 1, 2, 2), 1 << RTW89_QUIRK_1ANT, 1, 1, RF_B, RF_B, False, id="1ANT quirk"),
])
async def test_streams_and_antennas_from_the_firmware(phycap, quirks, tx_nss, rx_nss, antenna_tx, antenna_rx,
                                                      tx_path_diversity):
    card = _card(phycap=phycap)
    card.driver.rtwdev.quirks = quirks
    await card.driver._bringup()
    hal = card.driver.rtwdev.hal
    assert (hal.tx_nss, hal.rx_nss) == (tx_nss, rx_nss)
    assert (hal.antenna_tx, hal.antenna_rx, hal.tx_path_diversity) == (antenna_tx, antenna_rx, tx_path_diversity)


async def test_a_phycap_reply_with_another_id_fails():
    card = _card(phycap=_phy_cap(2, 2, 2, 2, c2h_id=1))
    with pytest.raises(BringUpError, match="EINVAL"):
        await card.driver._bringup()


async def test_an_h2c_register_command_the_firmware_never_takes_fails(caplog):
    card = _card()
    card.regs[H2CREG_CTRL] = 1
    with pytest.raises(BringUpError, match="ETIMEDOUT"):
        await card.driver._bringup()
    assert "FW does not process h2c registers" in caplog.text
    assert not [addr for addr, _ in card.writes if 0x8140 <= addr <= H2CREG_CTRL]


async def test_a_missing_phycap_reply_fails_after_4000_tries_of_1_us(caplog):
    card = _card(phycap=())
    with pytest.raises(BringUpError, match="ETIMEDOUT"):
        await card.driver._bringup()
    assert "c2h reg timeout" in caplog.text
    polls = [c for c in card.dev.ctrl_transfer.call_args_list if c.args[0] == READ and c.args[2] == C2HREG_CTRL]
    assert len(polls) == pytest.approx(4000, abs=5)


@pytest.mark.parametrize("cv, support_cckpd, support_igi", [
    (CHIP_CAV, False, True), (CHIP_CBV, False, True), (CHIP_CCV, True, False),
])
@pytest.mark.parametrize("quirks, thermal_prot_th", [
    (0, 0), (1 << RTW89_QUIRK_THERMAL_PROT_110C, 0x32), (1 << RTW89_QUIRK_THERMAL_PROT_120C, 0x35),
])
def test_cckpd_igi_and_thermal_limit_by_cut_and_quirk(cv, support_cckpd, support_igi, quirks, thermal_prot_th):
    rtwdev = FwCard().driver.rtwdev
    rtwdev.hal.cv = cv
    rtwdev.quirks = quirks
    rtw89_core_setup_phycap(rtwdev)
    assert (rtwdev.hal.support_cckpd, rtwdev.hal.support_igi) == (support_cckpd, support_igi)
    assert rtwdev.hal.thermal_prot_th == thermal_prot_th
