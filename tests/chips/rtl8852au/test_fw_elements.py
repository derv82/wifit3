"""rtl8852au firmware elements the shipped file and the captured RFE 1 card don't have (fw.c:1193-1835, 12677-13190,
phy.c:2487), the front-end module types (rtw8852a.c:1460) and the power-off that ends the probe (core.c:7538)."""
import asyncio
import struct
import threading
import time

import pytest

from wifit3.chips.rtl8852au import driver as driver_module
from wifit3.chips.rtl8852au.constants import (
    CHIP_CAV, CHIP_CBV, CHIP_CCV, RTW89_BAND_2G, RTW89_BAND_5G, RTW89_FW_ELEMENT_ID_AFE_PWR_SEQ, RTW89_FW_ELEMENT_ID_BB_GAIN,
    RTW89_FLAG_PROBE_DONE, RTW89_FW_ELEMENT_ID_BB_REG, RTW89_FW_ELEMENT_ID_RADIO_A, RTW89_FW_ELEMENT_ID_RADIO_B,
    RTW89_FW_ELEMENT_ID_RF_NCTL, RTW89_FW_ELEMENT_ID_TXPWR_BYRATE, RTW89_FW_ELEMENT_ID_TXPWR_LMT_2GHZ,
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_5GHZ, RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_2GHZ,
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_5GHZ, RTW89_FW_ELEMENT_ID_TXPWR_TRK,
)
from wifit3.chips.rtl8852au.firmware import _ASSETS
from wifit3.chips.rtl8852au.state import rtw89_fem_info, rtw89_phy_table, rtw89_txpwr_byrate
from wifit3.errors import BringUpError

from .test_efuse import _logical
from .test_fw_download import CODE, ELEMENTS, FwCard, _section, _suit_v0
from .test_power_on import OFF, ON, SCOREBOARD_3

RFE_TYPE = 0x2CA        # logical EFUSE address
SUIT = _suit_v0(_section(CODE, b"code"))


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    now = iter(range(10**9))
    monkeypatch.setattr(time, "perf_counter", lambda: next(now) / 100)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)


@pytest.fixture(autouse=True)
def _no_register(monkeypatch):
    monkeypatch.setattr(driver_module, "rtw89_core_register", lambda rtwdev: None)


def _elm(id, contents=b"", u=bytes(8), aid=0):
    """struct rtw89_fw_element_hdr (fw.h:4646), padded to the next element."""
    elm = struct.pack("<II4sH10x8s", id, len(contents), b"\1\2\3\4", aid, u) + contents
    return elm + bytes(-len(elm) % 16)


def _shipped():
    """id -> element of the shipped file, which has one of each."""
    firmware = (_ASSETS / "rtw8852a_fw-1.bin").read_bytes()
    elms, offset = {}, ELEMENTS
    while offset < len(firmware):
        id, size = struct.unpack_from("<II", firmware, offset)
        end = offset + 32 + size + 15 & ~15
        elms[id] = firmware[offset:end].ljust(end - offset, b"\0")
        offset = end
    return elms


SHIPPED = _shipped()


async def _bringup(*elms, without=(), rfe_type=1, tail=bytes(16)):
    """Brings up a card on a file with elms, then the shipped elements but those with an id in without."""
    elements = b"".join(elms) + b"".join(elm for id, elm in SHIPPED.items() if id not in without) + tail
    card = FwCard(SUIT, elements, efuse=(0xFF, 0xFF))
    card.efuse |= _logical({RFE_TYPE: bytes([rfe_type])})
    error = None
    try:
        await card.driver._bringup()
    except BringUpError as e:
        error = str(e)
    assert card.driver.rtwdev.flags == (set() if error else {RTW89_FLAG_PROBE_DONE})
    assert card.writes[-1] == (SCOREBOARD_3, b"\x80")
    return card.driver.rtwdev, error


def _txpwr(id, entries, rfe_type=0, aid=0):
    """entries: bytes of one length each."""
    return _elm(id, b"".join(entries), struct.pack("<2x2BI", rfe_type, len(entries[0]), len(entries)), aid)


@pytest.mark.parametrize("cv", [CHIP_CAV, CHIP_CBV, CHIP_CCV])
async def test_the_probe_ends_with_the_power_off_entries_of_the_cut(cv):
    card = FwCard(SUIT, cv=cv)
    card.driver.rtwdev.hal.thermal_prot_vlv = 3
    await card.driver._bringup()
    power = card.byte_writes()
    assert power[:len(ON[cv]) + 1] == ON[cv] + [SCOREBOARD_3]
    assert power[-len(OFF[cv]) - 1:] == OFF[cv] + [SCOREBOARD_3]
    assert card.writes[-1] == (SCOREBOARD_3, b"\x80")
    assert card.driver.rtwdev.flags == {RTW89_FLAG_PROBE_DONE}
    assert card.driver.rtwdev.hal.thermal_prot_vlv == 0


async def test_a_cancelled_step_is_not_joined_by_the_power_off(monkeypatch):
    card = FwCard(SUIT)
    started, release = threading.Event(), threading.Event()

    def step(rtwdev):
        started.set()
        release.wait(10)
        return 0

    monkeypatch.setattr(driver_module, "rtw89_chip_efuse_info_setup", step)
    task = asyncio.create_task(card.driver._bringup())
    try:
        assert await asyncio.to_thread(started.wait, 10)
        requests = card.dev.ctrl_transfer.call_count
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert card.dev.ctrl_transfer.call_count == requests
    finally:
        release.set()


async def test_the_shipped_file_has_every_table():
    rtwdev, error = await _bringup()
    elm_info = rtwdev.fw.elm_info
    assert error is None
    assert len(elm_info.bb_tbl.regs) == 1267
    assert [table and (len(table.regs), table.rf_path) for table in elm_info.rf_radio] == [(28869, 0), (29126, 1), None, None]
    assert len(elm_info.rf_nctl.regs) == 1036
    assert elm_info.bb_gain is elm_info.afe is None


@pytest.mark.parametrize("id", sorted(SHIPPED))
async def test_a_missing_element_fails(id, caplog):
    _, error = await _bringup(without=[id])
    assert error == "failed to recognize firmware elements: ENOENT"
    assert f"Firmware elements {1 << id:#010x} are unrecognized" in caplog.text


async def test_a_file_without_the_container_has_no_elements(caplog):
    card = FwCard()
    card.driver.rtwdev.fw.req.firmware = SUIT
    with pytest.raises(BringUpError, match="failed to recognize firmware elements: EINVAL"):
        await card.driver._bringup()
    assert "not mfw format" in caplog.text
    assert card.writes[-1] == (SCOREBOARD_3, b"\x80")


async def test_the_walk_stops_at_an_element_larger_than_the_file(caplog):
    _, error = await _bringup(struct.pack("<II24x", RTW89_FW_ELEMENT_ID_BB_REG, 1 << 30))
    assert "firmware element size exceeds" in caplog.text
    assert "ENOENT" in error


async def test_the_first_register_table_of_a_kind_for_the_chips_aid_wins():
    regs = struct.pack("<4I", 1, 2, 3, 4) + bytes(4)        # a partial last entry is dropped
    elms = [_elm(id, regs, bytes([idx]) + bytes(7)) for id, idx in (
        (RTW89_FW_ELEMENT_ID_BB_REG, 0), (RTW89_FW_ELEMENT_ID_BB_GAIN, 0), (RTW89_FW_ELEMENT_ID_RADIO_A, 0),
        (RTW89_FW_ELEMENT_ID_RADIO_B, 1), (RTW89_FW_ELEMENT_ID_RF_NCTL, 0))]
    other_aid = _elm(RTW89_FW_ELEMENT_ID_BB_REG, struct.pack("<2I", 9, 9), aid=1)
    rtwdev, error = await _bringup(other_aid, *elms, _elm(200, b"unknown id"))
    elm_info = rtwdev.fw.elm_info
    assert error is None
    table = rtw89_phy_table([(1, 2), (3, 4)], 0)
    assert elm_info.bb_tbl == elm_info.bb_gain == elm_info.rf_nctl == table
    assert elm_info.rf_radio == [table, rtw89_phy_table([(1, 2), (3, 4)], 1), None, None]


@pytest.mark.parametrize("id", [RTW89_FW_ELEMENT_ID_TXPWR_BYRATE, RTW89_FW_ELEMENT_ID_TXPWR_TRK])
async def test_an_element_for_another_aid_counts_as_missing(id):
    elm = bytearray(SHIPPED[id])
    elm[12] = 1
    _, error = await _bringup(bytes(elm), without=[id])
    assert "ENOENT" in error


@pytest.mark.parametrize("rfe_types, rfe_type, taken", [
    ((0, 5, 0), 5, 1), ((5, 0, 7), 5, 0), ((5, 5), 5, 1), ((7, 0, 5), 1, 1), ((0, 0), 1, 1), ((5, 7), 1, None),
])
async def test_the_last_table_for_the_rfe_type_wins_over_the_default(rfe_types, rfe_type, taken):
    """Element n holds n + 1 for 1 Mbps."""
    id = RTW89_FW_ELEMENT_ID_TXPWR_BYRATE
    elms = [_txpwr(id, [struct.pack("<5BI", 0, 0, 0, 0, 1, n + 1)], elm_rfe) for n, elm_rfe in enumerate(rfe_types)]
    rtwdev, error = await _bringup(*elms, without=[id], rfe_type=rfe_type)
    if taken is None:
        assert "ENOENT" in error
    else:
        assert error is None
        assert rtwdev.byr[RTW89_BAND_2G][0].cck[0] == taken + 1


async def test_byrate_entries_fill_their_rate_section():
    """band, nss, rs, shf, len, data, bw, ofdma."""
    entries = [struct.pack("<5BI2B", *entry) for entry in (
        (0, 0, 0, 0, 4, 0x807F01FF, 0, 0),
        (1, 0, 1, 4, 4, 0x04030201, 2, 0),
        (1, 3, 2, 12, 4, 0x04030201, 4, 1),
        (1, 1, 3, 0, 4, 0x04030201, 0, 1),
        (1, 0, 4, 2, 6, 0x04030201, 0, 0),
        # Out of range: band, bw, each section's length, nss, ofdma, section.
        (3, 0, 0, 0, 1, 9, 0, 0), (0, 0, 0, 0, 1, 9, 5, 0), (0, 0, 0, 1, 4, 9, 0, 0), (0, 0, 1, 5, 4, 9, 0, 0),
        (0, 0, 2, 13, 4, 9, 0, 0), (0, 4, 2, 0, 1, 9, 0, 0), (0, 0, 2, 0, 1, 9, 0, 2), (0, 0, 3, 1, 4, 9, 0, 0),
        (0, 2, 3, 0, 1, 9, 0, 0), (0, 0, 3, 0, 1, 9, 0, 2), (0, 0, 4, 5, 4, 9, 0, 0), (0, 0, 5, 0, 1, 9, 0, 0),
    )]
    id = RTW89_FW_ELEMENT_ID_TXPWR_BYRATE
    rtwdev, _ = await _bringup(_txpwr(id, entries), without=[id])
    expected = [[rtw89_txpwr_byrate() for _ in range(5)] for _ in range(3)]
    expected[RTW89_BAND_2G][0].cck = [-1, 1, 127, -128]
    expected[RTW89_BAND_5G][2].ofdm[4:] = [1, 2, 3, 4]
    expected[RTW89_BAND_5G][4].mcs[1][3][12:] = [1, 2, 3, 4]
    expected[RTW89_BAND_5G][0].hedcm[1][1] = [1, 2, 3, 4]
    expected[RTW89_BAND_5G][0].offset = [0, 0, 1, 2, 3, 4, 0, 0]
    assert rtwdev.byr == expected


async def test_a_longer_entry_counts_only_when_the_extra_bytes_are_zero():
    entry = struct.pack("<5BI2B", 0, 0, 0, 0, 1, 7, 0, 0)
    other = struct.pack("<5BI2B", 0, 0, 0, 1, 1, 7, 0, 0)
    id = RTW89_FW_ELEMENT_ID_TXPWR_BYRATE
    rtwdev, _ = await _bringup(_txpwr(id, [entry + b"\0\0", other + b"\0\1"]), without=[id])
    assert rtwdev.byr[RTW89_BAND_2G][0].cck == [7, 0, 0, 0]


def _values(table, at=()):
    """index -> value of everything but 0 in nested lists."""
    if isinstance(table, int):
        return {at: table} if table else {}
    return {k: v for i, part in enumerate(table) for k, v in _values(part, (*at, i)).items()}


@pytest.mark.parametrize("id, sizes, table", [
    # RTW89_5G_BW_NUM 4, NTX 2, RS_LMT 3, BF 2, REGD 19, 5G_CH 53; 2G_BW 2, 2G_CH 14; RU 8.
    (RTW89_FW_ELEMENT_ID_TXPWR_LMT_2GHZ, (2, 2, 3, 2, 19, 14), lambda parms: parms.rule_2ghz.lmt),
    (RTW89_FW_ELEMENT_ID_TXPWR_LMT_5GHZ, (4, 2, 3, 2, 19, 53), lambda parms: parms.rule_5ghz.lmt),
    (RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_2GHZ, (8, 2, 19, 14), lambda parms: parms.rule_2ghz.lmt_ru),
    (RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_5GHZ, (8, 2, 19, 53), lambda parms: parms.rule_5ghz.lmt_ru),
])
async def test_limits_land_at_their_indexes_and_out_of_range_ones_are_skipped(id, sizes, table):
    last = tuple(size - 1 for size in sizes)
    outside = [(*last[:i], sizes[i], *last[i + 1:]) for i in range(len(sizes))]
    entries = [bytes(at) + b"\x05" for at in outside] + [bytes(last) + b"\xfe", bytes(len(sizes)) + b"\x07"]
    rtwdev, _ = await _bringup(_txpwr(id, entries), without=[id])
    assert _values(table(rtwdev.rfe_parms)) == {last: -2, (0,) * len(sizes): 7}


async def test_the_optional_afe_element_is_kept():
    afe = struct.pack("<6I", 0, 2, 5, 0x100, 0xFF, 1)
    rtwdev, error = await _bringup(_elm(RTW89_FW_ELEMENT_ID_AFE_PWR_SEQ, afe))
    assert error is None
    assert rtwdev.fw.elm_info.afe == afe


def _trk(bitmap, rows):
    contents = b"".join(bytes([256 - n]) * 30 for n in range(1, rows + 1))      # row n holds -n
    return _elm(RTW89_FW_ELEMENT_ID_TXPWR_TRK, contents, struct.pack("<I4x", bitmap))


async def test_the_power_tracking_table_takes_1_3_or_4_subbands_per_type():
    """Bits 0-3 are 6 GHz types, 4-7 5 GHz, 8-15 2 GHz; bit 16 is no type."""
    id = RTW89_FW_ELEMENT_ID_TXPWR_TRK
    rtwdev, error = await _bringup(_trk(0x1FFF1, 4 + 4 * 3 + 8), without=[id])
    assert error is None
    delta = [[row[0] for row in rows] for rows in rtwdev.fw.elm_info.txpwr_trk.delta]
    assert delta == [[-1, -2, -3, -4], [], [], [], [-5, -6, -7], [-8, -9, -10], [-11, -12, -13], [-14, -15, -16],
                     [-17], [-18], [-19], [-20], [-21], [-22], [-23], [-24]]


@pytest.mark.parametrize("bitmap, rows, error, message", [
    (0xFFE0, 20, "ENOENT", "needed txpwr trk bitmap 0000fff0 but 0000ffe0"),
    (0x7FF0, 20, "ENOENT", "needed txpwr trk bitmap 0000fff0 but 00007ff0"),
    (0xFFF0, 19, "EFAULT", "unexpected txpwr trk offset 20 over size 570"),
])
async def test_an_incomplete_power_tracking_table_fails(bitmap, rows, error, message, caplog):
    rtwdev, raised = await _bringup(_trk(bitmap, rows))
    assert raised == f"failed to recognize firmware elements: {error}"
    assert message in caplog.text
    assert rtwdev.fw.elm_info.txpwr_trk is None


@pytest.mark.parametrize("rfe_types, fem", [
    ((11, 12, 17, 18, 51, 53), rtw89_fem_info(True, True, True, True)),
    ((9, 10, 15, 16), rtw89_fem_info(elna_5g=True, epa_5g=True)),
    ((0, 1, 8, 13, 14, 19, 50, 52, 54, 0xFF), rtw89_fem_info()),
])
async def test_the_rfe_type_tells_the_external_amplifiers(rfe_types, fem):
    for rfe_type in rfe_types:
        rtwdev, _ = await _bringup(rfe_type=rfe_type)
        assert rtwdev.fem == fem
