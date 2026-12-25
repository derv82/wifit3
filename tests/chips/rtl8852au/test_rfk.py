"""rtl8852au RF calibration branches the captures don't reach (rtw8852a_rfk.c): the RCK, ADDCK, DACK and RX mode
timeouts, a DAC offset below 8, the TSSI pause, the IQK's LOK retries, timeout and fail count, a blank EFUSE thermal
value, the power of the TSSI's packets, the DPK's failed sync, TX AGC limits, bypass and cut B, a dedicated antenna's
coex policy and a TX scheduler that can't be stopped (mac.c:3344-3500)."""
import struct
import time

import pytest

from wifit3.chips.rtl8852au import core
from wifit3.chips.rtl8852au.coex import rtw89_btc_init, rtw89_btc_ntfy_init
from wifit3.chips.rtl8852au.constants import BTC_MODE_NORMAL, RTW89_FLAG_FW_RDY, RTW89_FLAG_POWERON
from wifit3.chips.rtl8852au.firmware import (
    rtw89_coex_recognize_ver, rtw89_fw_recognize, rtw89_fw_recognize_elements,
)
from wifit3.chips.rtl8852au.mac import rtw89_mac_stop_sch_tx
from wifit3.chips.rtl8852au.rfk import (
    rtw8852a_dpk, rtw8852a_iqk, rtw8852a_rfk_init, rtw8852a_rx_dck, rtw8852a_tssi,
)
from wifit3.chips.rtl8852au.state import rtw89_chan, rtw89_dpk_bkup_para

from .test_power_on import READ, Card
from .test_probe import _device

CR_BASE = 0x10000                           # phy.c:9134
RF_BASE = (CR_BASE + 0xC000, CR_BASE + 0xD000)
H2CREG_DATA0, H2CREG_CTRL, C2HREG_DATA0, C2HREG_CTRL = 0x8140, 0x8160, 0x8150, 0x8164
CTN_TXEN, CMAC_FUNC_EN, LTE_CTRL, LTE_WDATA = 0xC348, 0xC000, 0xDAF0, 0xDAF4
RR_MOD, RR_RSV1, RR_RCKC, RR_RCKS, RR_DCK, RR_DCK1 = 0x00, 0x05, 0x1B, 0x1C, 0x92, 0x93
RR_MODOPT, RR_RXKPLL, RR_LUTWD0, RR_TXMO = 0x01, 0x1E, 0x3F, 0x58
NCTL_CFG, IQK_DONE, IQKINF, IQKINF2 = 0x8000, 0xBFF8, 0x9FE0, 0x9FE8
SET_CX_POLICY = bytes((0x10 << 2 | 2, 3))   # class BTFC_SET, category: fw.h:2388
TX_PAUSE_RPT = 4                            # enum rtw89_mac_c2h_type
PMAC_TX_PRD, TXPWR = 0x09C4, 0x4594
KIP_RPT1, RPT_COM, DPK_CFG3, DPD_CH0A, DPD_COM = 0x80D4, 0x80FC, 0x80C0, 0x81BC, 0x81C8
BIT15, BIT17 = {1: 0x80}, {2: 0x02}         # {byte: value}
ADDCK_DONE = {0x1E00: {0: 1}, 0x3E00: {0: 1}}
MSBK_DONE = {0x5E28: BIT15, 0x5E78: BIT15, 0x7E28: BIT15, 0x7E78: BIT15}
DADCK_DONE = {0x5E48: BIT17, 0x5E98: BIT17, 0x7E48: BIT17, 0x7E98: BIT17}


class RfkCard(Card):
    """A started cut C card whose calibrations finish and whose firmware answers the H2C registers. stuck: bytes that
    read the same whatever is written."""

    def __init__(self, rfe_type=1):
        super().__init__()
        self.stuck = {LTE_CTRL + 3: 1 << 5, CMAC_FUNC_EN + 3: 0x40}
        self.c2h_id = TX_PAUSE_RPT
        self.h2cregs = []
        for path in (0, 1):
            self.stuck[RF_BASE[path] + RR_RCKS * 4] = 1 << 3
        for addr, status in (ADDCK_DONE | MSBK_DONE | DADCK_DONE).items():
            self.set_phy(addr, status)

        rtwdev = self.rtwdev = self.driver.rtwdev
        rtwdev.hal.cv = 2
        rtwdev.parse(_device(None).get_active_configuration()[0])
        rtwdev.flags |= {RTW89_FLAG_POWERON, RTW89_FLAG_FW_RDY}
        rtwdev.efuse.rfe_type = rfe_type
        rtwdev.fw.normal.minor_ver, rtwdev.fw.normal.sub_ver = 13, 36
        self.dev.write.side_effect = lambda endpoint, data, timeout: len(data)
        rtw89_coex_recognize_ver(rtwdev)
        rtw89_btc_init(rtwdev)
        rtw89_btc_ntfy_init(rtwdev, BTC_MODE_NORMAL)
        self.writes.clear()
        self.dev.write.reset_mock()

    def set_phy(self, addr, value):
        self.stuck |= {CR_BASE + addr + i: byte for i, byte in value.items()}

    def _ctrl_transfer(self, reqtype, request, value, index, data, timeout):
        addr = value | index << 16
        if reqtype == READ:
            return bytes(self.stuck.get(addr + i, self.regs.get(addr + i, 0)) for i in range(data))
        super()._ctrl_transfer(reqtype, request, value, index, data, timeout)
        if addr == H2CREG_CTRL:
            self.h2cregs.append(struct.unpack("<2I", bytes(self.regs[H2CREG_DATA0 + i] for i in range(8))))
            self.regs |= {H2CREG_CTRL: 0, C2HREG_DATA0: self.c2h_id, C2HREG_CTRL: 1}
        return len(data)

    def rf_writes(self, path, *regs):
        addrs = {RF_BASE[path] + reg * 4: reg for reg in regs}
        return [(addrs[addr], int.from_bytes(data, "little")) for addr, data in self.writes if addr in addrs]

    def phy_writes(self, *addrs):
        return [(addr - CR_BASE, int.from_bytes(data, "little")) for addr, data in self.writes
                if addr - CR_BASE in addrs]


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda seconds: None)


class IqkCard(RfkCard):
    """Tuned to channel 1 or 36, and every LOK passes."""

    def __init__(self, band=0):
        super().__init__()
        self.never_ends = None      # the command of a shot that never gets done
        self.rtwdev.hal.chanctx[0].chan = rtw89_chan(channel=36 if band else 1, band_type=band)
        self.set_phy(IQK_DONE, {0: 0x55})
        for path in (0, 1):
            self.set_lok(path, 0x10, 0x10)

    def set_lok(self, path, core_i, core_q):
        txmo = core_i << 15 | core_q << 10
        self.stuck |= {RF_BASE[path] + RR_TXMO * 4 + i: byte for i, byte in enumerate(txmo.to_bytes(3, "little"))}

    def _ctrl_transfer(self, reqtype, request, value, index, data, timeout):
        if reqtype != READ and value | index << 16 == CR_BASE + NCTL_CFG:
            self.set_phy(IQK_DONE, {0: 0 if int.from_bytes(data, "little") == self.never_ends else 0x55})
        return super()._ctrl_transfer(reqtype, request, value, index, data, timeout)

    def shots(self):
        return [val for _, val in self.phy_writes(NCTL_CFG)]


def _timeouts(card):
    dack = card.rtwdev.dack
    return dack.addck_timeout, dack.msbk_timeout, dack.dadck_timeout


NO_TIMEOUT = [False, False]


@pytest.mark.parametrize("unfinished, timeouts", [
    (None, (NO_TIMEOUT, NO_TIMEOUT, NO_TIMEOUT)),
    (0x1E00, ([True, False], NO_TIMEOUT, NO_TIMEOUT)),
    (0x3E00, ([False, True], NO_TIMEOUT, NO_TIMEOUT)),
    (0x5E28, (NO_TIMEOUT, [True, False], NO_TIMEOUT)),
    (0x5E78, (NO_TIMEOUT, [True, False], NO_TIMEOUT)),      # either of the two polls
    (0x7E28, (NO_TIMEOUT, [False, True], NO_TIMEOUT)),
    (0x7E78, (NO_TIMEOUT, [False, True], NO_TIMEOUT)),
    (0x5E48, (NO_TIMEOUT, NO_TIMEOUT, [True, False])),
    (0x5E98, (NO_TIMEOUT, NO_TIMEOUT, [True, False])),
    (0x7E48, (NO_TIMEOUT, NO_TIMEOUT, [False, True])),
    (0x7E98, (NO_TIMEOUT, NO_TIMEOUT, [False, True])),
])
def test_a_dac_calibration_that_never_ends_is_noted_and_its_values_still_used(unfinished, timeouts):
    card = RfkCard()
    if unfinished is not None:
        card.set_phy(unfinished, {0: 0, 1: 0, 2: 0})
    rtw8852a_rfk_init(card.rtwdev)
    assert _timeouts(card) == timeouts
    reloads = [base + path + index for path in (0, 0x2000) for index in (0, 0x50)
               for base in (0x5E14, 0x5E18, 0x5E1C, 0x5E20, 0x5E24)]
    assert [addr for addr, _ in card.phy_writes(*reloads)] == reloads


def test_the_dac_offsets_are_read_back_and_reloaded():
    card = RfkCard()
    card.set_phy(0x3E00, {0: 0x01, 1: 0x4E, 2: 0x05})   # ADDCK: Q (bits 19:10) 0x153, I (bits 9:0) 0x201
    card.set_phy(0x7E94, {1: 0xA5})                     # MSBK of path B, index 1
    card.set_phy(0x7E80, {1: 0xF0, 2: 0x2A})            # biask 0x2AF
    card.set_phy(0x7E98, {1: 0x05, 2: 0x02})            # dadck 5: 5 - 8 wraps in the C's u8
    rtw8852a_rfk_init(card.rtwdev)
    assert card.phy_writes(0x32D4)[-2:] == [(0x32D4, 0x153 << 16), (0x32D4, 0x153 << 16 | (0x201 & 0x3F) << 26)]
    assert card.regs[CR_BASE + 0x32D8] & 0xF == 0x201 >> 6
    assert card.phy_writes(0x7E64, 0x7E74) == [(0x7E64, 0xA5A5A5A5), (0x7E74, 0x2AF << 22 | 0xFD << 14)]


def test_the_msbk_values_are_packed_from_the_highest_index_down():
    card = RfkCard()
    read = card.dev.ctrl_transfer.side_effect

    def _ctrl_transfer(reqtype, request, value, index, data, timeout):
        if reqtype == READ and value | index << 16 == CR_BASE + 0x5E44:
            selected = card.regs[CR_BASE + 0x5E03] >> 4     # B_S0_DACKI_AR, bits 31:28
            return bytes((0, 0x10 + selected, 0, 0))
        return read(reqtype, request, value, index, data, timeout)

    card.dev.ctrl_transfer.side_effect = _ctrl_transfer
    rtw8852a_rfk_init(card.rtwdev)
    assert card.phy_writes(0x5E14, 0x5E18, 0x5E1C, 0x5E20) == [
        (0x5E14, 0x1F1E1D1C), (0x5E18, 0x1B1A1918), (0x5E1C, 0x17161514), (0x5E20, 0x13121110)]


def test_an_rc_calibration_that_never_ends_still_writes_its_result_back(caplog):
    card = RfkCard()
    card.stuck[RF_BASE[1] + RR_RCKS * 4] = 0
    card.stuck |= {RF_BASE[1] + RR_RCKC * 4 + 1: 0x2C}      # RR_RCKC_CA, bits 14:10: 0xB
    with caplog.at_level("DEBUG"):
        rtw8852a_rfk_init(card.rtwdev)
    assert caplog.text.count("[RCK] RCK timeout") == 1
    assert [val & 0xFF for _, val in card.rf_writes(1, RR_RCKC)] == [0x40, 0x0B]


def test_a_path_that_stays_in_tx_mode_is_calibrated_anyway():
    card = RfkCard()
    card.stuck[RF_BASE[0] + RR_MOD * 4 + 2] = 0x02          # RR_MOD_MASK, bits 19:16
    rtw8852a_rx_dck(card.rtwdev, True)
    assert card.rf_writes(0, RR_DCK1) and card.rf_writes(1, RR_DCK1)


@pytest.mark.parametrize("tssi_mode", [True, False])
def test_tssi_is_paused_around_the_rx_dc_calibration(tssi_mode):
    card = RfkCard()
    card.rtwdev.is_tssi_mode[1] = tssi_mode
    rtw8852a_rx_dck(card.rtwdev, True)
    assert card.phy_writes(0x5818) == []
    assert card.phy_writes(0x7818) == ([(0x7818, 1 << 30), (0x7818, 0)] if tssi_mode else [])


def test_without_the_afe_the_rx_dc_calibration_leaves_the_adc_alone():
    card = RfkCard()
    rtw8852a_rx_dck(card.rtwdev, False)
    assert card.phy_writes(0x12B8, 0x12A0, 0x12D8, 0x032C, 0x32B8, 0x32A0, 0x32D8) == []
    assert card.rf_writes(0, RR_DCK1) == [(RR_DCK1, 0)]
    assert [val & 1 for _, val in card.rf_writes(0, RR_DCK)] == [0, 0, 1, 0, 0]     # RR_DCK_LV


def test_the_rx_dc_calibration_gets_600_us(monkeypatch):
    card = RfkCard()
    monkeypatch.setattr(time, "sleep", lambda seconds: card.writes.append(("sleep", seconds)))
    rtw8852a_rx_dck(card.rtwdev, True)
    sleeps = [i for i, write in enumerate(card.writes) if write == ("sleep", 0.0006)]
    assert len(sleeps) == 2
    for path, i in enumerate(sleeps):
        rr_dck = RF_BASE[path] + RR_DCK * 4
        (before, on), (after, off) = card.writes[i - 1], card.writes[i + 1]
        assert (before, on[0] & 1, after, off[0] & 1) == (rr_dck, 1, rr_dck, 0)      # RR_DCK_LV


# The command of each shot (rtw8852a_rfk.c:807) on paths A and B: coarse and fine LOK, 4 x TXK, then NBRXK or 4 x RXK.
SHOTS = {
    0: ([0x119, 0x219, *[0x819] * 4, 0x619], [0x129, 0x229, *[0x829] * 4, 0x629]),
    1: ([0x119, 0x219, *[0x819] * 4, *[0xB19] * 4], [0x129, 0x229, *[0x829] * 4, *[0xB29] * 4]),
}


@pytest.mark.parametrize("band", [0, 1])
@pytest.mark.parametrize("core_i, core_q, passes", [
    (0x02, 0x1D, True), (0x1D, 0x02, True), (0x01, 0x10, False), (0x1E, 0x10, False), (0x10, 0x01, False),
    (0x10, 0x1E, False)])
def test_a_failed_lok_is_tried_three_times_then_the_calibration_goes_on(band, core_i, core_q, passes):
    card = IqkCard(band)
    card.set_lok(1, core_i, core_q)
    rtw8852a_iqk(card.rtwdev)
    tries = 1 if passes else 3
    path_a, path_b = SHOTS[band]
    assert card.shots() == path_a + path_b[:2] * tries + path_b[2:]
    ibias = [val for _, val in card.rf_writes(1, RR_LUTWD0)]
    assert ibias == ([1, 1, 0, 2, 1, 0, 3, 1, 0] if band else [1, 2, 3])[:tries * (3 if band else 1)]
    assert card.rtwdev.iqk.iqk_fail_cnt == 0        # the C doesn't count it


@pytest.mark.parametrize("band, stuck, timeouts", [
    (0, 0x119, 1), (0, 0x829, 4), (0, 0x619, 1), (1, 0x229, 1), (1, 0xB19, 4)])
def test_a_shot_that_never_ends_is_not_a_failure(band, stuck, timeouts, caplog):
    card = IqkCard(band)
    card.never_ends = stuck
    with caplog.at_level("DEBUG"):
        rtw8852a_iqk(card.rtwdev)
    assert caplog.text.count("[IQK]IQK timeout!!!") == timeouts
    path_a, path_b = SHOTS[band]
    assert card.shots() == path_a + path_b
    assert {val & 0xFFFFFF for _, val in card.phy_writes(IQKINF)} == {0}       # no fail bit
    assert card.rtwdev.iqk.iqk_fail_cnt == 0


@pytest.mark.parametrize("reg_35c", [0, 2, 3])
def test_only_a_35c_field_of_1_sets_syn1to2(reg_35c):
    card = IqkCard()
    card.set_phy(0x35C, {1: reg_35c << 2})                  # bits 11:10
    rtw8852a_iqk(card.rtwdev)
    for path in (0, 1):
        rf_modes = [val for _, val in card.rf_writes(path, RR_MOD)]
        assert 0x403E0 in rf_modes and 0x403E1 not in rf_modes


def test_fail_bits_read_back_are_counted_and_reported():
    card = IqkCard()
    card.set_phy(IQKINF, {0: 0x40})                     # a fail bit of path B, bits 7:4
    for count in (1, 2):
        rtw8852a_iqk(card.rtwdev)
        assert card.rtwdev.iqk.iqk_fail_cnt == count
        _, iqkinf2 = card.phy_writes(IQKINF2)[-1]
        assert iqkinf2 >> 20 & 0xFF == count            # path B: 0x00ff0000 << 4
        assert iqkinf2 >> 8 & 0xFF == 2 * count         # B_IQKINF2_KCNT: iqk_times


def test_the_rx_pll_gets_128_us(monkeypatch):
    card = IqkCard()
    monkeypatch.setattr(time, "sleep", lambda seconds: card.writes.append(("sleep", seconds)))
    rtw8852a_iqk(card.rtwdev)
    sleeps = [i for i, write in enumerate(card.writes) if write == ("sleep", 0.000128)]
    assert len(sleeps) == 2
    for path, i in enumerate(sleeps):
        addr, data = card.writes[i - 1]
        assert (addr, data[2] >> 3 & 1) == (RF_BASE[path] + RR_RXKPLL * 4, 1)       # RR_RXKPLL_POW


@pytest.fixture
def tssi_card():
    """Tuned to channel 1, with the firmware's TX power and thermal tables."""
    card = RfkCard()
    rtwdev = card.rtwdev
    assert rtw89_fw_recognize(rtwdev) == rtw89_fw_recognize_elements(rtwdev) == 0
    core.rtw89_core_setup_rfe_parms(rtwdev)
    rtwdev.hal.chanctx[0].chan = rtw89_chan(channel=1, band_type=0)
    return card


def test_a_blank_thermal_value_gives_32_and_no_offsets(tssi_card):
    tssi_card.rtwdev.tssi.thermal[:2] = [0xFF, 0x1C]
    rtw8852a_tssi(tssi_card.rtwdev)
    path_a, path_b = ([val for _, val in tssi_card.phy_writes(*range(base, base + 64, 4))] for base in (0x5C00, 0x7C00))
    assert path_a == [0] * 16
    assert len(path_b) == 16 and any(path_b)
    for path, thermal in enumerate((32, 0x1C)):
        assert tssi_card.phy_writes(0x5810 + path * 0x2000)[-1][1] >> 10 & 0x3F == thermal      # B_P0_TMETER
        assert tssi_card.phy_writes(0x5864 + path * 0x2000)[-1][1] >> 20 & 0x3F == thermal      # B_P0_RFCTM_VAL


@pytest.mark.parametrize("limit, pwr_dbm", [
    (72, 72), (73, 72),     # 18 dBm, and 18.25 rounded down
    (74, 68),               # above 18 dBm: 17
    (-3, -4 & 0x1FF),       # -0.75 dBm rounded down to -1
])
def test_the_tssi_packets_go_out_at_the_1tx_ofdm_limit_or_17_dbm(limit, pwr_dbm, tssi_card, monkeypatch):
    for regd in tssi_card.rtwdev.rfe_parms.rule_2ghz.lmt[0][0][1][0]:       # 20 MHz, 1 TX, OFDM, no beamforming
        regd[0] = limit
    monkeypatch.setattr(time, "sleep", lambda seconds: tssi_card.writes.append(("sleep", seconds)))
    rtw8852a_tssi(tssi_card.rtwdev)
    middle = tssi_card.writes.index(("sleep", 0.015))
    tx_en, *_, tx_off = [i for i, (addr, _) in enumerate(tssi_card.writes) if addr == CR_BASE + PMAC_TX_PRD]
    assert tx_en < middle < tx_off
    tssi_card.writes = [write for write in tssi_card.writes if write[0] != "sleep"]
    powers = [val >> 22 & 0x1FF for _, val in tssi_card.phy_writes(TXPWR)]
    assert (powers[2], powers[5]) == (pwr_dbm, pwr_dbm)     # after the two writes of rtw8852a_pmac_ht20_mcs7_tbl


class DpkCard(RfkCard):
    """Tuned to channel 1 or 36. R_RPT_COM shows the report that R_KIP_RPT1 selects: 0 gain (bits 27:16) and correlation
    (15:8), 9 DC I (27:16) and Q (11:0), 6 gain loss (7:4), or the PAS sample that R_DPK_CFG3 selects."""

    def __init__(self, band=0, corr=170, dc_i=0, dc_q=0, gain_loss=1, pas=(0, 0)):
        super().__init__()
        self.rtwdev.hal.chanctx[0].chan = rtw89_chan(channel=36 if band else 1, band_type=band)
        self.set_phy(IQK_DONE, {0: 0x55})
        self.reports = {0: 0x400 << 16 | corr << 8, 9: (dc_i & 0xFFF) << 16 | dc_q & 0xFFF, 6: gain_loss << 4}
        self.pas = {0x00: pas[0], 0x1F: pas[1]}
        self.pas_on = False

    def _ctrl_transfer(self, reqtype, request, value, index, data, timeout):
        addr = (value | index << 16) - CR_BASE
        if reqtype == READ and addr == RPT_COM:
            report = self.regs.get(CR_BASE + KIP_RPT1 + 2, 0) & 0x3F
            val = self.pas[self.regs[CR_BASE + DPK_CFG3 + 3]] << 16 if self.pas_on else self.reports[report]
            return val.to_bytes(4, "little")
        if reqtype != READ:
            self.pas_on = addr == DPK_CFG3
        return super()._ctrl_transfer(reqtype, request, value, index, data, timeout)

    def dpd(self, path):
        """The top byte R_DPD_CH0A ends on: 7 is DPD on, 6 off."""
        return self.phy_writes(DPD_CH0A + (path << 8))[-1][1] >> 24


@pytest.mark.parametrize("report, passes", [
    ({}, True), ({"corr": 169}, False), ({"dc_i": 200}, True), ({"dc_i": 201}, False), ({"dc_i": -200}, True),
    ({"dc_i": -201}, False), ({"dc_q": 200}, True), ({"dc_q": 201}, False), ({"dc_q": -201}, False)])
def test_a_failed_dpk_sync_leaves_dpd_off(report, passes):
    card = DpkCard(**report)
    card.rtwdev.phystat.avg_thermal[1].internal = 0x1C << 4
    rtw8852a_dpk(card.rtwdev)
    shots = [val for _, val in card.phy_writes(NCTL_CFG) if val & 0xFF == 0x29]     # path B
    assert shots == ([0x1029, 0x1329, 0x1129] if passes else [0x1029, 0x1129])      # sync, gain loss, MDPK
    for path in (0, 1):
        assert card.dpd(path) == (7 if passes else 6)
    dpk = card.rtwdev.dpk
    assert (dpk.cur_idx[1], dpk.bp[1][0]) == (0, rtw89_dpk_bkup_para(
        band=0, ch=1, path_ok=passes, ther_dpk=0x1C, pwsf=0x78))


@pytest.mark.parametrize("report, txagc", [
    ({"gain_loss": 7}, [0x38, 0x31]),
    ({"gain_loss": 8}, [0x38, 0x35, 0x32, 0x2F, 0x2E]),                             # DPK_TXAGC_LOWER
    ({"gain_loss": 0, "pas": (0, 100)}, [0x38, 0x3A, 0x3C, 0x3E, 0x3F]),            # DPK_TXAGC_UPPER
    ({"gain_loss": 0, "pas": (127, 100)}, [0x38, 0x35, 0x32, 0x2F, 0x2E]),          # 127^2 >= 100^2 * 8 / 5
    ({"gain_loss": 0, "pas": (126, 100)}, [0x38, 0x3A, 0x3C, 0x3E, 0x3F]),
])
def test_the_dpk_moves_the_tx_agc_by_the_gain_loss_up_to_its_limits(report, txagc):
    card = DpkCard(1, **report)
    rtw8852a_dpk(card.rtwdev)
    for path in (0, 1):
        assert [val for _, val in card.rf_writes(path, RR_MODOPT)] == txagc
        assert card.dpd(path) == 7


@pytest.mark.parametrize("band, epa_2g, epa_5g, bypass", [
    (0, True, False, True), (1, False, True, True), (0, False, True, False), (1, True, False, False)])
def test_an_external_pa_on_the_band_bypasses_the_dpk(band, epa_2g, epa_5g, bypass):
    card = DpkCard(band)
    card.rtwdev.fem.epa_2g, card.rtwdev.fem.epa_5g = epa_2g, epa_5g
    rtw8852a_dpk(card.rtwdev)
    assert (card.phy_writes(NCTL_CFG) == []) == bypass
    assert [card.dpd(path) for path in (0, 1)] == ([6, 6] if bypass else [7, 7])


@pytest.mark.parametrize("cv, bit15", [(1, []), (2, [1 << 15])])
def test_only_cuts_after_b_set_bit_15_of_dpd_com(cv, bit15):
    card = DpkCard()
    card.rtwdev.hal.cv = cv
    rtw8852a_dpk(card.rtwdev)
    for path in (0, 1):
        assert [val for _, val in card.phy_writes(DPD_COM + (path << 8))] == bit15


@pytest.mark.parametrize("rfe_type, cxtbl", [
    (1, 0x55555555),            # shared: BTC_CXP_OFF_WL2 has no case, so s_def's table
    (2, 0xAAAAAAAA),            # dedicated: BTC_CXP_OFF_WL, cxtbl[1]
])
def test_the_antenna_picks_the_coex_policy_of_a_calibration(rfe_type, cxtbl):
    card = RfkCard(rfe_type)
    rtw8852a_rx_dck(card.rtwdev, True)
    assert [val for addr, val in ((addr, int.from_bytes(data, "little")) for addr, data in card.writes)
            if addr == LTE_WDATA] == [0x77007700, 0]        # WL grant forced high, then both by hardware
    policies = [call.args[1][32:] for call in card.dev.write.call_args_list
                if call.args[1][24:26] == SET_CX_POLICY]
    during, after = [struct.unpack_from("<I", policy, len(policy) - 6)[0] for policy in policies]
    assert during == cxtbl
    assert after == 0xE5555555                              # BTC_CXP_OFF_BT, cxtbl[2]


def test_the_tx_scheduler_is_stopped_and_gets_its_queues_back():
    card = RfkCard()
    card.regs |= {CTN_TXEN: 0x34, CTN_TXEN + 1: 0x12}
    rtw8852a_rx_dck(card.rtwdev, True)
    assert card.h2cregs == [(2 << 8 | 5, 0xFFFF), (0x1234 << 16 | 2 << 8 | 5, 0xFFFF)]


@pytest.mark.parametrize("c2h_id, cmac, ret", [(TX_PAUSE_RPT, 0x40, 0), (3, 0x40, -22), (TX_PAUSE_RPT, 0, -14)])
def test_a_tx_scheduler_that_does_not_stop_returns_the_error_and_its_queues(c2h_id, cmac, ret):
    card = RfkCard()
    card.c2h_id = c2h_id
    card.stuck[CMAC_FUNC_EN + 3] = cmac
    card.regs |= {CTN_TXEN: 0x34, CTN_TXEN + 1: 0x12}
    assert rtw89_mac_stop_sch_tx(card.rtwdev) == (ret, 0x1234)
    assert len(card.h2cregs) == (1 if cmac else 0)


def test_without_firmware_the_tx_scheduler_is_stopped_by_register():
    card = RfkCard()
    card.rtwdev.flags.discard(RTW89_FLAG_FW_RDY)
    card.regs |= {CTN_TXEN: 0x34, CTN_TXEN + 1: 0x12}
    assert rtw89_mac_stop_sch_tx(card.rtwdev) == (0, 0x1234)
    assert card.writes == [(CTN_TXEN, b"\0\0")]
    assert card.h2cregs == []
