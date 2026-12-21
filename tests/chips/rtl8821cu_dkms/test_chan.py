"""Hardware-free regression for the cut-gated channel-tune branches.

The full byte-for-byte check vs the cold-boot capture is
`scripts/chips/rtl8821cu_dkms/verify_pcap.py` (the pcap card is cut 4). This pins the A-cut
(ODM_CUT_A) RF 0xb8 LCK-fix that a non-reference silicon revision would take, and confirms
the reference cut leaves RF 0xb8 untouched (byte-identical).
"""
import errno
from types import SimpleNamespace

import pytest
import usb.core

from wifit3.chips.rtl8821cu_dkms import bringup, chan, dm, rf

_stop_ic_trx = dm.stop_ic_trx    # the real one; the autouse fixture stubs the module attribute
_RF18_RD = 0x2860        # read_rf(0x18) = 0x2800 + (0x18<<2)
_RFB8_RD = 0x2AE0        # read_rf(0xb8) = 0x2800 + (0xb8<<2)
_LSSI = 0x0C90           # write_rf LSSI port
_B8_WR_PREFIX = 0xB8 << 20   # write_rf(0xb8, data) = prefix | (data & 0xfffff)


class Rec:
    """Records ops; serves canned reads (for the RF/BB read-modify-writes)."""

    def __init__(self, reads=None):
        self.ops = []
        self.reads = reads or {}
        self.rega24 = self.rega28 = self.regaac = 0

    def read8(self, a):
        self.ops.append(("R8", a))
        return self.reads.get(a, 0)

    def read16(self, a):
        self.ops.append(("R16", a))
        return self.reads.get(a, 0)

    def read32(self, a):
        self.ops.append(("R32", a))
        return self.reads.get(a, 0)

    def write8(self, a, v):
        self.ops.append(("W8", a, v))

    def write16(self, a, v):
        self.ops.append(("W16", a, v))

    def write32(self, a, v):
        self.ops.append(("W32", a, v))


@pytest.fixture(autouse=True)
def _no_trx_stop(monkeypatch):
    # phydm_stop_ic_trx polls the BB dbg-port; irrelevant to the 0xb8 gating, stub it out.
    monkeypatch.setattr(chan.dm, "stop_ic_trx", lambda *a, **k: None)


def _b8_writes(rec):
    return [o for o in rec.ops if o[0] == "W32" and o[1] == _LSSI
            and (o[2] & 0x0FF00000) == _B8_WR_PREFIX]


# --- 2.4 GHz arm -----------------------------------------------------------------

def test_switch_channel_2g_reference_cut_leaves_rf_b8_untouched():
    rec = Rec(reads={_RF18_RD: 0x00013124})
    chan._switch_channel(rec, 1, cut=4)               # pcap card is cut 4
    assert ("R32", _RFB8_RD) not in rec.ops           # no A-cut RF 0xb8 read
    assert _b8_writes(rec) == []                       # no A-cut RF 0xb8 write


def test_switch_channel_2g_a_cut_sets_rf_b8_bit19():
    rec = Rec(reads={_RF18_RD: 0x00013124, _RFB8_RD: 0x00000})
    chan._switch_channel(rec, 1, cut=chan._ODM_CUT_A)
    assert ("R32", _RFB8_RD) in rec.ops
    # rf_b8 = 0 | BIT19 = 0x80000 -> LSSI (0xb8<<20)|0x80000.
    assert _b8_writes(rec) == [("W32", _LSSI, _B8_WR_PREFIX | 0x80000)]


# --- 5 GHz arm -------------------------------------------------------------------

def test_switch_channel_5g_reference_cut_leaves_rf_b8_untouched():
    rec = Rec(reads={_RF18_RD: 0x00013124})
    chan._switch_channel_5g(rec, 36, cut=4)
    assert ("R32", _RFB8_RD) not in rec.ops
    assert _b8_writes(rec) == []


def test_switch_channel_5g_a_cut_sets_bit19_outside_lck_band():
    # ch 36 is outside 5285-5375 MHz (ch 57-75) -> rf_b8 |= BIT19.
    rec = Rec(reads={_RF18_RD: 0x00013124, _RFB8_RD: 0x00000})
    chan._switch_channel_5g(rec, 36, cut=chan._ODM_CUT_A)
    assert _b8_writes(rec) == [("W32", _LSSI, _B8_WR_PREFIX | 0x80000)]


def test_switch_channel_5g_a_cut_clears_bit19_in_lck_band():
    # ch 60 is inside 5285-5375 MHz (ch 57-75) -> rf_b8 &= ~BIT19 (from a set-bit19 seed).
    rec = Rec(reads={_RF18_RD: 0x00013124, _RFB8_RD: 0x80000})
    chan._switch_channel_5g(rec, 60, cut=chan._ODM_CUT_A)
    assert _b8_writes(rec) == [("W32", _LSSI, _B8_WR_PREFIX | 0x0)]


# --- BB tx-swing (H2): per-card EEPROM tx_bbswing -> 0xc1c[31:21] ---------------

_C1C = 0x0C1C
_SWING_SHIFT = 21          # mask 0xFFE00000 lowest set bit


def _swing_rec():
    rec = Rec()
    rec.rf_calibrate_info = dm.dm_rf_calibration_struct()
    return rec


def test_tx_bbswing_maps_one_path_swing_and_sets_bb_swing_diff():
    # onePathSwing = swing & 0x3 -> 0/-3/-6/-9 dB words and bb_swing_diff [SRC] rtl8821c_phy.c:644-668.
    rec = _swing_rec()
    got = []
    for swing in (0x00, 0x01, 0x02, 0x03, 0xFC):
        info = SimpleNamespace(tx_bbswing_2g=swing, tx_bbswing_5g=swing)
        out_2g = chan.phy_get_tx_bbswing_8821c(rec, info, chan._BAND_2_4G)
        out_5g = chan.phy_get_tx_bbswing_8821c(rec, info, chan._BAND_5G)
        got.append((out_2g, out_5g, rec.rf_calibrate_info.bb_swing_diff_2g, rec.rf_calibrate_info.bb_swing_diff_5g))
    assert got == [(0x200, 0x200, 0, 0), (0x16A, 0x16A, -3, -3), (0x101, 0x101, -6, -6),
                   (0x0B6, 0x0B6, -9, -9), (0x200, 0x200, 0, 0)]


def test_set_bb_swing_2g_reference_zero_yields_0x200():
    rec = _swing_rec()
    info = SimpleNamespace(tx_bbswing_2g=0, eeprom_thermal=0x1E)
    chan.phy_set_bb_swing_by_band_8821c(rec, info, chan._BAND_2_4G, None)
    assert ("W32", _C1C, 0x200 << _SWING_SHIFT) in rec.ops


def test_set_bb_swing_5g_reads_per_card_swing():
    rec = _swing_rec()
    info = SimpleNamespace(tx_bbswing_5g=0x02, eeprom_thermal=0x1E)
    chan.phy_set_bb_swing_by_band_8821c(rec, info, chan._BAND_5G, chan._BAND_2_4G)
    assert ("W32", _C1C, 0x101 << _SWING_SHIFT) in rec.ops


def test_band_change_shifts_default_ofdm_index_and_clears_tracking():
    # rtl8821c_phy.c:684-695: default_ofdm_index += (diff_2g - diff_5g) * 2, negated on 5G.
    # 2G -3 dB, 5G 0 dB: first 2G set 24 -> 18 (diff_5g still 0), 5G 18 -> 24, 2G 24 -> 18.
    rec = _swing_rec()
    cali_info = rec.rf_calibrate_info
    cali_info.default_ofdm_index = 24
    info = SimpleNamespace(tx_bbswing_2g=0x01, tx_bbswing_5g=0x00, eeprom_thermal=0x1E)
    seen = []
    for band, previous_band in ((chan._BAND_2_4G, None), (chan._BAND_5G, chan._BAND_2_4G),
                                (chan._BAND_2_4G, chan._BAND_5G)):
        cali_info.absolute_ofdm_swing_idx[0] = cali_info.remnant_ofdm_swing_idx[0] = 5
        cali_info.thermal_value = 0x20
        chan.phy_set_bb_swing_by_band_8821c(rec, info, band, previous_band)
        seen.append((cali_info.default_ofdm_index, cali_info.bb_swing_idx_ofdm[0],
                     cali_info.absolute_ofdm_swing_idx[0], cali_info.remnant_ofdm_swing_idx[0],
                     cali_info.thermal_value))
    # odm_clear_txpowertracking_state (halphyrf_ce.c:134-169) after each shift.
    assert seen == [(18, 18, 0, 0, 0x1E), (24, 24, 0, 0, 0x1E), (18, 18, 0, 0, 0x1E)]


# --- rtl8821c_handle_sw_chnl_and_set_bw gates [SRC] rtl8821c_phy.c:826-904 -------

@pytest.fixture
def steps(monkeypatch):
    calls = []
    for name in ("_switch_band", "phy_set_bb_swing_by_band_8821c", "_switch_channel", "_config_kfree",
                 "_mac_switch_bandwidth", "_switch_bandwidth_20"):
        monkeypatch.setattr(chan, name, lambda *a, _n=name: calls.append(_n) or True)
    monkeypatch.setattr(chan.btcwifionly, "switch_antenna", lambda *a: calls.append("switch_antenna"))
    monkeypatch.setattr(chan.txpower, "set_tx_power_level", lambda *a: calls.append("set_tx_power_level"))
    return calls


def _hal():
    return SimpleNamespace(current_channel=0, current_band=chan.BAND_MAX, rf_calibrate_info=dm.dm_rf_calibration_struct(),
                           bChnlBWInitialized=False, CurrentCenterFrequencyIndex1=0, bSwChnl=False, bSetChnlBW=False,
                           surprise_removed=False, drv_stopped=False)


def test_first_set_runs_band_channel_and_bw(steps):
    chan.set_channel(_hal(), SimpleNamespace(chip_ver=4), 1)
    assert steps == ["switch_antenna", "_switch_band", "phy_set_bb_swing_by_band_8821c", "_switch_channel",
                     "_config_kfree", "_mac_switch_bandwidth", "_switch_bandwidth_20",
                     "set_tx_power_level"]


def test_same_channel_set_is_a_no_op(steps):
    t = _hal()
    chan.set_channel(t, SimpleNamespace(chip_ver=4), 1)
    steps.clear()
    chan.set_channel(t, SimpleNamespace(chip_ver=4), 1)
    assert steps == []


def test_channel_change_reruns_bw_on_the_new_center_channel(steps):
    t = _hal()
    chan.set_channel(t, SimpleNamespace(chip_ver=4), 1)
    steps.clear()
    chan.set_channel(t, SimpleNamespace(chip_ver=4), 6)
    assert steps == ["_switch_channel", "_config_kfree", "_mac_switch_bandwidth",
                     "_switch_bandwidth_20", "set_tx_power_level"]
    assert (t.current_channel, t.CurrentCenterFrequencyIndex1) == (6, 6)


def test_bw_skipped_when_center_channel_unchanged(steps):
    t = _hal()
    t.current_channel, t.current_band = 1, chan._BAND_2_4G
    t.bChnlBWInitialized, t.CurrentCenterFrequencyIndex1 = True, 6
    chan.set_channel(t, SimpleNamespace(chip_ver=4), 6)
    assert steps == ["_switch_channel", "_config_kfree", "set_tx_power_level"]


def test_init_hw_mlme_ext_forces_the_band_switch_on_a_reconnect(steps, monkeypatch):
    # rtw_mlme_ext.c:1290-1296: current_channel 0, current_band_type BAND_MAX before set_channel_bwmode.
    monkeypatch.setattr(bringup.mac, "enable_rx_bar", lambda t: None)
    t = _hal()
    t.current_channel, t.current_band = 1, chan._BAND_2_4G
    bringup.init_hw_mlme_ext(t, SimpleNamespace(chip_ver=4))
    assert steps[:3] == ["switch_antenna", "_switch_band", "phy_set_bb_swing_by_band_8821c"]
    assert (t.current_channel, t.current_band) == (1, chan._BAND_2_4G)


def test_cannot_run_rolls_back_and_keeps_bswchnl(steps):
    # rtl8821c_phy.c:893-904: the hal channel is restored; bSwChnl/bSetChnlBW stay set, so the next
    # set runs the channel switch even for the same channel.
    t = _hal()
    chan.set_channel(t, SimpleNamespace(chip_ver=4), 1)
    steps.clear()
    t.surprise_removed = True
    with pytest.raises(usb.core.USBError) as e:
        chan.set_channel(t, SimpleNamespace(chip_ver=4), 6)
    assert e.value.errno == errno.ENODEV
    assert steps == []
    assert (t.current_channel, t.CurrentCenterFrequencyIndex1, t.bSwChnl, t.bSetChnlBW) == (1, 1, True, True)
    t.surprise_removed = False
    chan.set_channel(t, SimpleNamespace(chip_ver=4), 1)
    assert steps == ["_switch_channel", "_config_kfree", "_mac_switch_bandwidth", "_switch_bandwidth_20",
                     "set_tx_power_level"]


def test_band_switch_fail_skips_bb_swing_only(steps, monkeypatch):
    # rtl8821c_phy.c:724-730: the return leaves phy_switch_wireless_band_8821c, not the tune.
    monkeypatch.setattr(chan, "_switch_band", lambda *a: steps.append("_switch_band") and False)
    chan.set_channel(_hal(), SimpleNamespace(chip_ver=4), 1)
    assert steps == ["switch_antenna", "_switch_band", "_switch_channel", "_config_kfree",
                     "_mac_switch_bandwidth", "_switch_bandwidth_20", "set_tx_power_level"]


def test_channel_switch_fail_stops_the_tune(steps, monkeypatch):
    # rtl8821c_phy.c:764-771: bSwChnl cleared, then return before kfree / BW / TX power.
    monkeypatch.setattr(chan, "_switch_channel", lambda *a: steps.append("_switch_channel") and False)
    t = _hal()
    chan.set_channel(t, SimpleNamespace(chip_ver=4), 1)
    assert steps[-1] == "_switch_channel"
    assert (t.bSwChnl, t.bSetChnlBW) == (False, True)


def test_bandwidth_switch_fail_skips_tx_power(steps, monkeypatch):
    # rtl8821c_phy.c:786-792: bSetChnlBW cleared, then return before rtw_hal_set_tx_power_level.
    monkeypatch.setattr(chan, "_switch_bandwidth_20", lambda *a: steps.append("_switch_bandwidth_20") and False)
    t = _hal()
    chan.set_channel(t, SimpleNamespace(chip_ver=4), 1)
    assert steps[-1] == "_switch_bandwidth_20"
    assert t.bSetChnlBW is False


def test_read_rf_check_fails_the_switch_after_the_rf_write(monkeypatch):
    # phydm_hal_api8821c.c:827-828, 945-956: RF 0x18 is still written, then the switch returns false.
    monkeypatch.setattr(chan, "config_phydm_read_rf_check_8821c", lambda data: False)
    rec = Rec()
    assert chan._switch_channel(rec, 1, 4) is False
    assert ("W32", _LSSI, (0x18 << 20) | 1) in rec.ops
    assert (rf.config_phydm_read_rf_check_8821c(0xFFFFFFFF), rf.config_phydm_read_rf_check_8821c(0xFFFFF)) == (
        False, True)


# --- phydm_stop_ic_trx [SRC] phydm_api.c:606-718 (11AC arm) ----------------------

_DBG_PORT_VAL = 0x0FA0
_BB_BUSY = 1 << 17


class DbgPortRec(Rec):
    """Rec whose 0xfa0 dbg-port reads return ``busy`` reads with BIT17 set, then idle."""

    def __init__(self, busy, reads=None):
        super().__init__(reads)
        self.busy = busy

    def read32(self, a):
        if a == _DBG_PORT_VAL:
            self.ops.append(("R32", a))
            if self.busy:
                self.busy -= 1
                return _BB_BUSY
            return 0
        return super().read32(a)


def _writes_to(rec, addr):
    return [o for o in rec.ops if o[0].startswith("W") and o[1] == addr]


def test_stop_ic_trx_waits_1ms_between_busy_polls(monkeypatch):
    sleeps = []
    monkeypatch.setattr(dm.time, "sleep", sleeps.append)
    rec = DbgPortRec(busy=3)
    rec.api_table = dm.TrxStop()
    assert _stop_ic_trx(rec, True) == dm.PHYDM_SET_SUCCESS
    assert sleeps == [0.001] * 3
    assert rec.ops.count(("R32", _DBG_PORT_VAL)) == 4
    assert _writes_to(rec, 0x0520)                      # TX paused


def test_stop_ic_trx_idle_poll_fail_pauses_nothing(monkeypatch):
    monkeypatch.setattr(dm.time, "sleep", lambda s: None)
    rec = DbgPortRec(busy=100, reads={0x0522: 0x5A, 0x0A04: 0x80000000})
    rec.api_table = dm.TrxStop(tx_queue_bitmap=0x0F, ccktx_path=0x3)
    assert _stop_ic_trx(rec, True) == dm.PHYDM_SET_FAIL
    assert rec.ops.count(("R32", _DBG_PORT_VAL)) == 100
    for addr in (0x0520, 0x0838, 0x0808, 0x0A04):
        assert _writes_to(rec, addr) == []
    assert ("R8", 0x0522) not in rec.ops
    assert rec.api_table == dm.TrxStop(tx_queue_bitmap=0x0F, ccktx_path=0x3)
    # REVERT after a failed SET restores the last saved api_table values.
    _stop_ic_trx(rec, False)
    assert _writes_to(rec, 0x0522) == [("W8", 0x0522, 0x0F)]
    assert ("W32", 0x0A04, 0x3 << 28) in rec.ops
