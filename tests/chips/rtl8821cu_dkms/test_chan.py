"""Hardware-free regression for the cut-gated channel-tune branches.

The full byte-for-byte check vs the cold-boot capture is
`scripts/chips/rtl8821cu_dkms/verify_pcap.py` (the pcap card is cut 4). This pins the A-cut
(ODM_CUT_A) RF 0xb8 LCK-fix that a non-reference silicon revision would take, and confirms
the reference cut leaves RF 0xb8 untouched (byte-identical).
"""
from types import SimpleNamespace

import pytest

from wifit3.chips.rtl8821cu_dkms import chan, dm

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


def test_tx_bbswing_word_maps_one_path_swing():
    # onePathSwing = swing & 0x3 -> 0/-3/-6/-9 dB words [SRC] rtl8821c_phy.c:644-668.
    assert chan._tx_bbswing_word(0x00) == 0x200
    assert chan._tx_bbswing_word(0x01) == 0x16A
    assert chan._tx_bbswing_word(0x02) == 0x101
    assert chan._tx_bbswing_word(0x03) == 0x0B6
    assert chan._tx_bbswing_word(0xFC) == 0x200      # only bits[1:0] select


def test_set_bb_swing_2g_reference_zero_yields_0x200():
    rec = Rec()
    chan._set_bb_swing_by_band_2g(rec, SimpleNamespace(tx_bbswing_2g=0))
    assert ("W32", _C1C, 0x200 << _SWING_SHIFT) in rec.ops


def test_set_bb_swing_5g_reads_per_card_swing():
    rec = Rec()
    chan._set_bb_swing_by_band_5g(rec, SimpleNamespace(tx_bbswing_5g=0x02))
    assert ("W32", _C1C, 0x101 << _SWING_SHIFT) in rec.ops


# --- rtl8821c_handle_sw_chnl_and_set_bw gates [SRC] rtl8821c_phy.c:826-904 -------

@pytest.fixture
def steps(monkeypatch):
    calls = []
    for name in ("_switch_band", "_set_bb_swing_by_band_2g", "_switch_channel", "_config_kfree",
                 "_mac_switch_bandwidth", "_switch_bandwidth_20"):
        monkeypatch.setattr(chan, name, lambda *a, _n=name: calls.append(_n))
    monkeypatch.setattr(chan.btcwifionly, "switch_antenna", lambda *a: calls.append("switch_antenna"))
    monkeypatch.setattr(chan.txpower, "set_tx_power_level", lambda *a: calls.append("set_tx_power_level"))
    return calls


def _hal():
    return SimpleNamespace(current_channel=None, current_band=None, thermal_reset_pending=False,
                           bChnlBWInitialized=False, CurrentCenterFrequencyIndex1=0)


def test_first_set_runs_band_channel_and_bw(steps):
    chan.set_channel(_hal(), SimpleNamespace(chip_ver=4), 1)
    assert steps == ["switch_antenna", "_switch_band", "_set_bb_swing_by_band_2g", "_switch_channel",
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
