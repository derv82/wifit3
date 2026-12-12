"""Unit tests for the RTL8822BU per-card FEM branches (rfe_type/cut generalization).

The reference card (rfe_type 3 iFEM, D-cut) is byte-gated by verify_pcap / verify_channels /
verify_initial_tune; these cover the NON-reference branches the gate can't exercise — the FEM CCA
table selection (`_ccapar_by_rfe`), the RFE pinmux dispatch (`_rfe_pinmux` -> ifem/efem/4_11), and
the switch_band SoML RxHP arm (`_switch_band_rxhp`) — asserted against the vendor phydm_hal_api8822b.c.
"""
from wifit3.chips.rtl8822bu_dkms import chan, efuse, txpower
from wifit3.chips.rtl8822bu_dkms.chipid import HalSpec
from wifit3.chips.rtl8822bu_dkms.constants import (
    EFUSE_SIZE_8822B,
    PPG_2G_TXAB_22B,
    PPG_5GH1_TXA_22B,
    PPG_5GH1_TXB_22B,
    PPG_5GL1_TXA_22B,
    PPG_THERMAL_OFFSET_22B,
    RF_2T2R,
)
from wifit3.chips.rtl8822bu_dkms.dm_watchdog import DigState, DmRfCalibrationStruct, HalRf


class _BB:
    """Minimal BB transport: masked-RMW regs dict + RF-write capture (sipi write32 target)."""
    def __init__(self):
        self.regs: dict[int, int] = {}
        self.rf_type = RF_2T2R
        self.rxpath = chan.BB_PATH_AB
        self.txpath = chan.BB_PATH_AB
        self.rfe_hwsetting_band = 0
        self.dm_dig_table = DigState()
        self.power_trim_data = efuse.OdmPowerTrimData()
        self.rf_table = HalRf()
        self.rf_calibrate_info = DmRfCalibrationStruct()
        self.txpath_num_nss = [1, 2, 3, 4]          # rtw_hal_runtime_trx_path_decision, 2T2R

    def read32(self, addr):
        return self.regs.get(addr, 0)

    def write32(self, addr, val):
        self.regs[addr] = val & 0xFFFFFFFF

    def read8(self, addr):
        return self.regs.get(addr, 0) & 0xFF

    def write8(self, addr, val):
        self.regs[addr] = val & 0xFF


def _field(bb, addr, mask):
    return (bb.regs.get(addr, 0) & mask) >> ((mask & -mask).bit_length() - 1)


# --- _ccapar_by_rfe: FEM CCA table selection --------------------------------

def test_ccapar_reference_ifem_rfe_table():
    """rfe 3 (reference) selects cca_ifem_ccut_rfe and writes no 0x83c (iFEM CCA)."""
    bb = _BB()
    chan._ccapar_by_rfe(bb, 1, True, rfe_type=3, cut=3, ant_2r=True)   # col 1 (2G/2R)
    assert bb.regs[0x082C] == 0x75DA8010
    assert bb.regs[0x0830] == 0x97A0EAAC
    assert bb.regs[0x0838] == 0x86666341
    assert 0x083C not in bb.regs


def test_ccapar_plain_ifem_table():
    """A non-{3,5,12,15,16,17,19} iFEM card (rfe 0) uses cca_ifem_ccut, not cca_ifem_ccut_rfe."""
    bb = _BB()
    chan._ccapar_by_rfe(bb, 1, True, rfe_type=0, cut=3, ant_2r=True)
    assert bb.regs[0x082C] == 0x75C97010            # cca_ifem_ccut[0][1], not 0x75DA8010
    assert 0x083C not in bb.regs


def test_ccapar_efem_writes_83c():
    """eFEM (rfe 1) selects cca_efem_ccut and seeds 0x83c on a non-B-cut part."""
    bb = _BB()
    chan._ccapar_by_rfe(bb, 1, True, rfe_type=1, cut=3, ant_2r=True)
    assert bb.regs[0x082C] == 0x75B76010            # cca_efem_ccut[0][1]
    assert bb.regs[0x083C] == 0x9194B2B9


def test_ccapar_hybrid_rfe2_bands():
    """rfe 2 is 2G iFEM / 5G eFEM: 2.4 GHz uses the plain-iFEM table (no 0x83c), 5 GHz uses eFEM."""
    bb2g = _BB()
    chan._ccapar_by_rfe(bb2g, 1, True, rfe_type=2, cut=3, ant_2r=True)
    assert bb2g.regs[0x082C] == 0x75C97010          # 2G iFEM
    assert 0x083C not in bb2g.regs
    bb5g = _BB()
    chan._ccapar_by_rfe(bb5g, 36, True, rfe_type=2, cut=3, ant_2r=True)   # col 3 (5G/2R)
    assert bb5g.regs[0x082C] == 0x75B76010          # 5G eFEM
    assert bb5g.regs[0x083C] == 0x9194B2B9


def test_ccapar_rfe16_bigjump():
    """rfe 16 (MS case) enlarges the 0x8c8 big-jump on 2.4 GHz."""
    bb = _BB()
    chan._ccapar_by_rfe(bb, 1, True, rfe_type=16, cut=3, ant_2r=True)
    assert _field(bb, 0x08C8, (1 << 3) | (1 << 2) | (1 << 1)) == 0x3


# --- _rfe_pinmux dispatch + eFEM / 4_11 pinmux ------------------------------

def test_rfe_efem_pinmux_bands():
    """phydm_rfe_efem (rfe 1, non-B-cut): 0xcb0 signal source differs 2.4 / 5 GHz; 2R antenna 0xa501."""
    bb2g = _BB()
    chan._rfe_efem(bb2g, 1, cut=3, rfe_type=1)
    assert bb2g.regs[0x0CB0] & 0xFFFFFF == 0x705770
    assert bb2g.regs[0x0CA0] & 0xFFFF == 0xA501
    bb5g = _BB()
    chan._rfe_efem(bb5g, 36, cut=3, rfe_type=1)
    assert bb5g.regs[0x0CB0] & 0xFFFFFF == 0x177517


def test_rfe_efem_bcut_early_arm():
    """phydm_rfe_efem B-cut + rfe<2 takes the 0x704570 / 0x810-PAPE / 0xa555 arm."""
    bb = _BB()
    chan._rfe_efem(bb, 1, cut=chan.ODM_CUT_B, rfe_type=0)
    assert bb.regs[0x0CB0] & 0xFFFFFF == 0x704570
    assert bb.regs[0x0CA0] & 0xFFFF == 0xA555
    assert _field(bb, 0x0810, 0xFFF00000) == 0x211


def test_rfe_4_11_pinmux():
    """phydm_rfe_4_11 (rfe 4/11): 2.4 GHz antenna 0xf050 (2R), 5 GHz 0xa501."""
    bb2g = _BB()
    chan._rfe_4_11(bb2g, 1)
    assert bb2g.regs[0x0CB0] & 0xFFFFFF == 0x745774
    assert bb2g.regs[0x0CA0] & 0xFFFF == 0xF050
    bb5g = _BB()
    chan._rfe_4_11(bb5g, 36)
    assert bb5g.regs[0x0CB0] & 0xFFFFFF == 0x477547
    assert bb5g.regs[0x0CA0] & 0xFFFF == 0xA501


def test_rfe_pinmux_dispatch():
    """phydm_rfe_8822b routes by rfe_type (phydm_hal_api8822b.c:632-651); an rfe outside its lists writes nothing."""
    def cb0(rfe):
        bb = _BB()
        chan._rfe_pinmux(bb, 1, rfe, cut=3)
        return bb.regs.get(0x0CB0, 0) & 0xFFFFFF, bb.regs.get(0x0CA0, 0) & 0xFFFF
    assert cb0(3) == (0x745774, 0xA501)             # iFEM (reference)
    assert cb0(1) == (0x705770, 0xA501)             # eFEM
    assert cb0(4) == (0x745774, 0xF050)             # 4_11 (same 0xcb0 as iFEM, different antenna)
    assert cb0(15) == (0x777777, 0xA501)            # phydm_8822b_type15_rfe
    assert cb0(18) == (0x745774, 0xF050)            # phydm_8822b_type18_rfe
    assert cb0(20) == (0, 0)


def test_rfe_antenna_switch_tx_differs_from_rx():
    """TXA+RXB takes the 0xa005 arm (phydm_hal_api8822b.c:462-473); TXA+RXA takes 0xa500."""
    bb = _BB()
    bb.txpath, bb.rxpath = chan.BB_PATH_A, chan.BB_PATH_B
    chan.set_channel_bw(bb, 1, prev_ch=None, txpwr_pg=None, rfe_type=3, cut=3)
    assert bb.regs[0x0CA0] & 0xFFFF == 0xA005
    bb = _BB()
    bb.txpath = bb.rxpath = chan.BB_PATH_A
    chan.set_channel_bw(bb, 1, prev_ch=None, txpwr_pg=None, rfe_type=3, cut=3)
    assert bb.regs[0x0CA0] & 0xFFFF == 0xA500


def test_switch_channel_reruns_rfe_when_rfe_hwsetting_band_differs():
    """phydm_hal_api8822b.c:1845-1846: a same-band tune re-pinmuxes when rfe_hwsetting_band is stale."""
    bb = _BB()
    bb.rfe_hwsetting_band = 2
    chan.set_channel_bw(bb, 6, prev_ch=1, txpwr_pg=None, rfe_type=3, cut=3)
    assert bb.regs[0x0CB0] & 0xFFFFFF == 0x745774
    assert bb.rfe_hwsetting_band == 1


def test_rfe15_5g_tune_runs_type15_pinmux_and_rxagc_switch():
    """rfe 15 at ch36: type15 pinmux, 0x958[3:0] untouched, phydm_rxagc_switch_8822b(false)."""
    bb = _BB()
    chan.set_channel_bw(bb, 36, prev_ch=None, txpwr_pg=None, rfe_type=15, cut=3)
    assert bb.regs[0x0CB0] & 0xFFFFFF == 0x777747
    assert bb.regs[0x0CB4] & 0xFF == 0x57
    assert bb.regs[0x0CA0] & 0xFFFF == 0xA5A5
    assert _field(bb, 0x0958, 0x1F) == 0x10
    assert _field(bb, 0x0C1C, 0xF00) == 0x1
    assert _field(bb, 0x0E1C, 0xF00) == 0x1


def test_rfe18_5g_high_band_pinmux():
    """phydm_8822b_type18_rfe ch100: 0x7577 low word, 0xcbc[8]=1, 2R antenna 0x0501."""
    bb = _BB()
    chan.set_channel_bw(bb, 100, prev_ch=None, txpwr_pg=None, rfe_type=18, cut=3)
    assert bb.regs[0x0CB0] & 0xFFFFFF == 0x177517
    assert bb.regs[0x0CB4] & 0xFFFF == 0x7577
    assert _field(bb, 0x0CBC, 0x300) == 0x1
    assert bb.regs[0x0CA0] & 0xFFFF == 0x0501


def test_first_direct_5g_tune_applies_rfe2_pinmux():
    bb = _BB()
    chan.set_channel_bw(bb, 36, prev_ch=None, txpwr_pg=None, rfe_type=2, cut=3)
    assert bb.regs[0x0CB0] & 0xFFFFFF == 0x177517
    assert bb.regs[0x0EB0] & 0xFFFFFF == 0x177517
    assert bb.regs[0x0CA0] & 0xFFFF == 0xA501
    assert bb.regs[0x0EA0] & 0xFFFF == 0xA501


# --- switch_band SoML RxHP arm + rfe 12/19 RF 0xb3 --------------------------

def test_switch_band_rxhp_reference():
    """rfe 3 SoML-on: 2.4 GHz keeps 0x08108492 / 0x8d8[27]=1, 5 GHz uses 0x08108000 / [27]=0."""
    bb2g = _BB()
    chan._switch_band_rxhp(bb2g, 1, soml_on=True, rfe_type=3)
    assert bb2g.regs[0x08CC] == 0x08108492
    assert _field(bb2g, 0x08D8, 1 << 27) == 1
    bb5g = _BB()
    chan._switch_band_rxhp(bb5g, 36, soml_on=True, rfe_type=3)
    assert bb5g.regs[0x08CC] == 0x08108000
    assert _field(bb5g, 0x08D8, 1 << 27) == 0


def test_switch_band_rxhp_efem_soml_on():
    """An eFEM card (rfe 1, not in {3,5,8,17}) at 2.4 GHz SoML-on takes 0x08108000 / [27]=0."""
    bb = _BB()
    chan._switch_band_rxhp(bb, 1, soml_on=True, rfe_type=1)
    assert bb.regs[0x08CC] == 0x08108000
    assert _field(bb, 0x08D8, 1 << 27) == 0


def test_switch_band_rxhp_rfe12_writes_rf_b3():
    """rfe 12/19 writes RF 0xb3 (band-dependent) to both paths (packed into 0xc90/0xe90)."""
    bb2g = _BB()
    chan._switch_band_rxhp(bb2g, 1, soml_on=True, rfe_type=12)
    assert bb2g.regs[0x0C90] == ((0xB3 << 20) | 0x3C360)    # path A, 2.4 GHz
    assert bb2g.regs[0x0E90] == ((0xB3 << 20) | 0x3C360)    # path B
    bb5g = _BB()
    chan._switch_band_rxhp(bb5g, 36, soml_on=True, rfe_type=12)
    assert bb5g.regs[0x0C90] == ((0xB3 << 20) | 0xFC760)    # 5 GHz value


# --- TX power PG validity and index clamp ------------------------------------

def _txpwr_bb(pg_data: bytes):
    bb = _BB()
    bb.hal_spec = HalSpec()
    bb.max_tx_cnt = 2
    return bb, txpower.hal_load_txpwr_info(bb, pg_data)


def test_txpower_invalid_pg_base_takes_ic_default_and_index_clamps_to_zero():
    """CCK base 0x40 > txgi_max takes rtl8822b_pg_txpwr_def_info 0x2D (hal_com_phycfg.c:388-398,1003-1060);
    BW40 base 1 + OFDM diff -8 and + BW20 diffs -1/-2 clamp to 0 (hal_com_phycfg.c:6130-6133)."""
    pg_data = bytearray(b"\xff" * 0x300)
    pg_data[0x10] = 0x40                 # path A 2G CCK base G00
    pg_data[0x16] = 0x01                 # path A 2G BW40 base G00
    pg_data[0x1B] = 0xF8                 # BW20-1S -1 | OFDM-1T -8
    pg_data[0x1C] = 0xEE                 # BW40-2S -2 | BW20-2S -2
    bb, pg = _txpwr_bb(bytes(pg_data))
    chan.set_channel_bw(bb, 1, prev_ch=None, txpwr_pg=pg, rfe_type=3, cut=3)
    assert bb.regs[0x1D00] == 0x2D2D2D2D  # CCK
    assert bb.regs[0x1D04] == 0           # OFDM 6-18M
    assert bb.regs[0x1D0C] == 0           # HT MCS0-3
    assert bb.regs[0x1D14] == 0           # HT MCS8-11


def test_txpower_index_clamps_to_txgi_max():
    """5G BW40 base 63 + OFDM/BW20 diff +7 = 70 clamps to txgi_max 63 (hal_com_phycfg.c:6132-6133)."""
    pg_data = bytearray(b"\xff" * 0x300)
    pg_data[0x22] = 0x3F                 # path A 5G BW40 base G00
    pg_data[0x30] = 0x77                 # BW20-1S +7 | OFDM-1T +7
    bb, pg = _txpwr_bb(bytes(pg_data))
    chan.set_channel_bw(bb, 36, prev_ch=None, txpwr_pg=pg, rfe_type=3, cut=3)
    assert bb.regs[0x1D04] == 0x3F3F3F3F  # OFDM 6-18M
    assert bb.regs[0x1D0C] == 0x3F3F3F3F  # HT MCS0-3


# --- kfree: PG power trim read and per-tune apply -----------------------------

def test_kfree_fused_pg_trim_sets_rf_0x55_gain_per_band_and_path():
    """halrf_kfree.c:255-346 read, :3790-3880 per-band apply: 0x55[18:14] = (bb_gain & 0x1f) >> 1."""
    phy_map = bytearray(b"\xff" * EFUSE_SIZE_8822B)
    phy_map[PPG_THERMAL_OFFSET_22B] = 0x0A           # bit0 clear: thermal = -(0x0A >> 1)
    phy_map[PPG_2G_TXAB_22B] = 0x53                  # path A 3, path B 5
    phy_map[PPG_5GL1_TXA_22B] = 0x00
    phy_map[PPG_5GH1_TXA_22B] = 0x0B
    phy_map[PPG_5GH1_TXB_22B] = 0x0C
    bb = _BB()
    efuse.rtw_phydm_read_efuse(bb, bytes(phy_map))
    assert bb.power_trim_data.flag == 0xF
    assert bb.power_trim_data.thermal == -5
    chan.set_channel_bw(bb, 1, prev_ch=None, txpwr_pg=None, rfe_type=3, cut=3)
    assert bb.regs[0x0C90] == (0x55 << 20) | (1 << 14)
    assert bb.regs[0x0E90] == (0x55 << 20) | (2 << 14)
    chan.set_channel_bw(bb, 149, prev_ch=1, txpwr_pg=None, rfe_type=3, cut=3)
    assert bb.regs[0x0C90] == (0x55 << 20) | (5 << 14)
    assert bb.regs[0x0E90] == (0x55 << 20) | (6 << 14)
