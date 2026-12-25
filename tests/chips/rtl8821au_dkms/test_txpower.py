"""Hardware-free regression for the M-TXPWR per-rate power computation.

Pins the PG power-index formula (base + 1TX diff, by-rate/limit disabled), the 2.4 GHz
channel-group mapping, and the full txagc register sweep against the cold-boot wire —
ch1 gives CCK 0x31 / OFDM 0x2d / HT-VHT 0x2b and the 0xc54 training word 0x131921.
"""
from wifit3.chips.rtl8821au_dkms import dig, txpower
from wifit3.chips.rtl8821au_dkms.efuse import PathTxPwr

# Decoded path-A PG block from the cold-boot efuse (verify_pcap). Plain power
# indices / signed diffs — no card identity.
_PP = PathTxPwr(
    cck_base=(0x31, 0x31, 0x31, 0x30, 0x30, 0x30),
    bw40_base=(0x2B, 0x2D, 0x2E, 0x2E, 0x2E),
    cck_diff=(0, -1, -1),
    ofdm_diff=(2, -1, -1),
    bw20_diff=(0, -1, -1),
)


class FakeT:
    """Register-backed transport so set_bb's read-modify-write byte pokes accumulate."""
    def __init__(self):
        self.regs = {}

    def read32(self, a):
        return self.regs.get(a, 0)

    def write32(self, a, v):
        self.regs[a] = v & 0xFFFFFFFF


def test_ch_group_2g():
    assert txpower._ch_group_2g(1) == (0, 0)
    assert txpower._ch_group_2g(6) == (2, 2)
    assert txpower._ch_group_2g(11) == (3, 3)
    assert txpower._ch_group_2g(14) == (4, 5)   # ch14 takes the dedicated CCK group


def test_pg_idx_ch1_matches_wire():
    assert txpower._pg_idx(_PP, "cck", 0, 0, True, dig.dm_rf_calibration_struct()) == 0x31
    assert txpower._pg_idx(_PP, "ofdm", 0, 0, True, dig.dm_rf_calibration_struct()) == 0x2D
    assert txpower._pg_idx(_PP, "bw20", 0, 0, True, dig.dm_rf_calibration_struct()) == 0x2B


def test_pg_idx_clamps():
    hot = PathTxPwr((0xFF,) * 6, (0xFF,) * 5, (0, 0, 0), (8, 0, 0), (0, 0, 0))
    assert txpower._pg_idx(hot, "ofdm", 0, 0, True, dig.dm_rf_calibration_struct()) == 63   # 0xFF + 8 clamped to txgi_max


def test_set_tx_power_writes_wire_values():
    t = FakeT()
    txpower.set_tx_power(t, 1, _PP, True, dig.dm_rf_calibration_struct())
    assert t.regs[0x0C20] == 0x31313131            # CCK
    assert t.regs[0x0C24] == 0x2D2D2D2D            # OFDM 6-18
    assert t.regs[0x0C28] == 0x2D2D2D2D            # OFDM 24-54
    assert t.regs[0x0C2C] == 0x2B2B2B2B            # HT MCS0-3
    assert t.regs[0x0C40] == 0x2B2B2B2B            # VHT1SS MCS4-7
    assert t.regs[0x0C44] & 0xFFFF == 0x2B2B       # only VHT1SS MCS8-9 (low 2 bytes)
    assert t.regs[0x0C54] == 0x00131921            # MCS7(0x2b) -10/-8/-6 training word


def test_ch_group_5g():
    assert txpower._ch_group_5g(36) == 0
    assert txpower._ch_group_5g(64) == 3
    assert txpower._ch_group_5g(149) == 10
    assert txpower._ch_group_5g(165) == 12


def test_set_tx_power_5g_no_cck():
    # 5 GHz: BW40 base per UNII group + OFDM/BW20 diffs, no CCK register, no double-write.
    pp5 = PathTxPwr(cck_base=(), bw40_base=(0x2C,) * 14, cck_diff=(),
                    ofdm_diff=(1, 0, 0), bw20_diff=(0, 0, 0))
    t = FakeT()
    txpower.set_tx_power_5g(t, 36, pp5, True, dig.dm_rf_calibration_struct())   # group 0
    assert 0x0C20 not in t.regs                    # no CCK on 5 GHz
    assert t.regs[0x0C24] == 0x2D2D2D2D            # OFDM = 0x2c + 1
    assert t.regs[0x0C2C] == 0x2C2C2C2C            # HT/VHT (bw20) = 0x2c + 0
    assert t.regs[0x0C54] == txpower._training_word(0x2C)


def test_test_chip_even_index():
    # hal_com_phycfg.c:6131-6134: !IS_NORMAL_CHIP drops an odd index to even, after the clamp.
    hot = PathTxPwr((0xFF,) * 6, (0xFF,) * 5, (0, 0, 0), (8, 0, 0), (0, 0, 0))
    assert txpower._pg_idx(_PP, "cck", 0, 0, False, dig.dm_rf_calibration_struct()) == 0x30
    assert txpower._pg_idx(_PP, "ofdm", 0, 0, False, dig.dm_rf_calibration_struct()) == 0x2C
    assert txpower._pg_idx(hot, "ofdm", 0, 0, False, dig.dm_rf_calibration_struct()) == 62
    t = FakeT()
    txpower.set_tx_power(t, 1, _PP, False, dig.dm_rf_calibration_struct())
    assert t.regs[0x0C20] == 0x30303030
    assert t.regs[0x0C2C] == 0x2A2A2A2A
    assert t.regs[0x0C54] == txpower._training_word(0x2A)


def test_training_word_wraps_like_u32():
    # rtl8812a_phycfg.c:464-472: u32 PowerLevel; a wrapped step ORs 0xFF into every byte above it.
    assert txpower._training_word(0x2B) == 0x00131921
    assert txpower._training_word(23) == 0xFFFF050D        # byte2 wraps (dec1 0xC54 = 0x00FF050D)
    assert txpower._training_word(18) == 0xFFFA0208        # byte1 floors at 2, byte2 wraps
    assert txpower._training_word(17) == 0xFFFFFF07        # byte1 wraps over byte2
    assert txpower._training_word(5) == 0xFFFFFFFB         # byte0 wraps over all
    t = FakeT()
    txpower.set_tx_power_5g(t, 36, PathTxPwr((), (23,) * 14, (), (0, 0, 0), (0, 0, 0)), True, dig.dm_rf_calibration_struct())
    assert t.regs[0x0C54] == 0x00FF050D


def test_tracking_tables_match_c():
    from wifit3.chips.rtl8821au_dkms import rf

    cali_info = dig.dm_rf_calibration_struct()
    rf.odm_config_rf_with_tx_pwr_track_header_file(cali_info)
    # halhwimg8821a_rf.c:1130-1157 (TxPowerTrack_USB.TXT)
    assert cali_info.delta_swing_table_idx_2ga_p[:6] == [0, 0, 1, 1, 2, 2]
    assert cali_info.delta_swing_table_idx_2ga_p[-6:] == [12] * 6
    assert cali_info.delta_swing_table_idx_2ga_n[:6] == [0, 1, 1, 2, 2, 2]
    assert cali_info.delta_swing_table_idx_2ga_n[-1] == 10
    assert cali_info.delta_swing_table_idx_2g_cck_a_p == cali_info.delta_swing_table_idx_2ga_p
    assert cali_info.delta_swing_table_idx_2g_cck_b_n == cali_info.delta_swing_table_idx_2ga_n
    row = [0, 0, 1, 2, 3, 3, 4, 5, 6, 6, 7, 8, 9, 9, 10, 11, 12, 12, 13, 14, 15, 15] + [16] * 8
    for band in range(3):
        assert cali_info.delta_swing_table_idx_5ga_p[band] == row
        assert cali_info.delta_swing_table_idx_5gb_n[band] == row
    # odm_move_memory copies DELTA_SWINGIDX_SIZE * 3: the 4th of BAND_NUM rows stays zero.
    assert cali_info.delta_swing_table_idx_5ga_p[3] == [0] * dig.DELTA_SWINGIDX_SIZE


def test_tracking_offset_added():
    # hal_com_phycfg.c:2483-2507, 6012-6018: CCK rates add remnant_cck_swing_idx, the rest remnant_ofdm_swing_idx[A].
    cali_info = dig.dm_rf_calibration_struct(txpowertrack_control=1, remnant_cck_swing_idx=3)
    cali_info.remnant_ofdm_swing_idx[0] = -2
    t = FakeT()
    txpower.set_tx_power(t, 1, _PP, True, cali_info)
    assert (t.regs[0x0C20], t.regs[0x0C24], t.regs[0x0C2C]) == (0x34343434, 0x2B2B2B2B, 0x29292929)
    assert t.regs[0x0C54] == txpower._training_word(0x29)
    hot = PathTxPwr((0xFF,) * 6, (0xFF,) * 5, (0, 0, 0), (8, 0, 0), (0, 0, 0))
    assert txpower._pg_idx(hot, "cck", 0, 0, True, cali_info) == 63          # clamped after the amend
    cold = PathTxPwr((0,) * 6, (0,) * 5, (0, 0, 0), (0, 0, 0), (0, 0, 0))
    assert txpower._pg_idx(cold, "ofdm", 0, 0, True, cali_info) == 0
    cali_info.txpowertrack_control = 0
    assert txpower._pg_idx(_PP, "cck", 0, 0, True, cali_info) == 0x31
