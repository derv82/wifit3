"""RTL8821CU RF radio-A init — ``init_rf_reg`` (the RF half of ``rtl8821c_phy_init``).

[SRC] hal/rtl8821c/rtl8821c_phy.c:207 ``_init_phy_parameter_rf`` -> the RF radio-A PHYDM table
(``odm_config_rf_radioa_8821c`` -> ``odm_config_rf_reg_8821c`` -> ``config_phydm_write_rf_reg
_8821c``). RF registers are written through the path-A LSSI 3-wire port (0x0C90): the packed
value is ``(addr[7:0] << 20) | data[19:0]``. Table addresses 0xFE / 0xFFE are delay opcodes
([SRC] phydm_regconfig8821c.c odm_config_rf_reg_8821c), not register writes. The table carries
cut/rfe/package conditional rows, so it runs through ``phy_cond.walk``. The Tx-power-track config
that follows ([SRC] rtl8821c_phy.c:263) only fills software tables — no register I/O.
"""
from __future__ import annotations

import time

from . import phy_cond
from .rf_radioa_tbl import RADIOA_TBL

REG_LSSI_WRITE_A = 0x0C90          # rA_LSSIWrite_Jaguar — path-A RF 3-wire write port
_SI_READ_A_BASE = 0x2800           # config_phydm_read_rf_reg_8821c: BB read at base + (addr<<2)
_RFREGOFFSETMASK = 0xFFFFF
INVALID_RF_DATA = 0xFFFFFFFF       # [SRC] phydm_api.h:76


def write_rf(t, addr: int, data: int) -> None:
    """config_phydm_write_rf_reg_8821c [SRC] phydm_hal_api8821c.c (full-mask path): pack the RF
    address into bits [27:20] and data into [19:0], write the LSSI port (no read for full mask)."""
    t.write32(REG_LSSI_WRITE_A, (((addr & 0xFF) << 20) | (data & _RFREGOFFSETMASK)) & 0x0FFFFFFF)


def read_rf(t, addr: int) -> int:
    """config_phydm_read_rf_reg_8821c [SRC] phydm_hal_api8821c.c (path A): the RF readback is a
    direct BB read at 0x2800 + (addr<<2) — e.g. RF 0xef reads back at 0x2bbc."""
    return t.read32(_SI_READ_A_BASE + ((addr & 0xFF) << 2)) & _RFREGOFFSETMASK


def config_phydm_read_rf_check_8821c(data: int) -> bool:
    """[SRC] phydm_hal_api8821c.h:25."""
    return data != INVALID_RF_DATA


def write_rf_masked(t, addr: int, mask: int, data: int) -> None:
    """config_phydm_write_rf_reg_8821c masked path — a partial mask read-modify-writes the RF reg
    (read the full reg via ``read_rf``, merge the field at the mask's lowest bit, LSSI-write).
    A full-mask (RFREGOFFSETMASK) write skips the read, same as ``write_rf``."""
    mask &= _RFREGOFFSETMASK
    if mask != _RFREGOFFSETMASK:
        shift = (mask & -mask).bit_length() - 1
        data = (read_rf(t, addr) & ~mask) | (data << shift)
    write_rf(t, addr, data)


def config_radioa(t, cfg: phy_cond.PhyCondConfig) -> None:
    """init_rf_reg [SRC] rtl8821c_phy.c:207 — apply the RF radio-A table via the conditional
    walker; odm_config_rf_reg_8821c [SRC] phydm_regconfig8821c.c:57-74 (non-offload path)."""
    def apply(addr, data):
        if addr == 0xFFE:
            time.sleep(0.050)          # ODM_sleep_ms(50)
        elif addr == 0xFE:
            pass                       # ODM_sleep_us(100)
        else:
            write_rf(t, addr, data)    # then ODM_delay_us(1)
    phy_cond.walk(RADIOA_TBL, cfg, apply)


delta_swingidx_mp_2ga_p_txpwrtrk_8821c = (  # halhwimg8821c_rf.c:2811
    0, 1, 1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4, 4, 5,
    5, 5, 5, 6, 6, 6, 7, 7, 7, 8, 8, 9, 9, 9, 9,
)
delta_swingidx_mp_2ga_n_txpwrtrk_8821c = (  # halhwimg8821c_rf.c:2808
    0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 3, 4,
    4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 7, 7, 8, 8, 9,
)
delta_swingidx_mp_5ga_p_txpwrtrk_8821c = (  # halhwimg8821c_rf.c:2793
    (0, 1, 1, 2, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12),
    (0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 5, 6, 7, 7, 8, 8, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12, 12),
    (0, 1, 1, 1, 2, 3, 3, 3, 4, 4, 4, 5, 6, 6, 7, 7, 8, 8, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12),
)
delta_swingidx_mp_5ga_n_txpwrtrk_8821c = (  # halhwimg8821c_rf.c:2784
    (0, 1, 1, 2, 3, 3, 3, 4, 4, 5, 5, 6, 6, 6, 7, 8, 8, 8, 9, 9, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12),
    (0, 1, 1, 1, 2, 3, 3, 4, 4, 5, 5, 5, 6, 6, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12),
    (0, 1, 2, 2, 3, 4, 4, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12, 12),
)
delta_swingidx_mp_2ga_p_txpwrtrk_type0x20_8821c = (  # halhwimg8821c_rf.c:2928
    0, 1, 1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4, 4, 5,
    5, 5, 5, 6, 6, 6, 7, 7, 7, 8, 8, 9, 9, 9, 9,
)
delta_swingidx_mp_2ga_n_txpwrtrk_type0x20_8821c = (  # halhwimg8821c_rf.c:2925
    0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 3, 4,
    4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 7, 7, 8, 8, 9,
)
delta_swingidx_mp_5ga_p_txpwrtrk_type0x20_8821c = (  # halhwimg8821c_rf.c:2910
    (0, 1, 2, 2, 2, 3, 3, 4, 5, 5, 5, 6, 6, 7, 8, 8, 8, 9, 9, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12, 12),
    (0, 1, 2, 2, 3, 4, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 8, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12, 12),
    (0, 1, 1, 1, 2, 3, 3, 3, 4, 4, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12),
)
delta_swingidx_mp_5ga_n_txpwrtrk_type0x20_8821c = (  # halhwimg8821c_rf.c:2901
    (0, 0, 1, 1, 2, 3, 3, 4, 4, 5, 5, 6, 6, 6, 7, 8, 8, 8, 9, 9, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12),
    (0, 0, 1, 1, 2, 2, 3, 3, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12),
    (0, 1, 2, 3, 4, 4, 4, 5, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12),
)
delta_swingidx_mp_2ga_p_txpwrtrk_type0x28_8821c = (  # halhwimg8821c_rf.c:3045
    0, 1, 1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4, 4, 5,
    5, 5, 5, 6, 6, 6, 7, 7, 7, 8, 8, 9, 9, 9, 9,
)
delta_swingidx_mp_2ga_n_txpwrtrk_type0x28_8821c = (  # halhwimg8821c_rf.c:3042
    0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 3, 4,
    4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 7, 7, 8, 8, 9,
)
delta_swingidx_mp_5ga_p_txpwrtrk_type0x28_8821c = (  # halhwimg8821c_rf.c:3027
    (0, 1, 2, 3, 3, 3, 4, 5, 7, 7, 8, 8, 9, 9, 10, 11, 12, 12, 13, 14, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17),
    (0, 1, 2, 3, 3, 4, 4, 5, 6, 7, 8, 9, 10, 10, 11, 13, 13, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17),
    (0, 1, 2, 2, 3, 4, 4, 5, 6, 7, 7, 8, 8, 9, 10, 10, 11, 12, 13, 14, 14, 14, 14, 15, 16, 16, 16, 16, 16, 16),
)
delta_swingidx_mp_5ga_n_txpwrtrk_type0x28_8821c = (  # halhwimg8821c_rf.c:3018
    (0, 1, 3, 3, 4, 5, 5, 6, 7, 8, 8, 9, 10, 10, 11, 12, 12, 12, 14, 15, 15, 16, 16, 17, 18, 18, 18, 18, 18, 18),
    (0, 1, 2, 3, 4, 4, 5, 7, 7, 8, 8, 9, 10, 10, 11, 12, 12, 13, 14, 14, 15, 16, 16, 17, 18, 18, 18, 18, 18, 18),
    (0, 1, 2, 3, 4, 6, 6, 6, 6, 7, 8, 9, 10, 11, 11, 12, 12, 13, 14, 14, 15, 16, 16, 17, 18, 18, 18, 18, 18, 18),
)

# READ_AND_CONFIG(8821c, <txt>) path-A tables: (2ga_p, 2ga_n, 5ga_p, 5ga_n), halhwimg8821c_rf.c:2829-3110.
_txpowertrack = (delta_swingidx_mp_2ga_p_txpwrtrk_8821c, delta_swingidx_mp_2ga_n_txpwrtrk_8821c,
                 delta_swingidx_mp_5ga_p_txpwrtrk_8821c, delta_swingidx_mp_5ga_n_txpwrtrk_8821c)
_txpowertrack_type0x20 = (delta_swingidx_mp_2ga_p_txpwrtrk_type0x20_8821c,
                          delta_swingidx_mp_2ga_n_txpwrtrk_type0x20_8821c,
                          delta_swingidx_mp_5ga_p_txpwrtrk_type0x20_8821c,
                          delta_swingidx_mp_5ga_n_txpwrtrk_type0x20_8821c)
_txpowertrack_type0x28 = (delta_swingidx_mp_2ga_p_txpwrtrk_type0x28_8821c,
                          delta_swingidx_mp_2ga_n_txpwrtrk_type0x28_8821c,
                          delta_swingidx_mp_5ga_p_txpwrtrk_type0x28_8821c,
                          delta_swingidx_mp_5ga_n_txpwrtrk_type0x28_8821c)


def odm_config_rf_with_tx_pwr_track_header_file(t, info) -> None:
    """[SRC] phydm_hwconfig.c:799-807: the delta-swing tables by dm->rfe_type into
    t.rf_calibrate_info (path A; MAX_PATH_NUM_8821C is 1)."""
    if info.phydm_rfe_type == 0x5:
        txt = _txpowertrack_type0x28
    elif info.phydm_rfe_type == 0x4:
        txt = _txpowertrack_type0x20
    else:
        txt = _txpowertrack
    cali_info = t.rf_calibrate_info
    cali_info.delta_swing_table_idx_2ga_p = txt[0]
    cali_info.delta_swing_table_idx_2ga_n = txt[1]
    cali_info.delta_swing_table_idx_5ga_p = txt[2]
    cali_info.delta_swing_table_idx_5ga_n = txt[3]
