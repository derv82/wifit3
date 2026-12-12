"""RTL8822BU RF (radio) init — PHYDM radioa/radiob tables.

rtl8822b_phy_init -> init_rf_reg -> _init_rf_reg `[SRC] rtl8822b_phy.c:185` configures RF path A
then path B from the PHYDM radio tables (odm_config_rf_with_header_file(CONFIG_RF_RADIO, path)).
Both tables carry cut/rfe conditionals, so they run through phy_cond.walk; each in-branch row is a
single masked RF write.

[SRC] config_phydm_write_rf_reg_8822b (phydm_hal_api8822b.c:993): an RF write with the full
RFREGOFFSETMASK skips the read-back and is a plain W32 to 0xC90 (path A) / 0xE90 (path B) of
((addr & 0xFF) << 20 | data[19:0]) & 0x0FFFFFFF. addr 0xFE/0xFFE rows are 100 us / 50 ms
delays (odm_config_rf_reg_8822b) with no register write.
"""
from __future__ import annotations

import time

from . import phy_cond, txpowertrack_tbl
from .rf_radioa_tbl import RADIOA_TBL
from .rf_radiob_tbl import RADIOB_TBL

REG_RF_WRITE = {0: 0x0C90, 1: 0x0E90}   # offset_write_rf[path] — path A / path B


def _rf_apply(t, port: int, addr: int, data: int) -> None:
    if addr == 0xFFE:
        time.sleep(0.050)               # ODM_sleep_ms(50), CONFIG_LONG_DELAY_ISSUE
        return
    if addr == 0xFE:
        return                          # ODM_sleep_us(100)
    t.write32(port, ((addr & 0xFF) << 20 | (data & 0x000FFFFF)) & 0x0FFFFFFF)


def phy_rf_config(t, cfg: phy_cond.PhyCondConfig) -> None:
    """Apply the path-A then path-B RF radio tables (cut/rfe-resolved by phy_cond.walk)."""
    phy_cond.walk(RADIOA_TBL, cfg, lambda addr, data: _rf_apply(t, REG_RF_WRITE[0], addr, data))
    phy_cond.walk(RADIOB_TBL, cfg, lambda addr, data: _rf_apply(t, REG_RF_WRITE[1], addr, data))
    odm_config_rf_with_tx_pwr_track_header_file(t, cfg.rfe)     # rtl8822b_phy.c:239-257


def odm_config_rf_with_tx_pwr_track_header_file(t, rfe_type: int) -> None:
    """phydm_hwconfig.c:513, 645-688, ODM_RTL8822B (type19 is commented out, :683-684). The para-file load before it
    (rtl8822b_phy.c:243-248) fails: rtw_load_phy_file lacks LOAD_RF_TXPWR_TRACK_PARA_FILE (os_intfs.c:866,
    hal_com_phycfg.c:5188-5189)."""
    cali_info = t.rf_calibrate_info
    if rfe_type == 0:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type0(cali_info)
    elif rfe_type == 1:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type1(cali_info)
    elif rfe_type == 2:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type2(cali_info)
    elif rfe_type == 3 or rfe_type == 5:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type3_type5(cali_info)
    elif rfe_type == 4:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type4(cali_info)
    elif rfe_type == 6:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type6(cali_info)
    elif rfe_type == 7:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type7(cali_info)
    elif rfe_type == 8:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type8(cali_info)
    elif rfe_type == 9:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type9(cali_info)
    elif rfe_type == 10:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type10(cali_info)
    elif rfe_type == 11:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type11(cali_info)
    elif rfe_type == 12:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type12(cali_info)
    elif rfe_type == 13:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type13(cali_info)
    elif rfe_type == 14:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type14(cali_info)
    elif rfe_type == 15:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type15(cali_info)
    elif rfe_type == 16:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type16(cali_info)
    elif rfe_type == 17:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type17(cali_info)
    elif rfe_type == 18:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack_type18(cali_info)
    else:
        txpowertrack_tbl.odm_read_and_config_mp_8822b_txpowertrack(cali_info)
