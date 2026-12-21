"""RTL8822BU DKMS chip identification: no hardware."""
from unittest.mock import MagicMock

import pytest

from wifit3.chips.rtl8822bu_dkms import chipid
from wifit3.chips.rtl8822bu_dkms.cal import BB_PATH_A, BB_PATH_AB
from wifit3.chips.rtl8822bu_dkms.constants import BIT_RF_TYPE_ID, RF_1T1R, RF_2T2R
from wifit3.chips.rtl8822bu_dkms.transport import Rtl8822buTransport


def test_undefined_chip_id_fails_after_both_reads():
    t = MagicMock()
    t.read8.side_effect = [0x0C, 0x30]          # CHIP_ID_HW_DEF_8188F, D-cut
    with pytest.raises(RuntimeError, match="CHIP_NOT_SUPPORT"):
        chipid.get_chip_info(t)
    assert [c.args for c in t.read8.call_args_list] == [(0xFC,), (0xF1,)]


def _transport_after_read_chip_version(sys_cfg1: int) -> Rtl8822buTransport:
    t = Rtl8822buTransport(MagicMock())
    t.read32 = MagicMock(side_effect=[sys_cfg1, 0, 0])
    t.version_id = chipid.read_chip_version(t)
    return t


def _rf_path_after_report(t: Rtl8822buTransport, mac_hidden_rpt: bytes) -> tuple:
    chipid.c2h_mac_hidden_rpt_hdl(t, mac_hidden_rpt)
    chipid.rtw_hal_rfpath_init(t)
    chipid.rtw_hal_runtime_trx_path_decision(t)
    return t.trx_path_bmp, t.rf_type, t.max_tx_cnt, t.txpath, t.rxpath, t.txpath_nss[0], t.PackageType


def test_zeroed_report_after_a_failed_fw_download_keeps_2t2r():
    t = _transport_after_read_chip_version(BIT_RF_TYPE_ID | 0x3000)
    # ant_num 0 makes both path limits 0, which rtw_restrict_trx_path_bmp_by_trx_num_lmt treats as no limit
    assert _rf_path_after_report(t, bytes(8)) == (0x33, RF_2T2R, 2, BB_PATH_AB, BB_PATH_AB, BB_PATH_A, 0)
    assert t.version_id.CUTVersion == 3


def test_report_with_one_antenna_restricts_to_path_a():
    t = _transport_after_read_chip_version(BIT_RF_TYPE_ID)
    rpt = bytes([0, 0, 0, 0, 7 << 4, 0, 1 << 5, 0])            # package_type 7, ant_num 1
    assert _rf_path_after_report(t, rpt) == (0x11, RF_1T1R, 1, BB_PATH_A, BB_PATH_A, BB_PATH_A, 7)


def test_1t1r_chip_version_restricts_to_path_a():
    t = _transport_after_read_chip_version(0)
    rpt = bytes([0, 0, 0, 0, 0, 0, 2 << 5, 0])                 # ant_num 2
    assert _rf_path_after_report(t, rpt) == (0x11, RF_1T1R, 1, BB_PATH_A, BB_PATH_A, BB_PATH_A, 0)
