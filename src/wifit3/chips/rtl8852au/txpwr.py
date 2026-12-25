"""TX power tables from the firmware elements (fw.c:12677-13190). Apart from firmware.py because phy.py, which reads
the tables, imports that module."""
import logging
import struct
from typing import Any, Iterator, NamedTuple

from .constants import (
    RTW89_2G_BW_NUM, RTW89_2G_CH_NUM, RTW89_5G_BW_NUM, RTW89_5G_CH_NUM, RTW89_BAND_NUM, RTW89_BF_NUM,
    RTW89_BYR_BW_NUM, RTW89_FW_ELEMENT_ID_TXPWR_BYRATE, RTW89_FW_ELEMENT_ID_TXPWR_LMT_2GHZ,
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_5GHZ, RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_2GHZ,
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_5GHZ, RTW89_NSS_HEDCM_NUM, RTW89_NSS_NUM, RTW89_NTX_NUM, RTW89_OFDMA_NUM,
    RTW89_RATE_CCK_NUM, RTW89_RATE_HEDCM_NUM,
    RTW89_RATE_OFDM_NUM, RTW89_REGD_NUM, RTW89_RS_CCK, RTW89_RS_HEDCM, RTW89_RS_LMT_NUM, RTW89_RS_MCS, RTW89_RS_OFDM,
    RTW89_RS_OFFSET, RTW89_RU_NUM, __RTW89_RATE_MCS_NUM, __RTW89_RATE_OFFSET_NUM,
)
from .state import (
    rtw89_dev, rtw89_rfe_parms, rtw89_txpwr_byrate, rtw89_txpwr_conf, rtw89_txpwr_rule_2ghz, rtw89_txpwr_rule_5ghz,
)

logger = logging.getLogger(__name__)

_BYRATE_ENTRY = struct.Struct("<5BI2B")     # struct rtw89_fw_txpwr_byrate_entry
_LMT_ENTRY = struct.Struct("<6Bb")          # struct rtw89_fw_txpwr_lmt_2ghz_entry and _5ghz_entry
_LMT_RU_ENTRY = struct.Struct("<4Bb")       # struct rtw89_fw_txpwr_lmt_ru_2ghz_entry and _5ghz_entry


class rtw89_rate_desc(NamedTuple):
    nss: int
    rs: int
    ofdma: int
    idx: int


def rtw89_phy_raw_byr_seek(head: rtw89_txpwr_byrate, desc: rtw89_rate_desc) -> tuple[list[int], int]:
    """phy.c:2487. Returns the array and index of the value, for the C's pointer to it."""
    if desc.rs == RTW89_RS_CCK:
        return head.cck, desc.idx
    if desc.rs == RTW89_RS_OFDM:
        return head.ofdm, desc.idx
    if desc.rs == RTW89_RS_MCS:
        return head.mcs[desc.ofdma][desc.nss], desc.idx
    if desc.rs == RTW89_RS_HEDCM:
        return head.hedcm[desc.ofdma][desc.nss], desc.idx
    if desc.rs == RTW89_RS_OFFSET:
        return head.offset, desc.idx
    logger.warning("unrecognized byr rs: %d", desc.rs)
    return head.trap, 0


def rtw89_for_each_in_txpwr_conf(entry: struct.Struct, conf: rtw89_txpwr_conf) -> Iterator[tuple[Any, ...]]:
    """With rtw89_txpwr_entcpy (core.h:5637) and __fw_txpwr_entry_acceptable (fw.c:12684): an entry shorter than the
    struct is zero-extended; a longer one is skipped unless the rest of it is zero."""
    for offset in range(0, len(conf.data), conf.ent_sz):
        cursor = conf.data[offset:offset + conf.ent_sz]
        if any(cursor[entry.size:]):
            continue
        yield entry.unpack(cursor[:entry.size].ljust(entry.size, b"\0"))


def fw_txpwr_byrate_entry_valid(band: int, nss: int, rs: int, shf: int, len: int, bw: int, ofdma: int) -> bool:
    if band >= RTW89_BAND_NUM or bw >= RTW89_BYR_BW_NUM:
        return False
    if rs == RTW89_RS_CCK:
        return shf + len <= RTW89_RATE_CCK_NUM
    if rs == RTW89_RS_OFDM:
        return shf + len <= RTW89_RATE_OFDM_NUM
    if rs == RTW89_RS_MCS:
        return shf + len <= __RTW89_RATE_MCS_NUM and nss < RTW89_NSS_NUM and ofdma < RTW89_OFDMA_NUM
    if rs == RTW89_RS_HEDCM:
        return shf + len <= RTW89_RATE_HEDCM_NUM and nss < RTW89_NSS_HEDCM_NUM and ofdma < RTW89_OFDMA_NUM
    if rs == RTW89_RS_OFFSET:
        return shf + len <= __RTW89_RATE_OFFSET_NUM
    return False


def rtw89_fw_load_txpwr_byrate(rtwdev: rtw89_dev) -> None:
    conf = rtwdev.rfe_data[RTW89_FW_ELEMENT_ID_TXPWR_BYRATE]
    for band, nss, rs, shf, len, data, bw, ofdma in rtw89_for_each_in_txpwr_conf(_BYRATE_ENTRY, conf):
        if not fw_txpwr_byrate_entry_valid(band, nss, rs, shf, len, bw, ofdma):
            continue
        byr_head = rtwdev.byr[band][bw]
        for i in range(len):
            byr, idx = rtw89_phy_raw_byr_seek(byr_head, rtw89_rate_desc(nss, rs, ofdma, shf + i))
            byr[idx] = (data & 0xFF ^ 0x80) - 0x80      # s8
            data >>= 8


def rtw89_fw_load_txpwr_lmt_2ghz(conf: rtw89_txpwr_conf) -> list[list[list[list[list[list[int]]]]]]:
    v_2ghz = [[[[[[0] * RTW89_2G_CH_NUM for _ in range(RTW89_REGD_NUM)] for _ in range(RTW89_BF_NUM)]
                for _ in range(RTW89_RS_LMT_NUM)] for _ in range(RTW89_NTX_NUM)] for _ in range(RTW89_2G_BW_NUM)]
    for bw, nt, rs, bf, regd, ch_idx, v in rtw89_for_each_in_txpwr_conf(_LMT_ENTRY, conf):
        if (bw < RTW89_2G_BW_NUM and nt < RTW89_NTX_NUM and rs < RTW89_RS_LMT_NUM and bf < RTW89_BF_NUM
                and regd < RTW89_REGD_NUM and ch_idx < RTW89_2G_CH_NUM):
            v_2ghz[bw][nt][rs][bf][regd][ch_idx] = v
    return v_2ghz


def rtw89_fw_load_txpwr_lmt_5ghz(conf: rtw89_txpwr_conf) -> list[list[list[list[list[list[int]]]]]]:
    v_5ghz = [[[[[[0] * RTW89_5G_CH_NUM for _ in range(RTW89_REGD_NUM)] for _ in range(RTW89_BF_NUM)]
                for _ in range(RTW89_RS_LMT_NUM)] for _ in range(RTW89_NTX_NUM)] for _ in range(RTW89_5G_BW_NUM)]
    for bw, nt, rs, bf, regd, ch_idx, v in rtw89_for_each_in_txpwr_conf(_LMT_ENTRY, conf):
        if (bw < RTW89_5G_BW_NUM and nt < RTW89_NTX_NUM and rs < RTW89_RS_LMT_NUM and bf < RTW89_BF_NUM
                and regd < RTW89_REGD_NUM and ch_idx < RTW89_5G_CH_NUM):
            v_5ghz[bw][nt][rs][bf][regd][ch_idx] = v
    return v_5ghz


def rtw89_fw_load_txpwr_lmt_ru_2ghz(conf: rtw89_txpwr_conf) -> list[list[list[list[int]]]]:
    v_ru_2ghz = [[[[0] * RTW89_2G_CH_NUM for _ in range(RTW89_REGD_NUM)] for _ in range(RTW89_NTX_NUM)]
                 for _ in range(RTW89_RU_NUM)]
    for ru, nt, regd, ch_idx, v in rtw89_for_each_in_txpwr_conf(_LMT_RU_ENTRY, conf):
        if ru < RTW89_RU_NUM and nt < RTW89_NTX_NUM and regd < RTW89_REGD_NUM and ch_idx < RTW89_2G_CH_NUM:
            v_ru_2ghz[ru][nt][regd][ch_idx] = v
    return v_ru_2ghz


def rtw89_fw_load_txpwr_lmt_ru_5ghz(conf: rtw89_txpwr_conf) -> list[list[list[list[int]]]]:
    v_ru_5ghz = [[[[0] * RTW89_5G_CH_NUM for _ in range(RTW89_REGD_NUM)] for _ in range(RTW89_NTX_NUM)]
                 for _ in range(RTW89_RU_NUM)]
    for ru, nt, regd, ch_idx, v in rtw89_for_each_in_txpwr_conf(_LMT_RU_ENTRY, conf):
        if ru < RTW89_RU_NUM and nt < RTW89_NTX_NUM and regd < RTW89_REGD_NUM and ch_idx < RTW89_5G_CH_NUM:
            v_ru_5ghz[ru][nt][regd][ch_idx] = v
    return v_ru_5ghz


def rtw89_load_rfe_data_from_fw(rtwdev: rtw89_dev) -> rtw89_rfe_parms:
    """rtw89_fw_recognize_elements fails without the limit tables, so none is missing here."""
    rfe_data = rtwdev.rfe_data
    return rtw89_rfe_parms(
        rule_2ghz=rtw89_txpwr_rule_2ghz(
            lmt=rtw89_fw_load_txpwr_lmt_2ghz(rfe_data[RTW89_FW_ELEMENT_ID_TXPWR_LMT_2GHZ]),
            lmt_ru=rtw89_fw_load_txpwr_lmt_ru_2ghz(rfe_data[RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_2GHZ])),
        rule_5ghz=rtw89_txpwr_rule_5ghz(
            lmt=rtw89_fw_load_txpwr_lmt_5ghz(rfe_data[RTW89_FW_ELEMENT_ID_TXPWR_LMT_5GHZ]),
            lmt_ru=rtw89_fw_load_txpwr_lmt_ru_5ghz(rfe_data[RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_5GHZ])))
