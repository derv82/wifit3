"""Firmware file, H2C commands and firmware download of the rtw89 driver (fw.c)."""
import errno
import logging
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, NamedTuple, Optional

from .bitfield import u32_encode_bits, u32_get_bits, u32_replace_bits
from .cam import rtw89_cam_fill_addr_cam_info, rtw89_cam_fill_bssid_cam_info
from .constants import (
    BTFC_SET, B_AX_BOOT_REASON_MASK, B_AX_CPU_CLK_EN, B_AX_DBG_SEL0, B_AX_DBG_SEL1, B_AX_FS_WDT_INT,
    B_AX_FS_WDT_INT_MSK, B_AX_FWDL_PATH_RDY, B_AX_H2CREG_TRIGGER, B_AX_H2C_PATH_RDY, B_AX_IDMEM_SHARE_MODE_RECORD_MASK,
    B_AX_IDMEM_SHARE_MODE_RECORD_VALID, B_AX_PLATFORM_EN, B_AX_SEL_0XC0_MASK, B_AX_WCPU_EN, B_AX_WCPU_FWDL_EN,
    B_AX_WCPU_FWDL_STS_MASK, CPU_LOCAL_BASE_ADDR, DELTA_SWINGIDX_SIZE, FORMATTED_MSSC, FORMATTED_MSSC_MASK,
    FWCMD_TYPE_H2C, FWDL_MSS_POOL_DEFKEYSETS_SIZE, FWDL_SECTION_CHKSUM_LEN, FWDL_SECTION_MAX_NUM,
    FWDL_SECTION_PER_PKT_LEN, FWDL_SECURITY_CHKSUM_LEN, FWDL_SECURITY_SECTION_TYPE, FWDL_SECURITY_SIGLEN,
    FWDL_WAIT_CNT_USB, FWSECTION_HDR_V1_W1_CHECKSUM, FWSECTION_HDR_V1_W1_SECTIONTYPE, FWSECTION_HDR_V1_W1_SEC_SIZE,
    FWSECTION_HDR_V1_W2_MSSC, FWSECTION_HDR_W1_CHECKSUM, FWSECTION_HDR_W1_SECTIONTYPE, FWSECTION_HDR_W1_SEC_SIZE,
    FWSECTION_HDR_W2_MSSC, FW_HDR_V1_W1_MAJOR_VERSION, FW_HDR_V1_W1_MINOR_VERSION, FW_HDR_V1_W1_SUBINDEX,
    FW_HDR_V1_W1_SUBVERSION, FW_HDR_V1_W2_COMMITID, FW_HDR_V1_W3_CMD_VERSERION, FW_HDR_V1_W5_HDR_SIZE,
    FW_HDR_V1_W6_DSP_CHKSUM, FW_HDR_V1_W6_SEC_NUM, FW_HDR_V1_W7_DYN_HDR, FW_HDR_V1_W7_IDMEM_SHARE_MODE,
    FW_HDR_V1_W7_PART_SIZE, FW_HDR_W1_MAJOR_VERSION, FW_HDR_W1_MINOR_VERSION, FW_HDR_W1_SUBINDEX, FW_HDR_W1_SUBVERSION,
    FW_HDR_W2_COMMITID, FW_HDR_W3_HDR_VER, FW_HDR_W3_LEN, FW_HDR_W6_SEC_NUM, FW_HDR_W7_CMD_VERSERION, FW_HDR_W7_DYN_HDR,
    FW_HDR_W7_IDMEM_SHARE_MODE, FW_HDR_W7_PART_SIZE, FW_PROG_CNTR_DBG_SEL, H2C_CAT_MAC, H2C_CAT_OUTSRC, H2C_CL_FW_INFO,
    H2C_CL_MAC_ADDR_CAM_UPDATE, H2C_CL_MAC_FR_EXCHG, H2C_CL_MAC_FWDL, H2C_CL_MAC_FW_OFLD, H2C_CL_MAC_MEDIA_RPT,
    H2C_CL_OUTSRC_RF_REG_A, H2C_CL_OUTSRC_RF_REG_B, H2C_FUNC_LOG_CFG, H2C_FUNC_MAC_ADDR_CAM_UPD, H2C_FUNC_MAC_FWHDR_DL,
    H2C_FUNC_MAC_FWROLE_MAINTAIN, H2C_FUNC_MAC_JOININFO, H2C_FUNC_MAC_MACID_PAUSE, H2C_FUNC_OFLD_CFG, H2C_HDR_CAT,
    H2C_HDR_CLASS, H2C_HDR_DEL_TYPE, H2C_HDR_DONE_ACK, H2C_HDR_FUNC, H2C_HDR_H2C_SEQ, H2C_HDR_REC_ACK,
    H2C_HDR_TOTAL_LEN, H2C_HEADER_LEN, H2C_LEN_CXDRVHDR, MAC_DBG_SEL, MSS_POOL_RMP_TBL_BITMASK, RF_AB, RF_PATH_A,
    RF_PATH_B, RTW89_C2HREG_HDR_FUNC_MASK, RTW89_C2HREG_MAX, RTW89_C2H_FW_FORMATTED_LOG_MIN_LEN,
    RTW89_C2H_FW_LOG_SIGNATURE, RTW89_C2H_HEADER_LEN, RTW89_C2H_TIMEOUT_USB, RTW89_DEFAULT_NEEDED_FW_TXPWR_TRK_2GHZ,
    RTW89_DEFAULT_NEEDED_FW_TXPWR_TRK_5GHZ, RTW89_FLAG_FW_RDY, RTW89_FWCMD_C2HREG_FUNC_NULL, RTW89_FWDL_CHECKSUM_FAIL,
    RTW89_FWDL_CV_NOT_MATCH, RTW89_FWDL_INITIAL_STATE, RTW89_FWDL_SECURITY_FAIL, RTW89_FWDL_WCPU_FW_INIT_RDY,
    RTW89_FW_ELEMENT_ALIGN, RTW89_FW_ELEMENT_ID_AFE_PWR_SEQ, RTW89_FW_ELEMENT_ID_BB_REG, RTW89_FW_ELEMENT_ID_RADIO_A,
    RTW89_FW_ELEMENT_ID_RADIO_B, RTW89_FW_ELEMENT_ID_RF_NCTL, RTW89_FW_ELEMENT_ID_TXPWR_BYRATE,
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_2GHZ, RTW89_FW_ELEMENT_ID_TXPWR_LMT_5GHZ, RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_2GHZ,
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_5GHZ, RTW89_FW_ELEMENT_ID_TXPWR_TRK, RTW89_FW_LOG_LEVEL_C2H,
    RTW89_FW_LOG_LEVEL_LOUD, RTW89_FW_MSS_DEV_TYPE_FWSEC_DEF, RTW89_FW_NORMAL, RTW89_H2CREG_HDR_FUNC_MASK,
    RTW89_H2CREG_HDR_LEN, RTW89_H2CREG_HDR_LEN_MASK, RTW89_H2CREG_MAX, RTW89_H2C_CXINIT_ANT_INFO_BTG_POS,
    RTW89_H2C_CXINIT_ANT_INFO_DIVERSITY, RTW89_H2C_CXINIT_ANT_INFO_POS, RTW89_H2C_CXINIT_ANT_INFO_STREAM_CNT,
    RTW89_H2C_CXINIT_INFO_BT_ONLY, RTW89_H2C_CXINIT_INFO_CX_OTHER, RTW89_H2C_CXINIT_INFO_DBCC_EN,
    RTW89_H2C_CXINIT_INFO_WL_INITOK, RTW89_H2C_CXINIT_INFO_WL_ONLY, RTW89_H2C_CXINIT_MOD_INFO_BT_POS,
    RTW89_H2C_CXINIT_MOD_INFO_BT_SOLO, RTW89_H2C_CXINIT_MOD_INFO_SW_TYPE, RTW89_H2C_CXINIT_MOD_INFO_WA_TYPE,
    RTW89_H2C_JOININFO_W0_BAND, RTW89_H2C_JOININFO_W0_MACID, RTW89_H2C_JOININFO_W0_NET_TYPE, RTW89_H2C_JOININFO_W0_OP,
    RTW89_H2C_JOININFO_W0_PORT_ID, RTW89_H2C_JOININFO_W0_SELF_ROLE, RTW89_H2C_JOININFO_W0_WIFI_ROLE,
    RTW89_H2C_RF_PAGE_SIZE, RTW89_H2C_ROLE_MAINTAIN_W0_BAND, RTW89_H2C_ROLE_MAINTAIN_W0_MACID,
    RTW89_H2C_ROLE_MAINTAIN_W0_PORT, RTW89_H2C_ROLE_MAINTAIN_W0_SELF_ROLE, RTW89_H2C_ROLE_MAINTAIN_W0_UPD_MODE,
    RTW89_H2C_ROLE_MAINTAIN_W0_WIFI_ROLE, RTW89_MAC_0, RTW89_MFW_SIG, RTW89_PORT_NUM, RTW89_TXPWR_CONF_DFLT_RFE_TYPE,
    R_AX_BOOT_DBG, R_AX_BOOT_REASON, R_AX_DBG_CTRL, R_AX_DBG_PORT_SEL, R_AX_FILTER_MODEL_ADDR, R_AX_HALT_C2H,
    R_AX_HALT_C2H_CTRL, R_AX_HALT_H2C, R_AX_HALT_H2C_CTRL, R_AX_INDIR_ACCESS_ENTRY, R_AX_PLATFORM_ENABLE,
    R_AX_SYS_CLK_CTRL, R_AX_SYS_STATUS1, R_AX_UDM1, R_AX_UDM2, R_AX_WCPU_FW_CTRL, R_AX_WDT_CTRL, R_AX_WDT_STATUS,
    SET_DRV_INFO, WDT_CTRL_ALL_DIS, __RTW89_FW_ELEMENT_ID_INTL_TRANSITION, __RTW89_FW_TXPWR_TRK_TYPE_2GHZ_MAX,
    __RTW89_FW_TXPWR_TRK_TYPE_2GHZ_START, __RTW89_FW_TXPWR_TRK_TYPE_5GHZ_MAX, __RTW89_FW_TXPWR_TRK_TYPE_5GHZ_START,
    __RTW89_FW_TXPWR_TRK_TYPE_6GHZ_MAX, __RTW89_FW_TXPWR_TRK_TYPE_6GHZ_START,
)
from .iopoll import read_poll_timeout, read_poll_timeout_atomic
from .state import (
    RTW89_FW_SUIT_VER_CODE, rtw89_dev, rtw89_fw_c2h_attr, rtw89_fw_suit, rtw89_fw_txpwr_track_cfg, rtw89_phy_table,
    rtw89_txpwr_conf, rtw89_vif_link,
)
from .tables import fw_feat_tbl, rtw89_btc_ver_defs, rtw89_chip_info
from .tx import rtw89_h2c_tx

logger = logging.getLogger(__name__)

_ASSETS = Path(__file__).resolve().parent / "assets"

_MFW_HDR = struct.Struct("<BB2x4B8x")       # struct rtw89_mfw_hdr: sig, fw_nr, ver
_MFW_INFO = struct.Struct("<BBBxII4x")      # struct rtw89_mfw_info
_FW_HDR = struct.Struct("<8I")              # struct rtw89_fw_hdr, and w0-w7 of struct rtw89_fw_hdr_v1
_SIZEOF_FW_HDR_V1 = 48                      # sizeof(struct rtw89_fw_hdr_v1)
_FW_HDR_SECTION = struct.Struct("<4I")      # struct rtw89_fw_hdr_section and struct rtw89_fw_hdr_section_v1
_FW_ELEMENT_HDR = struct.Struct("<II4sH10x8s")  # struct rtw89_fw_element_hdr
_REG2_DEF = struct.Struct("<II")            # struct rtw89_reg2_def
_DELTA_SWINGIDX = struct.Struct(f"{DELTA_SWINGIDX_SIZE}b")
_H2C_CXINIT = struct.Struct("<12B2x")      # struct rtw89_h2c_cxinit
_CXDRVINFO_CTRL = struct.Struct("<BBI")     # struct rtw89_h2c_cxhdr, then the RTW89_SET_FWCMD_CXCTRL_* word
_CXDRVINFO_ROLE = struct.Struct("<4B2x")     # struct rtw89_h2c_cxhdr, then connect_cnt, link_mode and the role map
_FWCMD_HDR = struct.Struct("<2I")           # struct fwcmd_hdr
# struct rtw89_fw_mss_pool_hdr: signature, key_raw_offset, defen, rmpfmt, mssdev_max, keypair_num, msscust_max,
# msskey_num_max
_FW_MSS_POOL_HDR = struct.Struct("<8s4xIB3xBBHHH4x")

mss_signature = b"MSSKPOOL"


class rtw89_mfw_info(NamedTuple):
    cv: int
    type: int
    mp: int
    shift: int
    size: int


@dataclass
class rtw89_fw_h2c_rf_reg_info:
    """rtw89_phy_config_rf_h2c: the C's pages in a row; its length is the C's curr_idx."""
    rf_path: int
    rtw89_phy_config_rf_h2c: list[int] = field(default_factory=list)


@dataclass
class rtw89_fw_hdr_section_info:
    """addr and key_addr are offsets into the suit."""
    type: int
    len: int
    mssc: int
    addr: int
    ignore: bool = False
    key_addr: int = 0
    key_len: int = 0
    key_idx: int = 0


@dataclass
class rtw89_fw_bin_info:
    section_num: int = 0
    part_size: int = 0
    hdr_len: int = 0
    dynamic_hdr_en: bool = False
    dynamic_hdr_len: int = 0
    idmem_share_mode: int = 0
    dsp_checksum: bool = False
    secure_section_exist: bool = False
    section_info: list[rtw89_fw_hdr_section_info] = field(default_factory=list)


def rtw89_fw_get_filename(fw_basename: str, fw_format: int) -> str:
    if fw_format <= 0:
        return f"{fw_basename}.bin"
    return f"{fw_basename}-{fw_format}.bin"


def rtw89_early_fw_feature_recognize(chip: rtw89_chip_info) -> tuple[Optional[bytes], int]:
    """The firmware file and its fw_format. The early feature bits only pick mac80211 ops (core.c:7766-7802)."""
    for fw_format in range(chip.fw_def.fw_format_max, -1, -1):
        fw_name = rtw89_fw_get_filename(chip.fw_def.fw_basename, fw_format)
        try:
            firmware = (_ASSETS / Path(fw_name).name).read_bytes()
        except FileNotFoundError:
            continue
        logger.info("loaded firmware %s", fw_name)
        return firmware, fw_format
    logger.error("failed to early request firmware")
    return None, -1


def rtw89_wait_firmware_completion(rtwdev: rtw89_dev) -> int:
    """rtw89_alloc_ieee80211_hw has already loaded the file, so there is no completion to wait for."""
    if rtwdev.fw.req.firmware is None:
        return -errno.EINVAL
    return 0


def rtw89_mfw_get_hdr_ptr(firmware: bytes) -> Optional[int]:
    """The header's fw_nr, or None if the file isn't in the multi-firmware format."""
    if _MFW_HDR.size > len(firmware):
        return None
    sig, fw_nr, *_ver = _MFW_HDR.unpack_from(firmware)
    if sig != RTW89_MFW_SIG:
        return None
    return fw_nr


def rtw89_mfw_validate_hdr(firmware: bytes, fw_nr: int) -> int:
    if fw_nr == 0:
        logger.error("mfw header has no fw entry")
        return -errno.ENOENT
    if _MFW_HDR.size + fw_nr * _MFW_INFO.size > len(firmware):
        logger.error("mfw header out of address")
        return -errno.EFAULT
    return 0


def rtw89_mfw_recognize(rtwdev: rtw89_dev, type: int, fw_suit: rtw89_fw_suit) -> int:
    """fw_suit.data is a copy, so rtw89_fw_suit_data_dup_if_needed (fw.c:176) has nothing to do."""
    firmware = rtwdev.fw.req.firmware
    fw_nr = rtw89_mfw_get_hdr_ptr(firmware)
    if fw_nr is None:
        logger.debug("use legacy firmware")
        if type != RTW89_FW_NORMAL:
            return -errno.EINVAL
        fw_suit.data = firmware
        return 0

    ret = rtw89_mfw_validate_hdr(firmware, fw_nr)
    if ret:
        return ret

    mfw_info = None
    for i in range(fw_nr):
        tmp = rtw89_mfw_info(*_MFW_INFO.unpack_from(firmware, _MFW_HDR.size + i * _MFW_INFO.size))
        if tmp.type != type:
            continue
        # The versions are not in order in the file: take the closest one at or below the chip's.
        if tmp.cv <= rtwdev.hal.cv and not tmp.mp:
            if mfw_info is None or mfw_info.cv < tmp.cv:
                mfw_info = tmp
    if mfw_info is None:
        logger.error("no suitable firmware found")
        return -errno.ENOENT

    if mfw_info.shift + mfw_info.size > len(firmware):
        logger.error("fw_suit %d out of address", type)
        return -errno.EFAULT
    fw_suit.data = firmware[mfw_info.shift:mfw_info.shift + mfw_info.size]
    return 0


def rtw89_fw_update_ver_v0(fw_suit: rtw89_fw_suit, hdr: tuple[int, ...]) -> None:
    fw_suit.major_ver = u32_get_bits(hdr[1], FW_HDR_W1_MAJOR_VERSION)
    fw_suit.minor_ver = u32_get_bits(hdr[1], FW_HDR_W1_MINOR_VERSION)
    fw_suit.sub_ver = u32_get_bits(hdr[1], FW_HDR_W1_SUBVERSION)
    fw_suit.sub_idex = u32_get_bits(hdr[1], FW_HDR_W1_SUBINDEX)
    fw_suit.commitid = u32_get_bits(hdr[2], FW_HDR_W2_COMMITID)
    fw_suit.cmd_ver = u32_get_bits(hdr[7], FW_HDR_W7_CMD_VERSERION)


def rtw89_fw_update_ver_v1(fw_suit: rtw89_fw_suit, hdr: tuple[int, ...]) -> None:
    fw_suit.major_ver = u32_get_bits(hdr[1], FW_HDR_V1_W1_MAJOR_VERSION)
    fw_suit.minor_ver = u32_get_bits(hdr[1], FW_HDR_V1_W1_MINOR_VERSION)
    fw_suit.sub_ver = u32_get_bits(hdr[1], FW_HDR_V1_W1_SUBVERSION)
    fw_suit.sub_idex = u32_get_bits(hdr[1], FW_HDR_V1_W1_SUBINDEX)
    fw_suit.commitid = u32_get_bits(hdr[2], FW_HDR_V1_W2_COMMITID)
    # The C applies the W3 mask to w7 (fw.c:812).
    fw_suit.cmd_ver = u32_get_bits(hdr[7], FW_HDR_V1_W3_CMD_VERSERION)


def rtw89_fw_update_ver(type: int, fw_suit: rtw89_fw_suit) -> int:
    """The build date is left out: nothing reads it."""
    hdr = _FW_HDR.unpack_from(fw_suit.data)
    fw_suit.type = type
    fw_suit.hdr_ver = u32_get_bits(hdr[3], FW_HDR_W3_HDR_VER)
    if fw_suit.hdr_ver == 0:
        rtw89_fw_update_ver_v0(fw_suit, hdr)
    elif fw_suit.hdr_ver == 1:
        rtw89_fw_update_ver_v1(fw_suit, hdr)
    else:
        logger.error("Unknown firmware header version %u", fw_suit.hdr_ver)
        return -errno.ENOENT
    logger.info("Firmware version %u.%u.%u.%u (%08x), cmd version %u, type %u", fw_suit.major_ver,
                fw_suit.minor_ver, fw_suit.sub_ver, fw_suit.sub_idex, fw_suit.commitid, fw_suit.cmd_ver, type)
    return 0


def rtw89_fw_recognize_features(rtwdev: rtw89_dev) -> None:
    """With rtw89_fw_iterate_feature_cfg (fw.c:1051)."""
    suit_ver_code = RTW89_FW_SUIT_VER_CODE(rtwdev.fw.normal)
    for ent in fw_feat_tbl:
        if ent.chip_id != rtwdev.chip.chip_id or not ent.cond(suit_ver_code, ent.ver_code):
            continue
        if ent.disable:
            rtwdev.fw.feature_map -= set(range(ent.feature, ent.feature + ent.size))
        else:
            rtwdev.fw.feature_map.add(ent.feature)


def rtw89_coex_recognize_ver(rtwdev: rtw89_dev) -> None:
    """coex.c:14445; here because coex.py imports this module. The default row (coex.c:362) has chip_id 0 (RTL8852A) and
    version 0, so a row always matches."""
    suit_ver_code = RTW89_FW_SUIT_VER_CODE(rtwdev.fw.normal)
    rtwdev.btc.ver = next(ver for ver in rtw89_btc_ver_defs if suit_ver_code >= ver.fw_ver_code)
    logger.debug("[BTC] use version def 0x%08x", rtwdev.btc.ver.fw_ver_code)


def rtw89_fw_recognize(rtwdev: rtw89_dev) -> int:
    """Only the NORMAL suit: the C reads the WOWLAN one for WoWLAN and the LOGFMT one for debugfs. The 8852A
    has no CE or B firmware (rtw8852a.c:2359-2361) and no minimum version (rtw8852au.c:34)."""
    fw_suit = rtwdev.fw.normal
    ret = rtw89_mfw_recognize(rtwdev, RTW89_FW_NORMAL, fw_suit)
    if ret:
        return ret
    ret = rtw89_fw_update_ver(RTW89_FW_NORMAL, fw_suit)
    if ret:
        return ret
    rtw89_fw_recognize_features(rtwdev)
    rtw89_coex_recognize_ver(rtwdev)
    return 0


class rtw89_fw_element_hdr(NamedTuple):
    """u: the 8 bytes each member of the C's union starts with. contents: the size bytes after them."""
    id: int
    size: int
    ver: bytes
    aid: int
    u: bytes
    contents: bytes


def rtw89_mfw_get_size(rtwdev: rtw89_dev) -> int:
    """The end of the last suit in the file; the elements follow it. rtw89_fw_recognize has validated the header."""
    firmware = rtwdev.fw.req.firmware
    fw_nr = rtw89_mfw_get_hdr_ptr(firmware)
    if fw_nr is None:
        logger.warning("not mfw format")
        return 0
    mfw_info = rtw89_mfw_info(*_MFW_INFO.unpack_from(firmware, _MFW_HDR.size + (fw_nr - 1) * _MFW_INFO.size))
    return mfw_info.shift + mfw_info.size


def rtw89_build_phy_tbl_from_elm(rtwdev: rtw89_dev, elm: rtw89_fw_element_hdr, rf_path: int) -> int:
    elm_info = rtwdev.fw.elm_info
    idx = elm.u[0]
    if elm.id == RTW89_FW_ELEMENT_ID_BB_REG:
        existing = elm_info.bb_tbl
    elif elm.id in (RTW89_FW_ELEMENT_ID_RADIO_A, RTW89_FW_ELEMENT_ID_RADIO_B):
        existing = elm_info.rf_radio[idx]
    elif elm.id == RTW89_FW_ELEMENT_ID_RF_NCTL:
        existing = elm_info.rf_nctl
    else:
        return -errno.ENOENT

    if elm.aid and elm.aid != rtwdev.hal.aid:
        return 1
    if existing is not None:
        return 1

    n_regs = elm.size // _REG2_DEF.size
    tbl = rtw89_phy_table(list(_REG2_DEF.iter_unpack(elm.contents[:n_regs * _REG2_DEF.size])), rf_path)

    if elm.id == RTW89_FW_ELEMENT_ID_BB_REG:
        elm_info.bb_tbl = tbl
    elif elm.id == RTW89_FW_ELEMENT_ID_RF_NCTL:
        elm_info.rf_nctl = tbl
    else:
        elm_info.rf_radio[idx] = tbl
    return 0


def rtw89_fw_recognize_txpwr_from_elm(rtwdev: rtw89_dev, elm: rtw89_fw_element_hdr, _arg: int) -> int:
    rfe_type, ent_sz = elm.u[2:4]
    num_ents = int.from_bytes(elm.u[4:], "little")

    if elm.aid and elm.aid != rtwdev.hal.aid:
        return 1

    conf = rtwdev.rfe_data.get(elm.id)
    # The last element for the card's RFE type wins; the default one is taken while there is none.
    if rfe_type == rtwdev.efuse.rfe_type or rfe_type == RTW89_TXPWR_CONF_DFLT_RFE_TYPE and (
            conf is None or conf.rfe_type == RTW89_TXPWR_CONF_DFLT_RFE_TYPE):
        logger.debug("take txpwr element ID %u RFE %u", elm.id, rfe_type)
        rtwdev.rfe_data[elm.id] = rtw89_txpwr_conf(rfe_type, ent_sz, elm.contents[:num_ents * ent_sz])
        return 0

    logger.debug("skip txpwr element ID %u RFE %u", elm.id, rfe_type)
    # 0 in the C (fw.c:1317), which then uses the compiled table: here the element counts as missing.
    return 1


def rtw89_build_txpwr_trk_tbl_from_elm(rtwdev: rtw89_dev, elm: rtw89_fw_element_hdr, _arg: int) -> int:
    if elm.aid and elm.aid != rtwdev.hal.aid:
        return 1

    # support_bands of the 8852A: 2 and 5 GHz (rtw8852a.c:2410).
    needed_bitmap = RTW89_DEFAULT_NEEDED_FW_TXPWR_TRK_5GHZ | RTW89_DEFAULT_NEEDED_FW_TXPWR_TRK_2GHZ
    bitmap = int.from_bytes(elm.u[:4], "little")
    if bitmap & needed_bitmap != needed_bitmap:
        logger.warning("needed txpwr trk bitmap %08x but %08x", needed_bitmap, bitmap)
        return -errno.ENOENT

    contents = list(_DELTA_SWINGIDX.iter_unpack(elm.contents[:elm.size // DELTA_SWINGIDX_SIZE * DELTA_SWINGIDX_SIZE]))
    txpwr_trk = rtw89_fw_txpwr_track_cfg()
    offset = 0
    for type in range(bitmap.bit_length()):
        if not bitmap & 1 << type:
            continue
        if __RTW89_FW_TXPWR_TRK_TYPE_6GHZ_START <= type <= __RTW89_FW_TXPWR_TRK_TYPE_6GHZ_MAX:
            subband = 4
        elif __RTW89_FW_TXPWR_TRK_TYPE_5GHZ_START <= type <= __RTW89_FW_TXPWR_TRK_TYPE_5GHZ_MAX:
            subband = 3
        elif __RTW89_FW_TXPWR_TRK_TYPE_2GHZ_START <= type <= __RTW89_FW_TXPWR_TRK_TYPE_2GHZ_MAX:
            subband = 1
        else:
            break

        txpwr_trk.delta[type] = contents[offset:offset + subband]
        offset += subband
        if offset * DELTA_SWINGIDX_SIZE > elm.size:
            logger.warning("unexpected txpwr trk offset %d over size %d", offset, elm.size)
            rtwdev.fw.elm_info.txpwr_trk = None
            return -errno.EFAULT

    rtwdev.fw.elm_info.txpwr_trk = txpwr_trk
    return 0


def rtw89_build_afe_pwr_seq_from_elm(rtwdev: rtw89_dev, elm: rtw89_fw_element_hdr, _arg: int) -> int:
    rtwdev.fw.elm_info.afe = elm.contents
    return 0


class rtw89_fw_element_handler(NamedTuple):
    """arg: the RF path of a radio table. fn returns 0, -errno, or 1 to ignore the element."""
    fn: Callable[[rtw89_dev, rtw89_fw_element_hdr, int], int]
    arg: int
    name: Optional[str]


# Handlers left out, none of whose data an 8852A reads: BB_GAIN, BBMCU (bbmcu_nr 0), RADIO_C / _D (2 RF paths), the
# 6 GHz, TXPWR_DA and TX_SHAPE tables (see rtw89_rfe_parms), RFKLOG_FMT and DIAG_MAC (debug prints), TX_COMP (8922D).
# REGD: wifit3 has no regulatory domain.
__fw_element_handlers = {
    RTW89_FW_ELEMENT_ID_BB_REG: rtw89_fw_element_handler(rtw89_build_phy_tbl_from_elm, 0, "BB"),
    RTW89_FW_ELEMENT_ID_RADIO_A: rtw89_fw_element_handler(rtw89_build_phy_tbl_from_elm, RF_PATH_A, "radio A"),
    RTW89_FW_ELEMENT_ID_RADIO_B: rtw89_fw_element_handler(rtw89_build_phy_tbl_from_elm, RF_PATH_B, None),
    RTW89_FW_ELEMENT_ID_RF_NCTL: rtw89_fw_element_handler(rtw89_build_phy_tbl_from_elm, 0, "NCTL"),
    RTW89_FW_ELEMENT_ID_TXPWR_BYRATE: rtw89_fw_element_handler(rtw89_fw_recognize_txpwr_from_elm, 0, "TXPWR"),
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_2GHZ: rtw89_fw_element_handler(rtw89_fw_recognize_txpwr_from_elm, 0, None),
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_5GHZ: rtw89_fw_element_handler(rtw89_fw_recognize_txpwr_from_elm, 0, None),
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_2GHZ: rtw89_fw_element_handler(rtw89_fw_recognize_txpwr_from_elm, 0, None),
    RTW89_FW_ELEMENT_ID_TXPWR_LMT_RU_5GHZ: rtw89_fw_element_handler(rtw89_fw_recognize_txpwr_from_elm, 0, None),
    RTW89_FW_ELEMENT_ID_TXPWR_TRK: rtw89_fw_element_handler(rtw89_build_txpwr_trk_tbl_from_elm, 0, "PWR_TRK"),
    RTW89_FW_ELEMENT_ID_AFE_PWR_SEQ: rtw89_fw_element_handler(rtw89_build_afe_pwr_seq_from_elm, 0, "AFE"),
}


def ALIGN(x: int, a: int) -> int:
    return (x + a - 1) & ~(a - 1)


def __rtw89_fw_recognize_elements(rtwdev: rtw89_dev, firmware: bytes, offset: int,
                                  unrecognized_elements: int) -> tuple[int, int]:
    """Returns (0 or -errno, unrecognized_elements)."""
    while offset + _FW_ELEMENT_HDR.size < len(firmware):
        id, size, ver, aid, u = _FW_ELEMENT_HDR.unpack_from(firmware, offset)
        if offset + size >= len(firmware):
            logger.warning("firmware element size exceeds")
            break
        contents = offset + _FW_ELEMENT_HDR.size
        offset = ALIGN(contents + size, RTW89_FW_ELEMENT_ALIGN)

        handler = __fw_element_handlers.get(id)
        if handler is None:
            continue
        hdr = rtw89_fw_element_hdr(id, size, ver, aid, u, firmware[contents:contents + size])
        ret = handler.fn(rtwdev, hdr, handler.arg)
        if ret == 1:
            continue
        if ret:
            return ret, unrecognized_elements

        if handler.name:
            logger.info("Firmware element %s version: %s", handler.name, ver.hex(" "))
        unrecognized_elements &= ~(1 << id)
    return 0, unrecognized_elements


def rtw89_fw_recognize_elements(rtwdev: rtw89_dev) -> int:
    """No board_elm.bin, so no skipped elements: the 8852AU has no board (rtw8852au.c:35)."""
    unrecognized_elements = rtwdev.chip.needed_fw_elms & ~(1 << __RTW89_FW_ELEMENT_ID_INTL_TRANSITION)

    offset = ALIGN(rtw89_mfw_get_size(rtwdev), RTW89_FW_ELEMENT_ALIGN)
    if offset == 0:
        return -errno.EINVAL

    ret, unrecognized_elements = __rtw89_fw_recognize_elements(rtwdev, rtwdev.fw.req.firmware, offset,
                                                               unrecognized_elements)
    if ret:
        return ret

    if unrecognized_elements:
        # The C carries on (fw.c:1823, INTL_TRANSITION) with the tables compiled into rtw8852a_table.c. They aren't
        # ported: rtw8852a_fw-1.bin 0.13.36.2 has every needed element, each with aid 0 and rfe_type 0, which any
        # 8852A takes.
        logger.error("Firmware elements 0x%08x are unrecognized", unrecognized_elements)
        return -errno.ENOENT
    return 0


def rtw89_fw_hdr_parser_v0(rtwdev: rtw89_dev, fw: bytes, info: rtw89_fw_bin_info) -> int:
    if len(fw) < _FW_HDR.size:
        logger.error("[ERR]fw header truncated")
        return -errno.EINVAL
    fw_hdr = _FW_HDR.unpack_from(fw)

    info.section_num = u32_get_bits(fw_hdr[6], FW_HDR_W6_SEC_NUM)
    if not info.section_num or info.section_num > FWDL_SECTION_MAX_NUM:
        logger.error("[ERR]invalid fw section num %u", info.section_num)
        return -errno.EINVAL

    base_hdr_len = _FW_HDR.size + info.section_num * _FW_HDR_SECTION.size
    if base_hdr_len > len(fw):
        logger.error("[ERR]fw header truncated")
        return -errno.EINVAL

    info.dynamic_hdr_en = bool(u32_get_bits(fw_hdr[7], FW_HDR_W7_DYN_HDR))
    info.idmem_share_mode = u32_get_bits(fw_hdr[7], FW_HDR_W7_IDMEM_SHARE_MODE)
    info.part_size = FWDL_SECTION_PER_PKT_LEN

    if info.dynamic_hdr_en:
        info.hdr_len = u32_get_bits(fw_hdr[3], FW_HDR_W3_LEN)
        info.dynamic_hdr_len = info.hdr_len - base_hdr_len
        if int.from_bytes(fw[base_hdr_len:base_hdr_len + 4], "little") != info.dynamic_hdr_len:
            logger.error("[ERR]invalid fw dynamic header len")
            return -errno.EINVAL
    else:
        info.hdr_len = base_hdr_len
        info.dynamic_hdr_len = 0

    bin = info.hdr_len
    for i in range(info.section_num):
        _w0, w1, w2, _w3 = _FW_HDR_SECTION.unpack_from(fw, _FW_HDR.size + i * _FW_HDR_SECTION.size)
        section_info = rtw89_fw_hdr_section_info(type=u32_get_bits(w1, FWSECTION_HDR_W1_SECTIONTYPE),
                                                 len=u32_get_bits(w1, FWSECTION_HDR_W1_SEC_SIZE), mssc=0, addr=bin)
        if w1 & FWSECTION_HDR_W1_CHECKSUM:
            section_info.len += FWDL_SECTION_CHKSUM_LEN

        mssc_len = 0
        if section_info.type == FWDL_SECURITY_SECTION_TYPE:
            section_info.mssc = u32_get_bits(w2, FWSECTION_HDR_W2_MSSC)
            ret, mssc_len = __parse_security_section(rtwdev, fw, info, section_info)
            if ret:
                return ret

        logger.debug("section[%d] mssc_len=%d %s", i, mssc_len, section_info)
        info.section_info.append(section_info)
        bin += section_info.len + mssc_len

    if len(fw) != bin:
        logger.error("[ERR]fw bin size")
        return -errno.EINVAL
    return 0


def __get_mssc_key_idx(rtwdev: rtw89_dev, defen: int, msskey_num_max: int, msscust_max: int,
                       rmp_tbl: bytes) -> tuple[int, int]:
    """Returns (0 or -errno, key_idx)."""
    sec = rtwdev.fw.sec
    if sec.mss_dev_type == RTW89_FW_MSS_DEV_TYPE_FWSEC_DEF:
        if not defen:
            return -errno.ENOENT, 0
        mss_sel_idx = sec.mss_cust_idx * msskey_num_max + sec.mss_key_num
    else:
        mss_sel_idx = FWDL_MSS_POOL_DEFKEYSETS_SIZE << 3 if defen else 0
        mss_sel_idx += (sec.mss_dev_type * msskey_num_max * msscust_max + sec.mss_cust_idx * msskey_num_max
                        + sec.mss_key_num)

    sel_byte_idx = mss_sel_idx >> 3
    sel_bit_idx = mss_sel_idx & 0x7
    if sel_byte_idx >= len(rmp_tbl):
        return -errno.EFAULT, 0
    if not rmp_tbl[sel_byte_idx] & 1 << sel_bit_idx:
        return -errno.ENOENT, 0

    key_idx = (rmp_tbl[sel_byte_idx] & ((1 << sel_bit_idx) - 1)).bit_count()
    key_idx += sum(byte.bit_count() for byte in rmp_tbl[:sel_byte_idx])
    return 0, key_idx


def __parse_formatted_mssc(rtwdev: rtw89_dev, fw: bytes, info: rtw89_fw_bin_info,
                           section_info: rtw89_fw_hdr_section_info) -> tuple[int, int]:
    """Returns (0 or -errno, mssc_len)."""
    mss_hdr = section_info.addr + section_info.len
    (signature, key_raw_offset, defen, rmpfmt, mssdev_max, keypair_num, msscust_max,
     msskey_num_max) = _FW_MSS_POOL_HDR.unpack_from(fw, mss_hdr)
    if signature != mss_signature:
        logger.error("[ERR] wrong MSS signature")
        return -errno.ENOENT, 0

    if rmpfmt != MSS_POOL_RMP_TBL_BITMASK:
        logger.error("[ERR] MSS Key Pool Remap Table Format Unsupported:%X", rmpfmt)
        return -errno.EINVAL, 0
    rmp_tbl_size = (msskey_num_max * msscust_max * mssdev_max) >> 3
    if defen:
        rmp_tbl_size += FWDL_MSS_POOL_DEFKEYSETS_SIZE
    if rmp_tbl_size + _FW_MSS_POOL_HDR.size != key_raw_offset:
        logger.error("[ERR] MSS Key Pool Format Error:0x%X + 0x%X != 0x%X", rmp_tbl_size, _FW_MSS_POOL_HDR.size,
                     key_raw_offset)
        return -errno.EINVAL, 0

    # union rtw89_fw_section_mssc_content: sb_sel_ver at 58, key_sign_len at 60.
    key_sign_len = int.from_bytes(fw[section_info.addr + 60:section_info.addr + 62], "little") >> 2
    if not key_sign_len:
        key_sign_len = 512
    if info.dsp_checksum:
        key_sign_len += FWDL_SECURITY_CHKSUM_LEN
    mssc_len = _FW_MSS_POOL_HDR.size + rmp_tbl_size + keypair_num * key_sign_len

    if rtwdev.fw.sec.secure_boot:
        # sec->sb_sel_mgn, which the C compares it with, is only set on BE chips (efuse_be.c).
        if int.from_bytes(fw[section_info.addr + 58:section_info.addr + 62], "little"):
            section_info.ignore = True
            return 0, mssc_len
        rmp_tbl = fw[mss_hdr + _FW_MSS_POOL_HDR.size:mss_hdr + key_raw_offset]
        ret, real_key_idx = __get_mssc_key_idx(rtwdev, defen, msskey_num_max, msscust_max, rmp_tbl)
        if ret:
            section_info.ignore = True
            return 0, mssc_len
        section_info.key_addr = mss_hdr + key_raw_offset + key_sign_len * real_key_idx
        section_info.key_len = key_sign_len
        section_info.key_idx = real_key_idx

    if info.secure_section_exist:
        section_info.ignore = True
    info.secure_section_exist = True
    return 0, mssc_len


def __check_secure_blacklist(rtwdev: rtw89_dev, info: rtw89_fw_bin_info,
                             section_info: rtw89_fw_hdr_section_info) -> int:
    """The 8852A has no fw_blacklist (rtw8852a.c:2365)."""
    if not rtwdev.fw.sec.secure_boot:
        return 0
    if not info.secure_section_exist or section_info.ignore:
        return 0
    logger.warning("chip no blacklist for secure firmware")
    return -errno.ENOENT


def __parse_security_section(rtwdev: rtw89_dev, fw: bytes, info: rtw89_fw_bin_info,
                             section_info: rtw89_fw_hdr_section_info) -> tuple[int, int]:
    """Returns (0 or -errno, mssc_len)."""
    sec = rtwdev.fw.sec
    if section_info.mssc & FORMATTED_MSSC_MASK == FORMATTED_MSSC:
        ret, mssc_len = __parse_formatted_mssc(rtwdev, fw, info, section_info)
        if ret:
            return -errno.EINVAL, 0
    else:
        mssc_len = section_info.mssc * FWDL_SECURITY_SIGLEN
        if info.dsp_checksum:
            mssc_len += section_info.mssc * FWDL_SECURITY_CHKSUM_LEN
        if sec.secure_boot:
            if sec.mss_idx >= section_info.mssc:
                logger.error("unexpected MSS %d >= %d", sec.mss_idx, section_info.mssc)
                return -errno.EFAULT, 0
            section_info.key_addr = section_info.addr + section_info.len + sec.mss_idx * FWDL_SECURITY_SIGLEN
            section_info.key_len = FWDL_SECURITY_SIGLEN
        info.secure_section_exist = True

    if __check_secure_blacklist(rtwdev, info, section_info):
        logger.warning("Current firmware in blacklist. Please update firmware.")
    return 0, mssc_len


def rtw89_fw_hdr_parser_v1(rtwdev: rtw89_dev, fw: bytes, info: rtw89_fw_bin_info) -> int:
    if len(fw) < _SIZEOF_FW_HDR_V1:
        logger.error("[ERR]fw header truncated")
        return -errno.EINVAL
    fw_hdr = _FW_HDR.unpack_from(fw)

    info.section_num = u32_get_bits(fw_hdr[6], FW_HDR_V1_W6_SEC_NUM)
    if not info.section_num or info.section_num > FWDL_SECTION_MAX_NUM:
        logger.error("[ERR]invalid fw section num %u", info.section_num)
        return -errno.EINVAL

    info.dsp_checksum = bool(u32_get_bits(fw_hdr[6], FW_HDR_V1_W6_DSP_CHKSUM))
    base_hdr_len = _SIZEOF_FW_HDR_V1 + info.section_num * _FW_HDR_SECTION.size
    if base_hdr_len > len(fw):
        logger.error("[ERR]fw header truncated")
        return -errno.EINVAL

    info.dynamic_hdr_en = bool(u32_get_bits(fw_hdr[7], FW_HDR_V1_W7_DYN_HDR))
    info.idmem_share_mode = u32_get_bits(fw_hdr[7], FW_HDR_V1_W7_IDMEM_SHARE_MODE)
    info.part_size = FWDL_SECTION_PER_PKT_LEN

    if info.dynamic_hdr_en:
        info.hdr_len = u32_get_bits(fw_hdr[5], FW_HDR_V1_W5_HDR_SIZE)
        info.dynamic_hdr_len = info.hdr_len - base_hdr_len
        if int.from_bytes(fw[base_hdr_len:base_hdr_len + 4], "little") != info.dynamic_hdr_len:
            logger.error("[ERR]invalid fw dynamic header len")
            return -errno.EINVAL
    else:
        info.hdr_len = base_hdr_len
        info.dynamic_hdr_len = 0

    bin = info.hdr_len
    for i in range(info.section_num):
        _w0, w1, w2, _w3 = _FW_HDR_SECTION.unpack_from(fw, _SIZEOF_FW_HDR_V1 + i * _FW_HDR_SECTION.size)
        section_info = rtw89_fw_hdr_section_info(type=u32_get_bits(w1, FWSECTION_HDR_V1_W1_SECTIONTYPE),
                                                 len=u32_get_bits(w1, FWSECTION_HDR_V1_W1_SEC_SIZE), mssc=0,
                                                 addr=bin)
        if w1 & FWSECTION_HDR_V1_W1_CHECKSUM:
            section_info.len += FWDL_SECTION_CHKSUM_LEN

        mssc_len = 0
        if section_info.type == FWDL_SECURITY_SECTION_TYPE:
            section_info.mssc = u32_get_bits(w2, FWSECTION_HDR_V1_W2_MSSC)
            ret, mssc_len = __parse_security_section(rtwdev, fw, info, section_info)
            if ret:
                return ret

        logger.debug("section[%d] mssc_len=%d %s", i, mssc_len, section_info)
        info.section_info.append(section_info)
        bin += section_info.len + mssc_len

    if len(fw) != bin:
        logger.error("[ERR]fw bin size")
        return -errno.EINVAL
    if not info.secure_section_exist:
        logger.warning("no firmware secure section")
    return 0


def rtw89_fw_hdr_parser(rtwdev: rtw89_dev, fw_suit: rtw89_fw_suit, info: rtw89_fw_bin_info) -> int:
    if not fw_suit.data:
        logger.error("fw type %d isn't recognized", fw_suit.type)
        return -errno.ENOENT
    if fw_suit.hdr_ver == 0:
        return rtw89_fw_hdr_parser_v0(rtwdev, fw_suit.data, info)
    if fw_suit.hdr_ver == 1:
        return rtw89_fw_hdr_parser_v1(rtwdev, fw_suit.data, info)
    return -errno.ENOENT


def rtw89_h2c_pkt_set_hdr(rtwdev: rtw89_dev, skb: bytes, type: int, cat: int, class_: int, func: int, rack: bool,
                          dack: bool) -> bytes:
    """Returns skb with the header in front."""
    if not rtwdev.fw.h2c_seq % 4:
        rack = True
    hdr0 = (u32_encode_bits(type, H2C_HDR_DEL_TYPE) | u32_encode_bits(cat, H2C_HDR_CAT)
            | u32_encode_bits(class_, H2C_HDR_CLASS) | u32_encode_bits(func, H2C_HDR_FUNC)
            | u32_encode_bits(rtwdev.fw.h2c_seq, H2C_HDR_H2C_SEQ))
    hdr1 = (u32_encode_bits(len(skb) + H2C_HEADER_LEN, H2C_HDR_TOTAL_LEN) | (H2C_HDR_REC_ACK if rack else 0)
            | (H2C_HDR_DONE_ACK if dack else 0))
    rtwdev.fw.h2c_seq = (rtwdev.fw.h2c_seq + 1) & 0xFF
    return _FWCMD_HDR.pack(hdr0, hdr1) + skb


def rtw89_h2c_pkt_set_hdr_fwdl(rtwdev: rtw89_dev, skb: bytes, type: int, cat: int, class_: int,
                               func: int) -> bytes:
    """Returns skb with the header in front."""
    hdr0 = (u32_encode_bits(type, H2C_HDR_DEL_TYPE) | u32_encode_bits(cat, H2C_HDR_CAT)
            | u32_encode_bits(class_, H2C_HDR_CLASS) | u32_encode_bits(func, H2C_HDR_FUNC)
            | u32_encode_bits(rtwdev.fw.h2c_seq, H2C_HDR_H2C_SEQ))
    hdr1 = u32_encode_bits(len(skb) + H2C_HEADER_LEN, H2C_HDR_TOTAL_LEN)
    return _FWCMD_HDR.pack(hdr0, hdr1) + skb


def rtw89_fw_h2c_raw_with_hdr(rtwdev: rtw89_dev, h2c_class: int, h2c_func: int, buf: bytes, rack: bool,
                              dack: bool) -> int:
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, buf, FWCMD_TYPE_H2C, H2C_CAT_OUTSRC, h2c_class, h2c_func, rack, dack)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_set_ofld_cfg(rtwdev: rtw89_dev) -> int:
    cfg = bytes((0x09, 0x00, 0x00, 0x00, 0x5e, 0x00, 0x00, 0x00))
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, cfg, FWCMD_TYPE_H2C, H2C_CAT_MAC, H2C_CL_MAC_FW_OFLD, H2C_FUNC_OFLD_CFG,
                                False, True)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_cam(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> int:
    """No upd_mode: AX chips send struct rtw89_h2c_addr_cam_v0, which has no field for it. No scan_mac_addr: wifit3 has
    no hardware scan."""
    h2c = rtw89_cam_fill_addr_cam_info(rtwvif_link) + rtw89_cam_fill_bssid_cam_info(rtwvif_link)
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, h2c, FWCMD_TYPE_H2C, H2C_CAT_MAC, H2C_CL_MAC_ADDR_CAM_UPDATE,
                                H2C_FUNC_MAC_ADDR_CAM_UPD, False, True)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_default_cmac_tbl(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> int:
    """With __rtw89_fw_h2c_set_tx_path (fw.c:4008). The SET_CMC_TBL_* fields: fw.h:793-1303."""
    ntx_path = rtwdev.hal.antenna_tx or RF_AB
    table = [0] * 17        # H2C_CMC_TBL_LEN
    table[0] = u32_encode_bits(rtwvif_link.mac_id, 0x7F) | 1 << 7       # SET_CTRL_INFO_MACID, SET_CTRL_INFO_OPERATION
    for dword, field_mask, val in (
        (5, 0x7 << 9, 0),                                   # TXPWR_MODE
        (6, 0xF << 16, ntx_path),                           # NTX_PATH_EN
        (6, 0x3 << 20, 0),                                  # PATH_MAP_A
        (6, 0x3 << 22, 1 if ntx_path == RF_AB else 0),      # PATH_MAP_B
        (6, 0x3 << 24, 0),                                  # PATH_MAP_C
        (6, 0x3 << 26, 0),                                  # PATH_MAP_D
        (6, 0xF << 28, 0),                                  # ANTSEL_A, ANTSEL_B, ANTSEL_C, ANTSEL_D
        (1, 1 << 21, rtwdev.hci.tx_rpt_enabled),            # MGQ_RPT_EN
        (7, 0x3 << 18, 0),                                  # DOPPLER_CTRL
        (7, 0xF << 24, 0),                                  # TXPWR_TOLERENCE
    ):
        table[dword] |= u32_encode_bits(val, field_mask)
        table[dword + 8] |= field_mask
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, struct.pack("<17I", *table), FWCMD_TYPE_H2C, H2C_CAT_MAC, H2C_CL_MAC_FR_EXCHG,
                                rtwdev.chip.h2c_cctl_func_id, False, True)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_role_maintain(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link, upd_mode: int) -> int:
    w0 = (u32_encode_bits(rtwvif_link.mac_id, RTW89_H2C_ROLE_MAINTAIN_W0_MACID)
          | u32_encode_bits(rtwvif_link.self_role, RTW89_H2C_ROLE_MAINTAIN_W0_SELF_ROLE)
          | u32_encode_bits(upd_mode, RTW89_H2C_ROLE_MAINTAIN_W0_UPD_MODE)
          | u32_encode_bits(rtwvif_link.wifi_role, RTW89_H2C_ROLE_MAINTAIN_W0_WIFI_ROLE)
          | u32_encode_bits(rtwvif_link.mac_idx, RTW89_H2C_ROLE_MAINTAIN_W0_BAND)
          | u32_encode_bits(rtwvif_link.port, RTW89_H2C_ROLE_MAINTAIN_W0_PORT))
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, struct.pack("<I", w0), FWCMD_TYPE_H2C, H2C_CAT_MAC, H2C_CL_MAC_MEDIA_RPT,
                                H2C_FUNC_MAC_FWROLE_MAINTAIN, False, True)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_join_info(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link, dis_conn: bool) -> int:
    """No wmm or trigger: 0 without a BSS."""
    w0 = (u32_encode_bits(rtwvif_link.mac_id, RTW89_H2C_JOININFO_W0_MACID)
          | u32_encode_bits(dis_conn, RTW89_H2C_JOININFO_W0_OP)
          | u32_encode_bits(rtwvif_link.mac_idx, RTW89_H2C_JOININFO_W0_BAND)
          | u32_encode_bits(rtwvif_link.port, RTW89_H2C_JOININFO_W0_PORT_ID)
          | u32_encode_bits(rtwvif_link.net_type, RTW89_H2C_JOININFO_W0_NET_TYPE)
          | u32_encode_bits(rtwvif_link.wifi_role, RTW89_H2C_JOININFO_W0_WIFI_ROLE)
          | u32_encode_bits(rtwvif_link.self_role, RTW89_H2C_JOININFO_W0_SELF_ROLE))
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, struct.pack("<I", w0), FWCMD_TYPE_H2C, H2C_CAT_MAC, H2C_CL_MAC_MEDIA_RPT,
                                H2C_FUNC_MAC_JOININFO, False, True)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_macid_pause(rtwdev: rtw89_dev, sh: int, grp: int, pause: bool) -> int:
    """struct rtw89_fw_macid_pause_grp: no 8852A firmware has the MACID_PAUSE_SLEEP feature (fw_feat_tbl)."""
    pause_grp, mask_grp = [0] * 4, [0] * 4
    mask_grp[grp] = 1 << sh
    if pause:
        pause_grp[grp] = 1 << sh
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, struct.pack("<8I", *pause_grp, *mask_grp), FWCMD_TYPE_H2C, H2C_CAT_MAC,
                                H2C_CL_MAC_FW_OFLD, H2C_FUNC_MAC_MACID_PAUSE, True, False)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_fw_log(rtwdev: rtw89_dev) -> int:
    """No enable: only debugfs turns the firmware's log on, so comp is 0."""
    cfg = struct.pack("<BB2xII", RTW89_FW_LOG_LEVEL_LOUD, 1 << RTW89_FW_LOG_LEVEL_C2H, 0, 0)
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, cfg, FWCMD_TYPE_H2C, H2C_CAT_MAC, H2C_CL_FW_INFO, H2C_FUNC_LOG_CFG, False,
                                False)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_cxdrv_init(rtwdev: rtw89_dev, type: int) -> int:
    init = rtwdev.btc.dm.init_info
    md = init.module
    ant = md.ant
    ant_info = (u32_encode_bits(ant.single_pos, RTW89_H2C_CXINIT_ANT_INFO_POS)
                | u32_encode_bits(ant.diversity, RTW89_H2C_CXINIT_ANT_INFO_DIVERSITY)
                | u32_encode_bits(ant.btg_pos, RTW89_H2C_CXINIT_ANT_INFO_BTG_POS)
                | u32_encode_bits(ant.stream_cnt, RTW89_H2C_CXINIT_ANT_INFO_STREAM_CNT))
    mod_info = (u32_encode_bits(md.bt_solo, RTW89_H2C_CXINIT_MOD_INFO_BT_SOLO)
                | u32_encode_bits(md.bt0_pos, RTW89_H2C_CXINIT_MOD_INFO_BT_POS)
                | u32_encode_bits(md.bt0_sw_type, RTW89_H2C_CXINIT_MOD_INFO_SW_TYPE)
                | u32_encode_bits(md.wa_type, RTW89_H2C_CXINIT_MOD_INFO_WA_TYPE))
    info = (u32_encode_bits(init.wl_only, RTW89_H2C_CXINIT_INFO_WL_ONLY)
            | u32_encode_bits(init.wl_init_ok, RTW89_H2C_CXINIT_INFO_WL_INITOK)
            | u32_encode_bits(init.dbcc_en, RTW89_H2C_CXINIT_INFO_DBCC_EN)
            | u32_encode_bits(init.cx_other, RTW89_H2C_CXINIT_INFO_CX_OTHER)
            | u32_encode_bits(init.bt_only, RTW89_H2C_CXINIT_INFO_BT_ONLY))
    h2c = _H2C_CXINIT.pack(type, _H2C_CXINIT.size - H2C_LEN_CXDRVHDR, ant.type, ant.num, ant.isolation, ant_info,
                           md.rfe_type, md.kt_ver, mod_info, md.kt_ver_adie, init.wl_guard_ch, info)
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, h2c, FWCMD_TYPE_H2C, H2C_CAT_OUTSRC, BTFC_SET, SET_DRV_INFO, False, False)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_cxdrv_ctrl(rtwdev: rtw89_dev, type: int) -> int:
    ctrl = rtwdev.btc.ctrl
    val = ctrl.manual | ctrl.igno_bt << 1 | ctrl.always_freerun << 2    # RTW89_SET_FWCMD_CXCTRL_* (fw.h:2934)
    if rtwdev.btc.ver.fcxctrl == 0:
        val |= u32_encode_bits(ctrl.trace_step, 0x7FFF8)
    cmd = _CXDRVINFO_CTRL.pack(type, _CXDRVINFO_CTRL.size - H2C_LEN_CXDRVHDR, val)
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, cmd, FWCMD_TYPE_H2C, H2C_CAT_OUTSRC, BTFC_SET, SET_DRV_INFO, False, False)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_cxdrv_role(rtwdev: rtw89_dev, type: int) -> int:
    """fwlrole 0, and 1 (rtw89_fw_h2c_cxdrv_role_v1): that one adds noa_dur to each port, and the mrole and dbcc words
    at the end. Those, connect_cnt and the role map are 0 without a link."""
    r = rtwdev.btc.cx.wl.role_info
    v1 = rtwdev.btc.ver.fwlrole == 1
    ports = b""
    for i in range(RTW89_PORT_NUM):
        rl = r.rlink[i][RTW89_MAC_0]
        # RTW89_SET_FWCMD_CXROLE_ACT_* (fw.h:2784)
        ports += bytes((rl.pid << 1 | rl.phy << 4 | rl.rf_band << 6, rl.bw << 1, rl.role, rl.ch))
        ports += bytes(12 if v1 else 8)
    if v1:
        ports += bytes(12)      # H2C_LEN_CXDRVINFO_ROLE_DBCC_LEN
    cmd = _CXDRVINFO_ROLE.pack(type, _CXDRVINFO_ROLE.size + len(ports) - H2C_LEN_CXDRVHDR, 0,
                               r.link_mode[RTW89_MAC_0]) + ports
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, cmd, FWCMD_TYPE_H2C, H2C_CAT_OUTSRC, BTFC_SET, SET_DRV_INFO, False, False)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_h2c_rf_reg(rtwdev: rtw89_dev, info: rtw89_fw_h2c_rf_reg_info, page: int) -> int:
    class_ = H2C_CL_OUTSRC_RF_REG_A if info.rf_path == RF_PATH_A else H2C_CL_OUTSRC_RF_REG_B
    regs = info.rtw89_phy_config_rf_h2c[page * RTW89_H2C_RF_PAGE_SIZE:(page + 1) * RTW89_H2C_RF_PAGE_SIZE]
    skb = rtw89_h2c_pkt_set_hdr(rtwdev, struct.pack(f"<{len(regs)}I", *regs), FWCMD_TYPE_H2C, H2C_CAT_OUTSRC, class_,
                                page, False, False)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_c2h_dummy_handler(rtwdev: rtw89_dev, c2h: bytes, attr: rtw89_fw_c2h_attr) -> None:
    logger.debug("C2H cate=%u cls=%u func=%u is dummy", attr.category, attr.class_, attr.func)


def rtw89_fw_log_dump(rtwdev: rtw89_dev, buf: bytes, len: int) -> None:
    """A formatted log is dropped, as in the C: its format strings are only loaded through debugfs (debug.c:3983)."""
    if len < RTW89_C2H_HEADER_LEN:
        logger.error("c2h log length is wrong!")
        return
    log = buf[RTW89_C2H_HEADER_LEN:len]
    signature = int.from_bytes(log[:2], "little")
    if len - RTW89_C2H_HEADER_LEN >= RTW89_C2H_FW_FORMATTED_LOG_MIN_LEN and signature == RTW89_C2H_FW_LOG_SIGNATURE:
        return
    logger.info("C2H log: %s", log.split(b"\0")[0].decode("ascii", "backslashreplace"))


@dataclass
class rtw89_mac_h2c_info:
    id: int
    content_len: int
    h2creg: list[int] = field(default_factory=lambda: [0] * RTW89_H2CREG_MAX)


@dataclass
class rtw89_mac_c2h_info:
    id: int = 0
    c2hreg: list[int] = field(default_factory=lambda: [0] * RTW89_C2HREG_MAX)


def rtw89_fw_write_h2c_reg(rtwdev: rtw89_dev, info: rtw89_mac_h2c_info) -> int:
    chip = rtwdev.chip
    done, _ = read_poll_timeout(lambda: rtwdev.read8(chip.h2c_ctrl_reg), lambda val: val == 0, 1000, 5000)
    if not done:
        logger.warning("FW does not process h2c registers")
        return -errno.ETIMEDOUT

    length = (info.content_len + RTW89_H2CREG_HDR_LEN + 3) // 4      # in words
    info.h2creg[0] = u32_replace_bits(info.h2creg[0], info.id, RTW89_H2CREG_HDR_FUNC_MASK)
    info.h2creg[0] = u32_replace_bits(info.h2creg[0], length, RTW89_H2CREG_HDR_LEN_MASK)
    for reg, val in zip(chip.h2c_regs, info.h2creg):
        rtwdev.write32(reg, val)

    rtwdev.fw.h2c_counter = (rtwdev.fw.h2c_counter + 1) & 0xFF
    rtwdev.write8_mask(chip.h2c_counter_reg.addr, chip.h2c_counter_reg.mask, rtwdev.fw.h2c_counter)
    rtwdev.write8(chip.h2c_ctrl_reg, B_AX_H2CREG_TRIGGER)
    return 0


def rtw89_fw_read_c2h_reg(rtwdev: rtw89_dev, info: rtw89_mac_c2h_info) -> int:
    """No info->timeout: only the power save code sets it (ps.c:19)."""
    chip = rtwdev.chip
    info.id = RTW89_FWCMD_C2HREG_FUNC_NULL
    ready, _ = read_poll_timeout_atomic(lambda: rtwdev.read8(chip.c2h_ctrl_reg), bool, 1, RTW89_C2H_TIMEOUT_USB)
    if not ready:
        logger.warning("c2h reg timeout")
        return -errno.ETIMEDOUT

    info.c2hreg = [rtwdev.read32(reg) for reg in chip.c2h_regs]
    rtwdev.write8(chip.c2h_ctrl_reg, 0)
    info.id = u32_get_bits(info.c2hreg[0], RTW89_C2HREG_HDR_FUNC_MASK)

    rtwdev.fw.c2h_counter = (rtwdev.fw.c2h_counter + 1) & 0xFF
    rtwdev.write8_mask(chip.c2h_counter_reg.addr, chip.c2h_counter_reg.mask, rtwdev.fw.c2h_counter)
    return 0


def rtw89_fw_msg_reg(rtwdev: rtw89_dev, h2c_info: rtw89_mac_h2c_info, c2h_info: rtw89_mac_c2h_info) -> int:
    """Both infos are required: only the power save code sends none (ps.c:28)."""
    ret = rtw89_fw_write_h2c_reg(rtwdev, h2c_info)
    if ret:
        return ret
    return rtw89_fw_read_c2h_reg(rtwdev, c2h_info)


# The mac.c functions rtw89_mac_gen_ax (mac.c:7467) hands to the firmware download. They are here, not in mac.py,
# because mac.py imports this module.

def rtw89_mac_mem_write(rtwdev: rtw89_dev, offset: int, val: int, base_addr: int) -> None:
    rtwdev.write32(R_AX_FILTER_MODEL_ADDR, base_addr + offset)
    rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY, val)


def rtw89_mac_mem_read(rtwdev: rtw89_dev, offset: int, base_addr: int) -> int:
    rtwdev.write32(R_AX_FILTER_MODEL_ADDR, base_addr + offset)
    return rtwdev.read32(R_AX_INDIR_ACCESS_ENTRY)


def rtw89_disable_fw_watchdog(rtwdev: rtw89_dev) -> None:
    rtw89_mac_mem_write(rtwdev, R_AX_WDT_CTRL, WDT_CTRL_ALL_DIS, CPU_LOCAL_BASE_ADDR)

    val32 = rtw89_mac_mem_read(rtwdev, R_AX_WDT_STATUS, CPU_LOCAL_BASE_ADDR)
    val32 |= B_AX_FS_WDT_INT
    val32 &= ~B_AX_FS_WDT_INT_MSK
    rtw89_mac_mem_write(rtwdev, R_AX_WDT_STATUS, val32, CPU_LOCAL_BASE_ADDR)


def rtw89_mac_disable_cpu_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.flags.discard(RTW89_FLAG_FW_RDY)

    rtwdev.write32_clr(R_AX_PLATFORM_ENABLE, B_AX_WCPU_EN)
    rtwdev.write32_clr(R_AX_WCPU_FW_CTRL, B_AX_WCPU_FWDL_EN | B_AX_H2C_PATH_RDY | B_AX_FWDL_PATH_RDY)
    rtwdev.write32_clr(R_AX_SYS_CLK_CTRL, B_AX_CPU_CLK_EN)

    rtw89_disable_fw_watchdog(rtwdev)

    rtwdev.write32_clr(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN)
    rtwdev.write32_set(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN)


def rtw89_mac_enable_cpu_ax(rtwdev: rtw89_dev, boot_reason: int) -> int:
    """dlfw is true in the only call (fw.c:2210)."""
    if rtwdev.read32(R_AX_PLATFORM_ENABLE) & B_AX_WCPU_EN:
        return -errno.EFAULT

    rtwdev.write32(R_AX_UDM1, 0)
    rtwdev.write32(R_AX_UDM2, 0)
    rtwdev.write32(R_AX_HALT_H2C_CTRL, 0)
    rtwdev.write32(R_AX_HALT_C2H_CTRL, 0)
    rtwdev.write32(R_AX_HALT_H2C, 0)
    rtwdev.write32(R_AX_HALT_C2H, 0)

    rtwdev.write32_set(R_AX_SYS_CLK_CTRL, B_AX_CPU_CLK_EN)

    val = rtwdev.read32(R_AX_WCPU_FW_CTRL)
    val &= ~(B_AX_WCPU_FWDL_EN | B_AX_H2C_PATH_RDY | B_AX_FWDL_PATH_RDY)
    val = u32_replace_bits(val, RTW89_FWDL_INITIAL_STATE, B_AX_WCPU_FWDL_STS_MASK)
    val |= B_AX_WCPU_FWDL_EN
    rtwdev.write32(R_AX_WCPU_FW_CTRL, val)

    rtwdev.write16_mask(R_AX_BOOT_REASON, B_AX_BOOT_REASON_MASK, boot_reason)
    rtwdev.write32_set(R_AX_PLATFORM_ENABLE, B_AX_WCPU_EN)
    return 0


def rtw89_fw_get_rdy_ax(rtwdev: rtw89_dev) -> int:
    return u32_get_bits(rtwdev.read8(R_AX_WCPU_FW_CTRL), B_AX_WCPU_FWDL_STS_MASK)


def rtw89_fwdl_check_path_ready_ax(rtwdev: rtw89_dev, h2c_or_fwdl: bool) -> int:
    check = B_AX_H2C_PATH_RDY if h2c_or_fwdl else B_AX_FWDL_PATH_RDY
    ready, _val = read_poll_timeout_atomic(lambda: rtwdev.read8(R_AX_WCPU_FW_CTRL), lambda val: bool(val & check),
                                           1, FWDL_WAIT_CNT_USB)
    return 0 if ready else -errno.ETIMEDOUT


def rtw89_fwdl_secure_idmem_share_mode_ax(rtwdev: rtw89_dev, mode: int) -> None:
    if not rtwdev.fw.sec.secure_boot:
        return
    rtwdev.write32_mask(R_AX_WCPU_FW_CTRL, B_AX_IDMEM_SHARE_MODE_RECORD_MASK, mode)
    rtwdev.write32_set(R_AX_WCPU_FW_CTRL, B_AX_IDMEM_SHARE_MODE_RECORD_VALID)


def rtw89_fw_check_rdy(rtwdev: rtw89_dev) -> int:
    """The check type is read on BE chips only."""
    # 1 s of wall time: read_poll_timeout_atomic (fw.c:113) counts 400,000 tries.
    ready, val = read_poll_timeout(lambda: rtw89_fw_get_rdy_ax(rtwdev),
                                   lambda val: val == RTW89_FWDL_WCPU_FW_INIT_RDY, 1, 1000000)
    if not ready:
        if val == RTW89_FWDL_CHECKSUM_FAIL:
            logger.error("fw checksum fail")
            return -errno.EINVAL
        if val == RTW89_FWDL_SECURITY_FAIL:
            logger.error("fw security fail")
            return -errno.EINVAL
        if val == RTW89_FWDL_CV_NOT_MATCH:
            logger.error("fw cv not match")
            return -errno.EINVAL
        logger.error("fw unexpected status %d", val)
        return -errno.EBUSY

    rtwdev.flags.add(RTW89_FLAG_FW_RDY)
    return 0


def __rtw89_fw_download_tweak_hdr_v0(info: rtw89_fw_bin_info, fw_hdr: bytes) -> bytes:
    w = list(_FW_HDR.unpack_from(fw_hdr))
    w[7] = u32_replace_bits(w[7], info.part_size, FW_HDR_W7_PART_SIZE)
    return _FW_HDR.pack(*w) + fw_hdr[_FW_HDR.size:]


def __rtw89_fw_download_tweak_hdr_v1(info: rtw89_fw_bin_info, fw_hdr: bytes) -> bytes:
    """Drops the ignored sections; the C returns the truncated length instead."""
    sections = b""
    for sec_idx, section_info in enumerate(info.section_info):
        if not section_info.ignore:
            section = _SIZEOF_FW_HDR_V1 + sec_idx * _FW_HDR_SECTION.size
            sections += fw_hdr[section:section + _FW_HDR_SECTION.size]

    w = list(_FW_HDR.unpack_from(fw_hdr))
    w[7] = u32_replace_bits(w[7], info.part_size, FW_HDR_V1_W7_PART_SIZE)
    w[6] = u32_replace_bits(w[6], len(sections) // _FW_HDR_SECTION.size, FW_HDR_V1_W6_SEC_NUM)
    return _FW_HDR.pack(*w) + fw_hdr[_FW_HDR.size:_SIZEOF_FW_HDR_V1] + sections


def __rtw89_fw_download_hdr(rtwdev: rtw89_dev, fw_suit: rtw89_fw_suit, info: rtw89_fw_bin_info) -> int:
    skb = fw_suit.data[:info.hdr_len - info.dynamic_hdr_len]
    if fw_suit.hdr_ver == 0:
        skb = __rtw89_fw_download_tweak_hdr_v0(info, skb)
    elif fw_suit.hdr_ver == 1:
        skb = __rtw89_fw_download_tweak_hdr_v1(info, skb)
    else:
        return -errno.EOPNOTSUPP

    skb = rtw89_h2c_pkt_set_hdr_fwdl(rtwdev, skb, FWCMD_TYPE_H2C, H2C_CAT_MAC, H2C_CL_MAC_FWDL,
                                     H2C_FUNC_MAC_FWHDR_DL)
    ret = rtw89_h2c_tx(rtwdev, skb, False)
    if ret:
        logger.error("failed to send h2c")
    return ret


def rtw89_fw_download_hdr(rtwdev: rtw89_dev, fw_suit: rtw89_fw_suit, info: rtw89_fw_bin_info) -> int:
    ret = __rtw89_fw_download_hdr(rtwdev, fw_suit, info)
    if ret:
        logger.error("[ERR]FW header download")
        return ret
    ret = rtw89_fwdl_check_path_ready_ax(rtwdev, False)
    if ret:
        logger.error("[ERR]FWDL path ready")
        return ret

    rtwdev.write32(R_AX_HALT_H2C_CTRL, 0)
    rtwdev.write32(R_AX_HALT_C2H_CTRL, 0)
    return 0


def __rtw89_fw_download_main(rtwdev: rtw89_dev, fw: bytes, info: rtw89_fw_hdr_section_info, part_size: int) -> int:
    if info.ignore:
        return 0

    section = info.addr
    residue_len = info.len
    copy_key = False
    if info.key_addr and info.key_len:
        if residue_len > part_size or info.len < info.key_len:
            logger.warning("ignore to copy key data because of len %d, %d, %d, %d", info.len, part_size,
                           info.key_len, residue_len)
        else:
            copy_key = True

    while residue_len:
        pkt_len = min(residue_len, part_size)
        skb = fw[section:section + pkt_len]
        if copy_key:
            skb = skb[:pkt_len - info.key_len] + fw[info.key_addr:info.key_addr + info.key_len]

        ret = rtw89_h2c_tx(rtwdev, skb, True)
        if ret:
            logger.error("failed to send h2c")
            return ret
        section += pkt_len
        residue_len -= pkt_len
    return 0


def rtw89_fw_download_main(rtwdev: rtw89_dev, fw_suit: rtw89_fw_suit, info: rtw89_fw_bin_info) -> int:
    for section_info in info.section_info:
        ret = __rtw89_fw_download_main(rtwdev, fw_suit.data, section_info, info.part_size)
        if ret:
            return ret
    return 0


def rtw89_fw_prog_cnt_dump(rtwdev: rtw89_dev) -> None:
    rtwdev.write32(R_AX_DBG_CTRL, u32_encode_bits(FW_PROG_CNTR_DBG_SEL, B_AX_DBG_SEL0)
                   | u32_encode_bits(FW_PROG_CNTR_DBG_SEL, B_AX_DBG_SEL1))
    rtwdev.write32_mask(R_AX_SYS_STATUS1, B_AX_SEL_0XC0_MASK, MAC_DBG_SEL)
    for _index in range(15):
        logger.error("[ERR]fw PC = 0x%x", rtwdev.read32(R_AX_DBG_PORT_SEL))


def rtw89_fw_dl_fail_dump(rtwdev: rtw89_dev) -> None:
    logger.error("[ERR]fwdl 0x1E0 = 0x%x", rtwdev.read32(R_AX_WCPU_FW_CTRL))
    logger.error("[ERR]fwdl 0x%x = 0x%x", R_AX_BOOT_DBG, rtwdev.read32(R_AX_BOOT_DBG))
    rtw89_fw_prog_cnt_dump(rtwdev)


def rtw89_fw_download_suit(rtwdev: rtw89_dev, fw_suit: rtw89_fw_suit) -> int:
    info = rtw89_fw_bin_info()
    ret = rtw89_fw_hdr_parser(rtwdev, fw_suit, info)
    if ret:
        logger.error("parse fw header fail")
        return ret

    rtw89_fwdl_secure_idmem_share_mode_ax(rtwdev, info.idmem_share_mode)

    ret = rtw89_fwdl_check_path_ready_ax(rtwdev, True)
    if ret:
        logger.error("[ERR]H2C path ready")
        return ret
    ret = rtw89_fw_download_hdr(rtwdev, fw_suit, info)
    if ret:
        return ret
    return rtw89_fw_download_main(rtwdev, fw_suit, info)


def __rtw89_fw_download(rtwdev: rtw89_dev) -> int:
    rtw89_mac_disable_cpu_ax(rtwdev)
    ret = rtw89_mac_enable_cpu_ax(rtwdev, 0)
    if ret:
        return ret

    ret = rtw89_fw_download_suit(rtwdev, rtwdev.fw.normal)
    if ret:
        rtw89_fw_dl_fail_dump(rtwdev)
        return ret

    rtwdev.fw.h2c_seq = 0
    rtwdev.fw.h2c_counter = 0
    rtwdev.fw.c2h_counter = 0

    time.sleep(0.005)

    ret = rtw89_fw_check_rdy(rtwdev)
    if ret:
        logger.warning("download firmware fail")
        rtw89_fw_dl_fail_dump(rtwdev)
    return ret


def rtw89_fw_download(rtwdev: rtw89_dev) -> int:
    """Only the NORMAL suit: WOWLAN is for WoWLAN, and the 8852A has no BB MCU (bbmcu_nr 0)."""
    ret = 0
    for _retry in range(5):
        ret = __rtw89_fw_download(rtwdev)
        if not ret:
            return 0
    return ret
