"""Firmware file handling of the rtw89 driver (fw.c)."""
import errno
import logging
import struct
from pathlib import Path
from typing import NamedTuple, Optional

from .bitfield import u32_get_bits
from .coex import rtw89_coex_recognize_ver
from .constants import (
    FW_HDR_V1_W1_MAJOR_VERSION, FW_HDR_V1_W1_MINOR_VERSION, FW_HDR_V1_W1_SUBINDEX, FW_HDR_V1_W1_SUBVERSION,
    FW_HDR_V1_W2_COMMITID, FW_HDR_V1_W3_CMD_VERSERION, FW_HDR_W1_MAJOR_VERSION, FW_HDR_W1_MINOR_VERSION,
    FW_HDR_W1_SUBINDEX, FW_HDR_W1_SUBVERSION, FW_HDR_W2_COMMITID, FW_HDR_W3_HDR_VER, FW_HDR_W7_CMD_VERSERION,
    RTW89_FW_NORMAL, RTW89_MFW_SIG,
)
from .state import RTW89_FW_SUIT_VER_CODE, rtw89_dev, rtw89_fw_suit
from .tables import fw_feat_tbl, rtw89_chip_info

logger = logging.getLogger(__name__)

_ASSETS = Path(__file__).resolve().parent / "assets"

_MFW_HDR = struct.Struct("<BB2x4B8x")       # struct rtw89_mfw_hdr: sig, fw_nr, ver
_MFW_INFO = struct.Struct("<BBBxII4x")      # struct rtw89_mfw_info
_FW_HDR = struct.Struct("<8I")              # w0-w7 of struct rtw89_fw_hdr and struct rtw89_fw_hdr_v1


class rtw89_mfw_info(NamedTuple):
    cv: int
    type: int
    mp: int
    shift: int
    size: int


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
