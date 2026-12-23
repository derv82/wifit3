"""EFUSE reads of the rtw89 driver (efuse.c)."""
import errno
import logging

from .bitfield import u32_encode_bits, u32_get_bits
from .constants import (
    B_AX_EF_ADDR_MASK, B_AX_EF_CELL_SEL_MASK, B_AX_EF_RDY, EFUSE_B1_EXTERNALPN_MASK,
    EFUSE_B1_MSSCUSTIDX0_MASK, EFUSE_B1_MSSDEVTYPE_MASK, EFUSE_B2_CUSTOMER_MASK, EFUSE_B2_MSSCUSTIDX1_MASK,
    EFUSE_B2_MSSKEYNUM_MASK, EFUSE_B2_SERIALNUM_MASK, EFUSE_EXTERNALPN_ADDR_AX, MSS_DEV_TYPE_FWSEC_DEF,
    MSS_DEV_TYPE_FWSEC_NONLIN_INBOX_COB, MSS_DEV_TYPE_FWSEC_NONLIN_INBOX_NON_COB,
    MSS_DEV_TYPE_FWSEC_NONWIN_INBOX, MSS_DEV_TYPE_FWSEC_WINLIN_INBOX, OTP_KEY_INFO_NUM, R_AX_EFUSE_CTRL,
    R_AX_EFUSE_CTRL_1, RTW89_EFUSE_BANK_WIFI, RTW89_FW_MSS_DEV_TYPE_FWSEC_DEF, RTW89_FW_MSS_DEV_TYPE_FWSEC_INV,
)
from .iopoll import read_poll_timeout
from .state import rtw89_dev
from .tables import otp_key_info_customer, otp_key_info_externalPN, otp_key_info_serialNum

logger = logging.getLogger(__name__)


def rtw89_switch_efuse_bank(rtwdev: rtw89_dev, bank: int) -> int:
    val = rtwdev.read32_mask(R_AX_EFUSE_CTRL_1, B_AX_EF_CELL_SEL_MASK)
    if bank == val:
        return 0
    rtwdev.write32_mask(R_AX_EFUSE_CTRL_1, B_AX_EF_CELL_SEL_MASK, bank)
    val = rtwdev.read32_mask(R_AX_EFUSE_CTRL_1, B_AX_EF_CELL_SEL_MASK)
    if bank == val:
        return 0
    return -errno.EBUSY


def rtw89_dump_physical_efuse_map_ddv(rtwdev: rtw89_dev, map: bytearray, dump_addr: int, dump_size: int) -> int:
    """The power cut around the dump (efuse.c:68-111) skips the 8852A."""
    for i in range(dump_size):
        efuse_ctl = u32_encode_bits(dump_addr + i, B_AX_EF_ADDR_MASK)
        rtwdev.write32(R_AX_EFUSE_CTRL, efuse_ctl & ~B_AX_EF_RDY)
        # 1 s of wall time: read_poll_timeout_atomic (efuse.c:126) counts 1,000,000 tries.
        ready, efuse_ctl = read_poll_timeout(lambda: rtwdev.read32(R_AX_EFUSE_CTRL),
                                             lambda val: bool(val & B_AX_EF_RDY), 1, 1000000)
        if not ready:
            return -errno.EBUSY
        map[i] = efuse_ctl & 0xFF
    return 0


def rtw89_dump_physical_efuse_map(rtwdev: rtw89_dev, map: bytearray, dump_addr: int, dump_size: int) -> int:
    """With __rtw89_dump_physical_efuse_map (efuse.c:188). No dav (A-die) dump: the 8852A's dav_phy_efuse_size
    is 0 (rtw8852a.c:2443)."""
    ret = 0
    for retry in range(5):
        rtw89_switch_efuse_bank(rtwdev, RTW89_EFUSE_BANK_WIFI)
        ret = rtw89_dump_physical_efuse_map_ddv(rtwdev, map, dump_addr, dump_size)
        if not ret:
            return 0
        logger.warning("efuse dump failed, retrying (%d)", retry)
    return ret


def get_mss_dev_type_idx(mss_dev_type: int) -> int:
    if mss_dev_type == MSS_DEV_TYPE_FWSEC_WINLIN_INBOX:
        return 0x0
    if mss_dev_type == MSS_DEV_TYPE_FWSEC_NONLIN_INBOX_NON_COB:
        return 0x1
    if mss_dev_type == MSS_DEV_TYPE_FWSEC_NONLIN_INBOX_COB:
        return 0x2
    if mss_dev_type == MSS_DEV_TYPE_FWSEC_NONWIN_INBOX:
        return 0x3
    if mss_dev_type == MSS_DEV_TYPE_FWSEC_DEF:
        return RTW89_FW_MSS_DEV_TYPE_FWSEC_DEF
    logger.warning("unknown mss_dev_type %d", mss_dev_type)
    return RTW89_FW_MSS_DEV_TYPE_FWSEC_INV


def rtw89_efuse_recognize_mss_info_v1(rtwdev: rtw89_dev, b1: int, b2: int) -> int:
    sec = rtwdev.fw.sec
    mss_dev_type = u32_get_bits(b1, EFUSE_B1_MSSDEVTYPE_MASK)
    sec.mss_cust_idx = 0x1F - (u32_get_bits(b1, EFUSE_B1_MSSCUSTIDX0_MASK)
                               | u32_get_bits(b2, EFUSE_B2_MSSCUSTIDX1_MASK) << 4)
    sec.mss_key_num = 0xF - u32_get_bits(b2, EFUSE_B2_MSSKEYNUM_MASK)
    sec.mss_dev_type = get_mss_dev_type_idx(mss_dev_type)
    if sec.mss_dev_type == RTW89_FW_MSS_DEV_TYPE_FWSEC_INV:
        logger.warning("invalid mss_dev_type %d", mss_dev_type)
        return -errno.ENOENT
    sec.can_mss_v1 = True
    return 0


def rtw89_efuse_recognize_mss_index_v0(rtwdev: rtw89_dev, b1: int, b2: int) -> int:
    sec = rtwdev.fw.sec
    externalPN = 0xFF - u32_get_bits(b1, EFUSE_B1_EXTERNALPN_MASK)
    customer = 0xF - u32_get_bits(b2, EFUSE_B2_CUSTOMER_MASK)
    serialNum = 0x7 - u32_get_bits(b2, EFUSE_B2_SERIALNUM_MASK)
    for i in range(OTP_KEY_INFO_NUM):
        if (externalPN == otp_key_info_externalPN[i] and customer == otp_key_info_customer[i]
                and serialNum == otp_key_info_serialNum[i]):
            sec.mss_idx = i
            sec.can_mss_v0 = True
            return 0
    return -errno.ENOENT


def rtw89_efuse_read_fw_secure_ax(rtwdev: rtw89_dev) -> int:
    sec = rtwdev.fw.sec
    sec_map = bytearray(2)
    ret = rtw89_dump_physical_efuse_map(rtwdev, sec_map, EFUSE_EXTERNALPN_ADDR_AX, len(sec_map))
    if ret:
        logger.warning("failed to dump secsel map")
        return ret
    b1, b2 = sec_map
    if b1 == 0xFF and b2 == 0xFF:
        return 0
    rtw89_efuse_recognize_mss_index_v0(rtwdev, b1, b2)
    rtw89_efuse_recognize_mss_info_v1(rtwdev, b1, b2)
    if sec.can_mss_v1 or sec.can_mss_v0:
        sec.secure_boot = True
    logger.debug("MSS secure_boot=%d(%d/%d) dev_type=%d cust_idx=%d key_num=%d mss_index=%d",
                 sec.secure_boot, sec.can_mss_v0, sec.can_mss_v1, sec.mss_dev_type, sec.mss_cust_idx,
                 sec.mss_key_num, sec.mss_idx)
    return 0
