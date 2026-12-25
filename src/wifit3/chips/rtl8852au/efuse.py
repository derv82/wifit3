"""EFUSE reads of the rtw89 driver (efuse.c) and the 8852A's EFUSE and phycap maps (rtw8852a.c). Read only."""
import errno
import logging

from .bitfield import u32_encode_bits, u32_get_bits
from .constants import (
    B_AX_AUTOLOAD_SUS, B_AX_EF_ADDR_MASK, B_AX_EF_CELL_SEL_MASK, B_AX_EF_RDY, EFUSE_B1_EXTERNALPN_MASK,
    EFUSE_B1_MSSCUSTIDX0_MASK, EFUSE_B1_MSSDEVTYPE_MASK, EFUSE_B2_CUSTOMER_MASK, EFUSE_B2_MSSCUSTIDX1_MASK,
    EFUSE_B2_MSSKEYNUM_MASK, EFUSE_B2_SERIALNUM_MASK, EFUSE_EXTERNALPN_ADDR_AX, MSS_DEV_TYPE_FWSEC_DEF,
    MSS_DEV_TYPE_FWSEC_NONLIN_INBOX_COB, MSS_DEV_TYPE_FWSEC_NONLIN_INBOX_NON_COB,
    MSS_DEV_TYPE_FWSEC_NONWIN_INBOX, MSS_DEV_TYPE_FWSEC_WINLIN_INBOX, OTP_KEY_INFO_NUM, RF_PATH_A, RF_PATH_B,
    RF_PATH_NUM_8852A, RTW89_EFUSE_BANK_WIFI, RTW89_FW_MSS_DEV_TYPE_FWSEC_DEF, RTW89_FW_MSS_DEV_TYPE_FWSEC_INV,
    R_AX_EFUSE_CTRL, R_AX_EFUSE_CTRL_1, R_AX_SYS_WL_EFUSE_CTRL, TSSI_MCS_2G_CH_GROUP_NUM, TSSI_TRIM_CH_GROUP_NUM,
)
from .iopoll import read_poll_timeout
from .state import rtw89_dev
from .tables import (
    otp_key_info_customer, otp_key_info_externalPN, otp_key_info_serialNum, rtw8852a_efuse, rtw8852a_tssi_offset,
    rtw8852au_efuse,
)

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


def rtw89_dump_logical_efuse_map(rtwdev: rtw89_dev, phy_map: bytearray, log_map: bytearray) -> int:
    physical_size = rtwdev.chip.physical_efuse_size
    logical_size = rtwdev.chip.logical_efuse_size
    sec_ctrl_size = rtwdev.chip.sec_ctrl_efuse_size
    phy_idx = sec_ctrl_size
    while phy_idx < physical_size - sec_ctrl_size:
        hdr1 = phy_map[phy_idx]
        hdr2 = phy_map[phy_idx + 1]
        if hdr1 == 0xFF or hdr2 == 0xFF:
            break

        blk_idx = (hdr2 & 0xF0) >> 4 | (hdr1 & 0x0F) << 4
        word_en = hdr2 & 0xF
        phy_idx += 2

        for i in range(4):
            if word_en & 1 << i:        # a set bit: the word isn't programmed
                continue
            log_idx = (blk_idx << 3) + (i << 1)
            if phy_idx + 1 > physical_size - sec_ctrl_size - 1 or log_idx + 1 > logical_size:
                return -errno.EINVAL
            log_map[log_idx:log_idx + 2] = phy_map[phy_idx:phy_idx + 2]
            phy_idx += 2
    return 0


def rtw89_parse_efuse_map_ax(rtwdev: rtw89_dev) -> int:
    """No dav map: the 8852A's dav_phy_efuse_size and dav_log_efuse_size are 0 (rtw8852a.c:2443-2444)."""
    if not rtwdev.read16(R_AX_SYS_WL_EFUSE_CTRL) & B_AX_AUTOLOAD_SUS:
        logger.warning("failed to check efuse autoload")

    phy_map = bytearray(rtwdev.chip.physical_efuse_size)
    ret = rtw89_dump_physical_efuse_map(rtwdev, phy_map, 0, len(phy_map))
    if ret:
        logger.warning("failed to dump efuse physical map")
        return ret

    log_map = bytearray(b"\xff" * rtwdev.chip.logical_efuse_size)
    ret = rtw89_dump_logical_efuse_map(rtwdev, phy_map, log_map)
    if ret:
        logger.warning("failed to dump efuse logical map")
        return ret

    rtw8852a_read_efuse(rtwdev, log_map)
    return 0


def rtw89_parse_phycap_map_ax(rtwdev: rtw89_dev) -> int:
    phycap_map = bytearray(rtwdev.chip.phycap_size)
    ret = rtw89_dump_physical_efuse_map(rtwdev, phycap_map, rtwdev.chip.phycap_addr, len(phycap_map))
    if ret:
        logger.warning("failed to dump phycap map")
        return ret
    rtw8852a_read_phycap(rtwdev, phycap_map)
    return 0


def rtw8852a_efuse_parsing_tssi(rtwdev: rtw89_dev, log_map: bytearray) -> None:
    tssi = rtwdev.tssi
    ofst = (log_map[rtw8852a_efuse.path_a_tssi], log_map[rtw8852a_efuse.path_b_tssi])

    tssi.thermal[RF_PATH_A] = log_map[rtw8852a_efuse.path_a_therm]
    tssi.thermal[RF_PATH_B] = log_map[rtw8852a_efuse.path_b_therm]

    for i in range(RF_PATH_NUM_8852A):
        path_tssi = memoryview(ofst[i]).cast("b")
        tssi.tssi_cck[i][:] = path_tssi[rtw8852a_tssi_offset.cck_tssi]
        tssi.tssi_mcs[i][:TSSI_MCS_2G_CH_GROUP_NUM] = path_tssi[rtw8852a_tssi_offset.bw40_tssi]
        tssi.tssi_mcs[i][TSSI_MCS_2G_CH_GROUP_NUM:] = path_tssi[rtw8852a_tssi_offset.bw40_1s_tssi_5g]
        logger.debug("[TSSI][EFUSE] path=%d cck=%s mcs=%s", i, tssi.tssi_cck[i], tssi.tssi_mcs[i])


def rtw8852a_read_efuse(rtwdev: rtw89_dev, log_map: bytearray) -> None:
    efuse = rtwdev.efuse
    efuse.country_code = bytes(log_map[rtw8852a_efuse.country_code])
    rtw8852a_efuse_parsing_tssi(rtwdev, log_map)
    efuse.addr = bytes(log_map[rtw8852a_efuse.u][rtw8852au_efuse.mac_addr])
    efuse.rfe_type = log_map[rtw8852a_efuse.rfe_type]
    efuse.xtal_cap = log_map[rtw8852a_efuse.xtal_k]


def rtw8852a_phycap_parsing_tssi(rtwdev: rtw89_dev, phycap_map: bytearray) -> None:
    tssi = rtwdev.tssi
    tssi_trim_addr = (0x5D6, 0x5AB)
    addr = rtwdev.chip.phycap_addr
    trims = memoryview(phycap_map).cast("b")
    pg = False

    for i in range(RF_PATH_NUM_8852A):
        for j in range(TSSI_TRIM_CH_GROUP_NUM):
            # addrs are in decreasing order
            ofst = tssi_trim_addr[i] - addr - j
            tssi.tssi_trim[i][j] = trims[ofst]
            if phycap_map[ofst] != 0xFF:
                pg = True

    if not pg:
        for path_trim in tssi.tssi_trim:
            path_trim[:] = [0] * TSSI_TRIM_CH_GROUP_NUM
        logger.debug("[TSSI][TRIM] no PG, set all trim info to 0")

    for i in range(RF_PATH_NUM_8852A):
        logger.debug("[TSSI] path=%d trim=%s", i, tssi.tssi_trim[i])


def rtw8852a_phycap_parsing_thermal_trim(rtwdev: rtw89_dev, phycap_map: bytearray) -> None:
    info = rtwdev.pwr_trim
    thm_trim_addr = (0x5DF, 0x5DC)
    addr = rtwdev.chip.phycap_addr
    for i in range(RF_PATH_NUM_8852A):
        info.thermal_trim[i] = phycap_map[thm_trim_addr[i] - addr]
        logger.debug("[THERMAL][TRIM] path=%d thermal_trim=0x%x", i, info.thermal_trim[i])
        if info.thermal_trim[i] != 0xFF:
            info.pg_thermal_trim = True


def rtw8852a_phycap_parsing_pa_bias_trim(rtwdev: rtw89_dev, phycap_map: bytearray) -> None:
    info = rtwdev.pwr_trim
    pabias_trim_addr = (0x5DE, 0x5DB)
    addr = rtwdev.chip.phycap_addr
    for i in range(RF_PATH_NUM_8852A):
        info.pa_bias_trim[i] = phycap_map[pabias_trim_addr[i] - addr]
        logger.debug("[PA_BIAS][TRIM] path=%d pa_bias_trim=0x%x", i, info.pa_bias_trim[i])
        if info.pa_bias_trim[i] != 0xFF:
            info.pg_pa_bias_trim = True


def rtw8852a_read_phycap(rtwdev: rtw89_dev, phycap_map: bytearray) -> None:
    rtw8852a_phycap_parsing_tssi(rtwdev, phycap_map)
    rtw8852a_phycap_parsing_thermal_trim(rtwdev, phycap_map)
    rtw8852a_phycap_parsing_pa_bias_trim(rtwdev, phycap_map)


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
