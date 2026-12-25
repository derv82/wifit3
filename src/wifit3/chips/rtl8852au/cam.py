"""Address CAM and BSSID CAM of the rtw89 driver (cam.c). No security CAM: wifit3 uses no hardware keys."""
import errno
import logging
import struct
from functools import reduce
from operator import xor

from .bitfield import u32_encode_bits
from .constants import (
    ADDR_CAM_ENT_SIZE, ADDR_CAM_W12_BSSID_IDX, ADDR_CAM_W12_BSSID_LEN, ADDR_CAM_W13_BSSID_BB_SEL,
    ADDR_CAM_W13_BSSID_MASK, ADDR_CAM_W13_BSSID_VALID, ADDR_CAM_W1_IDX, ADDR_CAM_W1_LEN, ADDR_CAM_W2_BB_SEL,
    ADDR_CAM_W2_NET_TYPE, ADDR_CAM_W2_SMA_HASH, ADDR_CAM_W2_TMA_HASH, ADDR_CAM_W2_VALID, ADDR_CAM_W3_BSSID_CAM_IDX,
    ADDR_CAM_W8_MACID, ADDR_CAM_W8_PORT_INT, ADDR_CAM_W8_TSF_SYNC, ADDR_CAM_W9_SEC_ENT_MODE, BSSID_CAM_ENT_SIZE,
    RTW89_ADDR_CAM_SEC_NORMAL, RTW89_BSSID_MATCH_ALL,
)
from .state import rtw89_addr_cam_entry, rtw89_bssid_cam_entry, rtw89_dev, rtw89_vif_link

logger = logging.getLogger(__name__)

_ADDR_CAM = struct.Struct("<4I6s6s5I")      # w0-w11 of struct rtw89_h2c_addr_cam_v0; the SMA and TMA are w4-w6
_BSSID_CAM = struct.Struct("<IH6s")         # w12-w14 of struct rtw89_h2c_addr_cam_v0


def rtw89_cam_init_addr_cam(rtwdev: rtw89_dev, addr_cam: rtw89_addr_cam_entry,
                            bssid_cam: rtw89_bssid_cam_entry) -> int:
    """With rtw89_cam_get_avail_addr_cam."""
    if addr_cam.valid:
        logger.debug("addr cam is already valid; skip init")
        return 0
    addr_cam_map = rtwdev.cam_info.addr_cam_map
    idx = next((idx for idx in range(rtwdev.chip.acam_num) if idx not in addr_cam_map), None)
    if idx is None:
        logger.error("failed to get available addr cam")
        return -errno.EBUSY
    addr_cam_map.add(idx)

    addr_cam.addr_cam_idx = idx
    addr_cam.len = ADDR_CAM_ENT_SIZE
    addr_cam.valid = True
    addr_cam.sec_ent_mode = RTW89_ADDR_CAM_SEC_NORMAL
    addr_cam.bssid_cam_idx = bssid_cam.bssid_cam_idx
    return 0


def rtw89_cam_init_bssid_cam(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link, bssid_cam: rtw89_bssid_cam_entry,
                             bssid: bytes) -> int:
    """With rtw89_cam_get_avail_bssid_cam."""
    if bssid_cam.valid:
        logger.debug("bssid cam is already valid; skip init")
        return 0
    bssid_cam_map = rtwdev.cam_info.bssid_cam_map
    idx = next((idx for idx in range(rtwdev.chip.bcam_num) if idx not in bssid_cam_map), None)
    if idx is None:
        logger.error("failed to get available bssid cam")
        return -errno.EBUSY
    bssid_cam_map.add(idx)

    bssid_cam.bssid_cam_idx = idx
    bssid_cam.phy_idx = rtwvif_link.phy_idx
    bssid_cam.len = BSSID_CAM_ENT_SIZE
    bssid_cam.valid = True
    bssid_cam.bssid = bssid
    return 0


def rtw89_cam_init(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> int:
    ret = rtw89_cam_init_bssid_cam(rtwdev, rtwvif_link, rtwvif_link.bssid_cam, rtwvif_link.bssid)
    if ret:
        logger.error("failed to init bssid cam")
        return ret
    ret = rtw89_cam_init_addr_cam(rtwdev, rtwvif_link.addr_cam, rtwvif_link.bssid_cam)
    if ret:
        logger.error("failed to init addr cam")
    return ret


def rtw89_cam_fill_bssid_cam_info(rtwvif_link: rtw89_vif_link) -> bytes:
    """Returns w12-w14. The BSS colour is 0 without a BSS."""
    bssid_cam = rtwvif_link.bssid_cam
    w12 = (u32_encode_bits(bssid_cam.bssid_cam_idx, ADDR_CAM_W12_BSSID_IDX)
           | u32_encode_bits(bssid_cam.len, ADDR_CAM_W12_BSSID_LEN))
    w13 = (u32_encode_bits(bssid_cam.valid, ADDR_CAM_W13_BSSID_VALID)
           | u32_encode_bits(RTW89_BSSID_MATCH_ALL, ADDR_CAM_W13_BSSID_MASK)
           | u32_encode_bits(bssid_cam.phy_idx, ADDR_CAM_W13_BSSID_BB_SEL))
    return _BSSID_CAM.pack(w12, w13, bssid_cam.bssid)


def rtw89_cam_addr_hash(addr: bytes) -> int:
    """No start: nothing in the C sets an address mask."""
    return reduce(xor, addr)


def rtw89_cam_fill_addr_cam_info(rtwvif_link: rtw89_vif_link) -> bytes:
    """Returns w0-w11, in the layout of addrcam_ver 0. The fields left out are 0 without keys, WoWLAN or an AP."""
    addr_cam = rtwvif_link.addr_cam
    sma = rtwvif_link.mac_addr
    tma = rtwvif_link.bssid
    w1 = (u32_encode_bits(addr_cam.addr_cam_idx, ADDR_CAM_W1_IDX)
          | u32_encode_bits(addr_cam.len, ADDR_CAM_W1_LEN))
    w2 = (u32_encode_bits(addr_cam.valid, ADDR_CAM_W2_VALID)
          | u32_encode_bits(rtwvif_link.net_type, ADDR_CAM_W2_NET_TYPE)
          | u32_encode_bits(rtwvif_link.phy_idx, ADDR_CAM_W2_BB_SEL)
          | u32_encode_bits(rtw89_cam_addr_hash(sma), ADDR_CAM_W2_SMA_HASH)
          | u32_encode_bits(rtw89_cam_addr_hash(tma), ADDR_CAM_W2_TMA_HASH))
    w3 = u32_encode_bits(addr_cam.bssid_cam_idx, ADDR_CAM_W3_BSSID_CAM_IDX)
    w8 = (u32_encode_bits(rtwvif_link.port, ADDR_CAM_W8_PORT_INT)
          | u32_encode_bits(rtwvif_link.port, ADDR_CAM_W8_TSF_SYNC)
          | u32_encode_bits(rtwvif_link.mac_id, ADDR_CAM_W8_MACID))
    w9 = u32_encode_bits(addr_cam.sec_ent_mode, ADDR_CAM_W9_SEC_ENT_MODE)
    return _ADDR_CAM.pack(0, w1, w2, w3, sma, tma, 0, w8, w9, 0, 0)
