"""Coexistence of the rtw89 driver (coex.c)."""
import logging

from .state import RTW89_FW_SUIT_VER_CODE, rtw89_dev
from .tables import rtw89_btc_ver_defs

logger = logging.getLogger(__name__)


def rtw89_coex_recognize_ver(rtwdev: rtw89_dev) -> None:
    """The default row (coex.c:362) has chip_id 0 (RTL8852A) and version 0, so a row always matches."""
    suit_ver_code = RTW89_FW_SUIT_VER_CODE(rtwdev.fw.normal)
    rtwdev.btc.ver = next(ver for ver in rtw89_btc_ver_defs if suit_ver_code >= ver.fw_ver_code)
    logger.debug("[BTC] use version def 0x%08x", rtwdev.btc.ver.fw_ver_code)
