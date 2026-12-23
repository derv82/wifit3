"""Regulatory domain of the rtw89 driver (regd.c): the one programmed in the EFUSE picks the TX power limits.
wifit3 takes no country from the user, the OS or an AP, so there is no rtw89_regd_notifier."""
from .state import rtw89_dev
from .tables import rtw89_regd, rtw89_regd_map, rtw89_ww_regd


def rtw89_regd_find_reg_by_name(alpha2: bytes) -> rtw89_regd:
    for regd in rtw89_regd_map:
        if regd.alpha2.encode() == alpha2:
            return regd
    return rtw89_ww_regd


def rtw89_regd_init_hint(rtwdev: rtw89_dev) -> None:
    rtwdev.regulatory.regd = rtw89_regd_find_reg_by_name(rtwdev.efuse.country_code)


def rtw89_regd_get(rtwdev: rtw89_dev, band: int) -> int:
    """No txpwr_uk_follow_etsi: it stays false on USB (regd.c:684)."""
    return rtwdev.regulatory.regd.txpwr_regd[band]
