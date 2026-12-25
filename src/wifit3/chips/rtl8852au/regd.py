"""Regulatory domain of the rtw89 driver (regd.c): the one programmed in the EFUSE picks the TX power limits.
wifit3 takes no country from the user, the OS or an AP, so there is no rtw89_regd_notifier."""
from .state import rtw89_dev
from .tables import rtw89_regd, rtw89_regd_map, rtw89_ww_regd

DEFAULT_COUNTRY = b"US"     # of a card without one. The worldwide limits are 12-15 dB lower on most 5 GHz channels


def rtw89_regd_find_reg_by_name(alpha2: bytes) -> rtw89_regd:
    for regd in rtw89_regd_map:
        if regd.alpha2.encode() == alpha2:
            return regd
    return rtw89_ww_regd


def rtw89_regd_init_hint(rtwdev: rtw89_dev) -> None:
    """The C keeps the worldwide limits when the EFUSE has no country, until the user sets one (regd.c:882)."""
    regd = rtw89_regd_find_reg_by_name(rtwdev.efuse.country_code)
    if regd is rtw89_ww_regd:
        regd = rtw89_regd_find_reg_by_name(DEFAULT_COUNTRY)
    rtwdev.regulatory.regd = regd


def rtw89_regd_get(rtwdev: rtw89_dev, band: int) -> int:
    """No txpwr_uk_follow_etsi: it stays false on USB (regd.c:684)."""
    return rtwdev.regulatory.regd.txpwr_regd[band]
