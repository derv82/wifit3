"""Channel contexts of the rtw89 driver (chan.c, chan.h)."""
from .constants import NL80211_BAND_2GHZ
from .state import cfg80211_chan_def, rtw89_chan, rtw89_dev


def rtw89_set_entity_state(rtwdev: rtw89_dev, phy_idx: int, active: bool) -> None:
    rtwdev.hal.entity_active[phy_idx] = active


def rtw89_chandef_get(rtwdev: rtw89_dev, idx: int) -> cfg80211_chan_def:
    """No roc_chandef: wifit3 has no remain-on-channel."""
    return rtwdev.hal.chanctx[idx].chandef


def rtw89_chan_get(rtwdev: rtw89_dev, idx: int) -> rtw89_chan:
    return rtwdev.hal.chanctx[idx].chan


def ieee80211_channel_to_frequency(chan: int, band: int) -> int:
    """MHz, 0 for a channel the band doesn't have (cfg80211, net/wireless/util.c)."""
    if chan <= 0:
        return 0
    if band == NL80211_BAND_2GHZ:
        if chan == 14:
            return 2484
        if chan < 14:
            return 2407 + chan * 5
        return 0
    if 182 <= chan <= 196:
        return 4000 + chan * 5
    return 5000 + chan * 5
