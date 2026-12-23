"""Channel contexts of the rtw89 driver (chan.c, chan.h)."""
from .state import cfg80211_chan_def, rtw89_dev


def rtw89_set_entity_state(rtwdev: rtw89_dev, phy_idx: int, active: bool) -> None:
    rtwdev.hal.entity_active[phy_idx] = active


def rtw89_chandef_get(rtwdev: rtw89_dev, idx: int) -> cfg80211_chan_def:
    """No roc_chandef: wifit3 has no remain-on-channel."""
    return rtwdev.hal.chanctx[idx].chandef
