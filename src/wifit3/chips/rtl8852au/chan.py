"""Channel contexts of the rtw89 driver (chan.c, chan.h)."""
from .constants import (
    NL80211_BAND_2GHZ, NL80211_BAND_5GHZ, RFSI_CTRL_BAND_2GHZ, RFSI_CTRL_BAND_5_6GHZ, RTW89_BAND_2G, RTW89_BAND_5G,
    RTW89_CHANCTX_0, RTW89_CHANNEL_WIDTH_20, RTW89_CH_2G, RTW89_CH_5G_BAND_1, RTW89_CH_5G_BAND_3, RTW89_CH_5G_BAND_4,
    RTW89_SC_DONT_CARE, RTW89_TX_COMP_BAND_2GHZ, RTW89_TX_COMP_BAND_5GHZ_H, RTW89_TX_COMP_BAND_5GHZ_L,
)
from .state import cfg80211_chan_def, rtw89_chan, rtw89_chan_rcd, rtw89_dev


def rtw89_get_entity_state(rtwdev: rtw89_dev, phy_idx: int) -> bool:
    return rtwdev.hal.entity_active[phy_idx]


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


def rtw89_hw_to_nl80211_band(hw_band: int) -> int:
    return NL80211_BAND_5GHZ if hw_band == RTW89_BAND_5G else NL80211_BAND_2GHZ


def rtw89_get_subband_type(band: int, center_chan: int) -> int:
    if band == RTW89_BAND_2G:
        return RTW89_CH_2G
    if 100 <= center_chan <= 144:
        return RTW89_CH_5G_BAND_3
    if 149 <= center_chan <= 177:
        return RTW89_CH_5G_BAND_4
    return RTW89_CH_5G_BAND_1


def rtw89_get_tx_comp_band(band: int, center_chan: int) -> int:
    if band == RTW89_BAND_2G:
        return RTW89_TX_COMP_BAND_2GHZ
    if center_chan < 149:
        return RTW89_TX_COMP_BAND_5GHZ_L
    return RTW89_TX_COMP_BAND_5GHZ_H


def rtw89_chan_create(center_chan: int, band: int) -> rtw89_chan:
    """At 20 MHz the primary channel is the center channel, so rtw89_get_primary_chan_idx gives RTW89_SC_DONT_CARE and
    rtw89_get_primary_sb_idx gives 0."""
    return rtw89_chan(
        channel=center_chan, primary_channel=center_chan, band_type=band, band_width=RTW89_CHANNEL_WIDTH_20,
        freq=ieee80211_channel_to_frequency(center_chan, rtw89_hw_to_nl80211_band(band)),
        subband_type=rtw89_get_subband_type(band, center_chan),
        tx_comp_band=rtw89_get_tx_comp_band(band, center_chan),
        pri_ch_idx=RTW89_SC_DONT_CARE, pri_sb_idx=0,
        rfsi_band=RFSI_CTRL_BAND_2GHZ if band == RTW89_BAND_2G else RFSI_CTRL_BAND_5_6GHZ)


def rtw89_get_channel_params(chandef: cfg80211_chan_def) -> rtw89_chan:
    """core.c:410."""
    channel = chandef.chan
    band = RTW89_BAND_5G if channel.band == NL80211_BAND_5GHZ else RTW89_BAND_2G
    return rtw89_chan_create(channel.hw_value, band)


def rtw89_config_entity_chandef(rtwdev: rtw89_dev, idx: int, chandef: cfg80211_chan_def) -> None:
    """No entity_map: only RTW89_CHANCTX_0 is ever registered, and every tune registers it first."""
    rtwdev.hal.chanctx[idx].chandef = chandef


def rtw89_assign_entity_chan(rtwdev: rtw89_dev, idx: int, new: rtw89_chan) -> None:
    chanctx = rtwdev.hal.chanctx[idx]
    chanctx.rcd = rtw89_chan_rcd(prev_primary_channel=chanctx.chan.primary_channel,
                                 prev_band_type=chanctx.chan.band_type,
                                 band_changed=new.band_type != chanctx.chan.band_type)
    chanctx.chan = new


def rtw89_entity_recalc(rtwdev: rtw89_dev) -> None:
    """The mode is always RTW89_ENTITY_MODE_SCC_OR_SMLD: without mac80211's chanctx ops
    rtw89_entity_calculate_weight counts one active channel context. No interface gets a chanctx_assigned, so
    chanctx_tbl stays RTW89_CHANCTX_IDLE and rtw89_entity_get_conf returns the chan of RTW89_CHANCTX_0.
    mlo_dbcc_mode stays MLO_DBCC_NOT_SUPPORT on AX chips."""
    chandef = rtw89_chandef_get(rtwdev, RTW89_CHANCTX_0)
    rtw89_assign_entity_chan(rtwdev, RTW89_CHANCTX_0, rtw89_get_channel_params(chandef))
