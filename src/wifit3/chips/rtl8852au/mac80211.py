"""The monitor interface and its channel: the rtw89 side (mac80211.c) and mac80211's own calls into it."""
import errno
import logging

from .chan import rtw89_config_entity_chandef
from .coex import rtw89_btc_ntfy_role_info
from .constants import (
    B_AX_A_A1_MATCH, B_AX_A_BC, B_AX_A_BCN_CHK_EN, B_AX_A_BC_CAM_MATCH, B_AX_A_CRC32_ERR, B_AX_A_MC,
    B_AX_A_UC_CAM_MATCH, B_AX_SNIFFER_MODE, FIF_ALLMULTI, FIF_BCN_PRBRESP_PROMISC, FIF_CONTROL, FIF_FCSFAIL,
    FIF_OTHER_BSS, FIF_PROBE_REQ, FIF_PSPOLL, IEEE80211_CONF_CHANGE_CHANNEL, IEEE80211_CONF_CHANGE_MONITOR,
    IEEE80211_CONF_MONITOR, IEEE80211_FCTL_FROMDS, IEEE80211_FCTL_FTYPE, IEEE80211_FCTL_TODS, IEEE80211_FTYPE_DATA,
    IEEE80211_QOS_CTL_TAG1D_MASK, IEEE80211_STYPE_QOS_DATA, RTW89_CHANCTX_0, RTW89_CORE_TX_TYPE_DATA,
    RTW89_MAX_MAC_ID_NUM, RTW89_PORT_NUM, RTW89_WIFI_ROLE_MONITOR,
)
from .core import rtw89_acquire_mac_id, rtw89_core_acquire_bit_map, rtw89_set_channel
from .mac import rtw89_mac_add_vif, rtw89_mac_set_rx_fltr
from .phy import rtw89_physts_parsing_init
from .state import cfg80211_chan_def, rtw89_dev, rtw89_vif_link
from .tx import ieee80211_hdrlen, rtw89_core_tx_kick_off, rtw89_core_tx_request, rtw89_core_tx_write

logger = logging.getLogger(__name__)

_RFC1042_EAPOL = bytes.fromhex("aaaa03000000888e")      # rfc1042_header, then ETH_P_PAE
_FCTL_A4 = IEEE80211_FCTL_TODS | IEEE80211_FCTL_FROMDS


def rtw89_ops_tx(rtwdev: rtw89_dev, tx_req: rtw89_core_tx_request) -> None:
    ret = rtw89_core_tx_write(rtwdev, tx_req)
    if ret:
        logger.error("failed to transmit skb: %d", ret)
        return
    rtw89_core_tx_kick_off(rtwdev, tx_req.desc_info.qsel)


def rtw89_ops_add_interface(rtwdev: rtw89_dev) -> int:
    """For mac80211's virtual monitor interface, whose address is all zeros (ieee80211_add_virtual_monitor). With
    __rtw89_ops_add_iface_link, rtw89_init_vif, rtw89_vif_set_link and rtw89_vif_type_mapping, which changes only
    wifi_role for a monitor."""
    mac_id = rtw89_acquire_mac_id(rtwdev)
    if mac_id == RTW89_MAX_MAC_ID_NUM:
        return -errno.ENOSPC
    port = rtw89_core_acquire_bit_map(rtwdev.hw_port, RTW89_PORT_NUM)
    if port == RTW89_PORT_NUM:
        rtwdev.mac_id_map.remove(mac_id)
        return -errno.ENOSPC

    rtwvif_link = rtw89_vif_link(mac_id, port, wifi_role=RTW89_WIFI_ROLE_MONITOR)
    rtwdev.rtwvifs_list.append(rtwvif_link)

    ret = rtw89_mac_add_vif(rtwdev, rtwvif_link)
    if ret:
        rtwdev.rtwvifs_list.remove(rtwvif_link)
        rtwdev.hw_port.remove(port)
        rtwdev.mac_id_map.remove(mac_id)
        return ret
    rtw89_btc_ntfy_role_info(rtwdev)
    rtwdev.pure_monitor_mode_vif = rtwvif_link
    return 0


def rtw89_ops_config(rtwdev: rtw89_dev, changed: int, scan: bool = False) -> None:
    """No IEEE80211_CONF_CHANGE_IDLE: wifit3 has no power save. scan: see __rtw89_set_channel."""
    if changed & IEEE80211_CONF_CHANGE_CHANNEL:
        rtw89_config_entity_chandef(rtwdev, RTW89_CHANCTX_0, rtwdev.conf.chandef)
        rtw89_set_channel(rtwdev, scan)
    if changed & IEEE80211_CONF_CHANGE_MONITOR:
        rtw89_physts_parsing_init(rtwdev)


def rtw89_ops_configure_filter(rtwdev: rtw89_dev, changed_flags: int, new_flags: int) -> int:
    """Returns the flags it kept (the C's *new_flags)."""
    hal = rtwdev.hal
    new_flags &= FIF_ALLMULTI | FIF_OTHER_BSS | FIF_FCSFAIL | FIF_BCN_PRBRESP_PROMISC | FIF_PROBE_REQ

    if changed_flags & FIF_ALLMULTI:
        if new_flags & FIF_ALLMULTI:
            hal.rx_fltr &= ~B_AX_A_MC
        else:
            hal.rx_fltr |= B_AX_A_MC
    if changed_flags & FIF_FCSFAIL:
        if new_flags & FIF_FCSFAIL:
            hal.rx_fltr |= B_AX_A_CRC32_ERR
        else:
            hal.rx_fltr &= ~B_AX_A_CRC32_ERR
    if changed_flags & FIF_OTHER_BSS:
        if new_flags & FIF_OTHER_BSS:
            hal.rx_fltr &= ~B_AX_A_A1_MATCH
        else:
            hal.rx_fltr |= B_AX_A_A1_MATCH
    if changed_flags & FIF_BCN_PRBRESP_PROMISC:
        if new_flags & FIF_BCN_PRBRESP_PROMISC:
            hal.rx_fltr &= ~B_AX_A_BCN_CHK_EN
            hal.rx_fltr &= ~B_AX_A_BC
            hal.rx_fltr &= ~B_AX_A_A1_MATCH
        else:
            hal.rx_fltr |= B_AX_A_BCN_CHK_EN
            hal.rx_fltr |= B_AX_A_BC
            hal.rx_fltr |= B_AX_A_A1_MATCH
    if changed_flags & FIF_PROBE_REQ:
        if new_flags & FIF_PROBE_REQ:
            hal.rx_fltr &= ~B_AX_A_BC_CAM_MATCH
            hal.rx_fltr &= ~B_AX_A_UC_CAM_MATCH
        else:
            hal.rx_fltr |= B_AX_A_BC_CAM_MATCH
            hal.rx_fltr |= B_AX_A_UC_CAM_MATCH

    if rtwdev.conf.flags & IEEE80211_CONF_MONITOR:
        hal.rx_fltr |= B_AX_SNIFFER_MODE
    else:
        hal.rx_fltr &= ~B_AX_SNIFFER_MODE

    # The override for rtw89's own scan (mac80211.c:382-386) is not ported.
    rtw89_mac_set_rx_fltr(rtwdev, hal.rx_fltr)
    return new_flags


def ieee80211_configure_filter(rtwdev: rtw89_dev) -> None:
    """mac80211's main.c:37 for one monitor interface with the default flags, MONITOR_FLAG_CONTROL and
    MONITOR_FLAG_OTHER_BSS (iface.c:1920)."""
    new_flags = FIF_BCN_PRBRESP_PROMISC | FIF_CONTROL | FIF_OTHER_BSS | FIF_PSPOLL
    changed_flags = rtwdev.filter_flags ^ new_flags
    rtwdev.filter_flags = rtw89_ops_configure_filter(rtwdev, changed_flags, new_flags)


def ieee80211_do_open(rtwdev: rtw89_dev) -> int:
    """mac80211's iface.c:1320 for the monitor interface, after rtw89_ops_start. The second ieee80211_configure_filter
    is the one that bringing the interface up queues (ieee80211_set_multicast_list, iface.c:857)."""
    ret = rtw89_ops_add_interface(rtwdev)
    if ret:
        return ret
    rtwdev.conf.flags |= IEEE80211_CONF_MONITOR
    ieee80211_configure_filter(rtwdev)
    rtw89_ops_config(rtwdev, IEEE80211_CONF_CHANGE_MONITOR)
    ieee80211_configure_filter(rtwdev)
    return 0


def ieee80211_hw_conf_chan(rtwdev: rtw89_dev, chandef: cfg80211_chan_def, scan: bool) -> None:
    """mac80211's main.c:242. Also tunes to the current channel, which mac80211 skips."""
    rtwdev.conf.chandef = chandef
    rtw89_ops_config(rtwdev, IEEE80211_CONF_CHANGE_CHANNEL, scan)


def ieee80211_monitor_start_xmit(rtwdev: rtw89_dev, skb: bytes) -> None:
    """What an injected frame gets from mac80211 (tx.c:2305) on its way to rtw89_ops_tx. No radiotap header, so no rate
    or flags of its own. A frame shorter than its header is dropped."""
    fc = int.from_bytes(skb[:2], "little")
    hdrlen = ieee80211_hdrlen(fc)
    if len(skb) < max(hdrlen, 10):      # 10: tx.c:1945
        logger.error("dropped a frame of %d bytes: its header has %d", len(skb), hdrlen)
        return
    is_data = fc & IEEE80211_FCTL_FTYPE == IEEE80211_FTYPE_DATA
    if not is_data:                     # ieee80211_select_queue_80211 (wme.c)
        priority = 7
    elif not fc & IEEE80211_STYPE_QOS_DATA:
        priority = 0
    else:
        priority = skb[30 if fc & _FCTL_A4 == _FCTL_A4 else 24] & IEEE80211_QOS_CTL_TAG1D_MASK
    rtw89_ops_tx(rtwdev, rtw89_core_tx_request(
        RTW89_CORE_TX_TYPE_DATA, skb, rtwvif_link=rtwdev.pure_monitor_mode_vif, priority=priority,
        port_ctrl_proto=is_data and skb[hdrlen:hdrlen + 8] == _RFC1042_EAPOL))
