"""What mac80211 calls when it brings the monitor interface up (mac80211.c)."""
import errno

from .coex import rtw89_btc_ntfy_role_info
from .constants import RTW89_MAX_MAC_ID_NUM, RTW89_PORT_NUM, RTW89_WIFI_ROLE_MONITOR
from .core import rtw89_acquire_mac_id, rtw89_core_acquire_bit_map
from .mac import rtw89_mac_add_vif
from .state import rtw89_dev, rtw89_vif_link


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
