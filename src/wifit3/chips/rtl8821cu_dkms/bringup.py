"""RTL8821CU cold bring-up sequence — the canonical init the byte-for-byte gate verifies.

The cold path, in the order the wire shows:
  1. halmac mount chip-detect  (SYS_CFG2 / SYS_CFG1+1)         — chipid.mount_get_chip_info
  2. chip-version read         (SYS_CFG1 / SYS_STATUS1 / 0x68) — chipid.read_chip_version
  3. EFUSE dump + decode + parse                                — efuse.read_efuse
  4. MAC-hidden-rpt readback   (power-on + FW download + C2H)   — read_mac_hidden_rpt
The chip-info read (`rtl8821c_read_efuse`) ends by calling `hal_read_mac_hidden_rpt`, which is
what actually powers the chip and downloads firmware on this driver — so the cold FW download
lives here, not in the later `_halmac_init_hal`. Later milestones (MAC/BB/RF init, monitor
entry) extend ``cold_bringup`` past the report readback.
"""
from __future__ import annotations

import logging
import time

from . import (bb, btcwifionly, chan, chipid, dm, efuse, firmware, init, led, mac, phy, phy_cond,
               pwrseq, rf, transport)

logger = logging.getLogger(__name__)

REG_C2HEVT_MSG_NORMAL = 0x01A0      # [SRC] include/hal_com_reg.h:149
_C2H_DEFEATURE_RSVD = 0xFD          # [SRC] hal/hal_com_c2h.h:79 — "FW: report MAC-hidden via reg"
_C2H_MAC_HIDDEN_RPT = 0x19          # [SRC] hal/hal_com_c2h.h:67 — report-ready marker
_C2H_DBG = 0x00                     # [SRC] hal/hal_com_c2h.h:51 — "host done reading"
_MAC_HIDDEN_RPT_LEN = 8 + 5         # MAC_HIDDEN_RPT_LEN + MAC_HIDDEN_RPT_2_LEN


def power_on(t, info, already_on: bool = False) -> bool:
    """[SRC] rtl8821c_power_on halinit.c:78 via rtw_hal_power_on hal_intf.c:461.

    The APFM_ON_MAC software flag makes the power sequence idempotent: the first call runs
    hal_power_on (pre-init, card-enable switch, post-switch config) and the second skips it.
    Returns the new flag.
    """
    if not already_on:
        init.pre_init_system_cfg(t)
        pwrseq.mac_pwr_switch(t, info.chip_ver, power_on=True)
        init.init_system_cfg(t)
    return True


def read_mac_hidden_rpt(t, info) -> None:
    """[SRC] hal_read_mac_hidden_rpt hal_com.c:1550 (USB path).

    Power the chip on, tell the FW to report its MAC-hidden capability bits through a register
    (C2HEVT = DEFEATURE), download firmware (which powers on again — idempotent), then poll the
    report and acknowledge. The cold-boot firmware download is reached from here.
    """
    mac_hidden_rpt = bytes(_MAC_HIDDEN_RPT_LEN)
    start = time.monotonic()
    cnt = 0
    timeout_ms = 800
    min_cnt = 10
    id = _C2H_DEFEATURE_RSVD
    on = power_on(t, info, already_on=False)
    t.write8(REG_C2HEVT_MSG_NORMAL, _C2H_DEFEATURE_RSVD)
    try:
        firmware.fw_dl(t, info, on, power_on)
        fwdl_error = None
    except RuntimeError as err:
        logger.error("rtl8821c_fw_dl Download Firmware from array failed")
        fwdl_error = err
    if fwdl_error is None:
        start = time.monotonic()
        while True:
            cnt += 1
            id = t.read8(REG_C2HEVT_MSG_NORMAL)
            if id == _C2H_MAC_HIDDEN_RPT:
                break
            time.sleep(0.010)
            if not ((time.monotonic() - start) * 1000 < timeout_ms or cnt < min_cnt):
                break
        if id == _C2H_MAC_HIDDEN_RPT:
            mac_hidden_rpt = bytes(t.read8(REG_C2HEVT_MSG_NORMAL + 2 + i)
                                   for i in range(_MAC_HIDDEN_RPT_LEN))
        t.write8(REG_C2HEVT_MSG_NORMAL, _C2H_DBG)
    # mac_hidden_rpt_hdl: c2h_mac_hidden_rpt_hdl [SRC] hal_com.c:1426 — PackageType = report[4] bits 4..6. It feeds
    # the phydm general-info H2C, but only on the *next* init: this report is read after the cold
    # _send_general_info already ran (inside fw_dl above), so cold sends package_type=0.
    info.package_type = (mac_hidden_rpt[4] >> 4) & 0x07
    power_off(t, info, on)
    if fwdl_error is not None or id != _C2H_MAC_HIDDEN_RPT:
        raise RuntimeError(f"RTL8821CU: hal_read_mac_hidden_rpt Fail! ({cnt}, "
                           f"{int((time.monotonic() - start) * 1000)}ms), fwdl:{int(fwdl_error is None)}, "
                           f"id:0x{id:02x}") from fwdl_error


def power_off(t, info, on: bool) -> None:
    """[SRC] rtw_hal_power_off hal_intf.c:475 -> rtl8821c_power_off rtl8821c_halinit.c:111.
    ``on`` is APFM_ON_MAC; a card-disable polling timeout logs and returns, as the C."""
    if not on:
        return
    try:
        pwrseq.mac_pwr_switch(t, info.chip_ver, power_on=False)
    except RuntimeError:
        logger.error("rtl8821c_power_off: Power OFF Fail!!")


def hal_init(t, info) -> dm.DmState:
    """[SRC] _halmac_init_hal hal_halmac.c:3576 — the real HW init `airmon-ng start` triggers
    (via rtw_hal_init). The probe powered the chip off after reading FW caps, so this re-runs
    the full bring-up: power on, download FW, init the MAC flow, send the FW general/phydm info,
    then init the MAC registers / RX-info / BB+RF / interface (later milestones).

    Unlike the cold MAC-hidden FW download, ``not_xmitframe_fw_dl`` is 0 here, so the reserved-
    page chunks take the full ``update_txdesc`` descriptor (``full=True``). The H2C general-info
    path is byte-identical to cold (``update_txdesc_h2c_pkt`` == the minimal H2C descriptor)."""
    power_on(t, info, already_on=False)
    firmware.download_fw(t, info, full=True, rsvd_boundary=mac.txff_pages()["boundary"])
    mac.init_mac_flow(t, info)
    firmware.send_general_info(t, info)
    mac.init_mac_register(t)
    mac.config_rx_info(t)
    # rtl8821c_phy_init: enable BB/RF, then the PHYDM BB parameter tables. The table walker keys
    # on the PHYDM-transformed rfe/package (rfe>>3, package override), not the hal->* values.
    cfg = phy_cond.PhyCondConfig(cut=info.chip_ver, rfe=info.phydm_rfe_type,
                                 package=info.phydm_package_type)
    bb.init_bb_rf(t)
    bb.phy_parameter_init(t, post=False)
    bb.init_bb_reg(t, cfg, info.default_rf_set, info.crystal_cap)
    rf.config_radioa(t, cfg)
    rf.odm_config_rf_with_tx_pwr_track_header_file(t, info)   # rtl8821c_phy.c:269
    bb.phy_parameter_init(t, post=True)
    mac.init_interface_cfg(t)
    # rtl8821c_hal_init tail (after _halmac_init_hal): the driver misc/monitor RX-filter setup,
    # then the PHYDM dynamic-mechanism init (DIG/CCK-PD/adaptivity/...).
    mac.hal_init_misc(t, info)
    dm_state = dm.phy_init_haldm(t, info)
    # rtl8821c_hal_init tail after phy_init_haldm: beamforming MU-MIMO/TXBF defaults.
    mac.phy_bf_init(t)
    # rtl8821c_hal_init tail: rtw_btcoex_wifionly_hw_config [SRC] rtl8821c_halinit.c:294.
    btcwifionly.hw_config(t, info)
    # rtl8821cu_hal_init (USB wrapper) tail: hal_init_misc enables the cosmetic WL activity LED.
    led.cfg_wl_led(t)
    return dm_state


def iface_init(t, info) -> None:
    """rtw_hal_init after hal_init [SRC] hal_intf.c:588-611 (no CONFIG_NEW_NETDEV_HDL): rtw_mi_set_mac_addr
    (HW_VAR_MAC_ADDR into REG_MACID) :609, then rtw_restore_hw_port_cfg (BCN_CTRL) :611."""
    mac.set_mac_addr(t, efuse.mac_address(info))
    mac.hw_port_enable(t)


def init_hw_mlme_ext(t, info) -> None:
    """[SRC] init_hw_mlme_ext rtw_mlme_ext.c:1279 — sync driver/HW state: enable RX BAR, then the
    first channel/bandwidth set."""
    # rtw_mlme_ext.c:1289-1296, CONFIG_IEEE80211_BAND_5GHZ arm; current_channel_bw is not tracked at 20 MHz.
    t.current_channel = 0
    t.current_band = chan.BAND_MAX
    mac.enable_rx_bar(t)
    # set_channel_bwmode(cur_channel): the default airmon channel is 1 (2.4 GHz, 20 MHz).
    chan.set_channel(t, info, 1)


def set_monitor_mode(t, info) -> None:
    """The airmon vif setopmode sequence after the channel tune ([SRC] hw_var_set_opmode
    rtl8821c_ops.c:1002): set STATION net-type on the primary vif, then MONITOR (promiscuous RCR +
    all-open RXFLTMAP) on the monitor vif — the driver-side RX-enable for monitor capture."""
    mac.set_opmode_station(t, efuse.mac_address(info))
    mac.set_opmode_monitor(t)


# Cold bring-up split into coarse phases so connect() can report progress between them: connect()
# runs each phase in the executor and fires progress_cb on the loop thread in between. The phase
# order is identical to the flat sequence below, which the byte-for-byte gate drives.

def phase_chip_info(t):
    """Chip detect + version + EFUSE decode. Returns the ``EfuseInfo`` the later phases extend."""
    _, chip_ver = chipid.mount_get_chip_info(t)
    chipid.phy_cfg_usb_8821c(chip_ver)
    chipid.read_chip_version(t)
    transport.rtl8821cu_interface_configure(t)      # rtw_hal_chip_configure, usb_intf.c:1129
    info = efuse.read_efuse(t)
    info.chip_ver = chip_ver
    return info


def phase_fw_caps(t, info):
    """Cold power-on + FW download (MAC-hidden report), phydm trim, and RFE board info."""
    read_mac_hidden_rpt(t, info)
    efuse.read_phydm_trim(t, info.phys_map)
    phy.init_hw_info_by_rfe(t, info)


def phase_hal_init(t, info) -> dm.DmState:
    """The full HW init (``_halmac_init_hal`` + tail): power-on, FW, MAC flow/registers, BB/RF,
    PHYDM, WiFi-only coex config, LED — the longest phase."""
    return hal_init(t, info)


def phase_iface(t, info):
    """Interface MAC + HW port enable, RX BAR, and the first (ch1 / 20 MHz) channel set."""
    iface_init(t, info)
    init_hw_mlme_ext(t, info)


def phase_monitor(t, info):
    """Monitor opmode / RX-enable."""
    set_monitor_mode(t, info)


def cold_bringup(t):
    """The deterministic cold init the driver's connect() runs, in the order the wire shows (see
    module docstring), through monitor entry. Returns the ``EfuseInfo`` so the operational phase
    (airodump channel hops + the LED blink) can drive ``chan.set_channel``. Verified byte-for-byte
    by ``scripts/porting/verify_pcap.py rtl8821cu_dkms``. connect() runs these same phases individually for
    progress reporting and the RX reader start."""
    info = phase_chip_info(t)
    phase_fw_caps(t, info)
    phase_hal_init(t, info)
    phase_iface(t, info)
    phase_monitor(t, info)
    return info
