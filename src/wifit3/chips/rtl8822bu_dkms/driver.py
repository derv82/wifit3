"""RTL8822BU driver: a port of the morrownr rtl88x2bu vendor driver (HALMAC + PHYDM).

`connect()` runs `bringup.cold_bringup` (chip-ID, EFUSE, two power/FW/MAC cycles with the bulk-IN RX reader started
in the second, BB/AGC/RF tables, odm_dm_init, the rtl8822b_init tail), tunes channel 1, 149 on an A/B cut
(init_hw_mlme_ext), runs set_opmode_port0 and the monitor entry (`mac.enable_monitor`), then starts the 2 s watchdog. RX frames decode via
`rx.iter_frames`; `inject_frame` is rtw_monitor_xmit_entry (`tx.build_inject_txdesc` + `usb_write_port`).
"""
from __future__ import annotations

import asyncio
import logging
from typing import Callable, ClassVar, List, Optional

import usb.core
import usb.util

from wifit3.chips.driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from wifit3.errors import BringUpError, SetChannelError
from wifit3.dot11.packet import Packet
from wifit3.dot11.parser import WlanFrameParser

from ..rx_reader import RxReaderThread
from . import bringup, chan, dm_watchdog, efuse, led, mac, tx, txpower
from .constants import (
    A_CUT_VERSION, B_CUT_VERSION, BIT_CTRLFLT13EN, DESC_RATE1M, DESC_RATE24M, DESC_RATEVHTSS1MCS9, RATEID_IDX_B,
    RATEID_IDX_BGN_40M_1SS,
    RATEID_IDX_VHT_1SS, RATEID_IDX_VHT_2SS, RATEID_IDX_VHT_3SS, REG_RXFLTMAP1, RF_1T1R, RF_2T2R, RF_2T4R, RF_3T3R,
    RTW_IEEE80211_FCTL_FTYPE, RTW_IEEE80211_FTYPE_DATA, USB_INTERFACE_CLASS_VENDOR, Ant_x2,
)
from .rx import iter_frames
from .transport import Rtl8822buTransport, rtl8822bu_interface_configure, rtw_halmac_usb_get_bulkout_id

logger = logging.getLogger(__name__)

USB_VID_REALTEK = 0x2357
USB_PID_T3U_PLUS = 0x0138
_DEFAULT_CHANNEL = 1
CHANNELS_2G = list(range(1, 15))
CHANNELS_5G = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124,
               128, 132, 136, 140, 144, 149, 153, 157, 161, 165]

# Captured cards: Archer T3U Plus (rfe_type 3 / cut 3) and Archer T4U v3 (rfe_type 2 / cut 3). Other burns run
# ported but hardware-untested RFE arms.
_REF_RFE_TYPE = 3
_REF_CUT = 3
_HARDWARE_VERIFIED_RFE_CUTS = frozenset({(2, 3), (_REF_RFE_TYPE, _REF_CUT)})


def rtw_dynamic_chk_wk_hdl(t: Rtl8822buTransport) -> dm_watchdog.FaCnt:
    """rtw_dynamic_chk_wk_hdl (rtw_cmd.c:2992-3040). No IO in monitor mode: rtw_mi_dynamic_chk_wk_hdl,
    rtw_hal_turbo_edca (hal_dm.c:637-640, unlinked), rtw_ps_processor (rtw_pwrctrl.c:285-293, PS_DENY_MONITOR_MODE),
    rtw_hal_periodic_tsf_update_chk (hal_com.c:3446-3502, no tsf_update_required)."""
    mac.xmit_status_check(t)
    mac.linked_status_check(t)
    mac.dm_DynamicUsbTxAgg(t)
    return dm_watchdog.rtl8822b_phy_haldm_watchdog(t)    # rtw_hal_dm_watchdog (hal_intf.c:1123-1128)


def rtw_hal_deinit(t: Rtl8822buTransport, chip_ver: int) -> None:
    """rtw_hal_deinit (hal_intf.c:659-672) -> rtl8822bu_deinit (rtl8822bu_halinit.c:227-253) -> rtl8822b_deinit
    (rtl8822b_halinit.c:330-347) -> rtw_halmac_deinit_hal (hal_halmac.c:3723-3746): deinit_usb_cfg_88xx does no IO.
    LED_CTL_POWER_OFF's swledoff returns on RTW_CANNOT_RUN (rtl8822bu_led.c:72-77)."""
    led.hal_deinit_misc(t)
    bringup.rtl8822b_power_off(t, chip_ver, True)


def rtw_dev_unload(t: Rtl8822buTransport, chip_ver: int) -> None:
    """rtw_dev_unload (os_intfs.c:4826-4889) from rtw_intf_stop on: no IO in rtw_stop_drv_threads."""
    if mac.check_ips_status(t):
        logger.info("rtw_dev_unload: driver in IPS-FWLPS")
    else:
        logger.info("rtw_dev_unload: driver not in IPS")
    if not t.surprise_removed:
        rtw_hal_deinit(t, chip_ver)
        t.surprise_removed = True


class Rtl8822buDkmsDriver(Driver):
    SUPPORTED_CHANNELS: ClassVar[List[int]] = Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS
    FAKE_MAC = FakeMacSupport.SPOOFABLE

    def __init__(self, transport: Rtl8822buTransport):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.transport = transport
        self.mac_address: Optional[str] = None
        self._chip = None                       # (info, efuse) from cold_bringup
        # EFUSE rfe_type and chip cut, set by connect() from cold_bringup; chan.set_channel_bw selects the
        # CCA table, RFE pinmux and SoML RxHP arm by them.
        self._rfe_type: int = _REF_RFE_TYPE
        self._cut: int = _REF_CUT
        self._channel: Optional[int] = None
        self._rx_cb: Optional[Callable[[Packet], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._reader: Optional[RxReaderThread] = None
        self._wifi_interface_number = 0
        self._io_lock = asyncio.Lock()
        self._watchdog_task: Optional[asyncio.Task] = None
        self._tx_led_task: Optional[asyncio.Task] = None
        self.bup = False
        self._dbg_frames = 0
        self._dbg_beacons = 0

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "Rtl8822buDkmsDriver":
        return cls(Rtl8822buTransport(dev))

    def register_rx_callback(self, cb: Callable[[Packet], None]) -> None:
        self._rx_cb = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        """Sink for a terminal RX-reader failure (unplug). Forwarded to the RxReaderThread's
        on_fatal; resolved at call time so registration order vs connect() can't strand it."""
        self._on_lost = cb

    def _claim(self) -> None:
        """Configure and claim the vendor-class WiFi interface, not a combo card's Bluetooth interfaces
        (OS-level USB plumbing, no vendor register IO)."""
        dev = self.transport.dev
        try:
            dev.set_configuration()
        except usb.core.USBError as e:
            logger.debug("set_configuration: %s", e)
        wifi_interface = usb.util.find_descriptor(dev.get_active_configuration(),
                                                  bInterfaceClass=USB_INTERFACE_CLASS_VENDOR)
        self._wifi_interface_number = wifi_interface.bInterfaceNumber
        try:
            if dev.is_kernel_driver_active(self._wifi_interface_number):
                dev.detach_kernel_driver(self._wifi_interface_number)
        except (NotImplementedError, usb.core.USBError) as e:
            logger.debug("kernel-driver detach skipped: %s", e)
        usb.util.claim_interface(dev, self._wifi_interface_number)

    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(None, self._claim)
            self.transport.usb_dvobj_init()
            rtl8822bu_interface_configure(self.transport)
            self._reader = RxReaderThread(
                loop, self._read_once, self._dispatch, name="8822bu-dkms-rx",
                on_fatal=lambda e: self._on_lost and self._on_lost(e))
            self.transport.intf_start = self._reader.start     # usb_intf_start (usb_intf.c:826-833,1148)

            if progress_cb:
                progress_cb(0.1, "Cold bring-up: chip-ID / EFUSE / FW / MAC / BB / RF")
            info, e = await loop.run_in_executor(None, bringup.cold_bringup, self.transport)
            self._chip = (info, e)
            self._rfe_type, self._cut = e.rfe_type, info.chip_ver
            self.transport.txpwr_pg = txpower.hal_load_txpwr_info(self.transport, e.log_map)   # rtw_hal_dm_init, hal_intf.c:181-183
            self.mac_address = efuse.rtw_macaddr_cfg(e.mac_address).hex(":")    # usb_intf.c:1192
            self._log_detected_config(info, e)
            # rtw_hal_init after hal_init (hal_intf.c:607-616)
            await loop.run_in_executor(None, mac.set_mac_addr, self.transport, self.mac_address)
            await loop.run_in_executor(None, mac.rtw_restore_hw_port_cfg, self.transport)
            # rtl8822b_init_misc A/B cut (rtl8822b_halinit.c:227-246): wireless_mode 5G, channel 149. The C sets them
            # after probe consumed them (rtw_mlme_ext.c:1353, os_intfs.c:3044); the port applies them.
            cur_channel = _DEFAULT_CHANNEL
            if self.transport.version_id.CUTVersion in (A_CUT_VERSION, B_CUT_VERSION):
                self.SUPPORTED_CHANNELS = Driver.CHANNELS_5G + Driver.CHANNELS_DFS
                cur_channel = 149

            if progress_cb:
                progress_cb(0.8, f"Tuning to channel {cur_channel} @ 20 MHz")

            def init_hw_mlme_ext(t):
                """rtw_mlme_ext.c:1299-1300: HW_VAR_ENABLE_RX_BAR (hal_com.c:13618-13624), set_channel_bwmode."""
                val16 = t.read16(REG_RXFLTMAP1)
                val16 |= 1 << 8
                t.write16(REG_RXFLTMAP1, val16)
                chan.set_channel_bw(t, cur_channel, txpwr_pg=t.txpwr_pg,
                                    rfe_type=self._rfe_type, cut=self._cut)

            await loop.run_in_executor(None, init_hw_mlme_ext, self.transport)
            await loop.run_in_executor(None, mac.set_opmode_port0, self.transport)   # rtw_hal_init_opmode
            self.transport.dynamic_rrsr_en = True    # rtw_phydm_dyn_rrsr_en(en_dyn_rrsr=1) (hal_intf.c:641, os_intfs.c:1017)
            self._channel = cur_channel

            # The monitor entry: MSR no-link, RCR=AAP|APP_PHYSTS|APP_FCS, DRVINFO sniffer-mode, RXFLTMAP0/1/2=0xFFFF but the ACK bit.
            await loop.run_in_executor(None, mac.enable_monitor, self.transport)

            # The runtime PHYDM watchdog (~2 s cadence) carries t.dm_dig_table from the AGC load, dig_init
            # and the tune. Reads FA counters, adapts IGI (0xC50/0xE50), resets the counters.
            self.bup = True                         # os_intfs.c:4074, before the dynamic_chk_timer :4086
            self._watchdog_task = loop.create_task(self._watchdog_loop())

            if progress_cb:
                progress_cb(1.0, f"Tuned to channel {cur_channel} @ 20 MHz (monitor)")
            return True
        except (IOError, usb.core.USBError, RuntimeError, ValueError) as e:
            raise BringUpError("bring-up", str(e)) from e

    def _log_detected_config(self, info, e) -> None:
        """One-line log of the EFUSE/chip-cut burn at connect. rfe/cut burns not in the
        hardware-verified set are tagged."""
        untested = (e.rfe_type, info.chip_ver) not in _HARDWARE_VERIFIED_RFE_CUTS
        logger.info(
            "RTL8822BU board: rfe_type=%d cut=%d rf_type=%d crystal_cap=0x%02x thermal=0x%02x "
            "id_valid=%d usb_switch=%d eeprom_vidpid=%04x:%04x regulatory=%d interface=%d "
            "bt_raw=%d bt_coexist=%d bt_ant=%d bt_path=%s board_type=0x%02x "
            "pa_lna=2g:%d/%d 5g:%d/%d type=gpa%d/apa%d/glna%d/alna%d mac=%s%s",
            e.rfe_type, info.chip_ver, self.transport.rf_type, e.crystal_cap, e.thermal_meter, int(e.eeprom_id_valid),
            int(e.usb_mode_switch), e.eeprom_vid, e.eeprom_pid, e.regulatory,
            e.interface_sel, int(e.bt_coexist_raw), int(e.bt_coexist), 2 if e.bt_ant_num == Ant_x2 else 1,
            "B" if e.bt_ant_path else "A", e.board_type, int(e.external_pa_2g),
            int(e.external_lna_2g), int(e.external_pa_5g), int(e.external_lna_5g), e.type_gpa,
            e.type_apa, e.type_glna, e.type_alna, e.mac_address.hex(":"),
            "  [untested variant]" if untested else "")

    async def _watchdog_loop(self) -> None:
        """rtw_dynamic_check_timer_handlder (rtw_mlme.c:4101-4130): `rtw_dynamic_chk_wk_hdl` every 2 s, waiting
        for `_io_lock` as the C's cmd thread serialises it. A transient USB hiccup skips the tick rather than
        killing the loop."""
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(2.0)
            try:
                async with self._io_lock:
                    fa = await loop.run_in_executor(None, rtw_dynamic_chk_wk_hdl, self.transport)
                if logger.isEnabledFor(logging.DEBUG):
                    dig_t = self.transport.dm_dig_table
                    logger.debug(
                        "[WATCHDOG] fa=%d cca=%d cck=%d ofdm=%d igi=0x%02x cckpd=%d cck_ma=%s",
                        fa.cnt_all, fa.cnt_cca_all, fa.cck_fail, fa.ofdm_fail,
                        dig_t.cur_ig_value, dig_t.cck_pd_lv,
                        "reset" if dig_t.cck_fa_ma == dm_watchdog.CCK_FA_MA_RESET
                        else dig_t.cck_fa_ma)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.debug("8822bu watchdog tick skipped: %s", e)

    # --- RX path -----------------------------------------------------------
    def _read_once(self) -> Optional[bytes]:
        return self.transport.bulk_in()

    def _dispatch(self, buf: bytes) -> None:
        cb = self._rx_cb
        if cb is None and not self._ack_detect_on:
            return
        for frame, rssi in iter_frames(self.transport, buf):
            # A 10-byte 0xD4 frame is an ACK (the parser drops control frames); the base tallies it
            # iff the ACK tap is armed and RA=frame[4:10] is a MAC we inject as.
            if len(frame) == 10 and frame[0] == 0xD4:
                self.record_ack(frame)
                continue
            if cb is None:
                continue
            parsed = WlanFrameParser.parse_80211_frame(frame, rssi)
            if parsed is not None:
                self._dbg_frames += 1                       # per-dwell tally (see set_channel)
                if parsed.type == "beacon":
                    self._dbg_beacons += 1
                cb(parsed)

    def _reset_rx_debug_stats(self) -> None:
        self._dbg_frames = 0
        self._dbg_beacons = 0

    async def _set_rx_acks(self, enabled: bool) -> None:
        """RXFLTMAP1 BIT_CTRLFLT13EN (ACK subtype) on or off; enable_monitor leaves it off."""
        def _update() -> None:
            value = self.transport.read16(REG_RXFLTMAP1)
            if enabled:
                value |= BIT_CTRLFLT13EN
            else:
                value &= ~BIT_CTRLFLT13EN
            self.transport.write16(REG_RXFLTMAP1, value)
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, _update)

    async def _enable_rx_acks(self) -> None:
        await self._set_rx_acks(True)

    async def _disable_rx_acks(self) -> None:
        await self._set_rx_acks(False)

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"RTL8822BU: channel {channel} not supported")
        if channel == self._channel:                # same channel and BW: nothing to set (rtl8822b_phy.c:1056)
            return
        loop = asyncio.get_running_loop()
        prev = self._channel
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug("[HOP] ch%s->%d | ch%s dwell: frames=%d beacons=%d",
                         prev, channel, prev, self._dbg_frames, self._dbg_beacons)
        self._reset_rx_debug_stats()

        def _tune(t):
            chan.set_channel_bw(t, channel, prev_ch=prev, txpwr_pg=t.txpwr_pg,
                                rfe_type=self._rfe_type, cut=self._cut)

        async with self._io_lock:
            await loop.run_in_executor(None, _tune, self.transport)
        self._channel = channel

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """rtw_monitor_xmit_entry (rtw_xmit.c:4871-4952) -> dump_mgntframe -> rtw_dump_xframe
        (rtl8822bu_xmit.c:373-457)."""
        pframe = bytes(frame_bytes)
        frame_ctl = int.from_bytes(pframe[0:2], "little")
        if (frame_ctl & RTW_IEEE80211_FCTL_FTYPE) == RTW_IEEE80211_FTYPE_DATA:
            # update_monitor_frame_attrib (rtw_mlme_ext.c:7628-7686), CONFIG_80211AC_VHT: raid by pHalData->rf_type,
            # rate MGN_VHT1SS_MCS9.
            rf_type = self.transport.rf_type
            if rf_type == RF_1T1R:
                raid = RATEID_IDX_VHT_1SS
            elif rf_type == RF_2T2R or rf_type == RF_2T4R:
                raid = RATEID_IDX_VHT_2SS
            elif rf_type == RF_3T3R:
                raid = RATEID_IDX_VHT_3SS
            else:
                raid = RATEID_IDX_BGN_40M_1SS
            hw_rate = DESC_RATEVHTSS1MCS9                  # MRateToHwRate(MGN_VHT1SS_MCS9)
            if pframe[16:22] == b"\xff" * 6 or pframe[4:10] == b"\xff" * 6:   # is_broadcast_mac_addr(addr3 / addr1)
                hw_rate = DESC_RATE24M                     # MRateToHwRate(MGN_24M)
        else:
            # update_mgntframe_attrib (rtw_mlme_ext.c:7760-7765): tx_rate is init_mlme_ext_priv's CCK 1M on every
            # band (rtw_mlme_ext.c:1362-1365, rtw_channel 1, 11B in the wireless mode); monitor mode never updates it.
            raid = RATEID_IDX_B                            # rtw_get_mgntframe_raid(WIRELESS_11B)
            hw_rate = DESC_RATE1M                          # MRateToHwRate(MGN_1M)
        payload = tx.build_inject_txdesc(self.transport, pframe, hw_rate=hw_rate, rate_id=raid)
        bulkout_id = rtw_halmac_usb_get_bulkout_id(self.transport, payload)    # rtl8822bu_xmit.c:428
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, self.transport.usb_write_port, bulkout_id, payload)
        if self._tx_led_task is None or self._tx_led_task.done():
            self._tx_led_task = loop.create_task(self._blink_tx_led())

    async def _blink_tx_led(self) -> None:
        """LED on for LED_BLINK_FASTER_INTERVAL_ALPHA, then off: SwLedControlMode9's LED_CTL_TX blink
        (hal_usb_led.c:3240-3257). wont-fix.md: LED lights on TX only."""
        loop = asyncio.get_running_loop()
        try:
            async with self._io_lock:
                await loop.run_in_executor(None, led.swledon, self.transport)
            await asyncio.sleep(led.LED_BLINK_FASTER_INTERVAL_ALPHA / 1000)
            async with self._io_lock:
                await loop.run_in_executor(None, led.swledoff, self.transport)
        except usb.core.USBError as e:
            logger.debug("8822bu TX LED: %s", e)

    def _stamp_tx_seq(self, frame_bytes: bytes) -> bytes:
        """Realtek HW assigns the 802.11 sequence number (the txdesc sets EN_HWSEQ), so the
        frame goes out unchanged."""
        return frame_bytes

    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """Re-point REG_MACID to ``mac`` so the hardware HW-ACKs frames to it.
        Reversed by exit_active_monitor."""
        await self._set_self_mac(":".join(f"{b:02x}" for b in mac))
        return bytes(mac)

    async def exit_active_monitor(self) -> None:
        """Restore the card's real MAC in REG_MACID."""
        if self.mac_address:
            await self._set_self_mac(self.mac_address)

    async def _set_self_mac(self, mac_str: str) -> None:
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, mac.set_mac_addr, self.transport, mac_str)

    async def close(self) -> None:
        """rtw_dev_remove on rmmod (usb_intf.c:1378-1437); netdev_close and LeaveAllPowerSaveMode do no IO in monitor
        mode. The RX reader stops before drv_stopped, on which bulk_in raises ENODEV (usb_read_port returns quietly)."""
        loop = asyncio.get_running_loop()
        if self._tx_led_task is not None:
            await self._tx_led_task
            self._tx_led_task = None
        async with self._io_lock:
            if self._reader is not None:                # rtw_intf_stop (os_intfs.c:4850)
                await self._reader.stop()
                self._reader = None
            self.transport.drv_stopped = True           # rtw_set_drv_stopped (usb_intf.c:1414)
            if self._watchdog_task is not None:         # rtw_stop_cmd_thread (usb_intf.c:1415)
                self._watchdog_task.cancel()
                await asyncio.wait([self._watchdog_task])
                self._watchdog_task = None
            if self.bup:
                try:
                    await loop.run_in_executor(None, rtw_dev_unload, self.transport, self._cut)
                except usb.core.USBError as e:
                    logger.debug("rtw_dev_unload: %s", e)
                self.bup = False
        try:
            usb.util.release_interface(self.transport.dev, self._wifi_interface_number)
        except usb.core.USBError as e:
            logger.debug("release_interface(%d): %s", self._wifi_interface_number, e)
        self.transport.close()
