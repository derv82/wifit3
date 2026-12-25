"""RTL8821AU / RTL8811AU driver — vendor (Lucid-Duck DKMS) cleanroom port.

Status: 2.4 GHz monitor RX complete (M1–M5). ``connect()`` runs the deterministic
bring-up — firmware download (M1) -> MAC init (M2) -> BB/RF init (M3) -> 2.4 GHz
channel tune (M4) -> the post-tune hal_init tail + phydm InitHalDm DIG/AGC/EDCCA
seed (M5 §1/§2) -> monitor opmode entry (M5 §3) — then starts the bulk-IN RX reader
(promiscuous monitor frames + per-frame 8821a RSSI) and the runtime phydm DIG/AGC
watchdog. All steps except the live EDCCA PSD search are pcap-verified byte-for-byte.

The RX reader is started **before** the monitor RCR write, as the vendor does: ``_netdev_open``
posts the bulk-IN URBs (os_intfs.c:4026 ``rtw_intf_start``) before monitor opmode sets RCR.

``inject_frame`` (M6) transmits one fake-descriptor frame on bulk-OUT — deauth,
fake-auth, and WEP ARP replay all ride this one path; it is explicit-action only
(passive-by-default). 2.4 GHz + 5 GHz (M7) RX/TX with EFUSE-calibrated per-rate power
are complete.
"""
from __future__ import annotations

import asyncio
import contextlib
import errno
import logging
import threading
from importlib import resources
from typing import Callable, ClassVar, List, Optional

import usb.core
import usb.util

from wifit3.chips.driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from wifit3.errors import SetChannelError
from wifit3.dot11.packet import Packet
from wifit3.dot11.parser import WlanFrameParser

from . import bb, chan, dig, efuse, firmware, led, mac, monitor, phy_cond, rf, txpower
from .constants import BIT, Ant_x1, CHANNEL_WIDTH_20, CHANNEL_WIDTH_MAX, HAL_PRIME_CHNL_OFFSET_DONT_CARE, NORMAL_CHIP
from .rx import MAX_RECVBUF_SZ, NR_RECVFRAME, RXDESC_SIZE, iter_frames
from .transport import MAX_CONTINUAL_IO_ERR, RTL8821AUDkmsTransport
from .tx import DESC_RATE1M, DESC_RATE6M, RATEID_IDX_B, RATEID_IDX_G, build_mgmt_txdesc

logger = logging.getLogger(__name__)

ECOMM = 70  # Linux asm-generic/errno.h; Python's errno lacks ECOMM on Windows

_FW_ASSET = "rtl8821au_fw.bin"
_DEFAULT_CHANNEL = 1          # connect-time tune target (matches the cold-boot capture)
_FALLBACK_CRYSTAL_CAP = 0x20  # EEPROM default if the efuse xtal byte reads blank
# 20 MHz primary, both bands (M4 = 2.4 GHz, M7 = 5 GHz). The 5 GHz set matches the
# channels the cold-boot capture tuned (UNII-1/2/2e/3). # TODO(8812au): path-B radio.
CHANNELS_2G = list(range(1, 15))
CHANNELS_5G = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124,
               128, 132, 136, 140, 144, 149, 153, 157, 161, 165]


def _load_firmware() -> bytes:
    return (resources.files(__package__) / "assets" / _FW_ASSET).read_bytes()


class Rtl8821auDkmsDriver(Driver):
    SUPPORTED_CHANNELS: ClassVar[List[int]] = Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS
    FAKE_MAC = FakeMacSupport.SPOOFABLE

    def __init__(self, transport: RTL8821AUDkmsTransport):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.transport = transport
        self.mac_address: Optional[str] = None   # efuse 0x107 (M-TXPWR)
        self._crystal_cap: int = _FALLBACK_CRYSTAL_CAP
        self._tx_power = None                    # efuse PathTxPwr (path A, 2.4 GHz)
        self._tx_power_5g = None                 # efuse PathTxPwr (path A, 5 GHz)
        self._bb_swing_2g: tuple[int, int] = chan.BB_SWING_DEFAULT
        self._bb_swing_5g: tuple[int, int] = chan.BB_SWING_DEFAULT
        # Runtime fuse-derived branch selectors (default = the reference AWUS036ACS values,
        # so a value-less construction reproduces the recorded card byte-for-byte).
        self._ext_lna_2g: bool = False           # efuse LNAType_2G[3] — RFE pinmux branch
        self._bt_coexist: bool = False           # EEPROMBluetoothCoexist, hal_btcoex_IsBtExist
        self.drv_ant_band_switch: bool = True    # rtw_drv_ant_band_switch, os_intfs.c:426
        self._interface_sel: int = 0             # InterfaceSel, Hal_ReadBoardType8812A
        self._jaguar_params = phy_cond.JaguarParams()  # phy_cond walker inputs (board_type)
        self.is_mp_chip: bool = True             # dm->is_mp_chip, IS_NORMAL_CHIP (hal_dm.c:370)
        # pHalData channel state, PHY_HandleSwChnlAndSetBW8812 (rtl8812a_phycfg.c:1828)
        self.current_channel: int = 0
        self.current_channel_bw: int = CHANNEL_WIDTH_20
        self.nCur40MhzPrimeSC: int = HAL_PRIME_CHNL_OFFSET_DONT_CARE
        self.nCur80MhzPrimeSC: int = HAL_PRIME_CHNL_OFFSET_DONT_CARE
        self.CurrentCenterFrequencyIndex1: int = 0
        self.bChnlBWInitialized: bool = False
        self.bSwChnl: bool = False
        self.bSetChnlBW: bool = False
        self.is_warm: bool = False
        self.bFWReady: bool = False
        self.bup: bool = False
        # Runtime DIG/AGC watchdog. Toggleable so a fixed-channel A/B can isolate the
        # watchdog's effect on RX breadth (scan_hw.py --no-dig).
        self.enable_dig: bool = True
        self.adaptivity = dig.phydm_adaptivity_struct()
        self.false_alm_cnt = dig.phydm_fa_struct()
        self.dm_dig_table = dig.phydm_dig_struct()
        self.dm_cckpd_table = dig.phydm_cckpd_struct()
        self.dm_ccx_info = dig.ccx_info()
        self.traffic_stat = dig.rtw_traffic_statistics()
        self.dm_ra_table = dig.ra_table()
        self.rf_table = dig._hal_rf_()
        self.rf_calibrate_info = dig.dm_rf_calibration_struct()
        self._rx_cb: Optional[Callable[[Packet], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._rx_thread: Optional[threading.Thread] = None
        self.free_recv_queue = threading.Semaphore(NR_RECVFRAME)
        self._dig_task: Optional[asyncio.Task] = None
        self._tx_led_task: Optional[asyncio.Task] = None
        # Serializes control-transfer batches (DIG watchdog vs set_channel) so two
        # executor threads never drive EP0 at once; the RX reader uses bulk-IN.
        self._io_lock = asyncio.Lock()

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "Rtl8821auDkmsDriver":
        return cls(RTL8821AUDkmsTransport(dev))

    def register_rx_callback(self, cb: Callable[[Packet], None]) -> None:
        self._rx_cb = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        """Sink for the RX reader stopping on its own (unplug, driver stopped); read when it stops."""
        self._on_lost = cb

    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        loop = asyncio.get_running_loop()
        # Hold the WLAN interface for the session: unclaimed, WinUSB claims and releases it around
        # every EP0 transfer, and that churn intermittently fails with "Entity not found".
        wlan_interface = self.transport.wlan_interface().bInterfaceNumber
        await loop.run_in_executor(None, usb.util.claim_interface, self.transport.dev, wlan_interface)
        return await self._bringup(progress_cb)

    async def _bringup(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        """Everything connect() does that appears on the wire; verify_pcap drives this directly."""
        loop = asyncio.get_running_loop()
        # All bring-up is blocking synchronous USB I/O; keep it off the event loop.

        # EFUSE read (probe phase, before power-on, like the vendor): crystal_cap (AFE
        # trim) + the per-rate TX-power base/diffs + the MAC address.
        if progress_cb:
            progress_cb(0.0, "Reading EFUSE / chip parameters")
        params = await loop.run_in_executor(None, efuse.read_chip_params, self.transport)
        self.mac_address = params.mac_address
        self._crystal_cap = params.crystal_cap
        self._tx_power = params.tx_power
        self._tx_power_5g = params.tx_power_5g
        self._bb_swing_2g = params.bb_swing_2g
        self._bb_swing_5g = params.bb_swing_5g
        self._ext_lna_2g = params.ext_lna_2g
        self._bt_coexist = params.bt_coexist
        if params.bt_coexist and params.bt_ant_num == Ant_x1:   # rtl8812a_hal_init.c:893-894
            self.drv_ant_band_switch = False
        self._interface_sel = params.interface_sel
        self._jaguar_params = efuse.build_jaguar_params(params)
        self.is_mp_chip = params.version_id.ChipType == NORMAL_CHIP
        self.rf_table.eeprom_thermal = params.thermal_meter   # HALRF_CMNINFO_EEPROM_THERMAL_VALUE, hal_dm.c:446
        logger.info("RTL8821AU efuse: valid_id=%d autoload_fail=%d ver=0x%02x crystal=0x%02x "
                    "thermal=0x%02x mac=%s cck_base[0]=0x%02x bb_swing 2g=0x%03x/0x%03x 5g=0x%03x/0x%03x",
                    params.eeprom_id_valid, params.autoload_fail, params.eeprom_version,
                    params.crystal_cap, params.thermal_meter, params.mac_address,
                    params.tx_power.cck_base[0], *params.bb_swing_2g, *params.bb_swing_5g)
        logger.info("RTL8821AU ids: vid=0x%04x pid=0x%04x customer=0x%02x/0x%02x resolved=%d "
                    "regulatory=%d iface=%d chplan=0x%02x country=%s remote_wakeup=%d usb_switch=%d",
                    params.eeprom_vid, params.eeprom_pid, params.eeprom_customer_id,
                    params.eeprom_subcustomer_id, params.customer_id, params.regulatory,
                    params.interface_sel, params.channel_plan, params.country_code or "--",
                    params.remote_wakeup, params.usb_mode_switch)
        logger.info("RTL8821AU board: pa/lna types 2g=0x%02x/0x%02x 5g=0x%02x/0x%02x "
                    "ext_pa_lna 2g=%d/%d 5g=%d/%d bt=%d ant=%d board_type=0x%02x "
                    "hidden_usb antenna=%d wmode=%d disable_11ac=%d%s",
                    params.pa_type_2g, params.lna_type_2g, params.pa_type_5g, params.lna_type_5g,
                    params.external_pa_2g, params.external_lna_2g, params.external_pa_5g,
                    params.external_lna_5g, params.bt_coexist, params.bt_ant_num, params.board_type,
                    params.usb_type_antenna, params.usb_type_wmode, params.usb_type_disable_11ac,
                    "" if params.board_type == 0 else " (untested variant: external PA/LNA/BT board)")

        if progress_cb:
            progress_cb(0.2, "Uploading firmware")
        fw = _load_firmware()
        # usb_halinit.c:1483-1494: a failed download is logged and hal_init continues.
        self.bFWReady = await loop.run_in_executor(None, firmware.bring_up, self.transport, fw,
                                                     params.version_id)
        if self.bFWReady:
            logger.info("rtl8812au_hal_init: Download Firmware Success!!")
        else:
            logger.error("rtl8812au_hal_init: Download Firmware failed!!")

        if progress_cb:
            progress_cb(0.6, "Configuring MAC / BB / RF + channel tune + TX power + phydm seed")

        # Deterministic init chain M2 -> M5 §2 (all pcap-verified except the live
        # EDCCA search). Keep in sync with scripts/chips/rtl8821au_dkms/verify_pcap.py.
        def _init(t):
            mac.phy_mac_config(t)                     # M2: MAC register table
            mac.mac_init_misc(t)                      # M2: queue/MISC + REG_CR
            bb.phy_bb_config(t, crystal_cap=self._crystal_cap,
                             params=self._jaguar_params)        # M3: BB PHY_REG + AGC + xtal
            rf.phy_rf_config(t, self._jaguar_params)  # M3: RadioA
            rf.odm_config_rf_with_tx_pwr_track_header_file(self.rf_calibrate_info)   # rtl8812a_rf6052.c:120-127
            chan.set_chnl_bw(t, _DEFAULT_CHANNEL, self._bb_swing_2g,
                             self._ext_lna_2g, self.is_mp_chip,
                             self.drv_ant_band_switch, self.dm_ra_table, self.rf_table,
                             self.rf_calibrate_info)   # M4: 2.4 GHz tune
            txpower.set_tx_power(t, _DEFAULT_CHANNEL, self._tx_power,
                                 self.is_mp_chip, self.rf_calibrate_info)     # M-TXPWR: per-rate txagc
            mac.hal_init_misc_pre(t)                  # M5 §1a: security + MISC11
            dig.init_hal_dm(t, self.adaptivity, self.dm_dig_table, self.dm_cckpd_table, self.dm_ccx_info,
                            self.dm_ra_table, self.rf_table, self.rf_calibrate_info, self._bb_swing_2g,
                            search_edcca=True)   # M5 §2: phydm DIG/AGC/EDCCA seed
            mac.hal_init_misc_post(t)                 # M5 §1b: turn-on tail
            # rtw_mi_set_mac_addr after hal_init, hal_intf.c:609
            monitor._write_mac_addr(t, bytes.fromhex(self.mac_address.replace(":", "")))
            # init_hw_mlme_ext, hal_intf.c:619: current_channel = 0, HW_VAR_ENABLE_RX_BAR
            # (hal_com.c:13477-13483), then set_channel_bwmode as the set_channel below
            self.current_channel = 0
            self.current_channel_bw = CHANNEL_WIDTH_MAX
            t.write16(monitor.REG_RXFLTMAP1, t.read16(monitor.REG_RXFLTMAP1) | BIT(8))

        await loop.run_in_executor(None, _init, self.transport)
        await self.set_channel(_DEFAULT_CHANNEL)
        self.dm_ra_table.dynamic_rrsr_en = True   # rtw_phydm_dyn_rrsr_en, hal_intf.c:642; rtw_en_dyn_rrsr=1 (os_intfs.c:1017)

        # rtw_intf_start posts the bulk-IN read before monitor entry sets RCR (os_intfs.c:4026)
        self._rx_thread = threading.Thread(target=self.usb_read_port, args=(loop,), name="8821au-dkms-rx",
                                           daemon=True)
        self._rx_thread.start()

        # M5 §3: monitor opmode entry (Set_MSR NOLINK + RCR accept-all + RXFLTMAP).
        await loop.run_in_executor(None, monitor.enter_monitor, self.transport)

        # M5 §6: the runtime phydm DIG/AGC watchdog — adapt the InitHalDm IGI seed to
        # the live false-alarm rate every ~2 s (the kernel cadence). RX-side only.
        if self.enable_dig:
            self._dig_task = loop.create_task(self._dig_watchdog())
        else:
            logger.info("RTL8821AU DIG watchdog disabled (IGI stays at the InitHalDm seed)")

        self.bup = True
        if progress_cb:
            progress_cb(1.0, f"Tuned to channel {_DEFAULT_CHANNEL} @ 20 MHz (monitor)")
        return True

    async def _dig_watchdog(self) -> None:
        """rtw_dynamic_chk_wk every WATCHDOG_PERIOD_S, serialized with set_channel via _io_lock."""
        loop = asyncio.get_running_loop()
        try:
            while True:
                await asyncio.sleep(dig.WATCHDOG_PERIOD_S)
                async with self._io_lock:
                    tx_power = self._tx_power if self.current_channel <= 14 else self._tx_power_5g
                    tick = await loop.run_in_executor(None, dig.rtw_dynamic_chk_wk_hdl, self.transport,
                                                      self.false_alm_cnt, self.dm_dig_table,
                                                      self.dm_cckpd_table, self.adaptivity, self.dm_ccx_info,
                                                      self.traffic_stat, self.dm_ra_table, self.rf_table,
                                                      self.rf_calibrate_info, self.current_channel, tx_power,
                                                      self.is_mp_chip)
                logger.debug("RTL8821AU DIG: IGI=0x%02x fa=%d (ofdm=%d cck=%d)",
                             tick.igi, tick.fa_cnt, tick.ofdm_fa, tick.cck_fa)
        except asyncio.CancelledError:
            pass
        except Exception:  # noqa: BLE001 — a watchdog fault must not kill RX
            logger.exception("RTL8821AU DIG watchdog stopped on error")

    # --- RX path -----------------------------------------------------------
    def usb_read_port(self, loop: asyncio.AbstractEventLoop) -> None:
        """Reader thread: one bulk-IN read posted, resubmitted where usb_read_port_complete does.
        usb_ops_linux.c (os):995-1061."""
        t = self.transport
        exc: Exception = usb.core.USBError("surprise removed or driver stopped", errno=errno.ENODEV)
        resubmit = True
        while resubmit and not (t.surprise_removed or t.drv_stopped):  # RTW_CANNOT_RX
            try:
                buf = t.bulk_in()
            except usb.core.USBError as e:
                exc = e
                resubmit = self.usb_read_port_complete(loop, -(e.errno or errno.EIO), b"")
                continue
            if buf is not None:
                resubmit = self.usb_read_port_complete(loop, 0, buf)
        logger.debug("RTL8821AU RX reader stopped")
        if self._rx_thread is not None and self._on_lost is not None:  # close() clears _rx_thread first
            loop.call_soon_threadsafe(self._on_lost, exc)

    def usb_read_port_complete(self, loop: asyncio.AbstractEventLoop, status: int, buf: bytes) -> bool:
        """usb_ops_linux.c (os):922-993; True where the C resubmits the read."""
        t = self.transport
        if t.surprise_removed or t.drv_stopped:  # RTW_CANNOT_RX
            logger.info("usb_read_port_complete() RX Warning! bDriverStopped(%s) OR bSurpriseRemoved(%s)",
                        t.drv_stopped, t.surprise_removed)
            return False
        if status == 0:
            if len(buf) > MAX_RECVBUF_SZ or len(buf) < RXDESC_SIZE:
                logger.info("usb_read_port_complete(): urb->actual_length:%u, MAX_RECVBUF_SZ:%u, RXDESC_SIZE:%u",
                            len(buf), MAX_RECVBUF_SZ, RXDESC_SIZE)
                return True
            t.continual_io_error = 0
            # recvbuf2recvframe runs here, not in rtl8812au_recv_tasklet: free_recv_queue bounds the loop's backlog
            recvframes = []
            for frame, rssi in iter_frames(buf, self.is_mp_chip):
                if not self.free_recv_queue.acquire(blocking=False):  # rtw_alloc_recvframe, usb_ops_linux.c (hal):134-137
                    logger.info("recvbuf2recvframe(): rtw_alloc_recvframe() failed! RX Drop!")
                    break
                recvframes.append((frame, rssi))
            if recvframes:
                loop.call_soon_threadsafe(self._dispatch, recvframes)
            return True
        logger.info("###=> usb_read_port_complete => urb.status(%d)", status)
        t.continual_io_error += 1
        if t.continual_io_error > MAX_CONTINUAL_IO_ERR:  # rtw_inc_and_chk_continual_io_error, rtw_io.c:463-476
            logger.info("[ERROR] continual_io_error:%d > %d", t.continual_io_error, MAX_CONTINUAL_IO_ERR)
            t.surprise_removed = True
        if -status in (errno.EINVAL, errno.EPIPE, errno.ENODEV, errno.ESHUTDOWN, errno.ENOENT):
            t.drv_stopped = True
            return False
        # libusb-1.0 reports EPROTO/EILSEQ/ETIME/ECOMM as LIBUSB_ERROR_IO (EIO)
        return -status in (errno.EPROTO, errno.EILSEQ, errno.ETIME, ECOMM, errno.EOVERFLOW, errno.EIO)

    def _dispatch(self, recvframes: list[tuple[bytes, int]]) -> None:
        """Loop side: indicates each recvframe (an ACK goes to the base's tally), then frees them."""
        cb = self._rx_cb
        try:
            if cb is None and not self._ack_detect_on:
                return
            for frame, rssi in recvframes:
                if len(frame) == 10 and frame[0] == 0xD4:
                    self.record_ack(frame)
                    continue
                if cb is not None:
                    parsed = WlanFrameParser.parse_80211_frame(frame, rssi)
                    if parsed is not None:
                        cb(parsed)
        finally:
            self.free_recv_queue.release(len(recvframes))  # rtw_free_recvframe

    async def _enable_rx_acks(self) -> None:
        """No-op: the monitor entry accept-alls RXFLTMAP1 (monitor._hw_var_set_monitor), so the
        recipient's ACK control frames already reach RX. Nothing to enable on the chip (the base
        arms the tally). Not enter_active_monitor, which makes the chip emit ACKs."""
        return

    async def _disable_rx_acks(self) -> None:
        """No-op, matching ``_enable_rx_acks``: the monitor RX filter is left untouched."""
        return

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        """PHY_SetSwChnlBWMode8812 at 20 MHz (rtl8812a_phycfg.c:1828-1934); ``scan`` is unused."""
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"RTL8821AU: channel {channel} not supported")
        loop = asyncio.get_running_loop()

        def _tune(t):
            chan.set_channel_bw(t, channel, self.bSwChnl, self.bSetChnlBW, self._bb_swing_2g,
                                self._bb_swing_5g, self._ext_lna_2g, self.is_mp_chip,
                                self.drv_ant_band_switch, self.dm_ra_table, self.rf_table, self.rf_calibrate_info)
            self.bSwChnl = False
            self.bSetChnlBW = False
            if channel <= 14:
                txpower.set_tx_power(t, channel, self._tx_power, self.is_mp_chip, self.rf_calibrate_info)
            else:
                txpower.set_tx_power_5g(t, channel, self._tx_power_5g, self.is_mp_chip, self.rf_calibrate_info)

        async with self._io_lock:   # don't race the DIG watchdog's control I/O
            if self.current_channel != channel:
                self.bSwChnl = True
            if not self.bChnlBWInitialized:
                self.bChnlBWInitialized = True
                self.bSetChnlBW = True
            elif (self.current_channel_bw != CHANNEL_WIDTH_20
                  or self.nCur40MhzPrimeSC != HAL_PRIME_CHNL_OFFSET_DONT_CARE
                  or self.nCur80MhzPrimeSC != HAL_PRIME_CHNL_OFFSET_DONT_CARE
                  or self.CurrentCenterFrequencyIndex1 != channel):
                self.bSetChnlBW = True
            if not self.bSetChnlBW and not self.bSwChnl:
                return
            if self.bSwChnl:
                self.current_channel = channel
                self.CurrentCenterFrequencyIndex1 = channel
            if self.bSetChnlBW:
                self.current_channel_bw = CHANNEL_WIDTH_20
                self.nCur40MhzPrimeSC = HAL_PRIME_CHNL_OFFSET_DONT_CARE
                self.nCur80MhzPrimeSC = HAL_PRIME_CHNL_OFFSET_DONT_CARE
                self.CurrentCenterFrequencyIndex1 = channel
            await loop.run_in_executor(None, _tune, self.transport)

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """Transmit one 802.11 frame (M6) — deauth, fake-auth, or WEP ARP replay.

        Builds the fake TX descriptor (M6; no retry-limit field, HW global retry)
        and sends ``[desc | frame]`` once on the bulk-OUT pipe (ep 0x09, the MGMT queue).
        ``frame_bytes`` is the MPDU *without* FCS (the HW appends it). For WEP ARP replay the
        frame is already WEP-encrypted and is injected raw (the descriptor's SEC_TYPE = 0).
        Serialized with set_channel / the DIG watchdog via ``_io_lock`` so the frame is never
        emitted mid-retune.

        Per-rate EFUSE TX power is applied by connect() and every channel switch.
        """
        if len(frame_bytes) < 10:           # need addr1 (bytes [4:10]) to read BMC
            return
        loop = asyncio.get_running_loop()
        bmc = bool(frame_bytes[4] & 0x01)   # addr1 group-address (multicast) bit
        # [SRC] rtl8812a_phycfg.c:1360 "avoid using cck rate in 5G band": 6M OFDM, rate group G
        # (rtw_wlan_util.c:3217, rtw_mlme_ext.c:7803-7808).
        hw_rate, rate_id = ((DESC_RATE6M, RATEID_IDX_G) if self.current_channel > 14
                            else (DESC_RATE1M, RATEID_IDX_B))
        payload = build_mgmt_txdesc(len(frame_bytes), hw_rate=hw_rate, rate_id=rate_id,
                                    bmc=bmc) + frame_bytes
        async with self._io_lock:           # don't TX mid-retune (set_channel/DIG)
            await loop.run_in_executor(None, self.transport.bulk_out, payload)
        # rtw_xmit.c:5167-5168; the C's skb->len also counts the radiotap header, which inject_frame doesn't get.
        self.traffic_stat.tx_bytes += len(frame_bytes)
        self._start_tx_led_blink()

    def _start_tx_led_blink(self) -> None:
        if self._tx_led_task is not None and not self._tx_led_task.done():
            return
        self._tx_led_task = asyncio.create_task(self._blink_tx_led())

    async def _blink_tx_led(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            async with self._io_lock:
                await loop.run_in_executor(None, led.turn_on, self.transport, self._interface_sel)
            await asyncio.sleep(led.TX_BLINK_INTERVAL_S)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 — LED failure must not break packet injection
            logger.debug("RTL8821AU TX LED blink failed", exc_info=True)
        finally:
            try:
                async with self._io_lock:
                    await loop.run_in_executor(None, led.turn_off, self.transport, self._interface_sel)
            except Exception:  # noqa: BLE001 — closing/unplugged devices can reject LED-off
                logger.debug("RTL8821AU TX LED off failed", exc_info=True)

    def _stamp_tx_seq(self, frame_bytes: bytes) -> bytes:
        """Realtek HW assigns the 802.11 sequence number (the txdesc sets HWSEQ_EN), so the
        frame goes out unchanged."""
        return frame_bytes

    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """Re-point REG_MACID to ``mac`` so the hardware HW-ACKs frames to it.
        Reversed by exit_active_monitor."""
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, monitor._write_mac_addr, self.transport, bytes(mac))
        return bytes(mac)

    async def exit_active_monitor(self) -> None:
        """Restore the card's real MAC in REG_MACID."""
        if not self.mac_address:
            return
        real = bytes(int(b, 16) for b in self.mac_address.split(":"))
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, monitor._write_mac_addr, self.transport, real)

    async def close(self) -> None:
        """rtw_dev_unload (os_intfs.c:4796-4856), then release USB."""
        if self._dig_task is not None:
            self._dig_task.cancel()
            try:
                await self._dig_task
            except asyncio.CancelledError:
                pass
            self._dig_task = None
        if self._tx_led_task is not None:
            self._tx_led_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._tx_led_task
            self._tx_led_task = None
        loop = asyncio.get_running_loop()
        if self._rx_thread is not None:
            rx_thread, self._rx_thread = self._rx_thread, None
            self.transport.drv_stopped = True  # rtw_dev_unload, os_intfs.c:4814
            await loop.run_in_executor(None, rx_thread.join)  # rtw_intf_stop -> usb_read_port_cancel
        async with self._io_lock:
            if self.bup and not self.transport.surprise_removed:
                try:
                    await loop.run_in_executor(None, firmware.rtl8812au_hal_deinit, self.transport,
                                               self._bt_coexist, self.bFWReady)
                except OSError:
                    logger.warning("rtl8812au_hal_deinit failed", exc_info=True)
                self.bFWReady = False
                self.transport.surprise_removed = True
            self.bup = False
            self.transport.close()
