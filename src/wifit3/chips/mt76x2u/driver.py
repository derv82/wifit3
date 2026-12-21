"""MT76x2U / MT7612U driver — Driver Protocol implementation (M0 scaffold).

SPDX-License-Identifier: GPL-2.0-or-later
Ported from Linux mt76 (kernel v6.18) by wifit3, 2026.

M0 scope: claim USB interface, read MT_ASIC_VERSION, expose a probe
entrypoint. Bring-up (FW upload / PHY init / RX path) lands in M1..M4.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Callable, Optional

import usb.core
import usb.util

from wifit3.chips.driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from wifit3.errors import BringUpError, SetChannelError
from wifit3.dot11.chan import is_dfs_channel
from wifit3.dot11.mac import mac_to_str
from wifit3.dot11.packet import Packet
from wifit3.dot11.parser import WlanFrameParser

from .chan import mt76x2u_phy_channel_calibrate, set_channel_20mhz
from .constants import (
    MT_ASIC_VERSION,
    MT_CALIBRATE_INTERVAL_S,
    MT_CH_BUSY,
    MT_MAC_WORK_INTERVAL_S,
    FIF_CONTROL,
    FIF_OTHER_BSS,
    FIF_PSPOLL,
    MT_RX_FILTR_CFG,
    MT_RX_FILTR_CFG_ACK,
    MT_RX_FILTR_CFG_PROMISC,
    NL80211_CHAN_WIDTH_20,
    MT76XX_REV_E3,
    MT_TXOP_CTRL_CFG,
    MT_US_CYC_CFG,
    MT_US_CYC_CNT_MASK,
)
from .eeprom import (
    BOARD_TYPE_2GHZ,
    BOARD_TYPE_5GHZ,
    has_ext_lna,
    read_block,
    read_chip_id,
    read_mac_address,
    read_nic_conf_0,
    read_nic_conf_1,
    read_eeprom,
    read_power_info,
    read_rate_power,
    read_rx_high_gain_2g,
    read_rx_high_gain_5g,
    tssi_enabled as eeprom_tssi_enabled,
)
from .phy import (
    Mt76x2CalState,
    channel_txpower_conf,
    phy_set_txpower,
    tssi_compensate,
    update_channel_gain,
)
from .firmware import upload_firmware
from .mac import (
    init_beacon_config,
    mac_cc_reset,
    mac_reset,
    mac_resume,
    mac_setaddr,
    mac_start,
    mac_stop,
    mac_stop_txrx,
    mt76x02_configure_filter,
    mt76x02_mac_work,
    wait_for_txrx_idle,
)
from .mcu import McuChannel, mcu_init
from .phy import mcu_load_cr, phy_set_rxpath, phy_set_txdac
from .power import (
    init_dma,
    power_on,
    reset_wlan,
    wait_for_mac,
    wait_for_wpdma_idle,
)
from .rx import RxDrainer, ack_ra as rx_ack_ra
from .transport import MT76x2UTransport
from .tx import inject_frame as tx_inject_frame, mt76u_tx_status_data_pass, stamp_seq_ctrl
from .skey import shared_key_table_clear
from .wcid import wcid_table_clear

logger = logging.getLogger(__name__)


class MT76x2UDriver(Driver):
    """Driver for MT7612U-family USB cards (Alfa AWUS036ACM, ASUS USB-AC54, ...).

    M0 only does enough to confirm we can talk to the chip; M1 picks up at
    firmware upload.
    """

    SUPPORTED_CHANNELS = Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS
    FAKE_MAC = FakeMacSupport.SPOOFABLE
    LINUX_REPLUG_AFTER_MODPROBE = False   # self-colds: USB reset + cold init, as the kernel probe does

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device,
                        id_entry: DeviceID) -> "MT76x2UDriver":
        return cls(dev, id_entry)

    def __init__(self, dev: usb.core.Device, id_entry: DeviceID):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.dev = dev
        self.id_entry = id_entry
        self.transport = MT76x2UTransport(dev)
        self.mcu = McuChannel(self.transport)
        self._rx_callback: Optional[Callable[[Packet], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._rx_drainer: Optional[RxDrainer] = None
        self.mac_address: Optional[str] = None
        self.is_warm: bool = False
        self.asic_version: Optional[int] = None
        self.asic_rev: Optional[int] = None
        # Chip strap discriminator: WiFi-only 0x7612 vs WiFi+BT combo (0x7662/
        # 0x7632/...). Gates the ROM-patch semaphore + COEXCFG0 clear. Refined
        # from the runtime ASIC-version read in connect(); default = reference.
        self.is_mt7612: bool = True
        self.eeprom: bytes = b""   # dev->mt76.eeprom.data, read once in _bringup
        self.eeprom_chip_id: Optional[int] = None
        self.nic_conf_0: Optional[dict] = None
        self.nic_conf_1: Optional[dict] = None
        self.chainmask: int = 0x0202  # mt76x02_init_device [SRC] mt76x02_util.c:193
        self.rxfilter: int = 0   # dev->mt76.rxfilter
        self.current_channel: int = 1
        self._init_cal_done: bool = False
        self._bt_rcal_valid: bool = True   # refined from EEPROM EE_BT_RCAL_RESULT
        # Per-chain LNA-high-gain offsets from EEPROM (`mt76x2_read_rx_gain`).
        # Populated in connect(); fed to apply_gain_adj on every set_channel.
        self._rx_high_gain_2g: tuple[int, int] = (0, 0)
        # Whether the chip's EEPROM advertises TSSI (drives TSSI init block
        # in set_channel + the periodic tssi_compensate loop).
        self._tssi_enabled: bool = False
        # Calibration state shared with chan.py + the periodic recal task.
        self._cal: Mt76x2CalState = Mt76x2CalState()
        # Periodic recalibration task (kernel's `mt76x2u_phy_calibrate` work).
        self._cal_task: Optional[asyncio.Task] = None
        self._mac_work_task: Optional[asyncio.Task] = None
        self._scanning: bool = False   # last tune was set_channel(scan=True)
        # Serialises a channel switch against the background heavy cal — the
        # kernel's mt76.mutex. Stops a re-tune interleaving MCU commands with
        # an in-flight calibration.
        self._cal_lock: asyncio.Lock = asyncio.Lock()
        self._txpower_conf: int = 0   # dev->txpower_conf, set per channel before each tune
        # Incrementing 802.11 seq software-stamped per inject via _stamp_tx_seq (build_txwi sets
        # no NSEQ, so the chip transmits the MPDU's seq_ctrl as-is). The base owns the ACK tally.
        self._tx_seqno: int = 0
        self._tx_lock: asyncio.Lock = asyncio.Lock()   # one bulk-OUT at a time keeps frames in order
        self._stat_work: Optional[asyncio.Task] = None   # dev->usb.stat_work; running = MT76_READING_STATS

    # ---- Discovery / public state ----------------------------------------
    def register_rx_callback(self, cb: Callable[[Packet], None]) -> None:
        self._rx_callback = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        """Sink for a terminal RX-reader failure (unplug). Forwarded to the RxDrainer's
        RxReaderThread on_fatal; resolved at call time so registration order can't strand it."""
        self._on_lost = cb

    async def _init_hardware(self, progress_cb: Optional[ProgressCallback] = None) -> None:
        """`mt76x2u_init_hardware`. [SRC] mt76x2/usb_init.c:126."""
        if progress_cb:
            progress_cb(0.15, "WLAN reset + power_on (RF / MTCMOS)")
        reset_wlan(self.transport)
        power_on(self.transport)
        if not await wait_for_mac(self.transport):
            raise BringUpError("power-on", "MAC never came alive after power_on")
        if progress_cb:
            progress_cb(0.30, "Uploading firmware (ROM patch + main FW)")
        if not await upload_firmware(self.transport, self.asic_rev, is_mt7612=self.is_mt7612):
            raise BringUpError("firmware", "firmware upload failed")
        if not await wait_for_wpdma_idle(self.transport, timeout_us=100_000):   # usb_init.c:140
            raise BringUpError("firmware", "WPDMA busy after firmware load")
        if not await wait_for_mac(self.transport):
            raise BringUpError("firmware", "MAC not ready post-FW")
        init_dma(self.transport)
        if progress_cb:
            progress_cb(0.55, "Initializing MCU (function_select + radio on)")
        if not await mcu_init(self.mcu):
            raise BringUpError("mcu-init", "MCU init failed")
        if progress_cb:
            progress_cb(0.75, "MAC reset + initvals + setaddr")
        if not await mac_reset(self.transport, self.eeprom, is_mt7612=self.is_mt7612):
            raise BringUpError("mac-reset", "mac_reset failed")
        macaddr = mac_setaddr(self.transport, bytes(int(b, 16) for b in self.mac_address.split(":")))
        self.mac_address = mac_to_str(macaddr)
        self.rxfilter = self.transport.read32(MT_RX_FILTR_CFG)
        if not await wait_for_txrx_idle(self.transport):
            raise BringUpError("mac-reset", "TX/RX not idle after setaddr")
        if progress_cb:
            progress_cb(0.78, "WCID + shared key table clears")
        wcid_table_clear(self.transport)
        shared_key_table_clear(self.transport)
        init_beacon_config(self.transport)
        self.transport.rmw32(MT_US_CYC_CFG, MT_US_CYC_CNT_MASK, 0x1e)
        self.transport.write32(MT_TXOP_CTRL_CFG, 0x583f)
        if progress_cb:
            progress_cb(0.82, "MCU LOAD_CR (BBP coefficient table)")
        if not await mcu_load_cr(self.mcu, self.eeprom, temp_level=0, channel=0):
            raise BringUpError("mcu-load-cr", "LOAD_CR (BBP table) failed")
        phy_set_rxpath(self.transport, self.chainmask)
        phy_set_txdac(self.transport, self.chainmask)
        if not await mac_stop(self.transport):
            raise BringUpError("mac-stop", "mac_stop failed")

    # ---- Lifecycle --------------------------------------------------------
    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        """Claims interface 0 and checks the wireless-mode endpoints."""
        if progress_cb:
            progress_cb(0.05, "Claiming MT7612U interface")
        try:
            self.dev.reset()   # usb_reset_device [SRC] mt76x2/usb.c:61
        except usb.core.USBError as e:
            logger.warning("MT7612U: dev.reset() raised %s (continuing)", e)
        try:
            self._claim_interface()
        except usb.core.USBError as e:
            raise BringUpError("claim", str(e)) from e
        try:
            self.transport.set_endpoints()
        except RuntimeError as e:
            raise BringUpError("endpoints", str(e)) from e
        return await self._bringup(progress_cb)

    async def _bringup(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        if progress_cb:
            progress_cb(0.10, "Reading MT_ASIC_VERSION")
        try:
            self.asic_version = self.transport.read32(MT_ASIC_VERSION)
        except usb.core.USBError as e:
            raise BringUpError("asic-version", str(e)) from e

        self.asic_rev = self.asic_version & 0xFFFF   # mt76_rev [SRC] mt76.h:1234
        mt76_chip = self.asic_version >> 16
        if mt76_chip not in (0x7612, 0x7632, 0x7662, 0x7602):   # is_mt76x2 [SRC] mt76x02.h:234
            raise BringUpError("asic-version", f"ASIC 0x{self.asic_version:08x} is not mt76x2")
        self.is_mt7612 = mt76_chip == 0x7612
        logger.info(
            "MT7612U: ASIC version=0x%08x (rev=0x%04x, %sE3+, chip=0x%04x, %s)",
            self.asic_version, self.asic_rev,
            "" if self.asic_rev >= MT76XX_REV_E3 else "PRE-",
            self.asic_version >> 16,
            "mt7612 (WiFi-only)" if self.is_mt7612 else "combo (WiFi+BT, rom_protect)",
        )

        if progress_cb:
            progress_cb(0.12, "Reading EEPROM")
        try:
            self.eeprom = read_eeprom(self.transport)
        except usb.core.USBError as e:
            raise BringUpError("eeprom", str(e)) from e
        self.eeprom_chip_id = read_chip_id(self.eeprom)
        self.mac_address = read_mac_address(self.eeprom)
        self.nic_conf_0 = read_nic_conf_0(self.eeprom)
        self.nic_conf_1 = read_nic_conf_1(self.eeprom)
        # mt76x02_eeprom_parse_hw_cap, then mt76_register_device registers only the cap's bands.
        # [SRC] mt76x2/usb_init.c:122, mt76x02_eeprom.c:72-88, mac80211.c:757-767
        board_type = self.nic_conf_0["board_type"]
        if board_type == BOARD_TYPE_5GHZ:
            self.SUPPORTED_CHANNELS = Driver.CHANNELS_5G + Driver.CHANNELS_DFS
        elif board_type == BOARD_TYPE_2GHZ:
            self.SUPPORTED_CHANNELS = list(Driver.CHANNELS_2G)
        else:
            self.SUPPORTED_CHANNELS = Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS
        # MCU_CAL_R is gated by EE_BT_RCAL_RESULT (0x138, 1 byte): only fired when
        # the EFUSE byte is burned (not 0xff). [SRC] mt76x2/usb_phy.c:148
        self._bt_rcal_valid = read_block(self.eeprom, 0x138, 1)[0] != 0xFF
        self._rx_high_gain_2g = read_rx_high_gain_2g(self.eeprom)
        self._tssi_enabled = eeprom_tssi_enabled(self.eeprom)
        logger.info(
            "MT7612U: eeprom_chip=0x%04x board_type=%d pa_int_2g=%s pa_int_5g=%s lna_ext_2g=%s lna_ext_5g=%s tssi=%s",
            self.eeprom_chip_id,
            board_type,
            self.nic_conf_0["pa_int_2g"],
            self.nic_conf_0["pa_int_5g"],
            self.nic_conf_1["lna_ext_2g"],
            self.nic_conf_1["lna_ext_5g"],
            self._tssi_enabled,
        )

        # connect() is idempotent: tear down any prior cal task / RX drainer
        # before (re)starting, so two cal threads or two drainers can never run
        # on this instance. The manager builds a fresh driver per connect today,
        # but this keeps a future reconnect path from reintroducing the bug.
        if self._cal_task is not None:
            self._cal_task.cancel()
            try:
                await self._cal_task
            except asyncio.CancelledError:
                pass
            self._cal_task = None
        if self._mac_work_task is not None:
            self._mac_work_task.cancel()
            try:
                await self._mac_work_task
            except asyncio.CancelledError:
                pass
            self._mac_work_task = None
        if self._rx_drainer is not None:
            await self._rx_drainer.stop()
            self._rx_drainer = None

        # mt76u_alloc_queues posts the RX URBs before init_hardware. [SRC] mt76x2/usb_init.c:211
        self._rx_drainer = RxDrainer(
            self.transport, self._cal, self.chainmask, lambda: self.current_channel,
            frame_callback=self._on_decoded_rx,
            raw_callback=self._on_raw_rx,
            on_fatal=lambda e: self._on_lost and self._on_lost(e),
        )
        await self._rx_drainer.start()

        await self._init_hardware(progress_cb)

        # mt76x2u_start: mac_start before the first channel set. [SRC] mt76x2/usb_main.c:14
        if progress_cb:
            progress_cb(0.88, "Enabling RX (mac_start)")
        if not await mac_start(self.transport, self.rxfilter):
            raise BringUpError("mac-start", "mac_start (RX enable) failed")
        # ieee80211_configure_filter, monitor default CONTROL | OTHER_BSS. [SRC] mac80211 iface.c:1420, :1886
        self.rxfilter = mt76x02_configure_filter(
            self.transport, self.rxfilter, FIF_CONTROL | FIF_PSPOLL | FIF_OTHER_BSS)
        # mt76x2u_config IEEE80211_CONF_CHANGE_MONITOR. [SRC] mt76x2/usb_main.c:60-65
        self.rxfilter &= ~MT_RX_FILTR_CFG_PROMISC
        self.transport.write32(MT_RX_FILTR_CFG, self.rxfilter)
        # mt76x2u_config IEEE80211_CONF_CHANGE_POWER, from ieee80211_hw_conf_init: hw->conf.power_level
        # is dflt_chandef's channel. [SRC] usb_main.c:68-80, mac80211 iface.c:1501, main.c:166-188, :1249-1270
        dflt_chandef_chan = self.SUPPORTED_CHANNELS[0]
        self._txpower_conf = channel_txpower_conf(
            read_rate_power(self.eeprom, band_2g=dflt_chandef_chan < 36),
            read_power_info(self.eeprom, dflt_chandef_chan, band_2g=dflt_chandef_chan < 36,
                            tssi_enabled=self._tssi_enabled),
        )
        # mphy->chandef before any set_channel: the last band's channels[0]. [SRC] mac80211.c:414, :776-778
        mphy_chandef_chan = 1 if board_type == BOARD_TYPE_2GHZ else 36
        phy_set_txpower(
            self.transport,
            rate_power=read_rate_power(self.eeprom, band_2g=mphy_chandef_chan < 36),
            power_info=read_power_info(self.eeprom, mphy_chandef_chan, band_2g=mphy_chandef_chan < 36,
                                       tssi_enabled=self._tssi_enabled),
            txpower_conf=self._txpower_conf,
        )
        # dev_open's ndo_set_rx_mode queues reconfig_filter: ieee80211_configure_filter again. [SRC] mac80211 iface.c:856
        self.rxfilter = mt76x02_configure_filter(
            self.transport, self.rxfilter, FIF_CONTROL | FIF_PSPOLL | FIF_OTHER_BSS)
        self._mac_work_task = asyncio.create_task(self._periodic_mac_work())   # usb_main.c:18

        # ----- Channel tune + RX drainer -----
        self.current_channel = self.SUPPORTED_CHANNELS[0]   # dflt_chandef [SRC] mac80211 main.c:1249-1270
        if progress_cb:
            progress_cb(0.90, f"Tuning to ch {self.current_channel}")
        async with self._cal_lock, self._tx_lock:   # mt76.mutex, as set_channel
            self._mac_work_task.cancel()   # cancel_delayed_work_sync(&phy->mac_work) [SRC] mac80211.c:1073
            await asyncio.wait({self._mac_work_task})
            ch = self.current_channel
            rate_power = read_rate_power(self.eeprom, band_2g=ch < 36)
            power_info = read_power_info(
                self.eeprom, ch, band_2g=ch < 36,
                tssi_enabled=self._tssi_enabled,
            )
            self._txpower_conf = channel_txpower_conf(rate_power, power_info)
            self.transport.read32(MT_CH_BUSY)   # mt76_update_survey -> mt76x02_update_channel [SRC] mac80211.c:1042
            mac_stop_txrx(self.transport)   # mt76x2u_set_channel [SRC] usb_main.c:40
            if not await set_channel_20mhz(
                self.transport, self.mcu, ch,
                self.asic_rev, self.chainmask,
                cal=self._cal,
                eeprom=self.eeprom,
                rate_power=rate_power,
                power_info=power_info,
                init_cal_done=self._init_cal_done,
                bt_rcal_valid=self._bt_rcal_valid,
                ext_pa=self._ext_pa_for(ch),
                high_gain=self._high_gain_for(ch),
                tssi_enabled_flag=self._tssi_enabled,
                txpower_conf=self._txpower_conf,
            ):
                raise BringUpError("channel-tune", f"set_channel({ch}) failed")
            mac_cc_reset(self.transport)
            mac_resume(self.transport)
            self._init_cal_done = True

        # Periodic recalibration task — kernel's `mt76x2u_phy_calibrate`
        # delayed-work scheduled at end of set_channel. [SRC] usb_phy.c:198.
        self._cal_task = asyncio.create_task(self._periodic_calibrate())

        if progress_cb:
            progress_cb(1.0, f"MT7612U RX live on ch {self.current_channel}")
        return True

    def _on_decoded_rx(self, decoded: dict) -> None:
        """Bridge each decoded RX frame to the WlanInterface callback.

        `decoded` comes from `rx.decode_urb` and has `frame_bytes` + `rssi`
        plus metadata flags. We hand the raw 802.11 bytes to
        `WlanFrameParser.parse_80211_frame` so the shape matches what
        WlanInterface expects from every other driver.
        """
        cb = self._rx_callback
        if cb is None:
            return
        parsed = WlanFrameParser.parse_80211_frame(
            decoded["frame_bytes"], decoded["rssi"],
        )
        if parsed is None:
            return
        cb(parsed)

    def _on_raw_rx(self, data: bytes) -> None:
        """Pre-parse tap for TX-ACK detection (RxDrainer raw_callback). ``ack_ra`` confirms the
        bulk-IN URB carries a 10-byte 0xD4 ACK and returns its RA; the base ``record_ack`` tallies
        it when the tally is armed and the RA is a MAC we inject as (record_ack reads the RA at
        frame[4:10], so the 4 leading bytes are immaterial). The parser drops these control frames,
        so the decode path never surfaces them as parsed dicts."""
        ra = rx_ack_ra(data)
        if ra is not None:
            self.record_ack(b"\x00\x00\x00\x00" + ra)

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"MT7612U: channel {channel} not in SUPPORTED_CHANNELS")
        rate_power = read_rate_power(self.eeprom, band_2g=channel < 36)
        power_info = read_power_info(
            self.eeprom, channel, band_2g=channel < 36,
            tssi_enabled=self._tssi_enabled,
        )
        # mt76.mutex, then tx_worker off and tx_pending drained until the tune ends.
        # [SRC] mac80211.c:1037-1041, :1061
        async with self._cal_lock, self._tx_lock:
            if self._mac_work_task is not None:   # cancel_delayed_work_sync(&phy->mac_work) [SRC] mac80211.c:1073
                self._mac_work_task.cancel()
                await asyncio.wait({self._mac_work_task})
            self._txpower_conf = channel_txpower_conf(rate_power, power_info)
            self.transport.read32(MT_CH_BUSY)   # mt76_update_survey -> mt76x02_update_channel [SRC] mac80211.c:1042
            mac_stop_txrx(self.transport)   # [SRC] mt76x2/usb_main.c:40
            tuned = await set_channel_20mhz(
                self.transport, self.mcu, channel,
                self.asic_rev, self.chainmask,
                cal=self._cal,
                eeprom=self.eeprom,
                rate_power=rate_power,
                power_info=power_info,
                init_cal_done=self._init_cal_done,
                bt_rcal_valid=self._bt_rcal_valid,
                ext_pa=self._ext_pa_for(channel),
                high_gain=self._high_gain_for(channel),
                tssi_enabled_flag=self._tssi_enabled,
                txpower_conf=self._txpower_conf,
                scan=scan,
            )
            # cc_reset + resume run whether or not the switch failed. [SRC] mt76x2/usb_main.c:44-45
            mac_cc_reset(self.transport)
            mac_resume(self.transport)
            if not tuned:
                raise SetChannelError(f"MT7612U: set_channel({channel}) failed")
            self._init_cal_done = True
            self.current_channel = channel
            self._scanning = scan

    def _ext_pa_for(self, channel: int) -> bool:
        """External-PA enable for ``channel`` band, derived from EEPROM.
        Mirrors `mt76x02_ext_pa_enabled` ([SRC] mt76x02_eeprom.c:91):
        ext-PA enabled iff the internal-PA EEPROM bit is clear."""
        if self.nic_conf_0 is None:
            return False
        if channel >= 36:
            return not self.nic_conf_0.get("pa_int_5g", True)
        return not self.nic_conf_0.get("pa_int_2g", True)

    def _high_gain_for(self, channel: int) -> tuple[int, int]:
        """Per-chain LNA-high-gain offsets for the target band. Read at
        connect for 2.4 GHz (static), but 5 GHz is channel-group-dependent
        so we re-read per channel."""
        if channel >= 36:
            return read_rx_high_gain_5g(self.eeprom, channel)
        return self._rx_high_gain_2g

    async def _periodic_calibrate(self) -> None:
        """Kernel's `mt76x2u_phy_calibrate` work — re-runs every
        MT_CALIBRATE_INTERVAL (~1 s). Fires `update_channel_gain` (adaptive
        RX gain) + `tssi_compensate` (thermal drift TX comp). Without this,
        long-running sessions drift away from optimal RX/TX even though
        channel-tune set everything correctly initially.
        """
        try:
            while True:
                await asyncio.sleep(MT_CALIBRATE_INTERVAL_S)
                await self._mt76x2u_phy_calibrate()
        except asyncio.CancelledError:
            pass

    async def _mt76x2u_phy_calibrate(self) -> None:
        if self._scanning:   # deviation: usb_phy.c:42-58 also runs during a scan
            return
        # All three steps under mt76.mutex, in the C's order. [SRC] usb_phy.c:48-55
        async with self._cal_lock:
            ch = self.current_channel   # [SRC] usb_phy.c:13
            band_2g = ch < 36
            try:
                await mt76x2u_phy_channel_calibrate(
                    self.transport, self.mcu, ch, cal=self._cal,
                    high_gain=self._high_gain_for(ch), mac_stopped=False,
                )
            except Exception as e:
                logger.debug("MT7612U: channel_calibrate tick: %s", e)
            try:
                if self._tssi_enabled:
                    power_info = read_power_info(
                        self.eeprom, ch, band_2g=band_2g,
                        tssi_enabled=True,
                    )
                    await tssi_compensate(
                        self.transport, self.mcu, self._cal,
                        power_info=power_info,
                        band_2g=band_2g,
                        ext_pa=self._ext_pa_for(ch),
                        channel=ch,
                    )
            except Exception as e:
                logger.debug("MT7612U: tssi_compensate tick: %s", e)
            try:
                update_channel_gain(
                    self.transport, self._cal,
                    band_2g=band_2g,
                    width=NL80211_CHAN_WIDTH_20,
                    has_ext_lna=has_ext_lna(self.eeprom, band_2g),
                    chan_radar=is_dfs_channel(ch),
                )
            except Exception as e:
                logger.debug("MT7612U: update_channel_gain tick: %s", e)

    async def _periodic_mac_work(self) -> None:
        """mt76x02_mac_work every MT_MAC_WORK_INTERVAL, under mt76.mutex. [SRC] mt76x02_mac.c:1184"""
        try:
            while True:
                await asyncio.sleep(MT_MAC_WORK_INTERVAL_S)
                async with self._cal_lock:
                    try:
                        await mt76x02_mac_work(self.transport)
                    except Exception as e:
                        logger.debug("MT7612U: mac_work tick: %s", e)
        except asyncio.CancelledError:
            pass

    def _set_ack_admit(self, admit: bool) -> None:
        """Clear MT_RX_FILTR_CFG_ACK to admit link-layer ACKs into monitor RX; set it to drop them."""
        if admit:
            self.rxfilter &= ~MT_RX_FILTR_CFG_ACK
        else:
            self.rxfilter |= MT_RX_FILTR_CFG_ACK
        self.transport.write32(MT_RX_FILTR_CFG, self.rxfilter)

    async def _enable_rx_acks(self) -> None:
        """Admit the AP's link-layer ACK control frames (FC=0xD4) into monitor RX by clearing
        MT_RX_FILTR_CFG bit 10 (MT_RX_FILTR_CFG_ACK), so the tap can see ACKs to our injected
        MAC. The base arms the tally; this hook is only the chip register write. (Not active
        monitor, which makes the chip EMIT ACKs.)"""
        async with self._cal_lock:                  # kernel mt76.mutex: no interleave with a tune
            self._set_ack_admit(True)
        logger.info("MT7612U RX-ACK admit ON (RX_FILTR_CFG=0x%08x, ACK bit clear)", self.rxfilter)

    async def _disable_rx_acks(self) -> None:
        """Restore the default monitor RX filter (re-set MT_RX_FILTR_CFG_ACK), matching
        ``_enable_rx_acks``."""
        async with self._cal_lock:
            self._set_ack_admit(False)

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """Build the mt76x02 TXINFO + TXWI for ``frame_bytes`` and bulk-OUT it once on the
        endpoint tx.select_out_ep picks. A unicast addr1 requests ACK, so the chip's own HW retry (limit set globally in
        TX_RTY_CFG at connect) retransmits it un-ACKed. The tuned channel selects the TXWI
        rate band (OFDM on 5 GHz, CCK on 2.4 GHz). The sequence number is already stamped by
        ``_stamp_tx_seq`` (the base calls it before this)."""
        async with self._tx_lock:
            send = asyncio.ensure_future(tx_inject_frame(self.transport, frame_bytes,
                                                         ack=not frame_bytes[4] & 0x01,
                                                         channel=self.current_channel,
                                                         asic_rev=self.asic_rev,
                                                         chainmask=self.chainmask))
            try:
                await asyncio.wait({send})
                send.result()
            except asyncio.CancelledError:
                await asyncio.wait({send})   # no release under a live URB [SRC] usb.c:1000
                send.exception()   # retrieved: a failed write after cancel is dropped
                raise
            finally:
                # mt76u_complete_tx -> mt76u_status_worker queues stat_work. [SRC] usb.c:791-793, :830
                if self._stat_work is None or self._stat_work.done():
                    self._stat_work = asyncio.create_task(self._mt76u_tx_status_data())

    async def _mt76u_tx_status_data(self) -> None:
        """Drain MT_TX_STAT_FIFO off the loop; requeue while a pass read an entry. [SRC] usb.c:796-819"""
        loop = asyncio.get_running_loop()
        try:
            while True:
                tx_status_pass = loop.run_in_executor(None, mt76u_tx_status_data_pass, self.transport)
                try:
                    await asyncio.wait({tx_status_pass})
                except asyncio.CancelledError:
                    await asyncio.wait({tx_status_pass})   # cancel_work_sync waits for it [SRC] usb.c:1038
                    tx_status_pass.exception()   # retrieved: a failed pass after cancel is dropped
                    raise
                count = tx_status_pass.result()
                if not count:
                    return
        except Exception as e:
            logger.debug("MT7612U: tx_status_data: %s", e)

    def _stamp_tx_seq(self, frame_bytes: bytes) -> bytes:
        """Software-stamp an incrementing 802.11 sequence number into seq_ctrl. The 20-byte txwi
        carries no sequence field and build_txwi sets no NSEQ, so the mt76x02 chip transmits the
        MPDU's seq_ctrl as-is; without this every inject reuses seq 0 and the AP dedups a
        multi-frame run as retransmissions. The base calls this once before ``_inject_frame``."""
        buf = bytearray(frame_bytes)
        self._tx_seqno = stamp_seq_ctrl(buf, self._tx_seqno)
        return bytes(buf)

    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """Re-point the self-MAC to ``mac`` so the autoresponder HW-ACKs frames to it
        (mac_setaddr bakes in U2ME_MASK=0xff). RX stays promiscuous; reversed by
        exit_active_monitor."""
        async with self._cal_lock:
            macaddr = mac_setaddr(self.transport, bytes(mac))
        return macaddr

    async def exit_active_monitor(self) -> None:
        """Restore the card's real MAC (autoresponder back to ACKing only it)."""
        if not self.mac_address:
            return
        real = bytes(int(b, 16) for b in self.mac_address.split(":"))
        async with self._cal_lock:
            mac_setaddr(self.transport, real)

    async def close(self) -> None:
        # mt76x2u_disconnect: MT76_REMOVED first, so mac_stop, radio_state(false) and every vendor
        # request skip the USB I/O; then mt76x2u_stop and mt76x2u_cleanup. [SRC] mt76x2/usb.c:98-100
        self.transport.removed = True
        async with self._tx_lock:   # mt76u_stop_tx [SRC] mt76x2/usb_main.c:30, usb.c:1000
            if self._stat_work is not None:   # cancel_work_sync(&dev->usb.stat_work) [SRC] usb.c:1038
                self._stat_work.cancel()
                try:
                    await self._stat_work
                except asyncio.CancelledError:
                    pass
                self._stat_work = None
        if self._cal_task is not None:
            async with self._cal_lock:
                self._cal_task.cancel()
                try:
                    await self._cal_task
                except asyncio.CancelledError:
                    pass
            self._cal_task = None
        if self._mac_work_task is not None:
            async with self._cal_lock:
                self._mac_work_task.cancel()
                try:
                    await self._mac_work_task
                except asyncio.CancelledError:
                    pass
            self._mac_work_task = None
        await mac_stop(self.transport)   # -EIO under MT76_REMOVED [SRC] mt76x2/usb_mac.c:101-102
        if self._rx_drainer is not None:   # mt76u_queues_deinit -> mt76u_stop_rx [SRC] usb_init.c:260
            await self._rx_drainer.stop()
            self._rx_drainer = None
        try:
            usb.util.release_interface(self.dev, 0)
        except Exception as e:
            logger.debug("MT7612U: release_interface ignored: %s", e)
        try:
            usb.util.dispose_resources(self.dev)
        except Exception as e:
            logger.debug("MT7612U: dispose_resources ignored: %s", e)

    # ---- Internal helpers -------------------------------------------------
    def _claim_interface(self) -> None:
        """Detach the kernel driver (Linux), activate cfg 1, claim interface 0.

        On Linux the kernel ``mt76x2u`` auto-binds the card and must be released
        before we can drive it; on Windows + WinUSB there is no kernel driver, so
        the detach is a no-op.
        """
        try:
            if self.dev.is_kernel_driver_active(0):
                self.dev.detach_kernel_driver(0)
                logger.info("MT7612U: detached kernel driver from interface 0")
        except (NotImplementedError, usb.core.USBError) as e:
            logger.debug("MT7612U: kernel-driver detach skipped: %s", e)
        try:
            self.dev.set_configuration(1)
        except usb.core.USBError as e:
            logger.debug("set_configuration(1) on MT7612U: %s (often benign)", e)
        try:
            usb.util.claim_interface(self.dev, 0)
        except usb.core.USBError as e:
            # Already-claimed is fine on Windows; bubble up on Linux.
            logger.debug("claim_interface(0) on MT7612U: %s", e)
