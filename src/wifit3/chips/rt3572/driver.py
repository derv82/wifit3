"""rt3572 driver — ALFA AWUS051NH v2 (RT3572, RF3052), 2.4 + 5 GHz.

Bring-up follows rt2x00usb_probe and rt2x00lib_start from
driver_sources/rt2x00-source-v6.19.14, with the rt2x00 framework
and rt2x00usb layers flattened into this module:

    connect()
      ├─ claim USB interface
      ├─ read_chip_id              MAC_CSR0 (rt2800_probe_rt)
      ├─ rt2800usb_read_eeprom     autorun_detect, EFUSE_CTRL, EFUSE loop or USB_EEPROM_READ
      ├─ validate_eeprom           rt2800_validate_eeprom
      ├─ resolve_rf_chip           rt2800_init_eeprom
      ├─ probe_hw_gpio             GPIO_CTRL DIR2
      ├─ load_firmware             rt2x00lib_load_firmware, then led_assoc(false)
      ├─ rt2x00usb_find_endpoints  rt2x00usb_initialize
      ├─ RX reader                 rt2x00queue_init_queues
      ├─ rt2800usb_set_device_state(STATE_RADIO_ON)
      │   ├─ MCU_WAKEUP, msleep(1), rt2800usb_enable_radio (USB_DMA_CFG)
      │   └─ rt2800_enable_radio: init_registers, init_bbp, init_rfcsr, MAC/WPDMA enable
      ├─ ieee80211_do_open: configure_filter, hw_conf_init
      └─ rt2x00mac_config          channel 1
"""
from __future__ import annotations

import asyncio
import dataclasses
import errno
import logging
import time
from typing import Callable, Optional

import usb.core
import usb.util

from wifit3.chips.driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from wifit3.chips.log_trace import TRACE
from wifit3.errors import BringUpError, SetChannelError, is_device_gone

from .constants import (
    FIF_ALLMULTI,
    FIF_CONTROL,
    FIF_PSPOLL,
    IEEE80211_QOS_CTL_ACK_POLICY_NOACK,
    MCU_WAKEUP,
    NL80211_BAND_2GHZ,
    NL80211_BAND_5GHZ,
    QID_AC_BK,
    RXWI_DESC_SIZE_4WORDS,
    TXWI_PHYMODE_CCK,
    TXWI_PHYMODE_OFDM,
)
from wifit3.dot11.packet import Packet
from wifit3.dot11.parser import WlanFrameParser

from .bbp import init_bbp, prepare_bbp
from .chan import (
    config_ant, config_txpower, default_power as _default_power, set_channel,
)
from .eeprom import (
    EEPROM_OFFSET_FREQ, parse_eeprom, resolve_rf_chip, rt2800usb_read_eeprom, validate_eeprom,
)
from .firmware import check_firmware, load_firmware, load_firmware_blob, mcu_request
from .link_tuner import get_default_vgc, set_vgc
from .mac import (
    LED_TYPE_ASSOC, ChipId, _wait_wpdma_ready, config_filter, config_ps_awake, config_retry_limit,
    enable_radio, probe_hw_gpio, read_chip_id, rt2800_brightness_set, toggle_rx, update_survey,
    usb_enable_radio_dma, write_mac_address,
)
from .reg_init import init_registers
from .rfcsr import RfFilterCal, init_rfcsr
from .rx import RssiCal, parse_rx_urb, read_rx_burst, rssi_cal_for_channel
from ..rx_reader import RxReaderThread
from .transport import RT3572Transport, rt2x00usb_find_endpoints
from .tx import (
    ieee80211_get_qos_ctl, ieee80211_hdrlen, ieee80211_is_data_qos, ieee80211_select_queue_80211,
    inject_frame as _tx_inject_frame,
)

logger = logging.getLogger(__name__)


class RT3572Driver(Driver):
    """Driver for the ALFA AWUS051NH v2 (RT3572)."""

    # rf_vals_3x 20 MHz-grid rows; no ch144 row (rt2800lib.c:11435-11494)
    SUPPORTED_CHANNELS = (Driver.CHANNELS_2G + Driver.CHANNELS_5G
                          + [c for c in Driver.CHANNELS_DFS if c != 144] + [169, 173])
    FAKE_MAC = FakeMacSupport.SPOOFABLE

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "RT3572Driver":
        return cls(dev)

    def __init__(self, dev: usb.core.Device):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.dev = dev
        self.transport = RT3572Transport(dev)
        self._rx_callback: Optional[Callable[[Packet], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._rx_reader: Optional[RxReaderThread] = None
        self._rx_usb_endpoint = 0
        self._tx_usb_endpoint: list[int] = [0] * (QID_AC_BK + 1)   # queue->usb_endpoint by TX qid
        self._conf_lock = asyncio.Lock()   # conf_mutex around rt2x00mac_config
        self._tx_lock = asyncio.Lock()
        # queue->winfo_size: rt2800_get_txwi_rxwi_size's default case (rt2800lib.c:620-623)
        self._rxwi_size: int = RXWI_DESC_SIZE_4WORDS
        self._claimed = False
        self._eeprom = None                 # EepromValues after validate_eeprom
        # RT3572-only: filter calibration values + saved BBP25/26 from
        # init_rfcsr_3572, replayed on every channel tune.
        self._rf_cal: Optional[RfFilterCal] = None

        # Driver Protocol surface area.
        self.mac_address: Optional[str] = None
        self.is_warm: bool = False
        self.current_channel: int = 1
        self._rssi_cal = RssiCal()   # rt2x00dev->lna_gain + curr_band's offsets
        self.chip_id: Optional[ChipId] = None
        self._tx_seq: int = 0            # running 802.11 seq stamped into injected frames
        self._q_index: list[int] = [0] * (QID_AC_BK + 1)   # queue->index[Q_INDEX] by TX qid

    def register_rx_callback(self, cb: Callable[[Packet], None]) -> None:
        self._rx_callback = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        """Sink for a terminal RX-reader failure (unplug). Forwarded to the RxReaderThread's
        on_fatal; resolved at call time so registration order vs connect() can't strand it."""
        self._on_lost = cb

    # ---- USB claim helpers ----------------------------------------------
    def _claim(self) -> None:
        if self._claimed:
            return
        try:
            if self.dev.is_kernel_driver_active(0):
                self.dev.detach_kernel_driver(0)
                logger.info("detached kernel driver from interface 0")
        except (NotImplementedError, usb.core.USBError) as e:
            logger.debug("kernel-driver detach skipped: %s", e)
        try:
            self.dev.set_configuration()
        except usb.core.USBError as e:
            raise IOError(f"set_configuration failed: {e}") from e
        usb.util.claim_interface(self.dev, 0)
        self._claimed = True

    def _release(self) -> None:
        if not self._claimed:
            return
        try:
            usb.util.release_interface(self.dev, 0)
            usb.util.dispose_resources(self.dev)
        except usb.core.USBError as e:
            logger.warning("USB release warning: %s", e)
        self._claimed = False

    # ---- connect --------------------------------------------------------
    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        """Claim the USB interface, then _bringup()."""
        loop = asyncio.get_event_loop()

        def _progress(pct: float, msg: str) -> None:
            if progress_cb:
                progress_cb(pct, msg)
            logger.info("[%3d%%] %s", int(pct * 100), msg)

        try:
            _progress(0.10, "Claiming USB interface")
            await loop.run_in_executor(None, self._claim)

            await self._bringup(_progress)

            self.is_warm = True
            return True

        except (IOError, usb.core.USBError, NotImplementedError) as e:
            raise BringUpError("init", str(e)) from e

    async def _bringup(self, progress: Callable[[float, str], None]) -> None:
        """connect() minus the USB interface claim: chip id through the default-channel tune."""
        loop = asyncio.get_event_loop()

        progress(0.20, "Reading MAC_CSR0 (chip ID + revision)")
        self.chip_id = await loop.run_in_executor(
            None, read_chip_id, self.transport
        )
        logger.info(
            "chip_id: %s rev=0x%04x (raw MAC_CSR0=0x%08x)",
            self.chip_id.name, self.chip_id.revision,
            self.chip_id.raw,
        )
        if not self.chip_id.is_supported:
            raise BringUpError(
                "chip-id",
                f"silicon ID 0x{self.chip_id.silicon_id:04x} is not RT3572",
            )

        progress(0.30, "Reading EEPROM (MAC + LNA + freq calibration)")
        try:
            eeprom_buf = bytearray(await loop.run_in_executor(None, rt2800usb_read_eeprom, self.transport))
            validate_eeprom(eeprom_buf)
            self._eeprom = parse_eeprom(eeprom_buf)
            # curr_band and lna_gain are zero until the first config: BG offsets, no LNA (rt2800lib.c:867)
            self._rssi_cal = RssiCal(self._eeprom.rssi_bg_offset0, self._eeprom.rssi_bg_offset1,
                                     self._eeprom.rssi_bg_offset2, 0)
            self.mac_address = ":".join(f"{b:02x}" for b in self._eeprom.mac_address)
            logger.debug(
                "EEPROM: MAC=%s, lna_gain_bg=%d, freq_offset=%d, "
                "nic_conf0=0x%04x, nic_conf1=0x%04x",
                self.mac_address, self._eeprom.lna_gain_bg,
                self._eeprom.freq_offset, self._eeprom.nic_conf0,
                self._eeprom.nic_conf1,
            )
        except (IOError, usb.core.USBError) as e:
            raise BringUpError("eeprom", str(e)) from e

        resolve_rf_chip(self._eeprom)
        logger.info(
            "detected config: silicon=%s antenna=%dT%dR freq_off=%d "
            "ext_lna(bg/a)=%s/%s bt_coex=%s",
            self.chip_id.name, self._eeprom.txpath, self._eeprom.rxpath,
            self._eeprom.freq_offset, self._eeprom.has_cap_external_lna_bg,
            self._eeprom.has_cap_external_lna_a, self._eeprom.has_cap_bt_coexist,
        )
        await loop.run_in_executor(None, probe_hw_gpio, self.transport)

        progress(0.40, "Uploading rt2870.bin firmware + MCU boot")
        fw_bytes = await loop.run_in_executor(None, load_firmware_blob)
        logger.info("Firmware detected - version: %d.%d", fw_bytes[-4], fw_bytes[-3])
        try:
            check_firmware(fw_bytes, self.chip_id.silicon_id)
            try:
                await loop.run_in_executor(
                    None,
                    lambda: load_firmware(
                        self.transport,
                        fw_bytes,
                        silicon_id=self.chip_id.silicon_id,
                        progress_cb=lambda p, m: progress(0.40 + 0.55 * p, m),
                    ),
                )
            finally:
                # rt2x00leds_led_assoc(false) whatever load_firmware returned (rt2x00firmware.c:104-111)
                await loop.run_in_executor(
                    None, rt2800_brightness_set, self.transport, LED_TYPE_ASSOC, False,
                    self._eeprom.word(EEPROM_OFFSET_FREQ),
                )
        except IOError as e:
            raise BringUpError("firmware", str(e)) from e

        # rt2x00lib_initialize -> rt2x00usb_initialize (rt2x00dev.c:1257, 1289, rt2x00usb.c:722)
        self._rx_usb_endpoint, self._tx_usb_endpoint = rt2x00usb_find_endpoints(self.dev)

        # rt2x00lib_enable_radio: rt2x00queue_init_queues submits the RX bulk-IN reads (rt2x00dev.c:57,
        # rt2x00usb.c:570-576)
        self._q_index = [0] * (QID_AC_BK + 1)   # rt2x00queue_reset
        self._rx_reader = RxReaderThread(
            loop, self._rx_read_once, self._rx_dispatch, name="rt3572-rx",
            on_fatal=lambda e: self._on_lost and self._on_lost(e))
        self._rx_reader.start()

        # rt2800usb_set_device_state(STATE_RADIO_ON) up to rt2800_init_registers (rt2800usb.c:348-350, 300-317,
        # rt2800lib.c:10797-10799)
        progress(0.955, "Sending MCU_WAKEUP + USB_DMA_CFG (STATE_RADIO_ON)")
        try:
            await loop.run_in_executor(
                None,
                lambda: mcu_request(self.transport, MCU_WAKEUP, token=0xFF, arg0=0, arg1=2),
            )
            await loop.run_in_executor(None, time.sleep, 0.001)
            await loop.run_in_executor(None, usb_enable_radio_dma, self.transport)
            if not await loop.run_in_executor(None, _wait_wpdma_ready, self.transport):
                raise IOError("WPDMA TX/RX busy")
        except (IOError, usb.core.USBError) as e:
            raise BringUpError("enable_radio", str(e)) from e

        progress(0.96, "Running rt2800_init_registers")
        try:
            await loop.run_in_executor(
                None,
                lambda: init_registers(self.transport, self.chip_id.silicon_id),
            )
        except (IOError, usb.core.USBError) as e:
            raise BringUpError("init_registers", str(e)) from e

        progress(0.965, "Preparing BBP (MCU_BOOT_SIGNAL + wait_bbp_ready)")
        try:
            await loop.run_in_executor(None, prepare_bbp, self.transport)
        except (IOError, usb.core.USBError) as e:
            raise BringUpError("prepare_bbp", str(e)) from e

        progress(0.97, "Running init_bbp")
        try:
            # rt2800_disable_unused_dac_adc reads the validated NIC_CONF0 TXPATH/RXPATH (rt2800lib.c:6440-6444)
            await loop.run_in_executor(
                None,
                lambda: init_bbp(
                    self.transport, self.chip_id.silicon_id, self._eeprom,
                    txpath=self._eeprom.txpath, rxpath=self._eeprom.rxpath,
                ),
            )
        except (IOError, usb.core.USBError) as e:
            raise BringUpError("init_bbp", str(e)) from e

        progress(0.98, "Running init_rfcsr")
        try:
            self._rf_cal = await loop.run_in_executor(
                None,
                lambda: init_rfcsr(
                    self.transport, self.chip_id.silicon_id,
                    txmixer_gain_24g=self._eeprom.txmixer_gain_bg,
                ),
            )
        except (IOError, usb.core.USBError) as e:
            raise BringUpError("init_rfcsr", str(e)) from e
        if self._rf_cal is not None:
            logger.debug(
                "RF filter cal: bw20=0x%02x bw40=0x%02x bbp25=0x%02x bbp26=0x%02x",
                self._rf_cal.calibration_bw20, self._rf_cal.calibration_bw40,
                self._rf_cal.bbp25, self._rf_cal.bbp26,
            )

        progress(0.985, "Enabling radio (MCU_CURRENT + MAC TX/RX + WPDMA + LED)")
        try:
            await loop.run_in_executor(
                None,
                lambda: enable_radio(self.transport, self.chip_id.silicon_id,
                                     ev=self._eeprom),
            )
        except (IOError, usb.core.USBError) as e:
            raise BringUpError("enable_radio", str(e)) from e

        # rt2x00lib_enable_radio: rt2x00queue_start_queues, only QID_RX writes (rt2x00dev.c:77,
        # rt2x00queue.c:1031-1034, rt2800usb.c:51-55)
        await loop.run_in_executor(None, toggle_rx, self.transport, True)

        self.transport.device_started = True   # rt2x00lib_start, before mac80211's first config

        # ieee80211_do_open, monitor: configure_filter before CONFIG_MONITORING is set (iface.c:1453-1454).
        # Monitor flags CONTROL (+ PSPOLL) and OTHER_BSS, FIF_ALLMULTI forced (iface.c:1139-1143,
        # rt2x00mac.c:366-400); config_filter reads no FIF_OTHER_BSS.
        filter_flags = FIF_ALLMULTI | FIF_CONTROL | FIF_PSPOLL
        await loop.run_in_executor(
            None, lambda: config_filter(self.transport, filter_flags, monitoring=False))

        # ieee80211_hw_conf_init -> rt2x00mac_config with CHANGE_POWER, CHANGE_RETRY_LIMITS and
        # CHANGE_PS, no CHANGE_CHANNEL: hw.conf.chandef is already dflt_chandef, channel 1
        # (mac80211 main.c:185-188, 253-273, 1269; rt2x00mac.c:307-350; rt2800lib.c:5679-5707)
        silicon_id = self.chip_id.silicon_id
        await loop.run_in_executor(None, toggle_rx, self.transport, False)
        # rt2800_config_lna_gain: libconf.rf is zeroed without CHANGE_CHANNEL, so channel 0 takes LNA_BG
        # (rt2x00config.c:203, rt2800lib.c:2407-2409)
        self._rssi_cal = dataclasses.replace(self._rssi_cal, lna_gain=self._eeprom.lna_gain_bg)
        await loop.run_in_executor(
            None, config_txpower, self.transport, silicon_id, self._eeprom, NL80211_BAND_2GHZ)
        # conf short/long_frame_max_tx_count from wiphy retry_short 7 / retry_long 4
        # (mac80211 main.c:955-956, wireless/core.c:587-588)
        await loop.run_in_executor(None, config_retry_limit, self.transport, 7, 4)
        await loop.run_in_executor(None, config_ps_awake, self.transport)
        # rt2x00lib_config_antenna(default_ant): config_ant, reset_tuner, then the one start_queue(RX) that
        # writes; the stop_queue before and rt2x00mac_config's start_queue after are no-ops
        # (rt2x00config.c:104-162, rt2x00queue.c:949-983). curr_band 2.4 GHz, lna_gain LNA_BG
        # (rt2800lib.c:5682, 2401-2409, 5723-5784).
        vgc = get_default_vgc(silicon_id, 1, self._eeprom.lna_gain_bg)
        await loop.run_in_executor(
            None, config_ant, self.transport, silicon_id, self._eeprom, True,
            self._eeprom.txpath, self._eeprom.rxpath)
        await loop.run_in_executor(
            None, lambda: set_vgc(self.transport, silicon_id, vgc,
                                  rx_chain_num=self._eeprom.rxpath))
        await loop.run_in_executor(None, toggle_rx, self.transport, True)

        # set_multicast_list -> ieee80211_reconfig_filter, CONFIG_MONITORING now set (main.c:87-93)
        await loop.run_in_executor(
            None, lambda: config_filter(self.transport, filter_flags, monitoring=True))

        progress(0.99, "Tuning to default channel 1")
        await loop.run_in_executor(None, self._rt2x00mac_config, 1, self._channel_kwargs(1))
        self.current_channel = 1

    # ---- RX loop --------------------------------------------------------
    # ---- RX callables for the shared RxReaderThread ---------------------
    # read_once runs on the reader thread; dispatch runs on the event loop.

    def _rx_read_once(self) -> Optional[bytes]:
        """One blocking bulk-IN read; None on a benign timeout."""
        return read_rx_burst(self.dev, self._rx_usb_endpoint, self._rxwi_size)

    def _rx_dispatch(self, buf: bytes) -> None:
        """Decode one RX URB → parse → rx callback (on the loop)."""
        rx = parse_rx_urb(buf, rxwi_size=self._rxwi_size, rssi_cal=self._rssi_cal)
        if rx is None or rx.has_fcs_error:
            return
        # A 10-byte 0xD4 frame is an ACK (the parser drops control frames); the base tallies it
        # iff the ACK tap is armed and RA=mpdu[4:10] is a MAC we inject as.
        if len(rx.mpdu) == 10 and rx.mpdu[0] == 0xD4:
            self.record_ack(rx.mpdu)
            return
        parsed = WlanFrameParser.parse_80211_frame(rx.mpdu, rx.rssi_dbm)
        if parsed is not None and self._rx_callback is not None:
            try:
                self._rx_callback(parsed)
            except Exception as e:
                logger.exception("rx_callback raised: %s", e)

    # ---- channel tune ---------------------------------------------------
    def _channel_kwargs(self, channel: int = 1) -> dict:
        """set_channel's EEPROM and calibration inputs for ``channel``."""
        ev = self._eeprom
        if ev is None:
            raise SetChannelError("rt3572: driver is not connected")
        # RFCSR12/13 TX_POWER from TXPOWER_BG1/BG2/A1/A2 through txpower_to_dev
        # (rt2800lib.c:11923-11957, 4170-4173)
        default_power1, default_power2 = _default_power(ev, channel)
        return {
            "lna_gain": rssi_cal_for_channel(ev, channel).lna_gain,
            "freq_offset": ev.freq_offset,
            "cal_result": self._rf_cal,
            "tx_chain_num": ev.txpath,
            "rx_chain_num": ev.rxpath,
            "has_cap_bt_coexist": ev.has_cap_bt_coexist,
            "has_cap_external_lna_a": ev.has_cap_external_lna_a,
            "has_cap_external_lna_bg": ev.has_cap_external_lna_bg,
            # TXMIXER_GAIN for RFCSR16 in the RF3052 tune (rt2800lib.c:2739-2742, 2761-2764)
            "txmixer_gain_24g": ev.txmixer_gain_bg,
            "txmixer_gain_5g": ev.txmixer_gain_a,
            "default_power1": default_power1,
            "default_power2": default_power2,
            "eeprom": ev,
            # curr_band is set after rt2800_config, so it is the previous channel's (rt2x00config.c:252)
            "curr_band": NL80211_BAND_2GHZ if self.current_channel <= 14 else NL80211_BAND_5GHZ,
        }

    def _rt2x00mac_config(self, channel: int, kwargs: dict) -> None:
        """Channel change with RX stopped (rt2x00mac.c:326-349): rt2800_config (config_lna_gain,
        update_survey, the tune), curr_band, reset_tuner, then rt2x00lib_config_antenna (config_ant, reset_tuner)."""
        chip_id, ev = self.chip_id, self._eeprom
        if chip_id is None or ev is None:
            raise SetChannelError("rt3572: driver is not connected")
        silicon_id = chip_id.silicon_id
        rssi_cal = rssi_cal_for_channel(ev, channel)
        is_2g = channel <= 14
        toggle_rx(self.transport, False)
        try:
            self._rssi_cal = dataclasses.replace(self._rssi_cal, lna_gain=rssi_cal.lna_gain)
            update_survey(self.transport)
            set_channel(self.transport, silicon_id, channel, **kwargs)
            self._rssi_cal = rssi_cal
            # rt2800_get_default_vgc reads curr_band, now the new channel's (rt2x00config.c:252, 262-263)
            vgc = get_default_vgc(silicon_id, channel, self._rssi_cal.lna_gain)
            set_vgc(self.transport, silicon_id, vgc, rx_chain_num=ev.rxpath)
            config_ant(self.transport, silicon_id, ev, is_2g,
                       ev.txpath, ev.rxpath)
            set_vgc(self.transport, silicon_id, vgc, rx_chain_num=ev.rxpath)
        finally:
            toggle_rx(self.transport, True)

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        if self.chip_id is None:
            raise SetChannelError("rt3572: driver is not connected")
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"rt3572: channel {channel} not supported")
        async with self._conf_lock:
            if channel == self.current_channel:   # mac80211 cfg.c:1068-1070
                return
            kwargs = self._channel_kwargs(channel)
            try:
                await asyncio.get_event_loop().run_in_executor(
                    None, self._rt2x00mac_config, channel, kwargs)
            except ValueError as e:
                raise SetChannelError(f"rt3572: {e}") from e
            self.current_channel = channel

    # ---- TX inject ------------------------------------------------------
    def _stamp_tx_seq(self, frame: bytes) -> bytes:
        """Stamp the next running sequence number into the frame's seqctl (bytes 22-23,
        ``seqnum << 4`` little-endian). The TXWI sets NSEQ=0, so the chip transmits the
        frame's own seqctl; without this every inject shares seq=0 and a receiver's
        duplicate filter (or a retransmit histogram) folds them into one. Returns a copy;
        the caller's bytes are untouched."""
        if len(frame) < 24:
            return frame
        seq = self._tx_seq & 0xFFF
        self._tx_seq = (self._tx_seq + 1) & 0xFFF
        buf = bytearray(frame)
        buf[22:24] = ((seq << 4) & 0xFFFF).to_bytes(2, "little")
        return bytes(buf)

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """Build TXINFO + TXWI (TXWI ACK bit ON for a unicast addr1 with no QoS NoAck policy, so the
        chip retries up to the global TX_RTY_CFG SHORT_RTY_LIMIT, 7 from connect()'s config_retry_limit)
        and bulk-OUT ``frame_bytes`` once. The seq is already stamped by the base."""
        # A frame with no station goes at the band's lowest rate: CCK 1 Mbps or OFDM 6 Mbps
        # (mac80211 rate.c:368-414, 427-428)
        phymode = TXWI_PHYMODE_OFDM if self.current_channel > 14 else TXWI_PHYMODE_CCK
        if len(frame_bytes) < 2:                         # tx.c:2346-2347
            return
        fc = int.from_bytes(frame_bytes[0:2], "little")
        if len(frame_bytes) < ieee80211_hdrlen(fc):      # tx.c:2349-2353
            return
        qid = ieee80211_select_queue_80211(frame_bytes)   # skb_get_queue_mapping (rt2x00mac.c:95)
        no_ack = False
        # ieee80211_set_qos_hdr keeps an injected frame's QoS field but takes its Ack Policy (wme.c:202-211)
        if ieee80211_is_data_qos(fc) and ieee80211_get_qos_ctl(frame_bytes) & IEEE80211_QOS_CTL_ACK_POLICY_NOACK:
            no_ack = True
        if len(frame_bytes) < 10:                        # tx.c:1945-1948
            return
        if frame_bytes[4] & 0x01:                        # is_multicast_ether_addr (tx.c:1275-1277)
            no_ack = True
        if not self.transport.device_present:   # rt2x00mac.c:104-105
            raise usb.core.USBError("device not present", errno=errno.ENODEV)
        loop = asyncio.get_event_loop()
        try:
            async with self._tx_lock:    # one write at a time: concurrent writes race executor threads
                entry_idx = self._q_index[qid]   # rt2x00queue_get_entry(queue, Q_INDEX)
                # rt2x00queue_index_inc; queue->limit is 16 (rt2800usb.c:738)
                self._q_index[qid] += 1
                if self._q_index[qid] >= 16:
                    self._q_index[qid] = 0
                sent = await loop.run_in_executor(
                    None,
                    lambda: _tx_inject_frame(
                        self.dev, frame_bytes, qid=qid, entry_idx=entry_idx,
                        ep=self._tx_usb_endpoint[qid],
                        use_no_ack=no_ack, phymode=phymode,
                    ),
                )
        except usb.core.USBError as e:
            # A sync bulk-OUT error is a URB completion status: the C only flags the entry
            # (rt2x00usb.c:278-279); a missing device or endpoint is gone (rt2x00usb.c:25-26).
            if is_device_gone(e) or e.errno == errno.ENOENT:
                self.transport.device_present = False
                raise usb.core.USBError("device not present", errno=errno.ENODEV) from e
            logger.debug("rt3572 inject_frame USBError: %s", e)
            return
        logger.log(TRACE, "inject_frame: ch=%d len=%d phymode=%d bulk-OUT accepted %d bytes",
                          self.current_channel, len(frame_bytes), phymode, sent)

    async def _enable_rx_acks(self) -> None:
        """No-op: the Ralink monitor RX filter (RX_FILTER_CFG DROP_ACK + DROP_NOT_TO_ME clear)
        already admits the AP's ACK control frames to any RA, so there is nothing to enable on
        the chip (the base arms the tally). Not enter_active_monitor, which makes the chip
        EMIT ACKs."""
        return

    async def _disable_rx_acks(self) -> None:
        """No-op, matching ``_enable_rx_acks``: the monitor RX filter is left untouched."""
        return

    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """Program ``mac`` as the self-MAC with UNICAST_TO_ME_MASK=0xff so the
        autoresponder HW-ACKs frames to it. RX stays promiscuous and the AP's replies
        are addressed to ``mac``, so they still arrive. Reversed by exit_active_monitor."""
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, write_mac_address, self.transport, bytes(mac))
        return bytes(mac)

    async def exit_active_monitor(self) -> None:
        """Clear the self-MAC to zero, the C's no-address state (rt2x00config.c:45-53,
        rt2x00mac.c:298-303) and the monitor bring-up state."""
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, write_mac_address, self.transport, bytes(6))

    async def close(self) -> None:
        if self._rx_reader is not None:
            await self._rx_reader.stop()
            self._rx_reader = None
        self._release()
        logger.debug("rt3572 driver closed")
