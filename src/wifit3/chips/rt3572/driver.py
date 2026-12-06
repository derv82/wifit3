"""rt3572 driver — ALFA AWUS051NH v2 (RT3572), 2.4 + 5 GHz, 2T2R.

Family-shared infrastructure (transport, FW upload, MAC config, RX/TX
descriptor builders, USB end-pad / QSEL=2 / EP=0x02, EFUSE bring-up,
warm reattach) is silicon-agnostic. Per-silicon code lives in
``init_bbp_*`` / ``init_rfcsr_*`` / ``_set_channel_*`` functions,
dispatched at runtime by ``silicon_id``.

Bring-up flow (mirrors ``rt2800_probe_hw`` from
driver_sources/rt2x00-source-v6.18/rt2800lib.c, with the rt2x00 framework
+ rt2x00usb layers flattened into wifit3's per-chip module shape):

    connect()
      ├─ claim USB interface
      ├─ read_chip_id              MAC_CSR0 → silicon ID + revision      [M1]
      ├─ rt2800usb_read_eeprom     autorun_detect, EFUSE_CTRL, EFUSE loop or USB_EEPROM_READ
      ├─ validate_eeprom           rt2800_validate_eeprom
      ├─ resolve_rf_chip           rt2800_init_eeprom
      ├─ probe_hw_gpio             GPIO_CTRL DIR2
      ├─ cold_bring_up
      │   ├─ rt2x00usb_load_firmware                                     [M2a]
      │   ├─ rt2x00queue_init_queues   probe_endpoints + RX loop         [M3]
      │   └─ rt2800usb_set_device_state(STATE_RADIO_ON)
      │       ├─ MCU_WAKEUP, msleep(1), rt2800usb_enable_radio (USB_DMA_CFG)
      │       └─ rt2800_enable_radio: init_registers, init_bbp, init_rfcsr
      └─ set_channel(default)                                            [M4]

Milestone status:
  * M1:  chip-id probe + warm detection.                              [DONE]
  * M2a:  rt2870.bin firmware upload + MCU boot.                       [DONE]
  * M2b-1: rt2800usb_init_registers — USB-side bootstrap.            [DONE]
  * M2b-2: rt2800_init_registers — big MAC config.                   [DONE]
  * M2b-3: rt2800_init_bbp_53xx — baseband init.                     [DONE]
  * M2c: rt2800_init_rfcsr_5392 — RF chain init.                     [DONE]
  * M3:  RX desc decode + RX loop.                                   [DONE]
  * M4: set_channel for 2.4 GHz (1..14).                             [DONE]
  * M5 (current): inject_frame builds TXINFO + TXWI + bulk-OUT 0x06
    (MGMT EP). 1 Mbps CCK + WCID broadcast + sequence-generated.
  * M6: see top-level NEXT-STEPS.md.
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
from wifit3.errors import BringUpError, SetChannelError, is_device_gone

from .constants import (
    EEPROM_NIC_CONF1_ANT_DIVERSITY_MASK,
    EEPROM_NIC_CONF1_ANT_DIVERSITY_SHIFT,
    FIF_ALLMULTI,
    FIF_CONTROL,
    FIF_PSPOLL,
    MCU_WAKEUP,
    NL80211_BAND_2GHZ,
    NL80211_BAND_5GHZ,
    RT_RT5592,
    TXWI_PHYMODE_CCK,
    TXWI_PHYMODE_OFDM,
)
from wifit3.dot11.parser import WlanFrameParser

from .bbp import init_bbp, prepare_bbp
from .chan import (
    config_ant, config_txpower, default_power as _default_power, is_xtal_40mhz, set_channel,
)
from .eeprom import (
    EEPROM_OFFSET_FREQ, parse_eeprom, resolve_rf_chip, rt2800usb_read_eeprom, validate_eeprom,
)
from .firmware import check_firmware, load_firmware, load_firmware_blob, mcu_request
from .link_tuner import LINK_TUNE_SECONDS, LinkTuner, compute_link_vgc, get_default_vgc, set_vgc
from .mac import (
    LED_TYPE_ASSOC, ChipId, _wait_wpdma_ready, config_filter, config_ps_awake, config_retry_limit,
    enable_radio, probe_hw_gpio, read_chip_id, rt2800_brightness_set, toggle_rx, update_survey,
    usb_enable_radio_dma, write_mac_address,
)
from .reg_init import init_registers
from .rfcsr import RfFilterCal, init_rfcsr
from .rx import (
    RssiCal, parse_rx_urb, probe_endpoints, read_rx_burst, rssi_cal_for_channel,
    rxwi_size_for_silicon,
)
from ..rx_reader import RxReaderThread
from .transport import RT3572Transport
from .tx import inject_frame as _tx_inject_frame, txwi_size_for_silicon

logger = logging.getLogger(__name__)


class RT3572Driver(Driver):
    """Driver for the ALFA AWUS051NH v2 (RT3572).

    Per-variant differences (RX/TX desc size, RF init, 5 GHz support)
    are dispatched at runtime via the silicon ID read from MAC_CSR0 at
    connect() time.
    """

    SUPPORTED_CHANNELS = Driver.CHANNELS_2G + Driver.CHANNELS_5G
    FAKE_MAC = FakeMacSupport.SPOOFABLE

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "RT3572Driver":
        return cls(dev)

    def __init__(self, dev: usb.core.Device):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.dev = dev
        self.transport = RT3572Transport(dev)
        self._rx_callback: Optional[Callable[[dict], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._rx_reader: Optional[RxReaderThread] = None
        self._bulk_in_ep: Optional[int] = None
        # Periodic RX-AGC adaptation (rt2x00 link tuner). The accumulator is
        # fed from RX dispatch; a background task re-seeds BBP66 once a second.
        # _conf_lock serialises the tuner's register I/O against set_channel,
        # the way the kernel's conf_mutex guards the tuner vs rt2x00mac_config.
        self._link_tuner = LinkTuner()
        self._link_tuner_task: Optional[asyncio.Task] = None
        self._conf_lock = asyncio.Lock()
        self._rxwi_size: int = 16          # set at connect-time from silicon_id
        self._claimed = False
        self._eeprom = None                 # EepromValues post-EFUSE-read
        # RT3572-only: filter calibration values + saved BBP25/26 from
        # init_rfcsr_3572, replayed on every channel tune.
        self._rf_cal: Optional[RfFilterCal] = None
        # Debug instrumentation: snapshot TX-side regs on first inject + on
        # every inject (TX_STA_CNT0/1 are read-to-clear so we get TX-event
        # deltas across the burst). One-shot snapshot covers TX_PIN_CFG,
        # TX_BAND_CFG, RFCSR1/12/13 — these don't change frame-to-frame.
        self._first_inject_dumped: bool = False

        # Driver Protocol surface area.
        self.mac_address: Optional[str] = None
        self.is_warm: bool = False
        self.current_channel: int = 1
        self._rssi_cal = RssiCal()   # rt2x00dev->lna_gain + curr_band's offsets
        self.chip_id: Optional[ChipId] = None
        # RT5592-only: probed at connect() time from MAC_DEBUG_INDEX.XTAL.
        # Picks which of rf_vals_5592_xtal20 / xtal40 the channel tune
        # consults (PAU09 N600's actual xtal isn't documented).
        self._xtal_40mhz: bool = False
        self._tx_seq: int = 0            # running 802.11 seq stamped into injected frames

    def register_rx_callback(self, cb: Callable[[dict], None]) -> None:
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
        """M1 connect: claim → identify → exit.

        M2 will wire in the real cold_bring_up.
        """
        loop = asyncio.get_event_loop()

        def _progress(pct: float, msg: str) -> None:
            if progress_cb:
                progress_cb(pct, msg)
            logger.info("[%3d%%] %s", int(pct * 100), msg)

        try:
            _progress(0.10, "Claiming USB interface")
            await loop.run_in_executor(None, self._claim)

            await self._bringup(_progress)

            _progress(1.00, "Starting the link tuner")
            # Start the RX-AGC link tuner now that the channel is tuned and
            # frames are flowing (it adapts off received-frame RSSI).
            self._link_tuner.reset()
            self._link_tuner_task = loop.create_task(self._link_tuner_loop())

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
                f"silicon ID 0x{self.chip_id.silicon_id:04x} not in the supported set "
                f"(RT3572, RT5390, RT5592)",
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

        resolve_rf_chip(self.chip_id.silicon_id, self._eeprom)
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

        # rt2x00lib_enable_radio: rt2x00queue_init_queues submits the RX bulk-IN reads (rt2x00dev.c:57,
        # rt2x00usb.c:570-576)
        self._rxwi_size = rxwi_size_for_silicon(self.chip_id.silicon_id)
        self._bulk_in_ep = probe_endpoints(self.dev).primary_bulk_in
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

        progress(0.96, "Running rt2800_init_registers (M2b-2 MAC config)")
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

        # rt2800_disable_unused_dac_adc reads the validated NIC_CONF0 TXPATH/RXPATH (rt2800lib.c:6440-6444)
        txpath = self._eeprom.txpath if self._eeprom else 1
        rxpath = self._eeprom.rxpath if self._eeprom else 1
        # RT5592 needs ANT_DIVERSITY from NIC_CONF1 to pick BBP152
        # (main vs aux antenna). Kernel default-path: ant=0 (main)
        # when NIC_CONF1.ANT_DIVERSITY != 3.
        ant_diversity = 0
        if self._eeprom is not None:
            ant_diversity = (
                (self._eeprom.nic_conf1 & EEPROM_NIC_CONF1_ANT_DIVERSITY_MASK)
                >> EEPROM_NIC_CONF1_ANT_DIVERSITY_SHIFT
            )
        chip_rev = self.chip_id.revision

        progress(0.97, "Running init_bbp (M2b-3 baseband init)")
        try:
            await loop.run_in_executor(
                None,
                lambda: init_bbp(
                    self.transport, self.chip_id.silicon_id, self._eeprom,
                    txpath=txpath, rxpath=rxpath,
                    ant_diversity=ant_diversity,
                    chip_rev=chip_rev,
                ),
            )
        except (IOError, usb.core.USBError, ValueError, NotImplementedError) as e:
            raise BringUpError("init_bbp", str(e)) from e

        progress(0.98, "Running init_rfcsr (M2c RF init)")
        try:
            self._rf_cal = await loop.run_in_executor(
                None,
                lambda: init_rfcsr(
                    self.transport, self.chip_id.silicon_id,
                    txmixer_gain_24g=self._eeprom.txmixer_gain_bg,
                    freq_offset=self._eeprom.freq_offset if self._eeprom else 0,
                    chip_rev=chip_rev,
                    txpath=self._eeprom.txpath if self._eeprom else 2,
                    rxpath=self._eeprom.rxpath if self._eeprom else 2,
                ),
            )
        except (IOError, usb.core.USBError, NotImplementedError) as e:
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

        # Probe xtal for RT5592 (RF5592 has dual xtal-20/40 channel
        # tables; the silicon surfaces which crystal is fitted via
        # MAC_DEBUG_INDEX.XTAL — NOT EEPROM).
        if self.chip_id.silicon_id == RT_RT5592:
            self._xtal_40mhz = await loop.run_in_executor(
                None, is_xtal_40mhz, self.transport
            )
            logger.debug(
                "RT5592 xtal: %s MHz (MAC_DEBUG_INDEX.XTAL=%d)",
                "40" if self._xtal_40mhz else "20", int(self._xtal_40mhz),
            )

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
                                  rx_chain_num=self._eeprom.rxpath, rssi=0))
        await loop.run_in_executor(None, toggle_rx, self.transport, True)

        # set_multicast_list -> ieee80211_reconfig_filter, CONFIG_MONITORING now set (main.c:87-93)
        await loop.run_in_executor(
            None, lambda: config_filter(self.transport, filter_flags, monitoring=True))

        progress(0.99, "Tuning to default channel 1 (M4)")
        await loop.run_in_executor(None, self._rt2x00mac_config, 1, self._channel_kwargs(1))
        self.current_channel = 1

    # ---- RX loop --------------------------------------------------------
    # ---- RX callables for the shared RxReaderThread ---------------------
    # read_once runs on the reader thread; dispatch runs on the event loop.

    def _rx_read_once(self) -> Optional[bytes]:
        """One blocking bulk-IN read; None on a benign timeout."""
        return read_rx_burst(self.dev, self._bulk_in_ep)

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
        # Feed the link tuner's RSSI average (good frames only — the kernel
        # likewise only counts successfully-received frames).
        self._link_tuner.feed(rx.rssi_dbm)
        parsed = WlanFrameParser.parse_80211_frame(rx.mpdu, rx.rssi_dbm)
        if parsed is not None and self._rx_callback is not None:
            try:
                self._rx_callback(parsed)
            except Exception as e:
                logger.exception("rx_callback raised: %s", e)

    # ---- RX-AGC link tuner ----------------------------------------------
    async def _link_tuner_loop(self) -> None:
        """Re-seed BBP66 (RX VGC) once a second from averaged RSSI.

        Ports the rt2x00 link-tuner work (see ``link_tuner.py`` for the
        algorithm + the monitor-mode deviation). A USB hiccup on one tick is
        non-fatal — we log and try again next second.
        """
        try:
            while True:
                await asyncio.sleep(LINK_TUNE_SECONDS)
                try:
                    await self._link_tuner_tick()
                except (IOError, usb.core.USBError) as e:
                    logger.debug("link tuner tick skipped: %s", e)
        except asyncio.CancelledError:
            pass

    async def _link_tuner_tick(self) -> None:
        if self._eeprom is None or self.chip_id is None:
            return
        rssi = self._link_tuner.avg_rssi()
        self._link_tuner.end_interval()
        channel = self.current_channel
        silicon = self.chip_id.silicon_id
        lna_gain = (
            self._eeprom.lna_gain_bg if channel <= 14 else self._eeprom.lna_gain_a
        )
        vgc = compute_link_vgc(silicon, channel, lna_gain, rssi)
        if vgc == self._link_tuner.vgc_level:
            return
        async with self._conf_lock:
            await asyncio.get_event_loop().run_in_executor(
                None,
                lambda: set_vgc(
                    self.transport, silicon, vgc,
                    rx_chain_num=self._eeprom.rxpath, rssi=rssi,
                ),
            )
        self._link_tuner.vgc_level = vgc
        logger.debug(
            "link tuner: ch=%d avg_rssi=%ddBm → BBP66 vgc=0x%02x",
            channel, rssi, vgc,
        )

    # ---- channel tune (M4) ----------------------------------------------
    def _channel_kwargs(self, channel: int = 1) -> dict:
        """Bundle the per-silicon kwargs that set_channel needs.

        RT5392 just wants freq_offset + lna_gain. RT3572 also needs
        the filter calibration + chain counts + per-band LNA gain +
        external-LNA flags from NIC_CONF1. RT5592 needs chain counts +
        BT-coex + xtal selection (but NOT cal_result — RF5592 has no
        rt2800_rx_filter_calibration step). The ``channel`` arg lets us
        pick the right per-band fields (lna_a vs lna_bg).
        """
        if self._eeprom is None:
            return {"lna_gain": 0, "freq_offset": 0}
        is_2g = channel <= 14
        lna_gain = self._eeprom.lna_gain_bg if is_2g else self._eeprom.lna_gain_a
        kwargs = {
            "lna_gain": lna_gain,
            "freq_offset": self._eeprom.freq_offset,
        }
        if self.chip_id is not None and self.chip_id.silicon_id == 0x3572:
            # RFCSR12/13 TX_POWER from TXPOWER_BG1/BG2/A1/A2 through txpower_to_dev
            # (rt2800lib.c:11923-11957, 4170-4173)
            txpath = self._eeprom.txpath
            default_power1, default_power2 = _default_power(
                self._eeprom, 0x3572, channel
            )
            # TXMIXER_GAIN for RFCSR16 in the RF3052 tune (rt2800lib.c:2739-2742, 2761-2764)
            kwargs.update(
                cal_result=self._rf_cal,
                tx_chain_num=txpath,
                rx_chain_num=self._eeprom.rxpath,
                has_cap_bt_coexist=self._eeprom.has_cap_bt_coexist,
                has_cap_external_lna_a=self._eeprom.has_cap_external_lna_a,
                has_cap_external_lna_bg=self._eeprom.has_cap_external_lna_bg,
                txmixer_gain_24g=self._eeprom.txmixer_gain_bg,
                txmixer_gain_5g=self._eeprom.txmixer_gain_a,
                default_power1=default_power1,
                default_power2=default_power2,
                eeprom=self._eeprom,
                # curr_band is set after rt2800_config, so it is the previous channel's (rt2x00config.c:252)
                curr_band=NL80211_BAND_2GHZ if self.current_channel <= 14 else NL80211_BAND_5GHZ,
            )
        elif self.chip_id is not None and self.chip_id.silicon_id == RT_RT5592:
            # RF55xx analog PA gain (RFCSR49/50) comes from the per-channel EEPROM
            # TXPOWER_BG1/BG2 (2.4 GHz) / A1/A2 (5 GHz), clamped to the device
            # range. The PAU09's EFUSE is always burned; if a future unburned
            # RF55xx unit appears this decodes to ~0 (the pre-fix behaviour) and
            # would need its own wire-derived fallback. Passing ``eeprom`` also
            # arms the per-rate config_txpower (TX_PWR_CFG_0..4) in set_channel.
            default_power1, default_power2 = _default_power(
                self._eeprom, RT_RT5592, channel, self._xtal_40mhz
            )
            kwargs.update(
                tx_chain_num=self._eeprom.txpath,
                rx_chain_num=self._eeprom.rxpath,
                has_cap_bt_coexist=self._eeprom.has_cap_bt_coexist,
                has_cap_external_lna_a=self._eeprom.has_cap_external_lna_a,
                has_cap_external_lna_bg=self._eeprom.has_cap_external_lna_bg,
                xtal_40mhz=self._xtal_40mhz,
                iq_cal=self._eeprom.iq_cal,
                default_power1=default_power1,
                default_power2=default_power2,
                eeprom=self._eeprom,
            )
        return kwargs

    def _rt2x00mac_config(self, channel: int, kwargs: dict) -> None:
        """Channel change with RX stopped (rt2x00mac.c:326-349): rt2800_config (config_lna_gain,
        update_survey, the tune), curr_band, reset_tuner, then rt2x00lib_config_antenna (config_ant, reset_tuner)."""
        silicon_id = self.chip_id.silicon_id
        rssi_cal = rssi_cal_for_channel(self._eeprom, channel)
        is_2g = channel <= 14
        toggle_rx(self.transport, False)
        try:
            self._rssi_cal = dataclasses.replace(self._rssi_cal, lna_gain=rssi_cal.lna_gain)
            update_survey(self.transport)
            set_channel(self.transport, silicon_id, channel, **kwargs)
            self._rssi_cal = rssi_cal
            # rt2800_get_default_vgc reads curr_band, now the new channel's (rt2x00config.c:252, 262-263)
            vgc = get_default_vgc(silicon_id, channel, self._rssi_cal.lna_gain)
            set_vgc(self.transport, silicon_id, vgc, rx_chain_num=self._eeprom.rxpath, rssi=0)
            config_ant(self.transport, silicon_id, self._eeprom, is_2g,
                       self._eeprom.txpath, self._eeprom.rxpath)
            set_vgc(self.transport, silicon_id, vgc, rx_chain_num=self._eeprom.rxpath, rssi=0)
        finally:
            toggle_rx(self.transport, True)

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        if self.chip_id is None:
            raise SetChannelError(f"rt3572 set_channel({channel}): connect() must run first")
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"rt3572: channel {channel} not supported")
        kwargs = self._channel_kwargs(channel)
        async with self._conf_lock:
            if channel == self.current_channel:   # mac80211 cfg.c:1068-1070
                return
            await asyncio.get_event_loop().run_in_executor(
                None, self._rt2x00mac_config, channel, kwargs)
            self.current_channel = channel
        # rt2x00link_reset_tuner zeroes the link quality (rt2x00link.c:268-270)
        self._link_tuner.reset()

    # ---- TX inject (M5) -------------------------------------------------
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
        """Build TXINFO + TXWI (TXWI ACK bit ON for a unicast addr1 so the chip retries up to the
        global TX_RTY_CFG SHORT_RTY_LIMIT, 7 from connect()'s config_retry_limit) and
        bulk-OUT ``frame_bytes`` once. The seq is already stamped by the base."""
        if self.chip_id is None:
            logger.error("inject_frame: connect() must run first")
            return
        txwi_sz = txwi_size_for_silicon(self.chip_id.silicon_id)
        # 5 GHz has no CCK modulation, so a CCK-tagged frame is armed but never
        # emitted; 5 GHz TX must be OFDM (MCS 0 = 6 Mbps OFDM).
        phymode = TXWI_PHYMODE_OFDM if self.current_channel > 14 else TXWI_PHYMODE_CCK
        if not self.transport.device_present:   # rt2x00mac.c:104-105
            raise usb.core.USBError("device not present", errno=errno.ENODEV)
        loop = asyncio.get_event_loop()
        if logger.isEnabledFor(logging.DEBUG) and not self._first_inject_dumped:
            await loop.run_in_executor(None, self._dump_tx_state, "pre-first-inject")
            self._first_inject_dumped = True
        try:
            sent = await loop.run_in_executor(
                None,
                lambda: _tx_inject_frame(
                    self.dev, frame_bytes,
                    txwi_size=txwi_sz, use_no_ack=bool(frame_bytes[4] & 0x01),
                    phymode=phymode,
                ),
            )
        except ValueError as e:
            logger.warning("rt3572 inject_frame bad frame: %s", e)
            return
        except usb.core.USBError as e:
            if is_device_gone(e):              # rt2x00usb.c:330-333
                self.transport.device_present = False
                raise
            logger.debug("rt3572 inject_frame USBError: %s", e)
            return
        logger.trace("inject_frame: ch=%d len=%d txwi=%dB phymode=%d bulk-OUT accepted %d bytes",
                     self.current_channel, len(frame_bytes), txwi_sz, phymode, sent)
        if logger.isEnabledFor(logging.DEBUG):
            await loop.run_in_executor(None, self._dump_tx_counters, "post-inject")

    async def _enable_rx_acks(self) -> None:
        """No-op: the Ralink monitor RX filter (RX_FILTER_CFG DROP_ACK + DROP_NOT_TO_ME clear)
        already admits the AP's ACK control frames to any RA, so there is nothing to enable on
        the chip (the base arms the tally). Not enter_active_monitor, which makes the chip
        EMIT ACKs."""
        return

    async def _disable_rx_acks(self) -> None:
        """No-op, matching ``_enable_rx_acks``: the monitor RX filter is left untouched."""
        return

    def _dump_tx_state(self, tag: str) -> None:
        """One-shot dump of TX-side register state. Called on the first
        inject_frame so we can see what the chip thinks PA enables / band
        config / chain power-down state look like AFTER channel tune."""
        from .bbp import bbp_read
        from .constants import (
            LDO_CFG0, MAC_STATUS_CFG, MAC_SYS_CTRL, TX_BAND_CFG_REG,
            TX_PIN_CFG_REG, TX_PWR_CFG_0, TX_SW_CFG0, WPDMA_GLO_CFG,
        )
        from .rfcsr import rfcsr_read
        try:
            mac_sys = self.transport.read32(MAC_SYS_CTRL)
            tx_pin = self.transport.read32(TX_PIN_CFG_REG)
            tx_band = self.transport.read32(TX_BAND_CFG_REG)
            tx_sw0 = self.transport.read32(TX_SW_CFG0)
            mac_status = self.transport.read32(MAC_STATUS_CFG)
            wpdma = self.transport.read32(WPDMA_GLO_CFG)
            tx_pwr_cfg_0 = self.transport.read32(TX_PWR_CFG_0)
            ldo_cfg0 = self.transport.read32(LDO_CFG0)
            rfcsr1 = rfcsr_read(self.transport, 1)
            rfcsr2 = rfcsr_read(self.transport, 2)
            rfcsr3 = rfcsr_read(self.transport, 3)
            rfcsr6 = rfcsr_read(self.transport, 6)
            rfcsr12 = rfcsr_read(self.transport, 12)
            rfcsr13 = rfcsr_read(self.transport, 13)
            bbp1 = bbp_read(self.transport, 1)
            logger.debug(
                "[%s] MAC_SYS=0x%08x MAC_STATUS=0x%08x WPDMA=0x%08x "
                "TX_PIN=0x%08x TX_BAND=0x%08x TX_SW0=0x%08x "
                "TX_PWR_0=0x%08x LDO_CFG0=0x%08x BBP1=0x%02x "
                "RFCSR1=0x%02x RFCSR2=0x%02x RFCSR3=0x%02x RFCSR6=0x%02x "
                "RFCSR12=0x%02x RFCSR13=0x%02x",
                tag, mac_sys, mac_status, wpdma,
                tx_pin, tx_band, tx_sw0, tx_pwr_cfg_0, ldo_cfg0, bbp1,
                rfcsr1, rfcsr2, rfcsr3, rfcsr6, rfcsr12, rfcsr13,
            )
        except (IOError, usb.core.USBError) as e:
            logger.debug("[%s] register read failed: %s", tag, e)

    def _dump_tx_counters(self, tag: str) -> None:
        """Read TX_STA_CNT0/1 + drain TX_STA_FIFO. CNT0/1 are read-to-clear
        aggregates. TX_STA_FIFO is the per-frame status FIFO — each read
        pops one entry. VALID bit (0x1) set means a real entry; if we get
        all-zero entries, the FIFO is empty (= no frames actually TX'd by
        chip). Drain up to 8 entries per call."""
        from .constants import TX_STA_CNT0, TX_STA_CNT1, TX_STA_FIFO
        try:
            cnt0 = self.transport.read32(TX_STA_CNT0)
            cnt1 = self.transport.read32(TX_STA_CNT1)
            # TX_STA_CNT0: bits[15:0] = TX_FAIL_COUNT, bits[31:16] = TX_BEACON_COUNT
            # TX_STA_CNT1: bits[15:0] = TX_SUCCESS_COUNT, bits[31:16] = TX_RETRANSMIT_COUNT
            # [SRC] rt2800.h:1889-1898
            tx_fail = cnt0 & 0xFFFF
            tx_beacon = (cnt0 >> 16) & 0xFFFF
            tx_ok = cnt1 & 0xFFFF
            tx_retry = (cnt1 >> 16) & 0xFFFF
            fifo_entries = []
            for _ in range(8):
                entry = self.transport.read32(TX_STA_FIFO)
                if not (entry & 0x1):
                    break
                fifo_entries.append(entry)
            logger.debug(
                "[%s] CNT0=0x%08x CNT1=0x%08x "
                "→ ok=%d fail=%d retry=%d beacon=%d | FIFO drained %d: %s",
                tag, cnt0, cnt1, tx_ok, tx_fail, tx_retry, tx_beacon,
                len(fifo_entries),
                " ".join(f"0x{e:08x}" for e in fifo_entries) or "(empty)",
            )
        except (IOError, usb.core.USBError) as e:
            logger.debug("[%s] TX counter read failed: %s", tag, e)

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
        if self._link_tuner_task is not None:
            self._link_tuner_task.cancel()
            try:
                await self._link_tuner_task
            except asyncio.CancelledError:
                pass
            self._link_tuner_task = None
        if self._rx_reader is not None:
            await self._rx_reader.stop()
            self._rx_reader = None
        self._release()
        logger.debug("rt3572 driver closed")
