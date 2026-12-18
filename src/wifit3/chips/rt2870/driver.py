"""RT2870Driver: Ralink RT2870 family (RT2860/RT2872 MAC + RF2720/RF2750/RF2820/RF2850) over
USB, ported from the kernel's rt2800usb / rt2800lib (Linux v7.0).

``connect()`` claims the interface and runs ``_bringup``: the rt2800_probe_hw + rt2x00lib_start
sequence (probe → EEPROM → firmware → MAC/BBP init → radio on, the bulk-IN reader starting at
enable_radio → monitor entry) on every call. It then tunes channel 1. ``scripts/porting/verify_pcap.py rt2870`` replays the cold path, the channel
hops and the TX descriptors against the capture.
"""
from __future__ import annotations

import asyncio
import errno
import logging
import os
import threading
import time
from typing import Callable, ClassVar, List, Optional

import usb.core
import usb.util

from wifit3.chips.driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from wifit3.dot11.packet import Packet
from wifit3.dot11.parser import WlanFrameParser
from wifit3.errors import BringUpError, SetChannelError, is_device_gone

from ..rx_reader import RxReaderThread
from . import bbp, chan, eeprom, firmware, mac, monitor, tx
from . import constants as C
from .rx import read_rx_burst, rt2x00lib_rxdone
from .transport import RT2870Transport, rt2x00usb_find_endpoints

logger = logging.getLogger(__name__)

_SCAN_START_CHANNEL = 1
# mac80211's power_level follows the channel's regulatory limit, which wifit3 doesn't track:
# with power_level == max_power, rt2800_get_txpower_reg_delta is 0 and per-rate power is the
# EEPROM's.
_POWER_LEVEL = 20


class RT2870Driver(Driver):
    # rf_vals rows present in wifit3's channel lists (RF2750/RF2850; RF2720/RF2820 are 2.4 GHz
    # only, enforced per card in set_channel). rf_vals has no channel 144.
    SUPPORTED_CHANNELS: ClassVar[List[int]] = [
        c for c in Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS
        if c in chan.supported_channels(chan.C.RF2750)]
    FAKE_MAC = FakeMacSupport.SPOOFABLE
    CONFLICTING_LINUX_MODULES: ClassVar[List[str]] = ["rt2800usb"]

    def __init__(self, transport: RT2870Transport):
        super().__init__()
        self.transport = transport
        self.mac_address: Optional[str] = None
        self.is_warm: bool = False
        self._chip = None
        self._eeprom: Optional[eeprom.EepromValues] = None
        self._conf = chan.ConfState()
        self.power_level = _POWER_LEVEL   # mac80211 conf->power_level (== the channel max here)
        self._card_channels: frozenset[int] = frozenset(self.SUPPORTED_CHANNELS)
        self._channel: Optional[int] = None
        self._rx_usb_endpoint = 0
        self._tx_usb_endpoint: list[int] = [0] * (C.QID_AC_BK + 1)   # queue->usb_endpoint by TX qid
        self._q_index: list[int] = [0] * (C.QID_AC_BK + 1)   # queue->index[Q_INDEX] by TX qid
        self._tx_seq: int = 0
        self._rx_cb: Optional[Callable[[Packet], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._reader: Optional[RxReaderThread] = None
        self._tx_lock = [threading.Lock() for _ in range(C.QID_AC_BK + 1)]   # queue->tx_lock by TX qid
        self._io_lock = asyncio.Lock()   # serializes the set_channel / inject / active-monitor coroutines
        # A coroutine cancelled mid-run_in_executor releases _io_lock while its thread still runs.
        self._hw_lock = threading.Lock()
        self._wiphy_mtx = threading.Lock()   # wiphy->mtx: mac80211 holds it over drv_config (driver-ops.h:153)

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "RT2870Driver":
        return cls(RT2870Transport(dev))

    def register_rx_callback(self, cb: Callable[[Packet], None]) -> None:
        self._rx_cb = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        """Sink for a terminal RX-reader failure (unplug)."""
        self._on_lost = cb

    # ---- bring-up (blocking; run in an executor) --------------------------
    def _bringup(self, loop: asyncio.AbstractEventLoop) -> None:
        t = self.transport
        try:
            if t.dev.is_kernel_driver_active(0):
                t.dev.detach_kernel_driver(0)
                logger.info("rt2870: detached kernel driver from interface 0")
        except (NotImplementedError, usb.core.USBError) as e:
            logger.debug("rt2870: kernel-driver detach skipped: %s", e)

        # rt2800_probe_hw [SRC rt2800lib.c:12033-12067], then rt2x00lib_start (rt2x00dev.c:1274-1305):
        # every call loads firmware and enables the radio.
        chip = self._chip = mac.probe_rt(t)
        buf, txmixer_gain_24g, txmixer_gain_5g = eeprom.validate_eeprom(eeprom.read_eeprom(t), chip)
        ev = self._eeprom = eeprom.init_eeprom(buf, chip, txmixer_gain_24g, txmixer_gain_5g)
        self.mac_address = ":".join(f"{b:02x}" for b in ev.mac)
        self._card_channels = frozenset(c for c in self.SUPPORTED_CHANNELS
                                        if c in chan.supported_channels(ev.rf))

        mac.probe_hw_gpio(t)

        # rt2x00lib_start → rt2x00lib_enable_radio → rt2800usb_set_device_state(RADIO_ON)
        # rt2x00lib_load_firmware (rt2x00firmware.c:84-111): led_assoc(false) whatever load_firmware returned
        fw = firmware.request_firmware(chip.rt)
        try:
            firmware.load_firmware(t, chip.rt, fw)
        finally:
            mac.brightness_set(t, ev, self._conf.curr_band_2ghz, C.LED_TYPE_ASSOC, False)
        # rt2x00lib_initialize -> rt2x00usb_initialize (rt2x00dev.c:1257, 1289, rt2x00usb.c:722)
        self._rx_usb_endpoint, self._tx_usb_endpoint = rt2x00usb_find_endpoints(t.dev)

        # rt2x00lib_enable_radio: rt2x00queue_init_queues submits the RX URBs before STATE_RADIO_ON
        self._q_index = [0] * (C.QID_AC_BK + 1)                  # rt2x00queue_reset
        self._reader = RxReaderThread(loop, self._read_once, self._dispatch, name="rt2870-rx",
                                      on_fatal=lambda e: self._on_lost and self._on_lost(e))
        self._reader.start()
        mac.wakeup(t)
        time.sleep(0.001)
        mac.usb_enable_radio_dma(t)
        if not t.wait_wpdma_ready():                             # rt2800_enable_radio prologue
            raise IOError(errno.EIO, os.strerror(errno.EIO))
        mac.init_registers(t, chip, ev)
        mac.enable_radio_boot(t)
        bbp.init_bbp(t, chip, ev)            # rt2800_init_rfcsr has no RT2860/RT2872 arm
        mac.enable_radio_finish(t, chip, ev)
        mac.brightness_set(t, ev, self._conf.curr_band_2ghz, C.LED_TYPE_RADIO, True)   # rt2x00leds_led_radio
        t.device_enabled_radio = True                           # rt2x00dev.c:72
        mac.start_queue_rx(t)
        t.device_started = True                                 # rt2x00lib_start, rt2x00dev.c:1303

        monitor.enable_monitor(t, chip, ev, self._conf, self.power_level, self.power_level)

    def _tune(self, channel: int) -> None:
        chip, ev = self._chip, self._eeprom
        if chip is None or ev is None:
            raise SetChannelError("rt2870: driver is not connected")
        with self._hw_lock, self._wiphy_mtx:
            if channel == self._channel:         # mac80211 cfg.c:1068-1070
                return
            chan.set_channel(self.transport, chip, ev, self._conf,
                             channel, self.power_level, self.power_level)
            self._channel = channel

    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        loop = asyncio.get_running_loop()
        if progress_cb:
            progress_cb(0.1, "RT2870: probe + EEPROM + firmware + radio bring-up")
        try:
            # Hold interface 0 for the session: WinUSB otherwise claims and releases it around
            # every EP0 transfer, which intermittently fails with "Entity not found".
            await loop.run_in_executor(None, usb.util.claim_interface, self.transport.dev, 0)
            await loop.run_in_executor(None, self._bringup, loop)
        except Exception as e:  # noqa: BLE001
            raise BringUpError("bring-up", str(e)) from e

        logger.info("RT2870: mac=%s rf=%s", self.mac_address, eeprom.rf_name(self._eeprom.rf))

        if progress_cb:
            progress_cb(0.9, f"Tuning to channel {_SCAN_START_CHANNEL}")
        await self.set_channel(_SCAN_START_CHANNEL)

        if progress_cb:
            progress_cb(1.0, f"RT2870 tuned to channel {_SCAN_START_CHANNEL} @ 20 MHz")
        return True

    def _read_once(self) -> Optional[bytes]:
        return read_rx_burst(self.transport.dev, self._rx_usb_endpoint)

    def _dispatch(self, buf: bytes) -> None:
        rx = rt2x00lib_rxdone(self.transport, buf, self._eeprom, self.transport.lna_gain, self._conf.curr_band_2ghz)
        if rx is None:
            return
        frame, rxdesc = rx
        if len(frame) < 2:                                  # ieee80211_rx_monitor (mac80211 rx.c:904-911)
            return
        if rxdesc.flags & C.RX_FLAG_FAILED_FCS_CRC:        # should_drop_frame (mac80211 rx.c:101-105)
            return
        # A 10-byte 0xD4 frame is an ACK (the parser drops control frames); the base tallies
        # it iff the ACK tap is armed and RA=frame[4:10] is a MAC we inject as.
        if len(frame) == 10 and frame[0] == 0xD4:
            self.record_ack(frame)
            return
        cb = self._rx_cb
        if cb is None:
            return
        parsed = WlanFrameParser.parse_80211_frame(frame, rxdesc.rssi)
        if parsed is not None:
            cb(parsed)

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        if channel not in self._card_channels:
            raise SetChannelError(f"rt2870: channel {channel} not supported")
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, self._tune, channel)

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """One 802.11 frame on its AC queue's bulk-OUT endpoint. The TXWI ACK bit is set unless addr1 is a
        group address or QoS Ack Policy is NoAck; the chip retries up to TX_RTY_CFG's limit."""
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, self._do_inject, frame_bytes)

    async def _enable_rx_acks(self) -> None:
        """No-op: the monitor RX filter (DROP_ACK and DROP_NOT_TO_ME clear) already admits ACKs."""
        return

    async def _disable_rx_acks(self) -> None:
        return

    def _do_inject(self, frame: bytes) -> None:
        if len(frame) < 2:                      # tx.c:2346-2347
            return
        fc = int.from_bytes(frame[0:2], "little")
        if len(frame) < tx.ieee80211_hdrlen(fc):   # tx.c:2349-2353
            return
        qid = tx.ieee80211_select_queue_80211(frame)   # skb_get_queue_mapping (rt2x00mac.c:95)
        no_ack = False
        # ieee80211_set_qos_hdr keeps an injected frame's QoS field but takes its Ack Policy (wme.c:202-211)
        if tx.ieee80211_is_data_qos(fc) and tx.ieee80211_get_qos_ctl(frame) & C.IEEE80211_QOS_CTL_ACK_POLICY_NOACK:
            no_ack = True
        if len(frame) < 10:                     # tx.c:1945-1948
            return
        if frame[4] & 0x01:                     # is_multicast_ether_addr(hdr->addr1) (tx.c:1275-1277)
            no_ack = True
        if not self.transport.device_present:   # rt2x00mac.c:104-105
            raise usb.core.USBError("device not present", errno=errno.ENODEV)
        with self._hw_lock, self._tx_lock[qid]:   # queue->tx_lock: rt2x00queue.c:661-716
            entry_idx = self._q_index[qid]      # rt2x00queue_get_entry(queue, Q_INDEX)
            # rt2x00queue_index_inc; queue->limit is 16 (rt2800usb.c:738)
            self._q_index[qid] += 1
            if self._q_index[qid] >= 16:
                self._q_index[qid] = 0
            try:
                tx.rt2x00queue_write_tx_frame(self.transport.dev, self._tx_usb_endpoint[qid], frame, no_ack, qid,
                                              entry_idx, tx.phymode_for(self._channel or _SCAN_START_CHANNEL))
            except usb.core.USBError as error:
                if is_device_gone(error) or error.errno == errno.ENOENT:   # rt2x00usb.c:25-26, 330-333
                    self.transport.device_present = False
                    raise usb.core.USBError("device not present", errno=errno.ENODEV) from error
                logger.debug("RT2870 inject: TX failed, frame dropped: %s", error)

    def _stamp_tx_seq(self, frame: bytes) -> bytes:
        """Stamp a running sequence number (TXWI NSEQ=0: the chip sends the frame's own seqctl).
        The fragment number stays the caller's, as the C leaves seq_ctrl (tx.c:832-833)."""
        if len(frame) < 24:
            return frame
        seq = self._tx_seq & 0xFFF
        self._tx_seq = (self._tx_seq + 1) & 0xFFF
        seq_ctrl = int.from_bytes(frame[22:24], "little")
        buf = bytearray(frame)
        buf[22:24] = ((seq << 4) | (seq_ctrl & C.IEEE80211_SCTL_FRAG)).to_bytes(2, "little")
        return bytes(buf)

    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """Program ``mac`` as the self-MAC so the autoresponder HW-ACKs frames to it.
        Reversed by exit_active_monitor."""
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, self._set_self_mac, bytes(mac))
        return bytes(mac)

    async def exit_active_monitor(self) -> None:
        """Clear the self-MAC to zero, the C's no-address state (rt2x00config.c:45-53,
        rt2x00mac.c:299-303) and the monitor bring-up state."""
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, self._set_self_mac, bytes(6))

    def _set_self_mac(self, mac_bytes: bytes) -> None:
        with self._hw_lock, self._wiphy_mtx:     # wiphy->mtx: drv_add/remove_interface (mac80211 driver-ops.c:63, 112)
            mac.write_mac_address(self.transport, mac_bytes)

    async def close(self) -> None:
        if self._reader is not None:
            await self._reader.stop()
            self._reader = None
        try:
            usb.util.dispose_resources(self.transport.dev)
        except Exception:  # noqa: BLE001
            pass
