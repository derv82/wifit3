"""RT5370Driver — clean-room Ralink RT5370 (RT5390, RF5370, 1T1R, 148f:5370) driver.

``connect()`` runs the pcap-verified cold bring-up (probe → EFUSE → firmware → MAC/BBP/
RFCSR init → radio-on; the bulk-IN RX reader starts at enable_radio), then the monitor entry
(``enable_monitor``: interface-up filter → post-radio config → monitor filter) and the default
channel tune. Every wire op through the channel hops is byte-diffed against the cold-boot
capture by ``scripts/porting/verify_pcap.py rt5370`` (the operational gate).

TX (``inject_frame`` → ``tx.send_frame``) is wired but **never fired by
the driver** — injection/deauth is the user's explicit action [[passive_by_default]].

Standalone port (NOT a ``chips/rt3572`` DeviceID delta — that shared base is an
imitation port, highly inaccurate per the Pcap Replay, with a confirmed EFUSE addressing
bug). It mirrors the module shape of the 2T2R sibling ``chips/rt5372/`` but shares no
code; see ``chips/rt5370/RT5370.md`` for the ground-truth facts. RT5370 is RT5390
silicon, 1T1R (txpath=rxpath=1), RF5370, rev 0x0502 (REV_RT5390F).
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
from wifit3.errors import BringUpError, SetChannelError, is_device_gone
from wifit3.dot11.parser import WlanFrameParser

from ..rx_reader import RxReaderThread
from . import bbp, chan, eeprom, firmware, link_tuner, mac, monitor, rfcsr, tx
from . import constants as C
from .rx import read_rx_burst, rt2x00lib_rxdone
from .transport import RT5370Transport, rt2x00usb_find_endpoints

logger = logging.getLogger(__name__)

_VID_RALINK = 0x148F
_PID_RT5370 = 0x5370
_SCAN_START_CHANNEL = 1            # first channel tuned at connect
_AGC_INTERVAL_S = 1.0            # link-tuner cadence (kernel rt2x00link runs ~1 Hz)
_RSSI_EWMA_N = 8                 # EWMA window: ewma = (ewma*(N-1) + rssi)/N


class RT5370Driver(Driver):
    SUPPORTED_CHANNELS: ClassVar[List[int]] = list(Driver.CHANNELS_2G)   # 2.4 GHz, 20 MHz
    FAKE_MAC = FakeMacSupport.SPOOFABLE

    def __init__(self, transport: RT5370Transport):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.transport = transport
        self.mac_address: Optional[str] = None
        self.is_warm: bool = False
        self._chip = None
        self._eeprom: Optional[eeprom.EepromValues] = None
        self._drv = None                 # RT5390 threads no init-derived calibration (None)
        self._channel: Optional[int] = None
        self._lna_gain: int = 0          # current-channel LNA gain (RSSI conversion)
        # Monitor-mode AGC (link tuner). The kernel runs rt2800_link_tuner only for STA/AP
        # vifs, so in monitor BBP66 is pinned to the per-tune default and a very-close AP
        # compresses the front-end (measured: a -36 dBm AP self-strangled 4→8 bcn/s on ch9
        # until BBP66 backed off). We run the kernel's own heuristic (+0x10 when the RX RSSI
        # EWMA beats -80 dBm) on a ~1 Hz task. Runtime-only — the cold-boot capture has no
        # link-tuner writes (kernel monitor vif), so verify_pcap doesn't model it, stays green.
        self._rssi_ewma: Optional[float] = None          # EWMA of RX RSSI (steers the tuner)
        self._vgc_level: Optional[int] = None            # last BBP66 the tuner wrote
        self._agc_task: Optional[asyncio.Task] = None
        self._rx_usb_endpoint = 0
        self._tx_usb_endpoint: list[int] = [0] * (C.QID_AC_BK + 1)   # queue->usb_endpoint by TX qid
        self._q_index: list[int] = [0] * (C.QID_AC_BK + 1)   # queue->index[Q_INDEX] by TX qid
        self._tx_seq: int = 0            # running 802.11 seq stamped into injected frames
        self._rx_cb: Optional[Callable[[dict], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._reader: Optional[RxReaderThread] = None
        self._io_lock = asyncio.Lock()   # serialize the COROUTINES (set_channel vs inject)
        # The REAL hardware serializer. asyncio.Lock guards the coroutine, but a coroutine
        # cancelled mid-`run_in_executor` (UI view switch → hop task cancel) releases it
        # while its executor THREAD keeps running config_channel — and a new set_channel's
        # thread then collides on the USB control endpoint and wedges the chip's RX-DMA.
        # A threading.Lock held by the executor work blocks that second thread until the
        # first (even a cancelled one) finishes.
        self._hw_lock = threading.Lock()

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "RT5370Driver":
        return cls(RT5370Transport(dev))

    def register_rx_callback(self, cb: Callable[[dict], None]) -> None:
        self._rx_cb = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        """Sink for a terminal RX-reader failure (unplug). Forwarded to the RxReaderThread's
        on_fatal; resolved at call time so registration order vs connect() can't strand it."""
        self._on_lost = cb

    # ---- bring-up (blocking; run in an executor) --------------------------
    def _bringup(self, loop: asyncio.AbstractEventLoop) -> None:
        """rt2800_probe_hw (rt2800lib.c:12034-12060), then rt2x00lib_start (rt2x00dev.c:1274-1305):
        every call loads firmware and enables the radio."""
        t = self.transport
        try:
            if t.dev.is_kernel_driver_active(0):
                t.dev.detach_kernel_driver(0)
                logger.info("rt5370: detached kernel driver from interface 0")
        except (NotImplementedError, usb.core.USBError) as e:
            logger.debug("rt5370: kernel-driver detach skipped: %s", e)
        self._chip = mac.probe_rt(t)                              # MAC_CSR0 id/rev
        buf = eeprom.usb_read_eeprom(t)
        buf, txmixer_gain_24g = eeprom.validate_eeprom(buf)
        self._eeprom = eeprom.parse_eeprom(buf, txmixer_gain_24g)
        self.mac_address = ":".join(f"{b:02x}" for b in self._eeprom.mac)

        mac.probe_hw_gpio(t)                                     # rfkill GPIO dir

        ev, chip = self._eeprom, self._chip
        # rt2x00lib_load_firmware (rt2x00firmware.c:84-111): led_assoc(false) whatever load_firmware returned
        fw = firmware.request_firmware(chip.rt)
        try:
            firmware.load_firmware(t, chip.rt, fw)
        finally:
            mac.brightness_set(t, ev, C.LED_TYPE_ASSOC, False)
        # rt2x00lib_initialize -> rt2x00usb_initialize (rt2x00dev.c:1257, 1289, rt2x00usb.c:722)
        self._rx_usb_endpoint, self._tx_usb_endpoint = rt2x00usb_find_endpoints(t.dev)

        # rt2x00lib_enable_radio: rt2x00queue_init_queues submits the RX URBs before STATE_RADIO_ON
        self._q_index = [0] * (C.QID_AC_BK + 1)                  # rt2x00queue_reset
        self._reader = RxReaderThread(loop, self._read_once, self._dispatch, name="rt5370-rx",
                                      on_fatal=lambda e: self._on_lost and self._on_lost(e))
        self._reader.start()
        mac.wakeup(t)                                            # STATE_AWAKE
        time.sleep(0.001)
        mac.usb_enable_radio_dma(t)                              # USB DMA aggregation
        if not t.wait_wpdma_ready():                             # enable_radio prologue
            raise IOError(errno.EIO, os.strerror(errno.EIO))
        mac.init_registers(t, chip, ev)                         # MAC config block
        mac.enable_radio_boot(t)                                # BBP/RF ready + boot signal
        bbp.init_bbp(t, chip, ev)                              # BBP init (53xx + EEPROM)
        self._drv = rfcsr.init_rfcsr_5390(t, chip, ev)        # RFCSR init (no RX-filter cal)
        mac.enable_radio_finish(t, chip, ev)                   # RX/LED (no MCU_CURRENT)
        mac.brightness_set(t, ev, C.LED_TYPE_RADIO, True)       # rt2x00leds_led_radio
        t.device_enabled_radio = True                           # rt2x00dev.c:72
        mac.start_queue_rx(t)                                   # enable RX queue
        t.device_started = True                                 # rt2x00lib_start, rt2x00dev.c:1303

        monitor.enable_monitor(t, chip, ev, self._drv)         # airmon monitor entry

    def _tune(self, channel: int) -> None:
        # Runs on an executor thread; _hw_lock guarantees only one hardware op touches
        # the device at a time even when a cancelled tune's thread is still draining.
        with self._hw_lock:
            chan.set_channel(self.transport, self._chip, self._eeprom, self._drv, channel)
            self._lna_gain = chan.config_lna_gain(self._eeprom, channel)

    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        loop = asyncio.get_running_loop()

        if progress_cb:
            progress_cb(0.1, "RT5370: probe + EFUSE + firmware + radio bring-up")
        try:
            await loop.run_in_executor(None, self._bringup, loop)
        except Exception as e:  # noqa: BLE001
            raise BringUpError("bring-up", str(e)) from e

        ev = self._eeprom
        logger.info(
            "RT5370: mac=%s antenna=%dT%dR bt_coex=%s ant_div=%d freq_off=%d",
            self.mac_address,
            ev.tx_chain_num, ev.rx_chain_num, ev.bt_coexist,
            ev.ant_diversity, ev.freq_offset)

        if progress_cb:
            progress_cb(0.9, f"Tuning to channel {_SCAN_START_CHANNEL}")
        await self.set_channel(_SCAN_START_CHANNEL)
        self._agc_task = loop.create_task(self._agc_loop())   # monitor-mode link tuner

        if progress_cb:
            progress_cb(1.0, f"RT5370 tuned to channel {_SCAN_START_CHANNEL} @ 20 MHz")
        return True

    def _read_once(self) -> Optional[bytes]:
        return read_rx_burst(self.transport.dev, self._rx_usb_endpoint)

    def _dispatch(self, buf: bytes) -> None:
        # Runs on the event loop (RxReaderThread posts via call_soon_threadsafe), so the AGC
        # EWMA update here shares a thread with the AGC task — no lock needed on the float.
        cb = self._rx_cb
        if not self.transport.device_present or not self.transport.device_enabled_radio:  # rt2x00dev.c:746-748
            return
        rx = rt2x00lib_rxdone(buf, self._eeprom, self._lna_gain)
        if rx is None:
            return
        frame, rxdesc = rx
        if len(frame) < 2:                                  # ieee80211_rx_monitor (mac80211 rx.c:904-911)
            return
        rssi = rxdesc.rssi
        # A 10-byte 0xD4 frame is an ACK (the parser drops control frames); the base tallies
        # it iff the ACK tap is armed and RA=frame[4:10] is a MAC we inject as.
        if len(frame) == 10 and frame[0] == 0xD4:
            self.record_ack(frame)
            return
        self._rssi_ewma = (rssi if self._rssi_ewma is None
                           else (self._rssi_ewma * (_RSSI_EWMA_N - 1) + rssi) / _RSSI_EWMA_N)
        if cb is None:
            return
        parsed = WlanFrameParser.parse_80211_frame(frame, rssi)
        if parsed is not None:
            cb(parsed)

    # ---- monitor-mode AGC (link tuner) ------------------------------------
    def _apply_agc(self, rssi: int) -> None:
        # Executor thread; _hw_lock serializes BBP66 vs set_channel's reset_tuner and inject.
        with self._hw_lock:
            self._vgc_level = link_tuner.link_tuner(
                self.transport, self._chip, self._lna_gain, rssi,
                self._vgc_level if self._vgc_level is not None else -1)

    async def _agc_loop(self) -> None:
        """~1 Hz monitor-mode link tuner: back BBP66 off (+0x10) once the RX RSSI EWMA beats
        -80 dBm, the kernel's rt2800_link_tuner heuristic run in a context the kernel skips."""
        loop = asyncio.get_running_loop()
        try:
            while True:
                await asyncio.sleep(_AGC_INTERVAL_S)
                # Share _io_lock with set_channel/inject so an AGC write can't land mid-tune.
                async with self._io_lock:
                    rssi = self._rssi_ewma
                    if rssi is not None:
                        await loop.run_in_executor(None, self._apply_agc, int(rssi))
        except asyncio.CancelledError:
            pass

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"rt5370: channel {channel} not supported")
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, self._tune, channel)
            # The tune just wrote BBP66 = default (reset_tuner); re-seed the AGC from there so
            # it only writes when it backs the gain off, and drop the previous channel's EWMA.
            self._rssi_ewma = None
            self._vgc_level = link_tuner.get_default_vgc(self._chip, self._lna_gain)
        self._channel = channel

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """Transmit one 802.11 frame (e.g. deauth / WEP replay) on its AC queue's bulk-OUT endpoint.
        The TXWI ACK bit is set ON so the chip retries up to the global TX_RTY_CFG
        SHORT_RTY_LIMIT (mac80211 default 7, set at monitor entry). The seq is
        already stamped by the base. Explicit-action only — nothing on the scan/connect path
        calls this [[passive_by_default]]. Serialized via ``_io_lock`` so it never races a retune."""
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, self._do_inject, frame_bytes)

    async def _enable_rx_acks(self) -> None:
        """No-op: the Ralink monitor RX filter (RX_FILTER_CFG=0x93, DROP_ACK + DROP_NOT_TO_ME
        clear) already admits the AP's ACK control frames to any RA, so there is nothing to
        enable on the chip (the base arms the tally). Not enter_active_monitor, which makes
        the chip EMIT ACKs."""
        return

    async def _disable_rx_acks(self) -> None:
        """No-op, matching ``_enable_rx_acks``: the monitor RX filter is left untouched."""
        return

    def _do_inject(self, frame: bytes) -> None:
        # Executor thread; share _hw_lock with _tune so an inject can never collide with
        # an in-flight (or cancelled-but-draining) channel tune on the USB device.
        with self._hw_lock:
            if len(frame) < 2:                             # tx.c:2346-2347
                return
            fc = int.from_bytes(frame[0:2], "little")
            if len(frame) < tx.ieee80211_hdrlen(fc):       # tx.c:2349-2353
                return
            qid = tx.ieee80211_select_queue_80211(frame)   # skb_get_queue_mapping (rt2x00mac.c:94)
            no_ack = False
            # ieee80211_set_qos_hdr keeps an injected frame's QoS field but takes its Ack Policy (wme.c:202-211)
            if tx.ieee80211_is_data_qos(fc) and tx.ieee80211_get_qos_ctl(frame) & C.IEEE80211_QOS_CTL_ACK_POLICY_NOACK:
                no_ack = True
            if len(frame) < 10:                            # tx.c:1945-1948
                return
            if frame[4] & 0x01:                            # is_multicast_ether_addr (tx.c:1275-1277)
                no_ack = True
            if not self.transport.device_present:   # rt2x00mac.c:104-105
                raise usb.core.USBError("device not present", errno=errno.ENODEV)
            entry_idx = self._q_index[qid]                 # rt2x00queue_get_entry(queue, Q_INDEX)
            # rt2x00queue_index_inc before the kick; queue->limit is 16 (rt2800usb.c:738)
            self._q_index[qid] += 1
            if self._q_index[qid] >= 16:
                self._q_index[qid] = 0
            try:
                tx.send_frame(self.transport.dev, self._tx_usb_endpoint[qid], frame, qid, entry_idx,
                              use_no_ack=no_ack)
            except usb.core.USBError as error:
                if is_device_gone(error):            # rt2x00usb.c:330-333
                    self.transport.device_present = False
                    raise
                logger.debug("RT5370 inject: TX failed, frame dropped: %s", error)

    def _stamp_tx_seq(self, frame: bytes) -> bytes:
        """Stamp the next running sequence number into the frame's seqctl (bytes 22-23,
        ``seqnum << 4`` little-endian) — TXWI NSEQ=0 means the chip transmits the frame's
        own seqctl, so without this every inject shares seq=0 and a receiver's duplicate
        filter drops all but the first. Returns a copy; caller's bytes untouched."""
        if len(frame) < 24:
            return frame
        seq = self._tx_seq & 0xFFF
        self._tx_seq = (self._tx_seq + 1) & 0xFFF
        buf = bytearray(frame)
        buf[22:24] = ((seq << 4) & 0xFFFF).to_bytes(2, "little")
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
        with self._hw_lock:
            mac.write_mac_address(self.transport, mac_bytes)

    async def close(self) -> None:
        if self._agc_task is not None:
            self._agc_task.cancel()
            try:
                await self._agc_task
            except asyncio.CancelledError:
                pass
            self._agc_task = None
        if self._reader is not None:
            await self._reader.stop()
            self._reader = None
        try:
            usb.util.dispose_resources(self.transport.dev)
        except Exception:  # noqa: BLE001
            pass
