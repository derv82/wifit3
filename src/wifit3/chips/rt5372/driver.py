"""RT5372Driver — clean-room Ralink RT5372 (RT5392, Panda PAU05/PAU06, 148f:5372) driver.

``connect()`` runs the pcap-verified cold bring-up (probe → EFUSE → firmware → MAC/BBP/
RFCSR init → radio-on; the bulk-IN RX reader starts at enable_radio), then the monitor entry
(``enable_monitor``: interface-up filter → post-radio config → monitor filter) and the default
channel tune. Every wire op through the channel hops is byte-diffed against the cold-boot
capture by ``scripts/porting/verify_pcap.py rt5372`` (the operational gate).

TX (``inject_frame`` → ``tx.send_frame``) is wired but **never fired by
the driver** — injection/deauth is the user's explicit action [[passive_by_default]].

Standalone port (NOT a ``chips/rt3572`` DeviceID delta — that shared base is an
imitation port, highly inaccurate per the Pcap Replay, with a confirmed EFUSE addressing
bug); see ``chips/rt5372/RT5372.md``
for the ground-truth facts. RT5392 is 2T2R (txpath=rxpath=2 per the correct EFUSE read).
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
from . import bbp, chan, eeprom, firmware, mac, monitor, rfcsr, tx
from . import constants as C
from .rx import read_rx_burst, rt2x00lib_rxdone
from .transport import RT5372Transport, rt2x00usb_find_endpoints

logger = logging.getLogger(__name__)

_VID_RALINK = 0x148F
_PID_RT5372 = 0x5372
_SCAN_START_CHANNEL = 1            # first channel tuned at connect


class RT5372Driver(Driver):
    SUPPORTED_CHANNELS: ClassVar[List[int]] = list(Driver.CHANNELS_2G)   # 2.4 GHz, 20 MHz
    FAKE_MAC = FakeMacSupport.SPOOFABLE

    def __init__(self, transport: RT5372Transport):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.transport = transport
        self.mac_address: Optional[str] = None
        self.is_warm: bool = False
        self._chip = None
        self._eeprom: Optional[eeprom.EepromValues] = None
        self._drv = None                 # RT5392 threads no init-derived calibration (None)
        self._channel: Optional[int] = None
        self._lna_gain: int = 0          # current-channel LNA gain (RSSI conversion)
        self._rx_usb_endpoint = 0
        self._tx_usb_endpoint: list[int] = [0] * (C.QID_AC_BK + 1)   # queue->usb_endpoint by TX qid
        self._tx_seq: int = 0            # running 802.11 seq stamped into injected frames
        self._rx_cb: Optional[Callable[[dict], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._reader: Optional[RxReaderThread] = None
        self._tx_lock = [threading.Lock() for _ in range(C.QID_AC_BK + 1)]   # queue->tx_lock by TX qid
        self._tx_index: list[int] = [0] * (C.QID_AC_BK + 1)   # queue->index[Q_INDEX] by TX qid
        self._wiphy_mtx = threading.Lock()   # wiphy->mtx: mac80211 holds it over drv_config (driver-ops.h:153)

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "RT5372Driver":
        return cls(RT5372Transport(dev))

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
                logger.info("rt5372: detached kernel driver from interface 0")
        except (NotImplementedError, usb.core.USBError) as e:
            logger.debug("rt5372: kernel-driver detach skipped: %s", e)
        self._chip = mac.probe_rt(t)                              # MAC_CSR0 id/rev
        buf = eeprom.usb_read_eeprom(t)
        buf = eeprom.validate_eeprom(buf)                        # blank-field fix-up (no-op here)
        self._eeprom = eeprom.parse_eeprom(buf)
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

        # rt2x00lib_enable_radio: rt2x00queue_init_queues resets the queue indexes (rt2x00queue.c:1068-1081)
        # and submits the RX URBs before STATE_RADIO_ON
        self._tx_index = [0] * (C.QID_AC_BK + 1)
        self._reader = RxReaderThread(loop, self._read_once, self._dispatch, name="rt5372-rx",
                                      on_fatal=lambda e: self._on_lost and self._on_lost(e))
        self._reader.start()
        # rt2800usb_set_device_state(STATE_RADIO_ON) (rt2800usb.c:341-377): every failure is -EIO
        try:
            mac.wakeup(t)                                        # STATE_AWAKE
            time.sleep(0.001)
            mac.usb_enable_radio_dma(t)                          # USB DMA aggregation
            if not t.wait_wpdma_ready():                         # enable_radio prologue
                raise OSError(errno.EIO, os.strerror(errno.EIO))
            mac.init_registers(t, chip, ev)                     # MAC config block
            mac.enable_radio_boot(t)                            # BBP/RF ready + boot signal
            bbp.init_bbp(t, chip, ev)                          # BBP init (53xx + EEPROM)
            self._drv = rfcsr.init_rfcsr_5392(t, chip, ev)    # RFCSR init (no RX-filter cal)
            mac.enable_radio_finish(t, chip, ev)               # RX/LED (no MCU_CURRENT)
        except usb.core.USBError:
            raise
        except OSError:
            logger.error("Device failed to enter state %d (%d)", C.STATE_RADIO_ON, -errno.EIO)
            raise
        mac.brightness_set(t, ev, C.LED_TYPE_RADIO, True)       # rt2x00leds_led_radio (rt2x00dev.c:69)
        t.device_enabled_radio = True                           # rt2x00dev.c:72
        mac.start_queue_rx(t)                                   # enable RX queue
        t.device_started = True                                 # rt2x00lib_start, rt2x00dev.c:1303

        monitor.enable_monitor(t, chip, ev, self._drv)         # airmon monitor entry

    def _tune(self, channel: int) -> None:
        with self._wiphy_mtx:
            chan.set_channel(self.transport, self._chip, self._eeprom, self._drv, channel)
            self._lna_gain = chan.config_lna_gain(self._eeprom, channel)

    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        loop = asyncio.get_running_loop()

        if progress_cb:
            progress_cb(0.1, "RT5372: probe + EFUSE + firmware + radio bring-up")
        try:
            await loop.run_in_executor(None, self._bringup, loop)
        except Exception as e:  # noqa: BLE001
            raise BringUpError("bring-up", str(e)) from e

        logger.info(
            "RT5372: mac=%s %dT%dR bt_coex=%s freq_off=%d", self.mac_address,
            self._eeprom.tx_chain_num, self._eeprom.rx_chain_num,
            self._eeprom.bt_coexist, self._eeprom.freq_offset)

        if progress_cb:
            progress_cb(0.9, f"Tuning to channel {_SCAN_START_CHANNEL}")
        await self.set_channel(_SCAN_START_CHANNEL)

        if progress_cb:
            progress_cb(1.0, f"RT5372 tuned to channel {_SCAN_START_CHANNEL} @ 20 MHz")
        return True

    def _read_once(self) -> Optional[bytes]:
        return read_rx_burst(self.transport.dev, self._rx_usb_endpoint)

    def _dispatch(self, buf: bytes) -> None:
        rx = rt2x00lib_rxdone(self.transport, buf, self._eeprom, self._lna_gain)
        if rx is None:
            return
        frame, rxdesc = rx
        if len(frame) < 2:                                  # ieee80211_rx_monitor (mac80211 rx.c:904-911)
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
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"rt5372: channel {channel} not supported")
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._tune, channel)
        self._channel = channel

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """Transmit one 802.11 frame (e.g. deauth / WEP replay) on its AC queue's bulk-OUT endpoint.
        The TXWI ACK bit is set ON so the chip retries up to the global TX_RTY_CFG
        SHORT_RTY_LIMIT (mac80211 default 7, set at monitor entry). The seq is
        already stamped by the base. Explicit-action only — nothing on the scan/connect path
        calls this [[passive_by_default]]."""
        loop = asyncio.get_running_loop()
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
        with self._tx_lock[qid]:                # rt2x00queue.c:661-716
            entry_idx = self._tx_index[qid]     # rt2x00queue_get_entry(queue, Q_INDEX)
            self._tx_index[qid] += 1            # rt2x00queue_index_inc; queue->limit 16 (rt2800usb.c:738)
            if self._tx_index[qid] >= 16:
                self._tx_index[qid] = 0
            try:
                tx.send_frame(self.transport.dev, self._tx_usb_endpoint[qid], frame, qid, entry_idx,
                              use_no_ack=no_ack)
            except usb.core.USBError as error:
                if is_device_gone(error) or error.errno == errno.ENOENT:   # rt2x00usb.c:25-26, 330-333
                    self.transport.device_present = False
                    raise
                logger.debug("RT5372 inject: TX failed, frame dropped: %s", error)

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
        await loop.run_in_executor(None, self._set_self_mac, bytes(mac))
        return bytes(mac)

    async def exit_active_monitor(self) -> None:
        """Clear the self-MAC to zero, the C's no-address state (rt2x00config.c:45-53,
        rt2x00mac.c:299-303) and the monitor bring-up state."""
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._set_self_mac, bytes(6))

    def _set_self_mac(self, mac_bytes: bytes) -> None:
        with self._wiphy_mtx:                    # drv_add/remove_interface (mac80211 driver-ops.c:63, 112)
            mac.write_mac_address(self.transport, mac_bytes)

    async def close(self) -> None:
        if self._reader is not None:
            await self._reader.stop()
            self._reader = None
        try:
            usb.util.dispose_resources(self.transport.dev)
        except Exception:  # noqa: BLE001
            pass
