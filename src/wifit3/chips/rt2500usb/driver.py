"""rt2500usb driver — Ralink RT2570 (Buffalo "Nintendo Wi-Fi USB Connector"
and the rest of the rt2500usb device table).

Userland PyUSB port of the Linux ``rt2500usb`` kernel module. The RT2570
is the older Ralink USB generation: 16-bit CSRs, **no firmware**, BBP/RF
reached indirectly through PHY_CSR busy-poll registers. See RT2500USB.md
for the per-chip ground-truth doc.

Bring-up flow (mirrors rt2500usb_enable_radio, with the rt2x00 + rt2x00usb
framework layers flattened into wifit3's per-chip module shape):

    connect()
      ├─ claim USB interface + probe bulk endpoints (EP 0x81 IN / 0x01 OUT)
      ├─ read EEPROM           → MAC, RF type, antenna, RSSI offset      [M1]
      ├─ read_revision         MAC_CSR0 → version branch                 [M2a]
      ├─ is_chip_warm          MAC_CSR1.HOST_READY + bulk-IN smoke test   [M4]
      ├─ cold bring-up (if not warm)
      │   ├─ init_registers    + set_state(AWAKE)                        [M2a]
      │   └─ init_bbp          (PHY_CSR7/8 indirect)                     [M2b]
      ├─ config_ant            RF2525E TX I/Q flip + antenna             [M3]
      ├─ enable_monitor        config_filter TXRX_CSR2 from FIF_* flags   [M3]
      ├─ set_channel(default)  RF2525E config_channel                    [M2c]
      └─ _rx_loop              EP 0x81 → RXD-at-end decode → parser      [M3]

Milestone status: M1-M3 hw-verified; M4 (this driver) wires them into the
Driver Protocol + manager registration. M5 = inject_frame (TX).
"""
from __future__ import annotations

import asyncio
import errno
import logging
import os
import threading
from typing import Callable, Optional

import usb.core
import usb.util

from wifit3.chips.driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from wifit3.errors import BringUpError, SetChannelError, is_device_gone
from wifit3.dot11.parser import WlanFrameParser

from . import monitor
from .bbp import bbp_read, eeprom_read, eeprom_write, init_bbp
from .chan import RF_VALS_5222, antenna_defaults
from .constants import (
    ANTENNA_SW_DIVERSITY,
    DEFAULT_RSSI_OFFSET,
    EEPROM_ANTENNA,
    EEPROM_ANTENNA_DYN_TXAGC,
    EEPROM_ANTENNA_HARDWARE_RADIO,
    EEPROM_ANTENNA_LED_MODE,
    EEPROM_ANTENNA_NUM,
    EEPROM_ANTENNA_RF_TYPE,
    EEPROM_ANTENNA_RX_DEFAULT,
    EEPROM_ANTENNA_TX_DEFAULT,
    EEPROM_BBPTUNE,
    EEPROM_BBPTUNE_R17,
    EEPROM_BBPTUNE_R17_HIGH,
    EEPROM_BBPTUNE_R17_LOW,
    EEPROM_BBPTUNE_R24,
    EEPROM_BBPTUNE_R24_HIGH,
    EEPROM_BBPTUNE_R24_LOW,
    EEPROM_BBPTUNE_R25,
    EEPROM_BBPTUNE_R25_HIGH,
    EEPROM_BBPTUNE_R25_LOW,
    EEPROM_BBPTUNE_R61,
    EEPROM_BBPTUNE_R61_HIGH,
    EEPROM_BBPTUNE_R61_LOW,
    EEPROM_BBPTUNE_THRESHOLD,
    EEPROM_BBPTUNE_VGC,
    EEPROM_BBPTUNE_VGCLOWER,
    EEPROM_BBPTUNE_VGCUPPER,
    EEPROM_CALIBRATE_OFFSET,
    EEPROM_CALIBRATE_OFFSET_RSSI,
    EEPROM_MAC_ADDR_0,
    EEPROM_NIC,
    EEPROM_NIC_CARDBUS_ACCEL,
    EEPROM_NIC_CCK_TX_POWER,
    EEPROM_NIC_DYN_BBP_TUNE,
    FIF_ALLMULTI,
    FIF_CONTROL,
    FIF_OTHER_BSS,
    FIF_PSPOLL,
    IEEE80211_FCTL_FTYPE,
    IEEE80211_FTYPE_CTL,
    IEEE80211_QOS_CTL_ACK_POLICY_NOACK,
    IEEE80211_SCTL_FRAG,
    LED_MODE_DEFAULT,
    MAC_CSR19,
    MAC_CSR19_DIR0,
    RF2522,
    RF2523,
    RF2524,
    RF2525,
    RF2525E,
    RF5222,
    STATE_RADIO_ON,
    SUPPORT_BAND_2GHZ,
    SUPPORT_BAND_5GHZ,
    rt2x00_supported_rates,
)
from .mac import (
    config_filter,
    config_intf,
    init_registers,
    is_chip_warm,
    led_enable,
    read_revision,
    start_queue_rx,
    stop_queue_rx,
)
from .rx import parse_rx_urb, read_rx_burst, rt2x00usb_find_endpoints
from ..rx_reader import RxReaderThread
from .transport import RT2500USBTransport, get_field16, set_field16
from .tx import ieee80211_get_qos_ctl, ieee80211_hdrlen, ieee80211_is_data_qos, inject as _tx_inject

logger = logging.getLogger(__name__)


def validate_eeprom(t: RT2500USBTransport) -> bytearray:
    """rt2500usb_validate_eeprom (rt2500usb.c:1317-1423): the EEPROM read, then 0xffff
    defaults written into the returned shadow only, never the device EEPROM."""
    eeprom = bytearray(t.read_eeprom())

    # rt2x00lib_set_mac_address (rt2x00dev.c:990-1004); a USB device has no OF node.
    mac_off = EEPROM_MAC_ADDR_0 * 2
    mac = eeprom[mac_off:mac_off + 6]
    if mac[0] & 0x01 or not any(mac):           # !is_valid_ether_addr
        mac = bytearray(os.urandom(6))          # eth_random_addr
        mac[0] &= 0xFE
        mac[0] |= 0x02
        eeprom[mac_off:mac_off + 6] = mac
        logger.debug("MAC: %s", mac.hex(":"))

    word = eeprom_read(eeprom, EEPROM_ANTENNA)
    if word == 0xFFFF:
        word = set_field16(word, EEPROM_ANTENNA_NUM, 2)
        word = set_field16(word, EEPROM_ANTENNA_TX_DEFAULT, ANTENNA_SW_DIVERSITY)
        word = set_field16(word, EEPROM_ANTENNA_RX_DEFAULT, ANTENNA_SW_DIVERSITY)
        word = set_field16(word, EEPROM_ANTENNA_LED_MODE, LED_MODE_DEFAULT)
        word = set_field16(word, EEPROM_ANTENNA_DYN_TXAGC, 0)
        word = set_field16(word, EEPROM_ANTENNA_HARDWARE_RADIO, 0)
        word = set_field16(word, EEPROM_ANTENNA_RF_TYPE, RF2522)
        eeprom_write(eeprom, EEPROM_ANTENNA, word)
        logger.debug("Antenna: 0x%04x", word)

    word = eeprom_read(eeprom, EEPROM_NIC)
    if word == 0xFFFF:
        word = set_field16(word, EEPROM_NIC_CARDBUS_ACCEL, 0)
        word = set_field16(word, EEPROM_NIC_DYN_BBP_TUNE, 0)
        word = set_field16(word, EEPROM_NIC_CCK_TX_POWER, 0)
        eeprom_write(eeprom, EEPROM_NIC, word)
        logger.debug("NIC: 0x%04x", word)

    word = eeprom_read(eeprom, EEPROM_CALIBRATE_OFFSET)
    if word == 0xFFFF:
        word = set_field16(word, EEPROM_CALIBRATE_OFFSET_RSSI, DEFAULT_RSSI_OFFSET)
        eeprom_write(eeprom, EEPROM_CALIBRATE_OFFSET, word)
        logger.debug("Calibrate offset: 0x%04x", word)

    word = eeprom_read(eeprom, EEPROM_BBPTUNE)
    if word == 0xFFFF:
        word = set_field16(word, EEPROM_BBPTUNE_THRESHOLD, 45)
        eeprom_write(eeprom, EEPROM_BBPTUNE, word)
        logger.debug("BBPtune: 0x%04x", word)

    # Lower VGC bound = current BBP R17, minus 6 (u8 arithmetic).
    bbp = bbp_read(t, 17)
    bbp = (bbp - 6) & 0xFF

    word = eeprom_read(eeprom, EEPROM_BBPTUNE_VGC)
    if word == 0xFFFF:
        word = set_field16(word, EEPROM_BBPTUNE_VGCUPPER, 0x40)
        word = set_field16(word, EEPROM_BBPTUNE_VGCLOWER, bbp)
        eeprom_write(eeprom, EEPROM_BBPTUNE_VGC, word)
        logger.debug("BBPtune vgc: 0x%04x", word)
    else:
        word = set_field16(word, EEPROM_BBPTUNE_VGCLOWER, bbp)
        eeprom_write(eeprom, EEPROM_BBPTUNE_VGC, word)

    word = eeprom_read(eeprom, EEPROM_BBPTUNE_R17)
    if word == 0xFFFF:
        word = set_field16(word, EEPROM_BBPTUNE_R17_LOW, 0x48)
        word = set_field16(word, EEPROM_BBPTUNE_R17_HIGH, 0x41)
        eeprom_write(eeprom, EEPROM_BBPTUNE_R17, word)
        logger.debug("BBPtune r17: 0x%04x", word)

    word = eeprom_read(eeprom, EEPROM_BBPTUNE_R24)
    if word == 0xFFFF:
        word = set_field16(word, EEPROM_BBPTUNE_R24_LOW, 0x40)
        word = set_field16(word, EEPROM_BBPTUNE_R24_HIGH, 0x80)
        eeprom_write(eeprom, EEPROM_BBPTUNE_R24, word)
        logger.debug("BBPtune r24: 0x%04x", word)

    word = eeprom_read(eeprom, EEPROM_BBPTUNE_R25)
    if word == 0xFFFF:
        word = set_field16(word, EEPROM_BBPTUNE_R25_LOW, 0x40)
        word = set_field16(word, EEPROM_BBPTUNE_R25_HIGH, 0x50)
        eeprom_write(eeprom, EEPROM_BBPTUNE_R25, word)
        logger.debug("BBPtune r25: 0x%04x", word)

    word = eeprom_read(eeprom, EEPROM_BBPTUNE_R61)
    if word == 0xFFFF:
        word = set_field16(word, EEPROM_BBPTUNE_R61_LOW, 0x60)
        word = set_field16(word, EEPROM_BBPTUNE_R61_HIGH, 0x6d)
        eeprom_write(eeprom, EEPROM_BBPTUNE_R61, word)
        logger.debug("BBPtune r61: 0x%04x", word)

    return eeprom


class RT2500USBDriver(Driver):
    """Driver for the Ralink RT2570 (rt2500usb family)."""

    # Until connect's probe_hw_mode: RF5222 adds its 5 GHz rows.
    SUPPORTED_CHANNELS = list(Driver.CHANNELS_2G)
    # rt2x00mac_add_interface writes any vif->addr as the self-MAC (rt2x00mac.c:257-258).
    FAKE_MAC = FakeMacSupport.SPOOFABLE

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "RT2500USBDriver":
        return cls(dev)

    def __init__(self, dev: usb.core.Device):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.dev = dev
        self.transport = RT2500USBTransport(dev)
        self._rx_callback: Optional[Callable[[dict], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._rx_reader: Optional[RxReaderThread] = None
        self._rx_usb_endpoint = 0
        self._tx_usb_endpoint = 0
        self._tx_usb_maxpacket = 0
        self._claimed = False

        # EEPROM-derived, set at connect() time.
        self._eeprom: bytes = b""        # validate_eeprom's shadow; reset_tuner re-reads it per hop
        self.rf_type: int = 0
        self._ant_tx: int = 0
        self._ant_rx: int = 0
        self._rssi_offset: int = DEFAULT_RSSI_OFFSET

        # Driver Protocol surface area.
        self.mac_address: Optional[str] = None
        self.is_warm: bool = False
        self.current_channel: Optional[int] = None
        self._seqno = 0                  # intf->seqno (rt2x00queue.c:218-219)

        # Device-op serialization. _io_lock serializes the COROUTINES (a hop vs
        # an inject). _hw_lock is the REAL hardware serializer held by the
        # executor work: a coroutine cancelled mid-run_in_executor (UI view
        # switch → hop-task cancel) releases _io_lock while its executor THREAD
        # keeps issuing control transfers, and a new tune's thread would then
        # collide on the control endpoint and wedge this full-speed chip. The
        # threading.Lock blocks that second thread until the first (even a
        # cancelled one) finishes. [[project_rt3070 RX-DMA wedge pattern]]
        self._io_lock = asyncio.Lock()
        self._hw_lock = threading.Lock()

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

    # ---- EEPROM ---------------------------------------------------------
    def _parse_eeprom(self, eeprom: bytes) -> None:
        """Pull MAC, RF type, antenna defaults, and the RSSI offset from a
        one-shot EEPROM read (rt2500usb_init_eeprom / validate_eeprom)."""
        self._eeprom = eeprom
        mac_off = EEPROM_MAC_ADDR_0 * 2
        mac = eeprom[mac_off:mac_off + 6]
        self.mac_address = ":".join(f"{b:02x}" for b in mac)

        ant_off = EEPROM_ANTENNA * 2
        antenna = eeprom[ant_off] | (eeprom[ant_off + 1] << 8)
        self.rf_type = get_field16(antenna, EEPROM_ANTENNA_RF_TYPE)
        if self.rf_type not in (RF2522, RF2523, RF2524, RF2525, RF2525E, RF5222):
            raise BringUpError("probe", "Invalid RF chipset detected")
        self._ant_tx, self._ant_rx = antenna_defaults(antenna)

        cal = eeprom_read(eeprom, EEPROM_CALIBRATE_OFFSET)
        self._rssi_offset = get_field16(cal, EEPROM_CALIBRATE_OFFSET_RSSI)

    # ---- warm probe -----------------------------------------------------
    async def _smoke_test_rx(self, loop) -> bool:
        """A warm chip should already be streaming RX. Probe the bulk-IN
        pipe: a timeout (no data this instant) or bytes both mean "pipe
        alive"; only a pipe-stall USBError means wedged."""
        try:
            for _ in range(3):
                await loop.run_in_executor(
                    None, read_rx_burst, self.dev, self._rx_usb_endpoint
                )
            return True
        except usb.core.USBError as e:
            logger.warning("warm bulk-IN smoke test failed: %s", e)
            return False

    # ---- connect --------------------------------------------------------
    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        loop = asyncio.get_event_loop()

        def prog(p: float, msg: str) -> None:
            logger.info("connect[%3d%%] %s", int(p * 100), msg)
            if progress_cb:
                progress_cb(p, msg)

        try:
            await loop.run_in_executor(None, self._claim)
            prog(0.1, "interface claimed")

            eeprom = await loop.run_in_executor(None, validate_eeprom, self.transport)
            # rt2500usb_init_eeprom (rt2500usb.c:1425-1456): MAC_CSR0 read and RT check, then RF check.
            revision = await loop.run_in_executor(None, read_revision, self.transport)
            self._parse_eeprom(eeprom)
            prog(0.25, f"EEPROM: MAC {self.mac_address}, RF 0x{self.rf_type:x}")

            # rt2500usb_probe_hw (rt2500usb.c:1765-1767): rfkill GPIO direction.
            await loop.run_in_executor(
                None, self.transport.write16_mask, MAC_CSR19, MAC_CSR19_DIR0, 0
            )
            # rt2500usb_probe_hw_mode (rt2500usb.c:1696-1717); rt2x00lib_probe_hw_modes registers rows 0-13
            # as 2 GHz and the rest as 5 GHz (rt2x00dev.c:1051-1077).
            supported_bands = SUPPORT_BAND_2GHZ
            if self.rf_type == RF5222:
                supported_bands |= SUPPORT_BAND_5GHZ
            self.SUPPORTED_CHANNELS = []
            if supported_bands & SUPPORT_BAND_2GHZ:
                self.SUPPORTED_CHANNELS += Driver.CHANNELS_2G
            if supported_bands & SUPPORT_BAND_5GHZ:
                self.SUPPORTED_CHANNELS += [c for c in Driver.CHANNELS_5G + Driver.CHANNELS_DFS if c in RF_VALS_5222]
            # rt2500usb_probe_hw (rt2500usb.c:1791) overwrites init_eeprom's EEPROM value.
            self._rssi_offset = DEFAULT_RSSI_OFFSET
            # rt2x00lib_start -> rt2x00lib_initialize -> rt2x00usb_initialize (rt2x00dev.c:1257, 1289; rt2x00usb.c:722)
            self._rx_usb_endpoint, self._tx_usb_endpoint, self._tx_usb_maxpacket = await loop.run_in_executor(
                None, rt2x00usb_find_endpoints, self.dev
            )
            warm = await loop.run_in_executor(None, is_chip_warm, self.transport)
            self._rx_reader = RxReaderThread(
                loop, self._rx_read_once, self._rx_dispatch, name="rt2500usb-rx",
                on_fatal=lambda e: self._on_lost and self._on_lost(e))

            if warm and await self._smoke_test_rx(loop):
                # Already inited + monitoring from a prior session. Re-arm the
                # monitor filter + RX queue and re-seed the AGC via a tune; skip
                # FW-less cold init. [[feedback_warm_reattach]]
                prog(0.55, "chip WARM — re-arming monitor + tune")
                self._rx_reader.start()                         # rt2x00queue_init_queues
                self.transport.device_enabled_radio = True      # rt2x00dev.c:72
                await loop.run_in_executor(None, start_queue_rx, self.transport)
                self.transport.device_started = True            # rt2x00dev.c:1303
                await loop.run_in_executor(
                    None, config_filter, self.transport,
                    FIF_ALLMULTI | FIF_CONTROL | FIF_PSPOLL | FIF_OTHER_BSS, True
                )
            elif warm:
                # HOST_READY set but bulk-IN wedged. On Windows+WinUSB this
                # pipe often can't be recovered in userland — ask for a replug
                # rather than thrash. [[feedback_warm_reattach]]
                prog(0.5, "chip warm but bulk-IN wedged")
                raise BringUpError(
                    "warm reattach",
                    "bulk-IN pipe is wedged — please unplug the device, wait ~5s, replug, "
                    "and reconnect.",
                )
            else:
                prog(0.35, "cold bring-up: init_registers + set_state(AWAKE)")
                # rt2x00lib_enable_radio: rt2x00queue_init_queues submits the RX URBs before STATE_RADIO_ON
                self._rx_reader.start()
                # rt2500usb_set_device_state(STATE_RADIO_ON) -> rt2500usb_enable_radio (rt2500usb.c:956-966, 1046-1048)
                try:
                    await loop.run_in_executor(
                        None, init_registers, self.transport, revision
                    )
                    prog(0.5, "init_bbp")
                    await loop.run_in_executor(None, init_bbp, self.transport, eeprom)
                except usb.core.USBError:
                    raise
                except OSError:
                    logger.error("Device failed to enter state %d (%d)", STATE_RADIO_ON, -errno.EIO)
                    raise OSError(errno.EIO, os.strerror(errno.EIO))
                await loop.run_in_executor(None, led_enable, self.transport)
                self.transport.device_enabled_radio = True      # rt2x00dev.c:72
                await loop.run_in_executor(None, start_queue_rx, self.transport)
                self.transport.device_started = True            # rt2x00dev.c:1303
                prog(0.7, "enable_monitor (filter, antenna, AGC seed)")
                await loop.run_in_executor(
                    None, monitor.enable_monitor, self.transport, self.rf_type,
                    eeprom, self._ant_tx, self._ant_rx,
                )

            # Tune to the start channel (rt2x00mac_config CHANGE_CHANNEL): tunes
            # the synth and re-seeds the AGC (reset_tuner), warm or cold.
            await self.set_channel(1)
            prog(0.9, f"tuned to channel {self.current_channel}")
            self.is_warm = True
            prog(1.0, "connected")
            return True
        except BringUpError:
            raise
        except Exception as e:
            raise BringUpError("init", str(e)) from e

    # ---- RX loop --------------------------------------------------------
    # ---- RX callables for the shared RxReaderThread ---------------------
    # read_once runs on the reader thread; dispatch runs on the event loop.

    def _rx_read_once(self) -> Optional[bytes]:
        """One blocking bulk-IN read; None on a benign timeout."""
        try:
            return read_rx_burst(self.dev, self._rx_usb_endpoint)
        except usb.core.USBError as error:
            if self.transport.rt2x00usb_check_usb_error(error):   # rt2x00usb.c:416-418
                self.transport.device_present = False
            raise

    def _rx_dispatch(self, buf: bytes) -> None:
        """Decode one RX URB → parse → rx callback (on the loop)."""
        if not self.transport.device_present or not self.transport.device_enabled_radio:   # rt2x00dev.c:746-748
            return
        # bands[curr_band].bitrates (rt2x00dev.c:710, 1053-1073); curr_band is NL80211_BAND_2GHZ (0) until the first config
        if self.current_channel is not None and self.current_channel > 14:
            bitrates = rt2x00_supported_rates[4:]
        else:
            bitrates = rt2x00_supported_rates
        rx = parse_rx_urb(buf, rssi_offset=self._rssi_offset, bitrates=bitrates)
        if rx is None or rx.has_fcs_error:
            return
        mpdu = rx.mpdu
        # A 10-byte 0xD4 frame is an ACK (the parser drops control frames); the base tallies
        # it iff the ACK tap is armed and RA=mpdu[4:10] is a MAC we inject as.
        if len(mpdu) == 10 and mpdu[0] == 0xD4:
            self.record_ack(mpdu)
            return
        parsed = WlanFrameParser.parse_80211_frame(mpdu, rx.rssi_dbm)
        if parsed is not None and self._rx_callback is not None:
            try:
                self._rx_callback(parsed)
            except Exception as e:
                logger.exception("rx_callback raised: %s", e)

    # ---- RX-ACK detection ------------------------------------------------
    async def _enable_rx_acks(self) -> None:
        """No-op: the monitor RX filter already admits the AP's ACK control frames. The
        cold/warm bring-up leaves TXRX_CSR2 with DROP_CONTROL (FIF_CONTROL) and DROP_NOT_TO_ME
        clear (mac.config_filter), so an ACK (FC=0xD4, even to a forged TA) reaches bulk-IN
        with nothing to enable on the chip (the base arms the tally). RX-side only: emitting
        ACKs is enter_active_monitor."""
        return

    async def _disable_rx_acks(self) -> None:
        """No-op, matching _enable_rx_acks: the monitor RX filter is left untouched."""
        return

    # ---- active monitor --------------------------------------------------
    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """rt2x00mac_add_interface (rt2x00mac.c:203-268): ``mac`` as the self-MAC. ``bssid`` is
        ignored and the monitor filter (TXRX_CSR2) is left open."""
        if not self.transport.device_present or not self.transport.device_started:   # rt2x00mac.c:216-218
            raise usb.core.USBError("device not present", errno=errno.ENODEV)
        async with self._io_lock:
            await asyncio.get_event_loop().run_in_executor(None, self._config_intf, bytes(mac))
        return bytes(mac)

    async def exit_active_monitor(self) -> None:
        """rt2x00mac_remove_interface (rt2x00mac.c:271-304): a zero self-MAC, rt2x00lib_config_intf's
        NULL address (rt2x00config.c:51-53)."""
        if not self.transport.device_present:   # rt2x00mac.c:282-285
            return
        async with self._io_lock:
            await asyncio.get_event_loop().run_in_executor(None, self._config_intf, bytes(6))

    def _config_intf(self, mac: bytes) -> None:
        with self._hw_lock:
            config_intf(self.transport, mac)

    # ---- channel tune ---------------------------------------------------
    def _tune(self, channel: int) -> None:
        # Executor thread; _hw_lock guarantees only one hardware op touches the
        # control endpoint at a time, even if a cancelled tune's thread is still
        # draining its tune_hop transfers.
        with self._hw_lock:
            if channel == self.current_channel:     # mac80211 cfg.c:1068-1070
                return
            monitor.tune_hop(
                self.transport, self.rf_type, channel,
                self._eeprom, self._ant_tx, self._ant_rx,
            )
            self.current_channel = channel          # rt2x00config.c:252-253

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"rt2500usb: channel {channel} not supported")
        async with self._io_lock:
            await asyncio.get_event_loop().run_in_executor(None, self._tune, channel)

    # ---- TX -------------------------------------------------------------
    def _do_inject(self, frame_bytes: bytes) -> None:
        if len(frame_bytes) < 2:                # mac80211 tx.c:2346-2347
            return
        fc = int.from_bytes(frame_bytes[0:2], "little")
        if len(frame_bytes) < ieee80211_hdrlen(fc):   # mac80211 tx.c:2349-2353
            return
        no_ack = False
        # ieee80211_set_qos_hdr keeps an injected frame's QoS field but takes its Ack Policy (wme.c:207-211)
        if ieee80211_is_data_qos(fc) and ieee80211_get_qos_ctl(frame_bytes) & IEEE80211_QOS_CTL_ACK_POLICY_NOACK:
            no_ack = True
        if len(frame_bytes) < 10:               # mac80211 tx.c:1945-1948
            return
        if frame_bytes[4] & 0x01:               # is_multicast_ether_addr(hdr->addr1) (mac80211 tx.c:1275-1277)
            no_ack = True
        # The RT2570 is half-duplex: while its RX engine is receiving a strong
        # co-channel signal (a target AP on its own channel), the bulk-OUT write
        # DEFERS behind RX and routinely hit the TX timeout (200 ms then), silently
        # dropping the frame. On the AP's channel that caps injection at ~37/s
        # (RX-engine disabled: ~1300/s), which throttles the injection-bound WEP
        # paths (chopchop, ARP replay). Quiescing the RX MAC engine for just the
        # write frees TX and lands the frame reliably (bench ch6, on-air via a
        # sniffer: ~37/s -> ~510/s sustained, RX unharmed). The RX-off window is
        # ~1 ms, inside _hw_lock so it can't overlap a tune; the reader thread's
        # next bulk-IN read simply times out benignly and resumes on restore.
        with self._hw_lock:
            if not self.transport.device_present:   # rt2x00mac.c:104-105
                raise usb.core.USBError("device not present", errno=errno.ENODEV)
            # The band's lowest rate (mac80211 rate.c:387-400): bitrates[0] of each band (rt2x00dev.c:1056, 1073)
            if self.current_channel <= 14:
                hwrate = rt2x00_supported_rates[0]
            else:
                hwrate = rt2x00_supported_rates[4]
            stop_queue_rx(self.transport)
            try:
                _tx_inject(self.dev, self._tx_usb_endpoint, frame_bytes, not no_ack, hwrate,
                           usb_maxpacket=self._tx_usb_maxpacket)
            except usb.core.USBError as error:
                if is_device_gone(error) or error.errno == errno.ENOENT:   # rt2x00usb.c:25-26, 330-333
                    self.transport.device_present = False
                    raise usb.core.USBError("device not present", errno=errno.ENODEV) from error
                raise
            finally:
                start_queue_rx(self.transport)

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """One 802.11 frame at the band's lowest rate, retry limit 0. TXD_W0_ACK is set unless addr1 is a group
        address or QoS Ack Policy is NoAck. Only ever reached behind an explicit user action [[passive_by_default]]."""
        loop = asyncio.get_event_loop()
        try:
            async with self._io_lock:
                await loop.run_in_executor(None, self._do_inject, frame_bytes)
        except usb.core.USBError as e:
            if is_device_gone(e):
                raise
            logger.debug("rt2500usb inject_frame failed: %s", e)
            return
        except Exception as e:
            logger.debug("rt2500usb inject_frame failed: %s", e)
            return

    def _stamp_tx_seq(self, frame_bytes: bytes) -> bytes:
        """rt2x00queue_create_tx_descriptor_seq's software seqno (REQUIRE_SW_SEQNO, rt2500usb.c:1785;
        rt2x00queue.c:207-223), for a frame with a seq_ctrl field (mac80211 tx.c:836-840)."""
        if len(frame_bytes) < 2:
            return frame_bytes
        fc = int.from_bytes(frame_bytes[0:2], "little")
        hdrlen = ieee80211_hdrlen(fc)
        if (fc & IEEE80211_FCTL_FTYPE) == IEEE80211_FTYPE_CTL or hdrlen < 24 or len(frame_bytes) < hdrlen:
            return frame_bytes
        self._seqno = (self._seqno + 0x10) & 0xFFFF     # atomic_add_return(0x10, &intf->seqno)
        seq_ctrl = int.from_bytes(frame_bytes[22:24], "little")
        seq_ctrl = (seq_ctrl & IEEE80211_SCTL_FRAG) | self._seqno
        return frame_bytes[:22] + seq_ctrl.to_bytes(2, "little") + frame_bytes[24:]

    # ---- teardown -------------------------------------------------------
    async def close(self) -> None:
        if self._rx_reader is not None:
            await self._rx_reader.stop()
            self._rx_reader = None
        self._release()
        logger.debug("rt2500usb driver closed")
