"""AR9271 (ath9k_htc) driver — clean-room v2 re-port from the v6.18.12 kernel source.

A fresh bring-up against the mainline ``htc_9271-1.4.0.fw`` protocol, verified op-by-op against
the cold-boot pcap (``scripts/chips/ar9271_v2/verify_pcap.py``). The cold init + channel-hop sequencing
lives in ``bringup.py``; ``connect`` / ``set_channel`` drive it, and the same methods are what the
verify gate replays — so the bytes the gate checks are exactly the product's.

Live vs. gate: ``connect`` / ``set_channel`` detect a running asyncio loop. With one (the app),
they offload the blocking USB work to an executor and run the bulk-IN ``RxReaderThread``; with none
(the synchronous pcap gate over a ReplayDevice), they take the inline path. ``inject_frame`` stays
synchronous (the gate + unit tests drive it directly); the live-TX async wrapper lands with the
UI's TX wiring — live firing is the user's gate, not the agent's.
"""
from __future__ import annotations

import asyncio
import logging
import struct
import threading
import time
from typing import Callable, ClassVar, List, Optional, Tuple

import usb.core
from usb.core import Device
import usb.util

from wifit3.chips.rx_reader import RxReaderThread
from wifit3.chips.driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from wifit3.device.backend import usb_backend
from wifit3.errors import BringUpError, SetChannelError, is_device_gone
from wifit3.dot11.packet import Packet
from wifit3.dot11.parser import WlanFrameParser

from . import bringup, chan as chanmod, constants as C, firmware, htc, reg as R, rx_decode, tx
from .wmi import WMI_DISABLE_INTR_CMDID, WMI_DRAIN_TXQ_ALL_CMDID, WMI_STOP_RECV_CMDID
from .transport import AR9271Transport

logger = logging.getLogger(__name__)

_RX_BUF_SIZE = 16384          # [SRC] hif_usb.h:60 MAX_RX_BUF_SIZE — one bulk-IN read


class AR9271V2Driver(Driver):
    """Atheros AR9271 / ALFA AWUS036NHA — 2.4 GHz, soft-MAC, ath9k_htc firmware."""

    SUPPORTED_CHANNELS: ClassVar[List[int]] = list(Driver.CHANNELS_2G)   # 2.4 GHz only, no 5 GHz radio
    CONFLICTING_LINUX_MODULES: ClassVar[List[str]] = ["ath9k_htc"]   # modprobe blacklist hint
    LINUX_REPLUG_AFTER_MODPROBE: ClassVar[bool] = True   # replug, not the fragile FW-download self-cold
    FAKE_MAC: ClassVar[FakeMacSupport] = FakeMacSupport.SPOOFABLE

    def __init__(self, dev: Device):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.transport = AR9271Transport(dev)
        self.is_warm = False
        self.mac_address: Optional[str] = None
        self.wmi = None                                  # WMI channel, set by cold_bringup
        self.hw = None                                   # AthHw, set by cold_bringup
        self.endpoints: dict = {}                        # HTC service -> endpoint id
        self._rx_callback: Optional[Callable[[Packet], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._reader: Optional[RxReaderThread] = None
        self._cleanup_timer: threading.Thread | None = None
        self._cleanup_timer_stop = threading.Event()

    @classmethod
    def from_usb_device(cls, dev: Device, id_entry: DeviceID) -> "AR9271V2Driver":
        return cls(dev)

    @classmethod
    def for_replay(cls, wmi, hw, endpoints: dict) -> "AR9271V2Driver":
        """Build a driver around an already-brought-up ``(wmi, hw)`` for the TX unit tests
        (``tests/chips/ar9271_v2/test_tx.py``), which exercise ``inject_frame`` in isolation
        without a full ``connect``. The production + gate path is ``connect`` -> ``cold_bringup``,
        which adopts the same state via ``_adopt``."""
        self = cls.__new__(cls)
        self.wmi = wmi
        self.hw = hw
        self.transport = wmi.t
        self.endpoints = endpoints
        self._rx_callback = None
        self._reader = None
        self._cleanup_timer = None
        self._cleanup_timer_stop = threading.Event()
        Driver.__init__(self)       # base ACK tally (for_replay bypasses __init__)
        self._init_tx(endpoints)
        return self

    def _adopt(self, res: "bringup.BringupResult") -> None:
        """Take ownership of the state cold_bringup produced, and arm the TX path."""
        self.wmi = res.wmi
        self.hw = res.hw
        self.transport = res.wmi.t
        self.endpoints = res.endpoints
        self.mac_address = ":".join(f"{b:02x}" for b in res.hw.macaddr)
        self._init_tx(res.endpoints)
        self._log_detected_config(res.hw)

    def _log_detected_config(self, hw) -> None:
        """One-line EEPROM-config summary: the board discriminators that pick the runtime-gated
        branches (tx-gain table, modal-header version, bb_desired_scale, in-band spur). Purely
        informational — no wire effect. The reference card reads: normal-power, modal v4,
        bb_scale 0, no in-band spur."""
        from .eeprom_4k import Map4k
        eep = Map4k(hw.eeprom)
        high = hw.eeprom[31] == R.AR5416_EEP_TXGAIN_HIGH_POWER
        bb_scale = eep.bb_scale_smrt_antenna & R.EEP_4K_BB_DESIRED_SCALE_MASK
        spur = eep.get_spur_channel(0) != R.AR_NO_SPUR
        logger.info(
            "ar9271_v2 EEPROM config: %s tx-gain, modal v%d, eep-rev 0x%x, bb_scale=%d, "
            "in-band-spur=%s, tx/rx-mask=%d/%d",
            "high-power" if high else "normal-power", eep.modal_version, eep.eeprom_rev,
            bb_scale, spur, hw.txchainmask, hw.rxchainmask)

    def _init_tx(self, endpoints: dict) -> None:
        """Resolve the TX service endpoints from the HTC handshake map and arm the slot bitmap.
        The endpoint ids are assigned by connect_service (don't hardcode 5/6) — mgmt frames ride
        WMI_MGMT_SVC, data frames the BE service (get_htc_epid's default AC) [SRC] htc_drv_txrx.c
        :102; injected monitor frames carry no QoS, so they all map to BE."""
        self.mgmt_epid = endpoints[C.WMI_MGMT_SVC]
        self.data_be_epid = endpoints[C.WMI_DATA_BE_SVC]
        self.htc_tx = tx.Ath9kHtcTx([endpoints[svc] for svc in (
            C.WMI_MGMT_SVC, C.WMI_CAB_SVC, C.WMI_DATA_BE_SVC, C.WMI_DATA_BK_SVC, C.WMI_DATA_VI_SVC,
            C.WMI_DATA_VO_SVC)])
        self.tx_stopped = False
        self.cleanup_timer_armed = False
        self._operation_lock = threading.RLock()
        self.wmi.event_tasklet = self.wmi_event_tasklet

    def wmi_event_tasklet(self, cmd_id: int, event: bytes) -> None:
        """ath9k_wmi_event_tasklet: TXSTATUS frees the slots of the frames it reports (wmi.c:177-186)."""
        if cmd_id == tx.WMI_TXSTATUS_EVENTID:
            self.htc_tx.txstatus(event)

    def _start_cleanup_timer(self) -> None:
        """ath9k_htc_start's mod_timer (htc_drv_main.c:233); live bring-up only."""
        self.cleanup_timer_armed = True
        self._cleanup_timer = threading.Thread(target=self._run_cleanup_timer,
                                               name="ar9271v2-tx-cleanup", daemon=True)
        self._cleanup_timer.start()

    def _run_cleanup_timer(self) -> None:
        while not self._cleanup_timer_stop.wait(tx.ATH9K_HTC_TX_CLEANUP_INTERVAL / 1000):
            if self.cleanup_timer_armed:
                self.htc_tx.cleanup_timer()

    def register_rx_callback(self, cb: Callable[[Packet], None]) -> None:
        self._rx_callback = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        """Sink for a terminal RX-reader failure (unplug). Forwarded to the RxReaderThread's
        on_fatal; resolved at call time so registration order vs connect() can't strand it."""
        self._on_lost = cb

    # ---- bring-up ---------------------------------------------------------
    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        """Download firmware, then run the cold bring-up to a monitor receiver on ch1.

        With no running loop (the synchronous pcap gate), download + bring-up run inline over the
        ReplayDevice transport. Under the app's loop, the blocking USB work is offloaded to an
        executor and the bulk-IN ``RxReaderThread`` is started BEFORE the bring-up's RX-enable —
        the cold pipe wedges if the reader starts after RX is turned on [[rx_reader_thread]]."""
        def _p(pct: float, msg: str) -> None:
            if progress_cb:
                progress_cb(pct, msg)
            logger.info("ar9271_v2 %d%%: %s", int(pct * 100), msg)

        fw = firmware.load_firmware_blob()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # Gate path: one transport throughout, no re-enumeration, no RX reader.
            firmware.download(self.transport, fw)
            self._adopt(bringup.cold_bringup(self.transport))
            return True

        try:
            return await self._bring_up_with_loop(loop, fw, _p)
        except htc.HTCReadyError as e:
            logger.warning("ar9271_v2: post-boot handshake mis-framed (first bytes %s); "
                           "tearing down for one clean retry", e.raw[:8].hex(" "))
            await self._teardown_cold_attempt()
            redev = await self._await_reenumeration(self.transport.dev)
            if redev is not None:
                self.transport = AR9271Transport(redev)
            try:
                return await self._bring_up_with_loop(loop, fw, _p)
            except Exception as e2:  # noqa: BLE001
                await self._teardown_cold_attempt()
                raise BringUpError(
                    "post-boot handshake",
                    "failed after firmware download; please replug and try again."
                ) from e2

    async def _bring_up_with_loop(self, loop, fw: bytes, _p) -> bool:
        """One full bring-up attempt under the app loop: warm-reattach if firmware is already
        running, else cold download + HTC/WMI init. Raises htc.HTCReadyError on a mis-framed READY."""
        _p(0.02, "Probing card state...")
        if await loop.run_in_executor(None, self._is_chip_warm):
            self.is_warm = True
            _p(0.10, "Card warm, re-attaching to running firmware (no replug)...")
            try:
                await loop.run_in_executor(None, self._claim, self.transport.dev)
                await loop.run_in_executor(None, self._clear_pipe_halts)
                self.transport.alloc_reg_in_urbs()
                self._reader = RxReaderThread(
                    loop, self._read_once, self._dispatch, name="ar9271v2-rx",
                    on_fatal=lambda e: self._on_lost and self._on_lost(e))
                self._reader.start()
                res = await loop.run_in_executor(None, bringup.warm_reattach, self.transport)
                self._adopt(res)
                self._start_cleanup_timer()
                _p(1.0, f"AR9271 re-attached warm (ch ?, {self.mac_address})")
                return True
            except Exception as e:  # noqa: BLE001
                logger.warning("ar9271_v2: warm reattach failed (%s); falling back to replug", e)
                if self._reader is not None:
                    await self._reader.stop()
                    self._reader = None
                await loop.run_in_executor(None, self.transport.dealloc_reg_in_urbs)
                raise BringUpError(
                    "warm reattach",
                    "failed on warm re-attach; please replug and try again."
                ) from e

        cold_dev = self.transport.dev
        cold_ports = self._get_port_numbers(cold_dev)
        unique_vidpid = False
        if not cold_ports:
            unique_vidpid = len(self._find_matching_ar9271_devices(cold_dev)) == 1

        _p(0.10, "Downloading AR9271 firmware...")
        try:
            await loop.run_in_executor(None, firmware.download, self.transport, fw)
        except usb.core.USBError as e:
            logger.warning("ar9271_v2: firmware download wedged (%s); falling back to replug", e)
            raise BringUpError(
                "firmware download",
                "USB timeout; please replug and try again."
            ) from e
        try:
            usb.util.dispose_resources(cold_dev)        # release the cold handle as it reboots
        except Exception:
            pass

        _p(0.30, "Waiting for AR9271 to re-enumerate...")
        redev = await self._await_reenumeration(cold_dev, unique_vidpid=unique_vidpid)
        if redev is None:
            raise BringUpError(
                "re-enumeration",
                "card did not re-enumerate after firmware download; please replug and retry.",
            )
        self.transport = AR9271Transport(redev)

        _p(0.40, "Claiming USB interface...")
        await loop.run_in_executor(None, self._claim, redev)
        self.transport.alloc_reg_in_urbs()

        _p(0.45, "Starting RX reader + HTC/WMI init...")
        self._reader = RxReaderThread(loop, self._read_once, self._dispatch, name="ar9271v2-rx",
                                      on_fatal=lambda e: self._on_lost and self._on_lost(e))
        self._reader.start()
        try:
            res = await loop.run_in_executor(None, bringup.cold_bringup, self.transport)
        except usb.core.USBError as e:
            logger.warning("ar9271_v2: HTC/WMI init wedged (%s); falling back to replug", e)
            await self._teardown_cold_attempt()
            raise BringUpError(
                "HTC/WMI init",
                "USB timeout; please replug and try again."
            ) from e
        self._adopt(res)
        self._start_cleanup_timer()
        _p(1.0, f"AR9271 monitor up (ch 1, {self.mac_address})")
        return True

    async def _teardown_cold_attempt(self) -> None:
        if self._reader is not None:
            try:
                await self._reader.stop()
            except Exception:  # noqa: BLE001
                pass
            self._reader = None
        await asyncio.get_running_loop().run_in_executor(None, self.transport.dealloc_reg_in_urbs)
        try:
            usb.util.dispose_resources(self.transport.dev)
        except Exception:  # noqa: BLE001
            pass

    def _get_port_numbers(self, dev: Device) -> Tuple[int, ...]:
        """Hub port numbers from root to ``dev``, via PyUSB's non-public ``port_numbers``."""
        return tuple(getattr(dev, "port_numbers", None) or ())

    def _find_matching_ar9271_devices(self, dev: Device) -> List[Device]:
        vid = getattr(dev, "idVendor", C.AR9271_VID)
        pid = getattr(dev, "idProduct", C.AR9271_PID)
        return usb_backend().find_all(vid, pid)

    async def _await_reenumeration(self, original: Device, *, unique_vidpid: bool = False) -> Optional[Device]:
        """Reacquire this device, not an identical sibling.
        ``unique_vidpid`` is true if no other attached devices share this VID:PID."""
        og_bus = original.bus
        og_addr = original.address
        og_ports = self._get_port_numbers(original)
        for _ in range(12):                 # ~3 s; the chip boots its text image and re-attaches
            await asyncio.sleep(0.25)
            matching_devs = self._find_matching_ar9271_devices(original)
            for dev in matching_devs:
                if og_ports:
                    if dev.bus != og_bus or self._get_port_numbers(dev) != og_ports:
                        continue  # Plugged in to a different bus/port, ignore.
                elif (dev.bus, dev.address) != (og_bus, og_addr):
                    continue  # Not the same bus/address, ignore.
                return dev
            if not og_ports and unique_vidpid and len(matching_devs) == 1:
                return matching_devs[0]  # Single device for this VID:PID
        return None

    def _is_chip_warm(self) -> bool:
        """Detect a warm card (firmware already running) by smoke-testing the bulk-IN pipe: a
        firmware-running card in monitor mode streams HIF-framed RX (stream tag 0x4e00) on
        WLAN_RX 0x82, while a cold bootloader is silent there [[warm_reattach]]. Claim interface 0,
        drain what bulk-IN already holds (a rebooted chip's leftovers), then read a few times and
        look for the tag. Any failure -> assume cold (the cold path re-claims after re-enumeration).
        No clear_halt: a rebooted chip keeps its endpoint toggles and ignores it, so resetting the
        host side desyncs REG_IN and the HTC READY is lost."""
        dev = self.transport.dev
        try:
            try:
                dev.set_configuration()
            except usb.core.USBError:
                pass                                   # already configured
            usb.util.claim_interface(dev, 0)
        except (usb.core.USBError, NotImplementedError) as e:
            logger.debug("ar9271_v2: warm-probe claim failed (%s) -> assume cold", e)
            return False
        try:
            for _ in range(64):                        # what the FIFO already holds, then silence
                try:
                    dev.read(C.EP_WLAN_RX, _RX_BUF_SIZE, 200)
                except usb.core.USBError:
                    break
            for _ in range(6):                         # live RX: a running firmware keeps streaming
                try:
                    buf = bytes(dev.read(C.EP_WLAN_RX, _RX_BUF_SIZE, 200))
                except usb.core.USBError:
                    continue                           # timeout / no traffic this read
                if len(buf) >= 4 and struct.unpack_from("<H", buf, 2)[0] == rx_decode.HIF_RX_STREAM_TAG:
                    return True
            return False
        finally:
            try:
                usb.util.release_interface(dev, 0)
            except Exception:
                pass

    def _clear_pipe_halts(self) -> None:
        """Reset the USB data-toggle bits on the four ath9k pipes. A warm card's pipes were
        mid-stream when the previous session detached, so host/device toggles can be desynced and
        the first transfers silently dropped; clear_halt resyncs them [v1 transport.reset_pipes]."""
        for ep in (C.EP_WLAN_TX, C.EP_WLAN_RX, C.EP_REG_IN, C.EP_REG_OUT):
            try:
                self.transport.dev.clear_halt(ep)
            except Exception as e:                 # noqa: BLE001 — best-effort toggle resync
                logger.debug("ar9271_v2: clear_halt(0x%02x) skipped: %s", ep, e)

    def _claim(self, dev: Device) -> None:
        """Configure + claim interface 0 on the (re-enumerated, firmware-booted) device. The
        bulk/interrupt pipes the bring-up + RX use need the interface claimed (EP0 control — the
        firmware download — does not, which is why that succeeds first). Right after re-enumeration
        Windows is still binding WinUSB, so the claim transiently fails with Access denied
        (errno 13) [SRC] the v1 driver's read-loop tolerated the same; retry through the settle,
        then the pipes are live."""
        last: Optional[Exception] = None
        for _ in range(40):                 # ~6 s of 0.15 s retries through the WinUSB re-bind
            try:
                try:
                    dev.set_configuration()
                except usb.core.USBError:
                    pass                    # already configured
                usb.util.claim_interface(dev, 0)
                return
            except (usb.core.USBError, NotImplementedError) as e:
                last = e
                time.sleep(0.15)
        raise BringUpError("claim", f"interface not claimable after re-enumeration: {last}")

    # ---- channel ----------------------------------------------------------
    async def set_channel(self, channel: int, scan: bool = False, *, _fastcc: bool = False) -> None:
        """ath9k_htc_config's channel change: ath9k_htc_set_channel to ``channel``."""
        # No C counterpart: mac80211 hands ath9k_htc_config only registered channels.
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"channel {channel} is not a 2.4 GHz channel (1-14)")
        ch = chanmod.channel_2ghz(channel)
        # ath9k_htc_set_channel takes fastcc from IEEE80211_CONF_OFFCHANNEL; here a scan hop.
        fastcc = _fastcc or (scan and self.hw is not None and self.hw.curchan is not None
                             and self.hw.curchan.channel != ch.channel)
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._do_channel_change(ch, fastcc)
            return
        await loop.run_in_executor(None, self._do_channel_change, ch, fastcc)

    def _do_channel_change(self, ch: chanmod.Channel, fastcc: bool) -> None:
        """ath9k_htc_set_channel on the fast (ath9k_hw_do_fastcc) or full ath9k_hw_reset path. TX
        stops for the tune (htc_stop) and restarts only when it succeeds (htc_start)."""
        with self._operation_lock:
            self.tx_stopped = True                     # htc_drv_txrx.c:551, hif_usb.c:445
            self.cleanup_timer_armed = False           # timer_delete_sync, htc_drv_main.c:263
            self.htc_tx.tx_drain()                     # htc_drv_main.c:264
            try:
                if fastcc:
                    bringup.fast_channel_change(self.wmi, self.hw, ch)
                else:
                    bringup.full_channel_change(self.wmi, self.hw, ch)
            except SetChannelError:
                logger.error("Unable to set channel")  # htc_drv_main.c:1217
                raise
            self.tx_stopped = False                    # htc_drv_main.c:305, hif_usb.c:432
            self.cleanup_timer_armed = True            # mod_timer, htc_drv_main.c:311

    # ---- RX (live only; the pcap gate does not model device->host frames) -
    def _read_once(self) -> Optional[bytes]:
        """Reader-thread side: one blocking bulk-IN read on WLAN_RX (None on a benign timeout).
        No traffic is a timeout, not an error — libusb raises USBTimeoutError (Windows WinUSB) or
        an ETIMEDOUT USBError (Linux); both mean "nothing to read", so swallow them (else the
        reader counts them as errors and gives up)."""
        try:
            return self.transport.wlan_in(_RX_BUF_SIZE)
        except usb.core.USBTimeoutError:
            return None
        except usb.core.USBError as e:
            if e.errno == 110 or "tim" in str(e).lower():   # ETIMEDOUT / "timed out" / "timeout"
                return None
            raise

    def _dispatch(self, buf: bytes) -> None:
        """Loop side: split the bulk-IN transfer into (mpdu, rssi) pairs (FCS stripped) and fan
        each parsed dict to the rx callback."""
        cb = self._rx_callback
        if cb is None and not self._ack_detect_on:
            return
        for frame, rssi in rx_decode.iter_frames(buf):
            # A 10-byte 0xD4 frame is an ACK (the parser drops control frames); the base tallies it
            # iff the ACK tap is armed and RA=frame[4:10] is a MAC we inject as.
            if len(frame) == 10 and frame[0] == 0xD4:
                self.record_ack(frame)
                continue
            if cb is not None:
                parsed = WlanFrameParser.parse_80211_frame(frame, rssi)
                if parsed is not None:
                    cb(parsed)

    # ---- RX-ACK detection (admit the recipient's ACK to RX) ---------------
    async def _enable_rx_acks(self) -> None:
        """No-op: the monitor RX filter already sets ATH9K_RX_FILTER_CONTROL (calcrxfilter runs
        with FIF_CONTROL, see bringup.cold_bringup), so the recipient's ACK control frames
        (FC=0xD4) already reach RX. Nothing to enable on the chip; the base arms the tally.
        Not enter_active_monitor, which makes the chip EMIT ACKs for a chosen MAC."""
        return

    async def _disable_rx_acks(self) -> None:
        """No-op, matching ``_enable_rx_acks``: the monitor RX filter is left at its default."""
        return

    # ---- TX ---------------------------------------------------------------
    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """Bulk-OUT ``frame_bytes`` once on WLAN_TX in its HTC TX wrapper."""
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._emit_frame, bytes(frame_bytes))

    def _stamp_tx_seq(self, frame_bytes: bytes) -> bytes:
        """Return ``frame_bytes`` unchanged: the firmware assigns the sequence number."""
        return frame_bytes

    def _emit_frame(self, dot11: bytes) -> Optional[int]:
        """ath9k_htc_tx -> ath9k_htc_tx_start: take a slot, wrap ``dot11`` and bulk-OUT it.
        Returns the slot, or None when the frame is dropped; while TX is stopped (a tune in progress
        or failed) hif_usb_send_tx drops it (hif_usb.c:384-387)."""
        if self.tx_stopped:
            logger.debug("Tx failed")
            return None
        with self._operation_lock:
            if self.tx_stopped:
                logger.debug("Tx failed")
                return None
            slot = self.htc_tx.get_slot()
            if slot < 0:
                logger.debug("No free TX slot")
                return None
            if tx.is_data_frame(dot11):
                epid = self.data_be_epid
                frame = tx.build_data_tx(epid, dot11, slot)
            else:
                epid = self.mgmt_epid
                frame = tx.build_mgmt_tx(epid, dot11, slot)
            try:
                self.wmi.t.wlan_out(frame)
            except Exception as e:
                self.htc_tx.clear_slot(slot)
                if not isinstance(e, usb.core.USBError) or is_device_gone(e):
                    raise
                logger.debug("Tx failed: %s", e)
                return None
            self.htc_tx.txep(epid, slot)
            return slot

    # ---- active monitor (HW-ACK a chosen MAC) — needed for ACKed conversations (WPS/EAP/PMKID) -
    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """Program ``mac`` into AR_STA_ID0/1 so the hardware HW-ACKs frames addressed to it (ath9k
        matches RA against AR_STA_ID) while staying in monitor mode — the prerequisite for any ACKed
        conversation (WPS/EAP/PMKID), where the AP retransmits and abandons the session if we don't
        ACK. Reversed by exit_active_monitor. ``bssid`` is unused (register-MAC ACK is a pure RA
        match). Mirrors the v1 driver + the Realtek siblings."""
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._write_sta_id, bytes(mac))
        return bytes(mac)

    async def exit_active_monitor(self) -> None:
        """Restore the card's real EEPROM MAC in AR_STA_ID0/1 (stop ACKing the forged MAC)."""
        if self.hw is not None:
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, self._write_sta_id, bytes(self.hw.macaddr))

    def _write_sta_id(self, mac: bytes) -> None:
        """ath_hw_setbssidmask-style STA address write: low 4 bytes -> AR_STA_ID0, high 2 ->
        AR_STA_ID1 (preserving the upper opmode/KSRCH bits) [SRC] ath/hw.c ath_hw_setbssidmask."""
        with self._operation_lock:
            self.hw.write(R.AR_STA_ID0, int.from_bytes(mac[0:4], "little"))
            id1 = (self.hw.read(R.AR_STA_ID1) & ~R.AR_STA_ID1_SADH_MASK) & 0xFFFFFFFF
            id1 |= int.from_bytes(mac[4:6], "little")
            self.hw.write(R.AR_STA_ID1, id1)

    def _ath9k_htc_stop(self) -> None:
        """ath9k_htc_stop up to the TX drain (htc_drv_main.c:994-1001); the C ignores the results."""
        with self._operation_lock:
            self.tx_stopped = True
            try:
                self.wmi.cmd_or_none(WMI_DISABLE_INTR_CMDID, b"")
                self.wmi.cmd_or_none(WMI_DRAIN_TXQ_ALL_CMDID, b"")
                self.wmi.cmd_or_none(WMI_STOP_RECV_CMDID, b"")
            except usb.core.USBError:
                pass                 # device gone: ath9k_wmi_cmd returns 0 once AH_UNPLUGGED, wmi.c:323-324
            self.htc_tx.tx_drain()
            # htc_drv_main.c:1019-1026 unported (monitor removal, phy_disable, hw_disable,
            # FULL_SLEEP): close's reboot to the bootloader resets the chip.

    async def close(self) -> None:
        self._cleanup_timer_stop.set()       # timer_delete_sync, htc_drv_main.c:1000
        if self._cleanup_timer is not None:
            await asyncio.get_running_loop().run_in_executor(None, self._cleanup_timer.join)
            self._cleanup_timer = None
        reader_stop = None
        if self._reader is not None:         # its read returns at once while RX still streams
            reader_stop = asyncio.ensure_future(self._reader.stop())
            await asyncio.sleep(0)           # let it clear the running flag before STOP_RECV
        if self.wmi is not None and not self.transport.removed:
            await asyncio.get_running_loop().run_in_executor(None, self._ath9k_htc_stop)
        if reader_stop is not None:
            await reader_stop                # join the reader BEFORE releasing the USB handle
            self._reader = None
        await asyncio.get_running_loop().run_in_executor(None, self.transport.dealloc_reg_in_urbs)
        if self.wmi is not None and not self.transport.removed:     # hif_usb.c:1449-1450
            await asyncio.get_running_loop().run_in_executor(None, self.transport.reboot)
        try:
            usb.util.dispose_resources(self.transport.dev)
        except Exception:
            pass
