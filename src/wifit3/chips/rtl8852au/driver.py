"""RTL8852AU driver: Realtek RTL8852A (802.11ax) over USB, ported from morrownr/rtw89.
See RTL8852AU.md.
"""
import asyncio
import errno
import logging
import time
from typing import Callable, Optional

import usb.core
import usb.util

from wifit3.device.backend import usb_backend
from wifit3.dot11.packet import Packet
from wifit3.dot11.parser import WlanFrameParser
from wifit3.errors import BringUpError, SetChannelError

from ..driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from ..rx_reader import RxReaderThread
from .constants import (
    FCS_LEN, IEEE80211_FCTL_FTYPE, IEEE80211_FTYPE_CTL, RTW89_FLAG_PROBE_DONE, RTW89_HCI_DLE_TYPE_USB2,
    RTW89_HCI_DLE_TYPE_USB3, RTW89_PHY_0, RTW89_TRACK_WORK_PERIOD, RX_FLAG_FAILED_FCS_CRC, RX_FLAG_NO_SIGNAL_VAL,
)
from .core import (
    rtw89_alloc_ieee80211_hw, rtw89_chip_board_info_setup, rtw89_chip_efuse_info_setup, rtw89_core_init,
    rtw89_core_register, rtw89_core_setup_rfe_parms, rtw89_core_start, rtw89_core_stop, rtw89_read_chip_ver,
    rtw89_track_work,
)
from .firmware import (
    rtw89_fw_h2c_cam, rtw89_fw_recognize, rtw89_fw_recognize_elements, rtw89_wait_firmware_completion,
)
from .led import rtw89_led_deinit, rtw89_led_set
from .mac import rtw89_mac_pwr_off, rtw89_mac_pwr_on
from .mac80211 import ieee80211_do_open, ieee80211_hw_conf_chan, ieee80211_monitor_start_xmit
from .rx import rtw89_usb_rx_handler
from .state import cfg80211_chan_def, ieee80211_rx_status, rtw89_dev
from .tables import rtw89_channels_2ghz, rtw89_channels_5ghz

logger = logging.getLogger(__name__)

TX_LED_TIME = 0.05      # seconds the LED stays on after the last frame
CLOSE_TIMEOUT = 3.0     # seconds; a calibrated tune takes under 1


class RTL8852AUDriver(Driver):
    """Realtek RTL8852A (802.11ax) USB driver, ported from the rtw89 source."""

    # The USB 3 mode switch re-enumerates the card inside connect() (usb.c:1286-1291).
    DEVICE_REENUMERATES = True

    # The address CAM takes any address: the C puts a random one there for a scan (rtw89_core_scan_start).
    FAKE_MAC = FakeMacSupport.SPOOFABLE

    # rtw89_channels_2ghz + rtw89_channels_5ghz. The 8852A has no UNII-4 (169, 173, 177): regd.c:376, rtw8852a.c:2415.
    SUPPORTED_CHANNELS = Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS

    def __init__(self) -> None:
        super().__init__()
        self.dev: Optional[usb.core.Device] = None
        self.rtwdev: Optional[rtw89_dev] = None
        # usb.c:12 module parameter. The C defaults to True; off here as in rtl8922au: the switch
        # re-enumerates the card, and USB 3 can interfere with the 2.4 GHz band.
        self.switch_usb_mode = False
        self._vid: Optional[int] = None
        self._pid: Optional[int] = None
        self._rx_cb: Optional[Callable[[Packet], None]] = None
        self._disconnect_cb: Optional[Callable[[Exception], None]] = None
        self._rx_reader: Optional[RxReaderThread] = None
        self._tx_lock = asyncio.Lock()      # not wiphy_lock: the C's TX path doesn't take the wiphy mutex
        self._tx_seq = 0
        self._last_tx = 0.0
        self._tx_led_task: Optional[asyncio.Task[None]] = None
        self._scan = self._skip_rfk = True      # of the last tune: written and read under wiphy_lock
        self._track_task: Optional[asyncio.Task[None]] = None

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "RTL8852AUDriver":
        self = cls()
        self.dev = dev
        self.rtwdev = rtw89_alloc_ieee80211_hw(dev)
        self._vid, self._pid = id_entry.vid, id_entry.pid
        return self

    def register_rx_callback(self, cb: Callable[[Packet], None]) -> None:
        self._rx_cb = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        self._disconnect_cb = cb

    async def _p(self, progress_cb: Optional[ProgressCallback], pct: float, msg: str) -> None:
        """Reports a bring-up step and yields so the UI can repaint."""
        logger.info("RTL8852AU connect [%3d%%] %s", int(pct * 100), msg)
        if progress_cb:
            progress_cb(pct, msg)
        await asyncio.sleep(0)

    def _claim_interface(self) -> None:
        """Claims the interface the id_table matches (class ff/ff/ff, rtw8852au.c:44), then
        rtw89_usb_intf_init. No bytes on the wire."""
        for intf in self.dev.get_active_configuration():
            if (intf.bInterfaceClass, intf.bInterfaceSubClass, intf.bInterfaceProtocol) == (0xFF, 0xFF, 0xFF):
                break
        else:
            raise BringUpError("USB interface", "no interface with class ff/ff/ff")
        try:
            if self.dev.is_kernel_driver_active(intf.bInterfaceNumber):
                self.dev.detach_kernel_driver(intf.bInterfaceNumber)
        except (NotImplementedError, usb.core.USBError):
            pass
        usb.util.claim_interface(self.dev, intf.bInterfaceNumber)
        try:
            self.rtwdev.parse(intf)
        except ValueError as e:
            logger.error("%s", e)
            raise BringUpError("failed to initialise intf", str(e)) from e

    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        """Claims the USB interface, which puts no bytes on the wire, then runs _bringup():
        everything that does. verify_pcap drives _bringup(). track_work starts once that is done."""
        await self._p(progress_cb, 0.02, "Claiming USB interface")
        self._claim_interface()
        await self._bringup(progress_cb)
        self._track_task = asyncio.create_task(self._run_track_work())
        return True

    async def _run_track_work(self) -> None:
        """Queues track_work: the next wait starts when a tick ends, so ticks never pile up behind a long tune."""
        while True:
            await asyncio.sleep(RTW89_TRACK_WORK_PERIOD)
            try:
                await self._track_work()
            except Exception:
                if self.rtwdev.unplugged:
                    logger.info("RTL8852AU: track_work ended, the device is gone")
                    return
                logger.exception("RTL8852AU: track_work failed")

    async def _track_work(self) -> None:
        await self._run_with_lock(self.rtwdev.wiphy_lock,
                                  lambda: rtw89_track_work(self.rtwdev, self._scan, self._skip_rfk))

    async def _bringup(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        """rtw89_usb_probe (usb.c:1248) after rtw89_usb_intf_init, then rtw89_ops_start
        (mac80211.c:57), the rest of mac80211's ieee80211_do_open for the monitor interface, and a tune to
        channel 1."""
        loop = asyncio.get_running_loop()
        await self._p(progress_cb, 0.05, "USB mode switch")
        await loop.run_in_executor(None, self._switch_usb_mode)
        if self.dev.speed == usb.util.SPEED_SUPER:
            self.rtwdev.hci.dle_type = RTW89_HCI_DLE_TYPE_USB3
        else:
            self.rtwdev.hci.dle_type = RTW89_HCI_DLE_TYPE_USB2
        rtw89_core_init(self.rtwdev)
        await self._chip_info_setup(progress_cb)
        await loop.run_in_executor(None, rtw89_core_register, self.rtwdev)
        self.mac_address = ":".join(f"{b:02x}" for b in self.rtwdev.efuse.addr)
        self._start_rx()
        self.rtwdev.flags.add(RTW89_FLAG_PROBE_DONE)

        await self._p(progress_cb, 0.40, "Starting the MAC")
        await self._run_with_lock(self.rtwdev.wiphy_lock, self._ieee80211_open)
        await self._p(progress_cb, 0.90, "Tuning to channel 1")
        await self.set_channel(1)
        return True

    async def _run_with_lock(self, lock: asyncio.Lock, step: Callable[[], None]) -> None:
        """Runs step in an executor thread. A cancelled caller leaves the lock held until that thread ends, and the
        step's exception is logged: before Python 3.14, asyncio.shield drops it."""
        await lock.acquire()
        future = asyncio.get_running_loop().run_in_executor(None, step)
        future.add_done_callback(lambda _: lock.release())
        try:
            await asyncio.shield(future)
        except asyncio.CancelledError:
            future.add_done_callback(self._log_step_exception)
            raise

    def _log_step_exception(self, future: asyncio.Future) -> None:
        if not future.cancelled() and future.exception():
            logger.error("RTL8852AU: a cancelled step failed", exc_info=future.exception())

    def _ieee80211_open(self) -> None:
        """mac80211's iface.c:457."""
        ret = rtw89_core_start(self.rtwdev)
        if ret:
            raise BringUpError("core start", errno.errorcode[-ret])
        ret = ieee80211_do_open(self.rtwdev)
        if ret:
            raise BringUpError("add interface", errno.errorcode[-ret])

    def _start_rx(self) -> None:
        """rtw89_usb_start_rx."""
        self.rtwdev.ieee80211_rx_napi = self._ieee80211_rx_napi
        self._rx_reader = RxReaderThread(
            asyncio.get_running_loop(), self.rtwdev.read_port, lambda buf: rtw89_usb_rx_handler(self.rtwdev, buf),
            name="rtl8852au-rx", on_fatal=self._on_rx_fatal)
        self._rx_reader.start()

    def _ieee80211_rx_napi(self, skb: bytes, rx_status: ieee80211_rx_status) -> None:
        """mac80211's side of ieee80211_rx_napi: hands the frame, without its FCS, to the RX callback. mac80211 passes a
        frame with a bad FCS to monitor interfaces with a radiotap mark (rx.c:417); a Packet can't carry one, so it is
        dropped."""
        if rx_status.flag & RX_FLAG_FAILED_FCS_CRC:
            return
        mpdu = skb[:-FCS_LEN]
        if len(mpdu) == 10 and mpdu[0] == 0xD4:     # an ACK
            self.record_ack(mpdu)
            return
        if self._rx_cb is None:
            return
        rssi = -100 if rx_status.flag & RX_FLAG_NO_SIGNAL_VAL else rx_status.signal
        packet = WlanFrameParser.parse_80211_frame(mpdu, rssi)
        if packet is None:
            return
        try:
            self._rx_cb(packet)
        except Exception:       # keep the other frames of the bulk-IN buffer
            logger.exception("RTL8852AU RX callback raised")

    def _on_rx_fatal(self, e: Exception) -> None:
        """The RX reader stopped by itself. The C sets RTW89_FLAG_UNPLUGGED at the first stall (usb.c:611-616)."""
        self.rtwdev.unplugged = True
        if self._disconnect_cb:
            self._disconnect_cb(e)

    async def _chip_info_setup(self, progress_cb: Optional[ProgressCallback]) -> None:
        """rtw89_chip_info_setup (core.c:7481). Ends with the MAC powered off, whether or not a step failed. Not when
        it is cancelled: the step's thread is still doing I/O then, and the next rtw89_mac_pwr_on switches the MAC off
        and on. No chip->ops->data_setup on the 8852A, and no ps_mode: wifit3 has no power save."""
        loop = asyncio.get_running_loop()
        await self._p(progress_cb, 0.10, "Reading chip version")
        await loop.run_in_executor(None, rtw89_read_chip_ver, self.rtwdev)
        await self._p(progress_cb, 0.15, "Powering on")
        ret = await loop.run_in_executor(None, rtw89_mac_pwr_on, self.rtwdev)
        if ret:
            raise BringUpError("failed to power on", errno.errorcode[-ret])
        try:
            await self._p(progress_cb, 0.20, "Selecting the firmware")
            ret = rtw89_wait_firmware_completion(self.rtwdev)
            if ret:
                raise BringUpError("failed to wait firmware completion", errno.errorcode[-ret])
            ret = rtw89_fw_recognize(self.rtwdev)
            if ret:
                raise BringUpError("failed to recognize firmware", errno.errorcode[-ret])
            await self._p(progress_cb, 0.25, "Downloading the firmware")
            ret = await loop.run_in_executor(None, rtw89_chip_efuse_info_setup, self.rtwdev)
            if ret:
                raise BringUpError("efuse info setup", errno.errorcode[-ret])
            await self._p(progress_cb, 0.30, "Loading the firmware's tables")
            ret = rtw89_fw_recognize_elements(self.rtwdev)
            if ret:
                raise BringUpError("failed to recognize firmware elements", errno.errorcode[-ret])
            rtw89_chip_board_info_setup(self.rtwdev)
            rtw89_core_setup_rfe_parms(self.rtwdev)
            logger.info("chip info CV: %x, AID: %x, RFE: %d", self.rtwdev.hal.cv, self.rtwdev.hal.aid,
                        self.rtwdev.efuse.rfe_type)
        except Exception:
            if not self.rtwdev.unplugged:
                await loop.run_in_executor(None, rtw89_mac_pwr_off, self.rtwdev)
            raise
        await loop.run_in_executor(None, rtw89_mac_pwr_off, self.rtwdev)

    def _switch_usb_mode(self) -> None:
        """rtw89_usb_switch_mode. The C ends the probe after a switch and the kernel probes the
        re-enumerated card again; this re-acquires the card and carries on, without a second switch."""
        if not self.switch_usb_mode:
            return
        if self.dev.speed != usb.util.SPEED_SUPER:
            before = {(dev.bus, dev.address) for dev in usb_backend().find_all(self._vid, self._pid)}
            if self.rtwdev.switch_mode_ax():
                self._reacquire(before)
        if self.dev.speed == usb.util.SPEED_SUPER:
            logger.info("2.4 GHz performance may be better in a USB 2 port")

    def _reacquire(self, before: set[tuple[int, int]]) -> None:
        """Waits up to 10 s for the re-enumerated card and claims it. `before`: the bus and address of
        every card with this VID:PID before the switch."""
        old = (self.dev.bus, self.dev.address)
        usb.util.dispose_resources(self.dev)
        for i in range(40):
            time.sleep(0.25)
            for dev in usb_backend().find_all(self._vid, self._pid):
                location = (dev.bus, dev.address)
                # The old address is the stale device at first; after 2 s, a card that came back there.
                if location in before and (location != old or i < 8):
                    continue
                self.dev = dev
                self.rtwdev = rtw89_alloc_ieee80211_hw(dev)
                try:
                    self._claim_interface()
                except (usb.core.USBError, NotImplementedError) as e:
                    logger.debug("re-enumerated card not ready: %s", e)
                    continue
                logger.info("RTL8852AU: re-acquired after the USB mode switch, %s -> %s", old, location)
                return
        raise BringUpError("USB mode switch", "the card did not re-appear; please replug")

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"channel {channel} is not supported")
        if self.rtwdev.unplugged:
            raise usb.core.USBError("device unplugged", errno=errno.ENODEV)
        chandef = cfg80211_chan_def(next(
            chan for chan in rtw89_channels_2ghz + rtw89_channels_5ghz if chan.hw_value == channel))
        # The calibrations send packets (_tssi_pre_tx): none on DFS channels.
        skip_rfk = scan or channel in self.CHANNELS_DFS
        await self._run_with_lock(self.rtwdev.wiphy_lock, lambda: self._tune(chandef, scan, skip_rfk))

    def _tune(self, chandef: cfg80211_chan_def, scan: bool, skip_rfk: bool) -> None:
        self._scan, self._skip_rfk = scan, skip_rfk
        if scan:
            self.rtwdev.bbs[RTW89_PHY_0].dig.bypass_dig = True      # rtw89_core_scan_complete, core.c:7193
        ieee80211_hw_conf_chan(self.rtwdev, chandef, skip_rfk)

    async def close(self) -> None:
        """Raises only its own cancellation, and not before the card is released: a thread can still be using it."""
        closing = asyncio.create_task(self._stop_and_release())
        cancelled = None
        while not closing.done():
            try:
                await asyncio.wait({closing})
            except asyncio.CancelledError as e:
                cancelled = e
        if cancelled:
            raise cancelled

    async def _stop_and_release(self) -> None:
        """Leaves the MAC off, as the probe does. CLOSE_TIMEOUT covers the wait for a tune and the stop itself: after it
        the MAC is still on or the power-off is cut halfway. rtw89_mac_pwr_on, in the next connect(), handles both."""
        self._disconnect_cb = None
        self.rtwdev.rx_timeout = 100    # the last read waits this long: nothing arrives once the MAC is off
        if self._track_task is not None:
            self._track_task.cancel()
            self._track_task = None
        give_up = asyncio.get_running_loop().call_later(CLOSE_TIMEOUT, self._give_up)
        async with self._tx_lock, self.rtwdev.wiphy_lock:
            if not self.rtwdev.unplugged:
                try:
                    await asyncio.get_running_loop().run_in_executor(None, self._ieee80211_stop)
                except Exception:
                    logger.warning("RTL8852AU: the card was not switched off", exc_info=True)
            give_up.cancel()
            if self._rx_reader is not None:
                await self._rx_reader.stop()
                self._rx_reader = None
            self.rtwdev.unplugged = True        # a later call must not open the card again
            usb.util.dispose_resources(self.dev)

    def _give_up(self) -> None:
        """Ends a stuck tune or stop: from here on each register access and transfer raises ENODEV."""
        logger.warning("RTL8852AU: the card was not switched off within %.0f s", CLOSE_TIMEOUT)
        self.rtwdev.unplugged = True

    def _ieee80211_stop(self) -> None:
        """What `ip link set down` and rmmod do. Left out: the tune that takes the channel away (chan.c:3501), whose
        calibrations send packets, and rtw89_mac_vif_deinit, whose H2Cs clear firmware tables that rtw89_mac_pwr_off
        wipes. RX goes on until the MAC is off, as in the C."""
        rtw89_led_deinit(self.rtwdev)
        rtw89_core_stop(self.rtwdev)

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        await self._run_with_lock(self._tx_lock, lambda: ieee80211_monitor_start_xmit(self.rtwdev, frame_bytes))
        self._last_tx = time.monotonic()
        if self._tx_led_task is None or self._tx_led_task.done():
            self._tx_led_task = asyncio.create_task(self._light_tx_led())

    async def _light_tx_led(self) -> None:
        """The C lights the LED while a station is associated. Here it is on from a burst's first frame to TX_LED_TIME
        after its last one: 4 register accesses at the start, 2 at the end, none per frame."""
        try:
            await self._run_with_lock(self._tx_lock, lambda: rtw89_led_set(self.rtwdev, True))
            while (left := self._last_tx + TX_LED_TIME - time.monotonic()) > 0:
                await asyncio.sleep(left)
            await self._run_with_lock(self._tx_lock, lambda: rtw89_led_set(self.rtwdev, False))
        except usb.core.USBError as e:
            logger.debug("RTL8852AU: TX LED: %s", e)

    def _stamp_tx_seq(self, frame_bytes: bytes) -> bytes:
        """Data frames go out with this number; the hardware gives management and null frames its own
        (rtw89_core_tx_update_mgmt_info). Keeps the fragment number."""
        if len(frame_bytes) < 24 or frame_bytes[0] & IEEE80211_FCTL_FTYPE == IEEE80211_FTYPE_CTL:
            return frame_bytes
        self._tx_seq = (self._tx_seq + 1) & 0xFFF
        seq_ctrl = self._tx_seq << 4 | frame_bytes[22] & 0x0F
        return frame_bytes[:22] + seq_ctrl.to_bytes(2, "little") + frame_bytes[24:]

    async def _enable_rx_acks(self) -> None:
        """Nothing to switch on: rx_fltr_init_ax passes every control frame to the host."""

    async def _disable_rx_acks(self) -> None:
        """Nothing to switch off: _ieee80211_rx_napi never hands an ACK to the RX callback."""

    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """Not in the C, which has no active monitor. bssid is ignored."""
        await self._run_with_lock(self.rtwdev.wiphy_lock, lambda: self._set_mac_addr(mac))
        return mac

    async def exit_active_monitor(self) -> None:
        """Back to the zero address of mac80211's virtual monitor interface."""
        await self._run_with_lock(self.rtwdev.wiphy_lock, lambda: self._set_mac_addr(bytes(6)))

    def _set_mac_addr(self, mac_addr: bytes) -> None:
        """The two steps of rtw89_core_scan_start and rtw89_core_scan_complete that change the interface's address."""
        rtwvif_link = self.rtwdev.pure_monitor_mode_vif
        rtwvif_link.mac_addr = mac_addr
        rtw89_fw_h2c_cam(self.rtwdev, rtwvif_link)
