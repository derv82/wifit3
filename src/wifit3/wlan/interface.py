"""One card (``WlanInterface``): per-card channel control, raw RX fan-out, and frame injection via a
chipset driver. The 802.11 state (AP/client registry, WEP capture, packet stats) lives in
``WlanSink``, owned by the ``WlanArray`` this interface is pooled into."""
import asyncio
import logging
from typing import List, Optional, Callable, Any

import usb.core

from wifit3.chips.driver import Driver, FakeMacSupport, ProgressCallback
from wifit3.chips.products import ProductName
from wifit3.errors import (
    BringUpError, BringUpInUseError, BringUpPermissionsError, is_device_gone, is_in_use_error,
    is_permission_error,
)
from wifit3.wlan.channels import scan_hop_order
from wifit3.dot11.packet import Packet
from wifit3.dot11.mac import str_to_mac, mac_to_str, random_client_mac

logger = logging.getLogger(__name__)


class WlanInterface:
    """One card: channel control, raw RX fan-out, and frame injection. Pooled into a
    ``WlanArray``, which owns the 802.11 state and elects this card for attacks."""
    def __init__(self, driver_instance: Driver, name: str, description: str,
                 vid: Optional[int] = None, pid: Optional[int] = None,
                 dev: Optional[usb.core.Device] = None, chipset: Optional[str] = None,
                 products: tuple[ProductName, ...] = (),
                 bus: Optional[int] = None, address: Optional[int] = None):
        self.driver = driver_instance
        self.name = name
        self.description = description
        self.chipset = chipset
        self.products = products
        self.vid = vid
        self.pid = pid
        self.dev = dev
        self.bus = bus
        self.address = address
        self.current_channel = 1

        self._rx_callbacks: List[Callable[[Packet], None]] = []
        self._disconnect_callbacks: List[Callable[[Exception], None]] = []
        self._device_lost = False
        self._session_mac: Optional[str] = None

        # TX observer (frame_bytes) wired by WlanArray to WlanSink.record_tx: the array owns the
        # packet-stats, the card just fires the event.
        self.on_tx: Optional[Callable[[bytes], None]] = None

        self._hopping_task: Optional[asyncio.Task] = None
        self._tune_task: Optional[asyncio.Task] = None
        self._is_hopping = False
        self._hop_lock = asyncio.Lock()
        self._tune_lock = asyncio.Lock()
        self._calibrated_channel: Optional[int] = None

        self.driver.register_rx_callback(self._on_frame_parsed)
        self.driver.register_disconnect_callback(self._on_device_lost)

    def _on_frame_parsed(self, pkt: Packet) -> None:
        """Fan the driver's parsed frame out to raw subscribers (the array's _ingest, campaigns).
        The 802.11 state is built from this stream by WlanArray/WlanSink, not here."""
        if self._rx_callbacks:
            self._fire_rx_callbacks(pkt)

    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        """Initializes the hardware. Raises BringUpInUseError if another program has the card open, or
        BringUpPermissionsError if the one-time setup would make it openable."""
        try:
            return await self.driver.connect(progress_cb=progress_cb)
        except BringUpError as e:
            if is_in_use_error(e):
                raise BringUpInUseError(e.stage, e.detail) from e
            if is_permission_error(e):
                raise BringUpPermissionsError(e.stage, e.detail) from e
            raise
        except (usb.core.USBError, NotImplementedError) as e:
            if is_in_use_error(e):
                raise BringUpInUseError("open", str(e)) from e
            if is_permission_error(e):
                raise BringUpPermissionsError("open", str(e)) from e
            raise

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        """Tune to ``channel``, one tune at a time; a cancelled caller doesn't cut the tune short. A
        calibrated tune to the channel already calibrated is skipped; ``scan=True`` skips calibration."""
        await asyncio.shield(self._serialized_set_channel(channel, scan))

    async def _serialized_set_channel(self, channel: int, scan: bool) -> None:
        async with self._tune_lock:
            if not scan and channel == self._calibrated_channel:
                return
            self._calibrated_channel = None
            try:
                await self.driver.set_channel(channel, scan=scan)
            except Exception:
                self.current_channel = None
                raise
            self.current_channel = channel
            if not scan:
                self._calibrated_channel = channel

    async def set_fake_mac(self, mac: Any = None, bssid: Any = None) -> Optional[str]:
        """Enable active-monitor (HW-ACK frames addressed to our forged STA) and return the MAC the
        card will ACK as, or None if it can't. With no ``mac`` the address is chosen for the card: a
        random locally-administered one for SPOOFABLE, the card's own MAC for FIXED_MAC (which only
        ACKs its own address). The caller adopts the returned MAC as its STA identity."""
        support = self.driver.FAKE_MAC
        if support in (FakeMacSupport.NONE, FakeMacSupport.UNIMPLEMENTED):
            logger.info("set_fake_mac: %s, active-monitor unavailable (%s)",
                        self._chipset, support.value)
            return None
        if mac is None:
            if support is FakeMacSupport.SPOOFABLE:
                mac = self._session_mac or mac_to_str(random_client_mac())
            elif self.mac_address:                 # FIXED_MAC: only its own address is ACKable
                mac = self.mac_address
            else:
                logger.info("set_fake_mac: %s FIXED_MAC but own MAC unknown; skipping", self._chipset)
                return None
        mac_b = str_to_mac(mac)
        bssid_b = str_to_mac(bssid) if bssid is not None else None
        assumed = await self.driver.enter_active_monitor(mac_b, bssid_b)
        assumed_str = mac_to_str(assumed)
        logger.info("[FAKEMAC] %s now HW-ACKing %s", self._chipset, assumed_str)
        return assumed_str

    async def randomize_mac(self) -> Optional[str]:
        """Program a random locally-administered MAC on spoofable cards; return it, or None."""
        if self.driver.FAKE_MAC is not FakeMacSupport.SPOOFABLE:
            return None
        assumed = await self.set_fake_mac(mac_to_str(random_client_mac()))
        if assumed is None:
            return None
        self._session_mac = assumed
        return assumed

    async def clear_fake_mac(self) -> None:
        """Inverse of set_fake_mac: stop HW-ACKing the forged MAC, keeping any randomized session MAC."""
        if self.driver.FAKE_MAC in (FakeMacSupport.SPOOFABLE, FakeMacSupport.FIXED_MAC):
            await self.driver.exit_active_monitor()
            if self._session_mac and self.driver.FAKE_MAC is FakeMacSupport.SPOOFABLE:
                await self.driver.enter_active_monitor(str_to_mac(self._session_mac))
            logger.info("[FAKEMAC] %s restored %s", self._chipset,
                        self._session_mac or "plain monitor")

    @property
    def instance_key(self) -> tuple:
        """(vid, pid, bus, address): which physical card this is, for pool-membership de-dup."""
        return (self.vid, self.pid, self.bus, self.address)

    @property
    def _chipset(self) -> str:
        """The chips/<name> dir of the active driver, for driver-specific log lines."""
        parts = type(self.driver).__module__.split(".")
        return parts[-2] if len(parts) >= 2 else parts[-1]

    @property
    def mac_address(self) -> Optional[str]:
        """The card's own MAC (the driver reads it during bring-up), or None before connect()."""
        return self.driver.mac_address

    @property
    def current_mac(self) -> Optional[str]:
        """The MAC the card is programmed to use: randomized session MAC, else its hardware MAC."""
        return self._session_mac or self.mac_address

    def register_disconnect_callback(self, callback_func: Callable[[Exception], None]):
        """Register a subscriber for adapter loss: func(exc)."""
        if callback_func not in self._disconnect_callbacks:
            self._disconnect_callbacks.append(callback_func)

    def _on_device_lost(self, exc: Exception) -> None:
        """Single sink for 'adapter gone' from any source."""
        if self._device_lost:
            return
        self._device_lost = True
        self._is_hopping = False
        logger.error(f"[{self._chipset}] adapter lost: {exc}")
        for cb in list(self._disconnect_callbacks):
            try:
                cb(exc)
            except Exception:
                logger.exception("Disconnect callback failed")

    def register_rx_callback(self, callback_func: Callable[[Packet], None]):
        """Register a parsed-frame subscriber: func(pkt). This is the RAW per-card stream (the
        array's _ingest dedupes it; campaigns watch their own card's responses on it)."""
        if callback_func not in self._rx_callbacks:
            self._rx_callbacks.append(callback_func)

    def unregister_rx_callback(self, callback_func: Callable[[Packet], None]):
        """Idempotent inverse of register_rx_callback."""
        if callback_func in self._rx_callbacks:
            self._rx_callbacks.remove(callback_func)

    def _fire_rx_callbacks(self, pkt: Packet):
        for cb in tuple(self._rx_callbacks):
            try:
                cb(pkt)
            except Exception as e:
                logger.error(f"RX Callback failed: {e}")

    async def send_no_wait(self, frame_bytes: bytes) -> None:
        """Inject a frame fire-and-forget."""
        if self.on_tx:
            self.on_tx(frame_bytes)          # array records TX packet-stats
        await self.driver.inject_frame(frame_bytes)

    async def send_until_ack(self, frame_bytes: bytes, max_retries: int = 0) -> bool:
        """Inject a frame, then watch the monitor tap for the recipient's link-ACK, resending up
        to ``max_retries`` times on silence; returns whether it landed. Needs ``enable_rx_acks()``
        armed first, else fire-and-forget. Best-effort (see ``Driver.inject_frame_slow_retry``)."""
        if self.on_tx:
            self.on_tx(frame_bytes)
        return await self.driver.inject_frame_slow_retry(frame_bytes, max_resends=max_retries)

    async def enable_rx_acks(self) -> None:
        """Arm the driver's ACK tally so ``send_until_ack`` / ``acks_seen`` can observe the
        recipient's ACKs. A register write or a no-op, depending on the card."""
        await self.driver.enable_rx_acks()

    async def disable_rx_acks(self) -> None:
        """Disarm the ACK tally (inverse of ``enable_rx_acks``)."""
        await self.driver.disable_rx_acks()

    def acks_seen(self, mac: bytes) -> int:
        """ACKs the driver has tallied to source MAC ``mac`` since ``enable_rx_acks``."""
        return self.driver.acks_seen(mac)

    @property
    def supported_channels(self) -> List[int]:
        """Channels the active driver can tune to (delegates to the driver)."""
        return self.driver.SUPPORTED_CHANNELS

    async def start_hopping(self, channels: Optional[List[int]] = None, interval: float = 0.5):
        """Spawn the hop task across ``channels``. Called again while already hopping, it replaces the
        running hop (the array re-spreads this way when a card is added or removed), not a no-op."""
        async with self._hop_lock:
            if not channels:
                channels = self.supported_channels or [1, 6, 11, 2, 7, 12, 3, 8, 13, 4, 9, 5, 10]

            # Hop busy channels (1/6/11) first so the AP list fills before the scanner's
            # first sort tick. SUPPORTED_CHANNELS stays sequential for the filter UI.
            channels = scan_hop_order(channels)

            await self._cancel_hop_task()
            self._is_hopping = True
            self._hopping_task = asyncio.create_task(self._hop_loop(channels, interval))
            logger.info(
                "Started channel hopping on %s across %d channel(s) every %.2fs",
                self._chipset, len(channels), interval,
            )

    async def _hop_loop(self, channels: List[int], interval: float):
        import itertools
        channel_cycle = itertools.cycle(channels)
        last_channel = None
        while self._is_hopping:
            channel = next(channel_cycle)
            # Skip re-tuning the channel we're already on.
            if channel != last_channel:
                # Shield the tune
                self._tune_task = asyncio.ensure_future(
                    self.set_channel(channel, scan=True)
                )
                try:
                    await asyncio.shield(self._tune_task)
                except Exception as e:
                    if is_device_gone(e):
                        self._on_device_lost(e)
                        break
                    logger.warning("%s: hop to channel %d failed: %s", self._chipset, channel, e)
                    last_channel = None
                    await asyncio.sleep(interval)
                    continue
                last_channel = channel
            await asyncio.sleep(interval)

    async def stop_hopping(self):
        """Cancel the hopping task, then drain any in-flight tune."""
        async with self._hop_lock:
            self._is_hopping = False
            await self._cancel_hop_task()
            logger.info(f"Stopped channel hopping on {self._chipset}")

    async def _cancel_hop_task(self):
        """Cancel the running hop task and drain any in-flight tune. The caller holds ``_hop_lock``."""
        task = self._hopping_task
        self._hopping_task = None
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        tune = self._tune_task
        self._tune_task = None
        if tune is not None and not tune.done():
            try:
                await tune
            except Exception:
                pass

    async def close(self):
        """Halts the driver loops and releases the USB interface."""
        await self.stop_hopping()
        await self.driver.close()
