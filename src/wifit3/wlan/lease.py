"""A campaign's scoped hold on one interface: apply config on enter, restore it on exit."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Optional

from wifit3.chips.driver import FakeMacSupport
from wifit3.dot11.mac import mac_to_str, random_client_mac, str_to_mac
from wifit3.wlan.interface import WlanInterface

if TYPE_CHECKING:
    from wifit3.wlan.array import WlanArray

logger = logging.getLogger(__name__)


class Lease:
    """One interface, configured on enter and restored on exit (channel, active monitor, RX ACKs).
    With ``register_mac`` the active-monitor MAC is registered as own so ingest drops our echo."""

    def __init__(self, array: WlanArray, iface: WlanInterface, *, channel: Optional[int] = None,
                 fake_mac: str | bytes | None = None, active_monitor: bool = True, register_mac: bool = True,
                 bssid: Optional[bytes] = None, enable_rx_acks: bool = False) -> None:
        self._array = array
        self.iface = iface
        self._channel = channel
        self._fake_mac = fake_mac
        self._active_monitor = active_monitor
        self._register_mac = register_mac
        self._bssid = bssid
        self._enable_rx_acks = enable_rx_acks
        self._orig_channel: Optional[int] = None
        self._active_monitor_mac: Optional[str] = None
        self._in_active_monitor = False

    async def set_random_mac(self) -> bytes:
        """On a SPOOFABLE device, re-enter active monitor as a random MAC; otherwise does nothing.
        Returns the active-monitor MAC."""
        if self.iface.driver.FAKE_MAC is FakeMacSupport.SPOOFABLE:
            await self._exit_active_monitor()
            await self._enter_active_monitor(random_client_mac())
        return str_to_mac(self._active_monitor_mac)

    async def _enter_active_monitor(self, mac: str | bytes | None) -> None:
        assumed = await self.iface.set_fake_mac(mac, self._bssid)
        self._in_active_monitor = assumed is not None
        self._active_monitor_mac = assumed or self.iface.mac_address or mac_to_str(random_client_mac())
        if self._register_mac:
            self._active_monitor_mac = self._array.register_own_mac(self._active_monitor_mac)

    async def _exit_active_monitor(self) -> None:
        try:
            if self._in_active_monitor:
                await self.iface.clear_fake_mac()
        finally:
            if self._register_mac and self._active_monitor_mac is not None:
                self._array.unregister_own_mac(self._active_monitor_mac)
            self._in_active_monitor = False
            self._active_monitor_mac = None

    async def __aenter__(self) -> WlanInterface:
        self._array.mark_leased(self.iface)
        self._orig_channel = self.iface.current_channel
        try:
            if self._channel is not None:
                await self.iface.set_channel(self._channel)
            if self._active_monitor:
                await self._enter_active_monitor(self._fake_mac)
            if self._enable_rx_acks:
                await self.iface.enable_rx_acks()
        except BaseException:
            await self.__aexit__(None, None, None)
            raise
        return self.iface

    async def __aexit__(self, *exc: object) -> bool:
        try:
            if self._enable_rx_acks:
                try:
                    await self.iface.disable_rx_acks()
                except Exception:
                    logger.exception("Lease exit: disable_rx_acks failed on %s", self.iface.name)
            try:
                await self._exit_active_monitor()
            except Exception:
                logger.exception("Lease exit: exiting active monitor failed on %s", self.iface.name)
            if (self._channel is not None and self._orig_channel is not None
                    and self.iface.current_channel == self._channel):
                try:
                    await self.iface.set_channel(self._orig_channel)
                except Exception:
                    logger.exception("Lease exit: retune to channel %d failed on %s",
                                     self._orig_channel, self.iface.name)
        finally:
            self._array.unmark_leased(self.iface)
        return False

    async def acquire(self) -> WlanInterface:
        """Enter the lease imperatively, for a campaign that holds it across method calls."""
        return await self.__aenter__()

    async def release(self) -> None:
        """Exit the lease imperatively; the inverse of ``acquire``."""
        await self.__aexit__(None, None, None)

    @property
    def active_monitor_mac(self) -> Optional[bytes]:
        """The MAC this lease transmits as in active monitor; None when ``active_monitor`` is off."""
        if self._active_monitor_mac is None:
            return None
        return str_to_mac(self._active_monitor_mac)
