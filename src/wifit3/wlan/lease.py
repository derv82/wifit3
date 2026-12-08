"""A campaign's scoped hold on one interface: apply config on enter, restore it on exit."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Optional

from wifit3.dot11.mac import random_client_mac, str_to_mac
from wifit3.wlan.interface import WlanInterface

if TYPE_CHECKING:
    from wifit3.wlan.array import WlanArray

logger = logging.getLogger(__name__)


class Lease:
    """One interface, configured on enter and restored on exit (channel, active-monitor MAC, ACK tally).
    The active-monitor MAC is registered as own so ingest drops our echo; exit clears everything."""

    def __init__(self, array: WlanArray, iface: WlanInterface, *, channel: Optional[int] = None,
                 fake_mac: bool = False, bssid: Optional[bytes] = None, ack_tally: bool = False) -> None:
        self._array = array
        self.iface = iface
        self._channel = channel
        self._fake_mac = fake_mac
        self._bssid = bssid
        self._ack_tally = ack_tally
        self._orig_channel: Optional[int] = None
        self._own_mac: Optional[str] = None
        self._in_active_monitor = False

    async def rotate_mac(self) -> bytes:
        """Exit active monitor, then enter it again as a fresh MAC: random on a SPOOFABLE card, else the
        card's own (random only when that is unknown). Registers it with the array and returns it."""
        await self._exit_active_monitor()
        assumed = await self.iface.set_fake_mac(None, self._bssid)
        self._in_active_monitor = assumed is not None
        self._own_mac = self._array.register_own_mac(assumed or self.iface.mac_address or random_client_mac())
        return str_to_mac(self._own_mac)

    async def _exit_active_monitor(self) -> None:
        try:
            if self._in_active_monitor:
                await self.iface.clear_fake_mac()
        finally:
            if self._own_mac is not None:
                self._array.unregister_own_mac(self._own_mac)
            self._in_active_monitor = False
            self._own_mac = None

    async def __aenter__(self) -> WlanInterface:
        self._orig_channel = self.iface.current_channel
        try:
            if self._channel is not None:
                await self.iface.set_channel(self._channel)
            if self._fake_mac:
                await self.rotate_mac()
            if self._ack_tally:
                await self.iface.enable_rx_acks()
        except BaseException:
            await self.__aexit__(None, None, None)
            raise
        return self.iface

    async def __aexit__(self, *exc: object) -> bool:
        if self._ack_tally:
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
                logger.exception("Lease exit: retune to channel %d failed on %s", self._orig_channel, self.iface.name)
        return False

    async def acquire(self) -> WlanInterface:
        """Enter the lease imperatively, for a campaign that holds it across method calls."""
        return await self.__aenter__()

    async def release(self) -> None:
        """Exit the lease imperatively; the inverse of ``acquire``."""
        await self.__aexit__(None, None, None)

    @property
    def active_monitor_mac(self) -> Optional[str]:
        """The MAC registered for this lease (see ``rotate_mac``); None when ``fake_mac`` is off."""
        return self._own_mac
