"""The wireless-client scan model."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING, Deque, Dict, Optional, Set

from wifit3.dot11.packet import Packet

if TYPE_CHECKING:
    from wifit3.id import Fingerprint

MAX_AUTH_ASSOC_FRAMES = 16      # arbitrary, so the list can't grow forever
PACKET_INTERVAL_S = 0.5
MAX_PACKET_INTERVALS = 600


@dataclass
class Client:
    """A wireless client (e.g. a phone or laptop)."""
    mac: str
    bssid: Optional[str] = None  # AP of its latest (Re)Association Request or data frame
    packets: int = 0             # frames it sent or was sent
    packets_by_interval: Dict[int, int] = field(default_factory=dict, repr=False)   # epoch / PACKET_INTERVAL_S
    probed_ssids: Set[str] = field(default_factory=set, repr=False)
    # AKM from the latest (Re)Association Request to `bssid`; cleared when that association ends.
    akm_selected: Optional[int] = None
    # Auth and Assoc/Reassoc frames since the last Auth Request or EAPOL message we heard.
    auth_assoc_frames: Deque[Packet] = field(default_factory=lambda: deque(maxlen=MAX_AUTH_ASSOC_FRAMES))
    # Smoothed RSSI per receiving card (card name -> dBm), written by WlanSink.
    signal_by_card: Dict[str, int] = field(default_factory=dict)
    signal_history: Dict[str, deque[int]] = field(default_factory=dict, repr=False)

    def count_packet(self, timestamp: float) -> None:
        """Count one frame this client sent or was sent."""
        self.packets += 1
        interval = int(timestamp / PACKET_INTERVAL_S)
        if interval not in self.packets_by_interval and len(self.packets_by_interval) >= MAX_PACKET_INTERVALS:
            del self.packets_by_interval[min(self.packets_by_interval)]
        self.packets_by_interval[interval] = self.packets_by_interval.get(interval, 0) + 1

    @property
    def signal(self) -> int:
        """Strongest smoothed RSSI (dBm) across the cards that hear this client; -100 if none yet."""
        return max(self.signal_by_card.values(), default=-100)

    @cached_property
    def fingerprint(self) -> Optional[Fingerprint]:
        """OUI vendor for this client; looked up once, then cached on the instance."""
        from wifit3.id import fingerprint_client
        return fingerprint_client(self.mac)
