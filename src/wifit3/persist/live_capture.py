"""Streaming pcap writer for a live airodump-style capture: appends every frame of one AP to a
raw 802.11 (LINKTYPE_IEEE802_11) pcap as it arrives, so the file opens in Wireshark and feeds
``hcxpcapngtool``. One per focused AP; the screen starts and stops it."""
from __future__ import annotations

import threading
import time
from pathlib import Path

from wifit3.dot11.packet import Packet
from wifit3.persist.pcap import pcap_global_header, pcap_record


class LiveCapture:
    """Writes the frames of one BSSID to a pcap, incrementally and thread-safely.

    Frames arrive on the array's RX path (possibly a background reader thread), so writes are
    locked and flushed every ``FLUSH_INTERVAL_S`` for a file that survives an abrupt stop."""

    FLUSH_INTERVAL_S = 1.0

    def __init__(self, path: Path, bssid: str) -> None:
        self.path = path
        self.bssid = bssid.lower()
        self.frame_count = 0
        self.started_at = time.time()
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        self._file = path.open("wb")
        self._file.write(pcap_global_header())
        self._file.flush()
        self._last_flush = time.monotonic()

    def feed(self, pkt: Packet, timestamp: float) -> None:
        """Append ``pkt`` when it belongs to the captured BSSID; ignore everything else."""
        if pkt.bssid != self.bssid:
            return
        frame = pkt.raw
        if not frame:
            return
        with self._lock:
            if self._file.closed:
                return
            self._file.write(pcap_record(frame, timestamp))
            self.frame_count += 1
            now = time.monotonic()
            if now - self._last_flush >= self.FLUSH_INTERVAL_S:
                self._file.flush()
                self._last_flush = now

    def close(self) -> int:
        """Flush and close the file; returns the frame count."""
        with self._lock:
            if not self._file.closed:
                self._file.flush()
                self._file.close()
        return self.frame_count
