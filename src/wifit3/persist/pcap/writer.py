"""Writes pcaps."""

from __future__ import annotations

import struct
import time
from contextlib import closing
from pathlib import Path
from typing import Iterable, Optional

from wifit3.persist.pcap.constants import (
    LINKTYPE_IEEE802_11, PCAP_MAGIC, PCAP_VERSION, RADIOTAP_CHANNEL_2GHZ, RADIOTAP_CHANNEL_5GHZ,
    RADIOTAP_PRESENT_CHANNEL, RADIOTAP_PRESENT_SIGNAL, SNAPLEN,
)


class PcapWriter:
    """A pcap that grows with each packet. Every method can raise OSError."""

    def __init__(self, path: Path, linktype: int) -> None:
        self._file = path.open("wb")
        self._file.write(struct.pack("<IHHiIII", PCAP_MAGIC, *PCAP_VERSION, 0, 0, SNAPLEN, linktype))

    def write(self, packet: bytes, timestamp: float) -> None:
        """Adds one packet, link header included, stamped with epoch seconds."""
        seconds = int(timestamp)
        microseconds = int((timestamp - seconds) * 1_000_000)
        self._file.write(struct.pack("<IIII", seconds, microseconds, len(packet), len(packet)) + packet)

    def close(self) -> None:
        self._file.close()


def radiotap_header(channel: int, signal_dbm: Optional[int]) -> bytes:
    if channel == 14:
        frequency, band = 2484, RADIOTAP_CHANNEL_2GHZ
    elif channel < 14:
        frequency, band = 2407 + 5 * channel, RADIOTAP_CHANNEL_2GHZ
    else:
        frequency, band = 5000 + 5 * channel, RADIOTAP_CHANNEL_5GHZ
    present = RADIOTAP_PRESENT_CHANNEL
    fields = struct.pack("<HH", frequency, band)
    if signal_dbm is not None:
        present |= RADIOTAP_PRESENT_SIGNAL
        fields += struct.pack("<b", signal_dbm)
    return struct.pack("<BBHI", 0, 0, 8 + len(fields), present) + fields


def write_pcap(path: Path, records: Iterable[tuple[bytes, float]]) -> int:
    """Write *records*, ``(raw 802.11 frame, capture timestamp)`` pairs, to a
    pcap at *path*. The timestamp is epoch seconds (float).

    Per-frame timing is preserved so the file is forensically accurate AND
    re-extractable by ``hcxpcapngtool``, which pairs EAPOL frames by their
    timestamps (an EAPOL timeout window). Identical stamps would make it
    mis-pair. A timestamp <= 0 (unset) falls back to the current wall-clock
    time so the frame still lands with a sane epoch.

    Returns the number of frames written.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    fallback = time.time()
    with closing(PcapWriter(path, LINKTYPE_IEEE802_11)) as writer:
        for frame, timestamp in records:
            if not frame:
                continue
            writer.write(frame, timestamp if timestamp > 0 else fallback)
            count += 1
    return count
