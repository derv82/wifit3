"""Merge N per-card 802.11 RX streams into one deduplicated stream.

The dedupe key is FCS- and driver-independent:
  - frame-control + addr1/2/3 + seq_ctrl (the MPDU header, bytes ``[0:2] + [4:24]``),
  - plus the QoS Control byte for QoS data (whose seq_ctrl counts per TID).

The same transmission heard by two cards carries identical addresses and sequence number, and
collapses to one. A retransmission flips the Retry bit inside frame-control
and a fresh frame steps seq_ctrl, so neither is wrongly merged. Keys live only for ``window``
seconds, so a much-later frame that reuses a sequence number is never suppressed.
"""

from collections import deque


class StreamMerger:
    """Joins per-card parsed-frame sources into one deduplicated stream."""

    def __init__(self, window: float = 0.3):
        self.window = window
        self._seen: dict[bytes, list] = {}          # key -> [first_ts, {src}]
        self._expiry = deque()                      # insertion-ordered (first_ts, key)

    @staticmethod
    def key(frame: bytes) -> bytes:
        """Identifies one on-air transmission of a whole 802.11 frame: FC, addr1-3, seq_ctrl, QoS Control."""
        if not isinstance(frame, bytes):
            frame = bytes(frame)
        if len(frame) < 24:
            return frame  # Control frames (ACK/CTS/RTS): whole frame is key
        # first 2b: frame ctrl, next 20b: addr1-3 + seq_ctrl (no Duration)
        key = frame[0:2] + frame[4:24]
        if frame[0] & 0x8C == 0x88:
            # Data, QoS subtype
            if frame[1] & 0x03 == 0x03:
                qos_offset = 30  # skip addr4
            else:
                qos_offset = 24
            key += frame[qos_offset:qos_offset + 1]
        return key

    def submit_detailed(self, src: str, raw: bytes, now: float) -> tuple[bool, bool]:
        """Submit a frame. Returns (novel_globally, is_first_for_src)."""
        self._evict(now)
        k = self.key(raw)
        ent = self._seen.get(k)
        if ent is not None and now - ent[0] <= self.window:
            is_first_for_src = src not in ent[1]
            ent[1].add(src)
            return False, is_first_for_src
        self._seen[k] = [now, {src}]
        self._expiry.append((now, k))
        return True, True

    def _evict(self, now: float) -> None:
        """Retire expired keys in insertion order."""
        while self._expiry and now - self._expiry[0][0] > self.window:
            timestamp, key = self._expiry.popleft()
            entry = self._seen.get(key)
            if entry is not None and entry[0] == timestamp:
                del self._seen[key]
