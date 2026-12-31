"""Records live traffic to a pcap."""
from __future__ import annotations

import time
from contextlib import suppress
from pathlib import Path
from typing import Callable, Optional

from rich.filesize import decimal

from wifit3.persist.config import Config
from wifit3.persist.pcap.constants import LINKTYPE_IEEE802_11_RADIOTAP
from wifit3.persist.pcap.writer import PcapWriter, radiotap_header
from wifit3.wlan.array import WlanArray


class Recording:
    """Saves every frame the array receives or sends to a pcap, until stopped or a write fails."""

    def __init__(self, array: WlanArray, on_error: Callable[[OSError], None]) -> None:
        captures_dir = Path(Config.captures_dir)
        captures_dir.mkdir(parents=True, exist_ok=True)
        name = time.strftime("recording-%y-%m-%d-%H-%M-%S")
        self.path = captures_dir / f"{name}.pcap"
        number = 2
        while self.path.exists():
            self.path = captures_dir / f"{name}-{number}.pcap"
            number += 1
        self.started_at = time.time()
        self.frame_count = 0
        self.seconds = 0
        self.size = 0
        self._array = array
        self._on_error = on_error
        self._writer = PcapWriter(self.path, LINKTYPE_IEEE802_11_RADIOTAP)
        array.on_frame = self._write_frame

    def stop(self) -> None:
        """Raises OSError if the last frames can't be saved."""
        self._array.on_frame = None
        self._writer.close()
        self.seconds = int(time.time() - self.started_at)
        self.size = self.path.stat().st_size

    @property
    def stats(self) -> str:
        """Frames, size and time of a stopped recording."""
        minutes, seconds = divmod(self.seconds, 60)
        hours, minutes = divmod(minutes, 60)
        duration = f"{seconds}s"
        if hours or minutes:
            duration = f"{minutes}m {duration}"
        if hours:
            duration = f"{hours}h {duration}"
        return f"{self.frame_count:,} frames ({decimal(self.size)}) in {duration}"

    def _write_frame(self, frame: bytes, timestamp: float, channel: int, signal_dbm: Optional[int]) -> None:
        try:
            self._writer.write(radiotap_header(channel, signal_dbm) + frame, timestamp)
            self.frame_count += 1
        except OSError as error:
            with suppress(OSError):     # closing retries the write that failed
                self.stop()
            self._on_error(error)
