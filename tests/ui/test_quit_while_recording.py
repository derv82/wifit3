from unittest.mock import AsyncMock

import pytest

from wifit3.persist.pcap.reader import read_pcap
from wifit3.ui.app import WifiteApp
from wifit3.wlan.array import WlanArray


@pytest.mark.usefixtures("no_usb_devices")
async def test_quitting_saves_the_recording_and_closes_the_cards():
    app = WifiteApp()
    frame = b"\x80\x00" + bytes(34)
    async with app.run_test():
        app.array = WlanArray()
        app.array.close = AsyncMock()
        app.action_start_recording()
        app.array.on_frame(frame, 1000.5, 6, -42)
    assert list(read_pcap(app.recording.path)) == [(frame, 1000.5)]
    app.array.close.assert_awaited_once()
