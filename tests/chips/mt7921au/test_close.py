from unittest.mock import AsyncMock, MagicMock

from wifit3.chips.mt7921au.driver import MT7921AUDriver


async def test_close_releases_the_usb_device_after_rx_stops():
    calls = MagicMock()
    driver = MT7921AUDriver(calls.dev)
    driver.transport = MagicMock(stop_rx=AsyncMock(side_effect=lambda: calls.stop_rx()))
    calls.reset_mock()

    await driver.close()

    calls.stop_rx.assert_called_once_with()
    calls.dev._ctx.dispose.assert_called_once_with(calls.dev)
    assert calls.mock_calls.index(("stop_rx", (), {})) < calls.mock_calls.index(("dev._ctx.dispose", (calls.dev,), {}))
