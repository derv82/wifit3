import pytest

from wifit3.chips.rx_reader import RxReaderThread


@pytest.fixture(autouse=True)
def rx_reader(monkeypatch):
    """The fake cards have no bulk-IN data: _bringup() must not leave a reader thread on them."""
    monkeypatch.setattr(RxReaderThread, "start", lambda reader: None)
