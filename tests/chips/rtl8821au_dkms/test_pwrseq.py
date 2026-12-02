import pytest

from wifit3.chips.rtl8821au_dkms import pwrseq as P

_ROW = (P.PWR_CUT_ALL_MSK, P.PWR_FAB_ALL_MSK, P.PWR_INTF_ALL_MSK, P.PWR_BASEADDR_MAC)


class _Transport:
    """read8(addr) answers 0 for the first `misses[addr]` reads, then 1."""

    def __init__(self, misses):
        self.misses = dict(misses)
        self.reads = []

    def read8(self, addr):
        self.reads.append(addr)
        if self.misses.get(addr, 0) > 0:
            self.misses[addr] -= 1
            return 0
        return 1


def test_polling_count_is_per_flow():
    flow = [(0x06, *_ROW, P.PWR_CMD_POLLING, P.B0, P.B0), (0x05, *_ROW, P.PWR_CMD_POLLING, P.B0, P.B0)]
    t = _Transport({0x06: 3000, 0x05: 3000})
    with pytest.raises(IOError, match="0x0005"):
        P.hal_pwr_seq_cmd_parsing(t, P.PWR_CUT_A_MSK, P.PWR_FAB_ALL_MSK, P.PWR_INTF_USB_MSK, flow)
    assert len(t.reads) == P.POLL_MAX + 2


def test_read_command_issues_nothing():
    flow = [(0x06, *_ROW, P.PWR_CMD_READ, 0xFF, 0)]
    t = _Transport({})
    P.hal_pwr_seq_cmd_parsing(t, P.PWR_CUT_A_MSK, P.PWR_FAB_ALL_MSK, P.PWR_INTF_USB_MSK, flow)
    assert t.reads == []
