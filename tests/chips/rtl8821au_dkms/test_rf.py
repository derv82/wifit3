from wifit3.chips.rtl8821au_dkms import rf


class _FakeRegs:
    def __init__(self):
        self.reads: list[int] = []
        self.writes: list[tuple[int, int]] = []
        self.values = {
            0x0C00: 0x00000000,
            rf.REG_HSSI_READ: 0x00000000,
            0x0D08: 0x000ABCDE,
        }

    def read32(self, addr: int) -> int:
        self.reads.append(addr)
        return self.values.get(addr, 0)

    def write32(self, addr: int, value: int) -> None:
        self.writes.append((addr, value & 0xFFFFFFFF))
        self.values[addr] = value & 0xFFFFFFFF


def test_masked_rf_write_does_not_mask_shifted_data():
    regs = _FakeRegs()

    rf.set_rf_reg(regs, rf.RF_PATH_A, 0x18, 0x000000F0, 0x123)

    assert regs.reads == [0x0C00, rf.REG_HSSI_READ, 0x0D08]
    assert regs.writes[0] == (rf.REG_HSSI_READ, 0x00000018)
    assert regs.writes[1] == (0x0C90, 0x018ABE3E)


def test_set_rf_reg_zero_mask_writes_nothing():
    regs = _FakeRegs()

    rf.set_rf_reg(regs, rf.RF_PATH_A, 0x18, 0, 0x12345)

    assert regs.reads == []
    assert regs.writes == []


def test_radioa_ffe_rows_sleep_50ms():
    events: list[tuple] = []

    class _Log:
        def write32(self, addr: int, value: int) -> None:
            events.append(("w", addr, value))

    rf.phy_rf_config(_Log(), delay=lambda s: events.append(("sleep", s)))

    lck_start = events.index(("w", 0x0C90, 0x0181F12A))
    assert events[lck_start + 1:lck_start + 4] == [
        ("sleep", 0.050), ("sleep", 0.050), ("w", 0x0C90, 0x0181712A),
    ]


def test_delay_rows_write_nothing_and_sleep_per_odm_config_rf_reg_8821a():
    regs = _FakeRegs()
    sleeps: list[float] = []

    for addr in (0xFE, 0xFFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9):
        rf.odm_config_rf_reg_8821a(regs, addr, 0x12345, sleeps.append)

    assert regs.writes == []
    assert sleeps == [0.050, 0.050, 0.005, 0.001]
