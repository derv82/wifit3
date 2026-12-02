from wifit3.chips.rtl8821au_dkms import dig


class _FakeRegs:
    def __init__(self, values: dict[int, int]):
        self.reads: list[int] = []
        self.writes: list[tuple[int, int]] = []
        self.values = values

    def read32(self, addr: int) -> int:
        self.reads.append(addr)
        return self.values.get(addr, 0)

    def write32(self, addr: int, value: int) -> None:
        self.writes.append((addr, value & 0xFFFFFFFF))
        self.values[addr] = value & 0xFFFFFFFF


def test_psd_init_fields():
    regs = _FakeRegs({0x0910: 0xFFFFFFFF})

    dig.phydm_psd_init(regs)

    assert regs.writes == [
        (0x0910, 0xFFFFFFFF),   # [11:10] = 3
        (0x0910, 0xFFFFEFFF),   # [13:12] = 2
        (0x0910, 0xFFFF2FFF),   # [15:14] = 0
        (0x0910, 0xFFFC2FFF),   # [17:16] = 0
        (0x0910, 0xFF7C2FFF),   # [23] = 0
    ]

