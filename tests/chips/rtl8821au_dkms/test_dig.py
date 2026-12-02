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


class _DbgPortRegs(_FakeRegs):
    """0xFA0 answers for the port last latched in 0x8FC: port 0x0 -> cca_status, 0x209 -> BIT29 for
    the first edcca_samples reads."""

    def __init__(self, cca_status: int, edcca_samples: int):
        super().__init__({})
        self.cca_status = cca_status
        self.edcca_samples = edcca_samples
        self.ops: list[tuple[str, int]] = []

    def read32(self, addr: int) -> int:
        self.ops.append(("R", addr))
        if addr == 0x0FA0:
            if self.values.get(0x08FC) == 0x0:
                return self.cca_status
            self.edcca_samples -= 1
            return (1 << 29) if self.edcca_samples >= 0 else 0
        return super().read32(addr)

    def write32(self, addr: int, value: int) -> None:
        self.ops.append(("W", addr))
        super().write32(addr, value)


def test_cca_busy_retry_latches_once():
    regs = _DbgPortRegs(cca_status=1 << 3, edcca_samples=0)

    dig._search_pwdb_lower_bound(regs, dig.phydm_adaptivity_struct())

    first_latch = regs.ops.index(("W", 0x08FC))
    cca_wait = regs.ops[first_latch:regs.ops.index(("W", 0x08FC), first_latch + 1)]
    assert cca_wait == [("W", 0x08FC)] + [("R", 0x0FA0)] * 4 + [("R", 0x08F8), ("W", 0x08F8)]


def test_search_keeps_lower_bounds():
    one_step = _DbgPortRegs(cca_status=0, edcca_samples=20)
    one_step_adaptivity = dig.phydm_adaptivity_struct()
    dig._adaptivity_init(one_step, one_step_adaptivity)
    assert one_step_adaptivity == dig.phydm_adaptivity_struct(adapt_igi_up=53, h2l_lb=-27, l2h_lb=-20)
    assert one_step.writes.count((0x08A4, 0x7F7F)) == 1

    capped = _DbgPortRegs(cca_status=0, edcca_samples=10**6)
    capped_adaptivity = dig.phydm_adaptivity_struct()
    dig._adaptivity_init(capped, capped_adaptivity)
    assert capped_adaptivity == dig.phydm_adaptivity_struct(adapt_igi_up=21, h2l_lb=5, l2h_lb=12)
    assert capped.writes.count((0x08A4, 0x7F7F)) == 2    # phydm_re_search_condition re-ran the search
