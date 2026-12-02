from wifit3.chips.rtl8821au_dkms import mac


class RecordingTransport:
    def __init__(self, reg_0420: int):
        self.reg_0420 = reg_0420
        self.ops = []

    def read8(self, a):
        self.ops.append(("R8", a))
        return 0

    def read32(self, a):
        self.ops.append(("R32", a))
        return self.reg_0420 if a == 0x0420 else 0

    def write8(self, a, v):
        self.ops.append(("W8", a, v))

    def write16(self, a, v):
        self.ops.append(("W16", a, v))

    def write32(self, a, v):
        self.ops.append(("W32", a, v))


def test_hal_init_misc_post_ends_with_xmit_ack_bit12():
    # usb_halinit.c:1710-1714: HRPWM=0, then REG_FWHW_TXQ_CTRL |= BIT(12) keeping the other bits.
    t = RecordingTransport(reg_0420=0xA5A50F80)
    mac.hal_init_misc_post(t)
    assert t.ops[-3:] == [("W8", 0x0FE58, 0x00), ("R32", 0x0420), ("W32", 0x0420, 0xA5A51F80)]


def test_hal_init_misc_post_xmit_ack_bit12_already_set():
    t = RecordingTransport(reg_0420=0x00001000)
    mac.hal_init_misc_post(t)
    assert t.ops[-1] == ("W32", 0x0420, 0x00001000)
