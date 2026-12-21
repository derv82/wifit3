from wifit3.chips.rtl8821au_dkms import mac


class RecordingTransport:
    def __init__(self, reg_0420: int = 0, out_ep_config: tuple[int, int] = (0x0F, 4), reg_010c: int = 0,
                 reg_fe17: int = 0, reg_0290: int = 0):
        self.reg_0420 = reg_0420
        self.reg_010c = reg_010c
        self.reg_fe17 = reg_fe17
        self.reg_0290 = reg_0290
        self._out_ep_config = out_ep_config
        self.ops = []

    def out_ep_config(self):
        return self._out_ep_config

    def read16(self, a):
        self.ops.append(("R16", a))
        return self.reg_010c if a == 0x010C else 0

    def read8(self, a):
        self.ops.append(("R8", a))
        return {0xFE17: self.reg_fe17, 0x0290: self.reg_0290}.get(a, 0)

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


def _queue_init_ops(out_ep_config):
    # Ops up to the RX DMA boundary write (0x116) that follows _InitQueuePriority_8812AUsb.
    t = RecordingTransport(out_ep_config=out_ep_config, reg_010c=0xFFFF)
    mac.mac_init_misc(t)
    return t.ops[:[op[:2] for op in t.ops].index(("W16", 0x0116))]


QUEUE_INIT_BOUNDARY_OPS = [("W8", 0x0424, 0xF8), ("W8", 0x0425, 0xF8), ("W8", 0x045D, 0xF8),
                           ("W8", 0x0114, 0xF8), ("W8", 0x0209, 0xF8)]


def test_queue_init_four_ep():
    assert _queue_init_ops((0x0F, 4)) == [
        ("W32", 0x0214, 0x00040000), ("W32", 0x0200, 0x80E30808), *QUEUE_INIT_BOUNDARY_OPS,
        ("R16", 0x010C), ("W16", 0x010C, 0xC5A7), ("W8", 0x05A7, 0xFF)]


def test_queue_init_three_ep():
    # usb_halinit.c:668-691: no HIQ_NO_LMT_EN write; EPQ 0, PUBQ 0xF7-16.
    assert _queue_init_ops((0x07, 3)) == [
        ("W32", 0x0214, 0x00000000), ("W32", 0x0200, 0x80E70808), *QUEUE_INIT_BOUNDARY_OPS,
        ("R16", 0x010C), ("W16", 0x010C, 0xF5B7)]


def test_queue_init_two_ep():
    # HQ|NQ: valueHi QUEUE_HIGH, valueLow QUEUE_NORMAL (usb_halinit.c:638-640).
    assert _queue_init_ops((0x05, 2)) == [
        ("W32", 0x0214, 0x00000000), ("W32", 0x0200, 0x80EF0008), *QUEUE_INIT_BOUNDARY_OPS,
        ("R16", 0x010C), ("W16", 0x010C, 0xFAF7)]


def test_queue_init_two_ep_low_queue_arms():
    # usb_halinit.c:630-637: OutEpQueueSel arms _ConfigChipOutEP_8812 never sets.
    assert _queue_init_ops((0x03, 2))[-1] == ("W16", 0x010C, 0xF5F7)
    assert _queue_init_ops((0x06, 2))[-1] == ("W16", 0x010C, 0xA5A7)


def test_queue_init_one_ep_writes_no_priority():
    assert _queue_init_ops((0x01, 1)) == [
        ("W32", 0x0214, 0x00000000), ("W32", 0x0200, 0x80EF0008), *QUEUE_INIT_BOUNDARY_OPS]


def _rxdma_pro_write(reg_fe17):
    t = RecordingTransport(reg_fe17=reg_fe17, reg_0290=0x10)
    mac.mac_init_misc(t)
    return [op for op in t.ops if op[:2] == ("W8", 0x0290)]


def test_burst_pkt_len_full_speed():
    # usb_halinit.c:238-240: 0xFE17[5:4] != 0 -> BIT5|3|2|1 set, BIT4 clear (64 B burst).
    assert _rxdma_pro_write(0x10) == [("W8", 0x0290, 0x2E)]
    assert _rxdma_pro_write(0x20) == [("W8", 0x0290, 0x2E)]
    assert _rxdma_pro_write(0xCF) == [("W8", 0x0290, 0x1E)]
