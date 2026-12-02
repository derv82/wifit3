"""Hardware-free regression for the ExternalLNA_2G-gated 2.4 GHz RFE pinmux.

phy_SetRFEReg8821 turns off RF PA/LNA (0xCB0[15:12]/[7:4]=7) then either bypasses the
2.4 GHz external LNA (reference, ext_lna_2g=0 -> pinmux b'111) or turns it on
(ext_lna_2g=1 -> 0xCB4 BIT20 + pinmux b'010). Pins both branches to their register images.
"""
from unittest.mock import MagicMock

from wifit3.chips.rtl8821au_dkms import chan, dig
from wifit3.chips.rtl8821au_dkms import driver as driver_module
from wifit3.chips.rtl8821au_dkms.constants import CHANNEL_WIDTH_20, CHANNEL_WIDTH_MAX
from wifit3.chips.rtl8821au_dkms.driver import Rtl8821auDkmsDriver


class FakeT:
    """Register-backed transport so set_bb's read-modify-write pokes accumulate."""
    def __init__(self):
        self.regs = {}

    def read32(self, a):
        return self.regs.get(a, 0)

    def write32(self, a, v):
        self.regs[a] = v & 0xFFFFFFFF


def test_rfe_2g_bypass_reference():
    # ext_lna_2g False (AWUS036ACS): external LNA bypassed -> pinmux b'111, inv cleared.
    t = FakeT()
    chan._set_rfe_2g(t, ext_lna_2g=False)
    assert t.regs[0x0CB0] == 0x7777        # [15:12]=7 [7:4]=7 [10:8]=7 [2:0]=7
    assert t.regs[0x0CB4] == 0x00000000    # BIT20=0 BIT22=0


def test_rfe_2g_external_lna_on():
    # ext_lna_2g True: turn on 2.4 GHz external LNA -> pinmux b'010, inv BIT20 set.
    t = FakeT()
    chan._set_rfe_2g(t, ext_lna_2g=True)
    assert t.regs[0x0CB0] == 0x7272        # [15:12]=7 [7:4]=7 [10:8]=2 [2:0]=2
    assert t.regs[0x0CB4] == 0x00100000    # BIT20=1 BIT22=0


class BandT(FakeT):
    """FakeT + the byte/word pokes _switch_band_2g issues around the RFE writes."""
    def read8(self, a):
        return self.regs.get(a, 0) & 0xFF

    def write8(self, a, v):
        self.regs[a] = v & 0xFF

    def read16(self, a):
        return self.regs.get(a, 0) & 0xFFFF

    def write16(self, a, v):
        self.regs[a] = v & 0xFFFF


def test_switch_band_2g_rfe_images():
    # Full 2.4 GHz band switch: 0xCB4 carries _ext_band_switch's DPDT(0x77)+band-2.4G
    # (0x10000000), then the RFE inv bit. Matches the vendor's documented 0xCB4 images.
    ref, var = BandT(), BandT()
    chan._switch_band_2g(ref, chan.BB_SWING_DEFAULT, ext_lna_2g=False, is_mp_chip=True, drv_ant_band_switch=True, ra_tab=dig.ra_table())
    chan._switch_band_2g(var, chan.BB_SWING_DEFAULT, ext_lna_2g=True, is_mp_chip=True, drv_ant_band_switch=True, ra_tab=dig.ra_table())
    assert ref.regs[0x0CB0] == 0x7777 and ref.regs[0x0CB4] == 0x10000077   # bypass
    assert var.regs[0x0CB0] == 0x7272 and var.regs[0x0CB4] == 0x10100077   # ext LNA on


async def test_same_channel_same_bw_returns_early(monkeypatch):
    # PHY_HandleSwChnlAndSetBW8812, rtl8812a_phycfg.c:1857-1880: no tune and no TX power when nothing changes.
    for name in ("chan", "txpower"):
        monkeypatch.setattr(driver_module, name, MagicMock())
    drv = Rtl8821auDkmsDriver(MagicMock())
    await drv.set_channel(6)
    await drv.set_channel(6)
    driver_module.chan.set_channel_bw.assert_called_once_with(
        drv.transport, 6, True, True, drv._bb_swing_2g, drv._bb_swing_5g, drv._ext_lna_2g, drv.is_mp_chip, drv.drv_ant_band_switch,
        drv.dm_ra_table)
    driver_module.txpower.set_tx_power.assert_called_once()


async def test_same_channel_bw_change_sets_bw_only(monkeypatch):
    for name in ("chan", "txpower"):
        monkeypatch.setattr(driver_module, name, MagicMock())
    drv = Rtl8821auDkmsDriver(MagicMock())
    await drv.set_channel(36)
    drv.current_channel_bw = CHANNEL_WIDTH_MAX
    await drv.set_channel(36)
    assert driver_module.chan.set_channel_bw.call_args.args[1:4] == (36, False, True)
    assert driver_module.txpower.set_tx_power_5g.call_count == 2
    assert (drv.bSwChnl, drv.bSetChnlBW, drv.current_channel_bw) == (False, False, CHANNEL_WIDTH_20)


class RfT(BandT):
    """BandT + RF writes recorded as (addr, 20-bit data) from the rf3wire word at 0xC90."""
    def __init__(self):
        super().__init__()
        self.rf_writes = []

    def write32(self, a, v):
        super().write32(a, v)
        if a == 0x0C90:
            self.rf_writes.append(((v >> 20) & 0xFF, v & 0xFFFFF))


def test_test_chip_agc_select():
    # rtl8812a_phycfg.c:1269-1272, 1340-1343: non-MP silicon selects the AGC table in 0x82C[1:0].
    mp, test = BandT(), BandT()
    for t in (mp, test):
        t.regs[0x082C] = 0x3
        t.regs[0x0C1C] = 0xF00
        t.regs[0x041A] = 0x30                     # TX FIFO empty: no 5 GHz wait
    chan._switch_band_2g(mp, chan.BB_SWING_DEFAULT, False, is_mp_chip=True, drv_ant_band_switch=True, ra_tab=dig.ra_table())
    chan._switch_band_2g(test, chan.BB_SWING_DEFAULT, False, is_mp_chip=False, drv_ant_band_switch=True, ra_tab=dig.ra_table())
    assert (mp.regs[0x082C] & 0x3, mp.regs[0x0C1C] & 0xF00) == (0x3, 0x000)
    assert (test.regs[0x082C] & 0x3, test.regs[0x0C1C] & 0xF00) == (0x0, 0xF00)
    chan._switch_band_5g(mp, chan.BB_SWING_DEFAULT, is_mp_chip=True, drv_ant_band_switch=True, ra_tab=dig.ra_table())
    chan._switch_band_5g(test, chan.BB_SWING_DEFAULT, is_mp_chip=False, drv_ant_band_switch=True, ra_tab=dig.ra_table())
    assert (mp.regs[0x082C] & 0x3, mp.regs[0x0C1C] & 0xF00) == (0x3, 0x100)
    assert (test.regs[0x082C] & 0x3, test.regs[0x0C1C] & 0xF00) == (0x1, 0xF00)


def test_test_chip_rf_apk():
    # rtl8812a_phycfg.c:1737-1744: 8821U test chip writes RF_APK per 5 GHz subband; MP chip and 2.4 GHz don't.
    for ch, apk in ((36, 0x710E7), (64, 0x710E7), (100, 0x716E9), (140, 0x716E9), (149, 0x714E9)):
        t = RfT()
        t.regs[0x0454] = 0x80                     # already on 5 GHz: no band switch
        chan._sw_chnl(t, ch, chan.BB_SWING_DEFAULT, chan.BB_SWING_DEFAULT, False, is_mp_chip=False, drv_ant_band_switch=True, ra_tab=dig.ra_table())
        assert t.rf_writes[-1] == (0x63, apk)
    for ch, cur, is_mp_chip in ((36, 0x80, True), (6, 0x00, False)):
        t = RfT()
        t.regs[0x0454] = cur
        chan._sw_chnl(t, ch, chan.BB_SWING_DEFAULT, chan.BB_SWING_DEFAULT, False, is_mp_chip, True, dig.ra_table())
        assert all(addr != 0x63 for addr, _ in t.rf_writes)


def test_path_b_tx_scale_nibble():
    # phy_SetBBSwingByBand_8812A, rtl8812a_phycfg.c:1150-1151: 0xE1C gets the path-B swing.
    t = BandT()
    t.regs[0x041A] = 0x30                         # TX FIFO empty: no 5 GHz wait
    chan._switch_band_2g(t, (0x101, 0x0B6), False, is_mp_chip=True, drv_ant_band_switch=True, ra_tab=dig.ra_table())
    assert (t.regs[0x0C1C] >> 21, t.regs[0x0E1C] >> 21) == (0x101, 0x0B6)
    chan._switch_band_5g(t, (0x16A, 0x200), is_mp_chip=True, drv_ant_band_switch=True, ra_tab=dig.ra_table())
    assert (t.regs[0x0C1C] >> 21, t.regs[0x0E1C] >> 21) == (0x16A, 0x200)


def test_dpdt_skipped_on_bt_one_antenna():
    # rtl8812a_phycfg.c:1236-1241, 1293-1298: drv_ant_band_switch=0 (rtl8812a_hal_init.c:893-894) skips the DPDT.
    for drv_ant_band_switch, dpdt_2g, dpdt_5g in ((True, 0x10000077, 0x20000077), (False, 0x0, 0x0)):
        t = BandT()
        t.regs[0x041A] = 0x30                     # TX FIFO empty: no 5 GHz wait
        chan._switch_band_2g(t, chan.BB_SWING_DEFAULT, False, True, drv_ant_band_switch, dig.ra_table())
        assert (t.regs.get(0x004C, 0) & 0x01800000, t.regs[0x0CB4]) == (int(drv_ant_band_switch) << 24, dpdt_2g)
        chan._switch_band_5g(t, chan.BB_SWING_DEFAULT, True, drv_ant_band_switch, dig.ra_table())
        assert t.regs[0x0CB4] == dpdt_5g

