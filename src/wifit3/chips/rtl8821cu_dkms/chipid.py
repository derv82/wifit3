"""RTL8821CU chip-version read — SYS_CFG1 / SYS_STATUS1 / WL_BT_PWR_CTRL decode.

Ported 1:1 from [SRC] hal/rtl8821c/rtl8821c_ops.c:34 read_chip_version. The three reads
are what the cold-boot wire shows after the mount probe and before the EFUSE dump; the
decoded ``cut`` gates later init tables (read it at runtime — never hardcode this card's).

Bit fields [SRC] hal/halmac/halmac_bit_8821c.h: BIT_RTL_ID :2460, BIT_GET_CHIP_VER :2483,
BIT_GET_VENDOR_ID :2471, BIT_RF_TYPE_ID :2456, BIT_SPSLDO_SEL :2459, BIT_GET_RF_RL_ID :2510.
"""
from __future__ import annotations

from dataclasses import dataclass

from wifit3.errors import BringUpError

REG_SYS_CFG1 = 0x00F0
REG_SYS_CFG2 = 0x00FC
REG_SYS_STATUS1 = 0x00F4
REG_WL_BT_PWR_CTRL = 0x0068

CHIP_ID_HW_DEF_8821C = 0x09     # [SRC] halmac_api.c:64

# enum halmac_chip_ver [SRC] halmac_type.h:563-569
HALMAC_CHIP_VER_A_CUT = 0x00
HALMAC_CHIP_VER_B_CUT = 0x01
HALMAC_CHIP_VER_C_CUT = 0x02
HALMAC_CHIP_VER_D_CUT = 0x03
HALMAC_CHIP_VER_E_CUT = 0x04
HALMAC_CHIP_VER_F_CUT = 0x05
HALMAC_CHIP_VER_TEST = 0xFF

_BIT_RTL_ID = 1 << 23           # set => TEST_CHIP, else NORMAL_CHIP
_BIT_RF_TYPE_ID = 1 << 27       # set => 2T2R, else 1T1R
_BIT_SPSLDO_SEL = 1 << 24       # set => LDO regulator, else switching
# halmac GET-macros are ((x >> shift) & mask):
_CHIP_VER_SHIFT, _CHIP_VER_MASK = 12, 0xF      # BIT_GET_CHIP_VER_8821C — the cut
_VENDOR_SHIFT, _VENDOR_MASK = 16, 0xF          # BIT_GET_VENDOR_ID_8821C
_RF_RL_ID_SHIFT, _RF_RL_ID_MASK = 28, 0xF      # BIT_GET_RF_RL_ID_8821C — ROM ver (from STATUS1)


@dataclass
class ChipVersion:
    raw_cfg1: int
    cut: int
    is_test_chip: bool
    vendor_raw: int     # >>2 in the vendor decode picks TSMC/SMIC/UMC; kept raw here
    rf_2t2r: bool
    ldo_regulator: bool
    rom_ver: int


def mount_get_chip_info(t) -> tuple[int, int]:
    """halmac mount-time chip detect, run before read_chip_version: chip_id from
    SYS_CFG2 (0xFC), chip_ver from SYS_CFG1+1 (0xF1) >> 4.
    [SRC] halmac_api.c:492 get_chip_info (USB path :518-520)."""
    chip_id = t.read8(REG_SYS_CFG2)
    chip_ver = t.read8(REG_SYS_CFG1 + 1) >> 4
    # halmac_api.c:525-541 accepts the other halmac IDs too, but this build (CONFIG_RTL8821C only)
    # mounts no API for them (halmac_init_88xx.c:386-405), so only 0x09 probes.
    if chip_id != CHIP_ID_HW_DEF_8821C:
        raise BringUpError("chip-id", f"expected 0x{CHIP_ID_HW_DEF_8821C:02x}, got 0x{chip_id:02x}")
    return chip_id, chip_ver


def phy_cfg_usb_8821c(chip_ver: int) -> None:
    """[SRC] halmac_usb_8821c.c:109, called by rtw_halmac_init_adapter hal_halmac.c:1270. Both
    intf-phy tables are END-only (halmac_phy_8821c.c:40-54): parse_intf_phy_88xx only checks the cut."""
    if chip_ver not in (HALMAC_CHIP_VER_A_CUT, HALMAC_CHIP_VER_B_CUT, HALMAC_CHIP_VER_C_CUT,
                        HALMAC_CHIP_VER_D_CUT, HALMAC_CHIP_VER_E_CUT, HALMAC_CHIP_VER_F_CUT,
                        HALMAC_CHIP_VER_TEST):
        # halmac_common_88xx.c:3203-3204 HALMAC_RET_FAIL (0x17); hal_halmac.c:1272-1275
        raise BringUpError("chip-ver", f"halmac_phy_cfg fail! (status=0x17), chip_ver {chip_ver}")


def read_chip_version(t) -> ChipVersion:
    """[SRC] rtl8821c_ops.c:42-72."""
    v = t.read32(REG_SYS_CFG1)
    cv = ChipVersion(
        raw_cfg1=v,
        cut=(v >> _CHIP_VER_SHIFT) & _CHIP_VER_MASK,
        is_test_chip=bool(v & _BIT_RTL_ID),
        vendor_raw=(v >> _VENDOR_SHIFT) & _VENDOR_MASK,
        rf_2t2r=bool(v & _BIT_RF_TYPE_ID),
        ldo_regulator=bool(v & _BIT_SPSLDO_SEL),
        rom_ver=0,
    )
    s = t.read32(REG_SYS_STATUS1)
    cv.rom_ver = (s >> _RF_RL_ID_SHIFT) & _RF_RL_ID_MASK
    t.read32(REG_WL_BT_PWR_CTRL)        # MultiFunc / PolarityCtl — decode unused so far
    return cv
