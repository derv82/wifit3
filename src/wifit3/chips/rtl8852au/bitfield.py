"""The <linux/bitfield.h> accessors the rtw89 source uses on register values."""


def u32_get_bits(v: int, field: int) -> int:
    return (v & field) // (field & -field)


def u32_encode_bits(v: int, field: int) -> int:
    return (v * (field & -field)) & field


def sign_extend32(value: int, index: int) -> int:
    """linux/bitops.h: index is the sign bit's position."""
    value &= (1 << (index + 1)) - 1
    return value - (1 << (index + 1)) if value >> index else value


def u32_replace_bits(old: int, val: int, field: int) -> int:
    return (old & ~field) | u32_encode_bits(val, field)
