"""Firmware file handling of the rtw89 driver (fw.c)."""
import logging
from pathlib import Path
from typing import Optional

from .tables import rtw89_chip_info

logger = logging.getLogger(__name__)

_ASSETS = Path(__file__).resolve().parent / "assets"


def rtw89_fw_get_filename(fw_basename: str, fw_format: int) -> str:
    if fw_format <= 0:
        return f"{fw_basename}.bin"
    return f"{fw_basename}-{fw_format}.bin"


def rtw89_early_fw_feature_recognize(chip: rtw89_chip_info) -> tuple[Optional[bytes], int]:
    """The firmware file and its fw_format. The early feature bits only pick mac80211 ops (core.c:7766-7802)."""
    for fw_format in range(chip.fw_def.fw_format_max, -1, -1):
        fw_name = rtw89_fw_get_filename(chip.fw_def.fw_basename, fw_format)
        try:
            firmware = (_ASSETS / Path(fw_name).name).read_bytes()
        except FileNotFoundError:
            continue
        logger.info("loaded firmware %s", fw_name)
        return firmware, fw_format
    logger.error("failed to early request firmware")
    return None, -1
