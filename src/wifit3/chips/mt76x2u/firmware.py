"""MT76x2U firmware upload — ROM patch + main FW (ILM + DLM).

SPDX-License-Identifier: GPL-2.0-or-later
Ported from Linux mt76 (kernel v6.18) by wifit3, 2026.

Mirrors:
  - driver_sources/mt76-source-v6.18/mt76x2/usb_mcu.c       (mt76x2u_mcu_fw_init)
  - driver_sources/mt76-source-v6.18/mt76x02_usb_mcu.c      (__mt76x02u_mcu_fw_send_data,
                                                         mt76x02u_mcu_fw_reset)

ROM-patch semaphore: `rom_protect = !is_mt7612(dev)`. On the reference 0x7612
(WiFi-only) `is_mt7612` is true, so `rom_protect` is false and the
MT_MCU_SEMAPHORE_03 acquire/release dance is skipped — the structural reason
MT7612U doesn't hit the patch-semaphore wall that paused MT7921AU. Any other
mt76x2 strap the driver claims (e.g. the MT7662U `0e8d:7632`, a WiFi+BT combo)
reports chip != 0x7612, so `rom_protect` is true and the ROM patch must hold
MT_MCU_SEMAPHORE_03 against the on-chip BT core. `is_mt7612` is passed in from
the runtime ASIC-version read. [SRC] mt76x2/usb_mcu.c:59,65-70,138-139.
"""
from __future__ import annotations

import asyncio
import logging
import struct
import time
from pathlib import Path

import usb.util

from .constants import (
    MT7662_FIRMWARE,
    MT7662_ROM_PATCH,
    MT_CMD_HDR_LEN,
    MT_EP_OUT_INBAND_CMD,
    MCU_FW_URB_MAX_PAYLOAD,
    MCU_ROM_PATCH_MAX_PAYLOAD,
    MT76U_MCU_DLM_OFFSET,
    MT76U_MCU_DLM_OFFSET_E3,
    MT76U_MCU_ILM_OFFSET,
    MT76U_MCU_ROM_PATCH_OFFSET,
    MT76XX_REV_E3,
    MT_FCE_DMA_ADDR,
    MT_FCE_DMA_LEN,
    MT_FCE_PDMA_GLOBAL_CONF,
    MT_FCE_PSE_CTRL,
    MT_FCE_SKIP_FS,
    MT_MCU_CLOCK_CTL,
    MT_MCU_COM_REG0,
    MT_MCU_SEMAPHORE_03,
    MT_TX_CPU_FROM_FCE_BASE_PTR,
    MT_TX_CPU_FROM_FCE_CPU_DESC_IDX,
    MT_TX_CPU_FROM_FCE_MAX_COUNT,
    MT_USB_DMA_CFG_RX_BULK_AGG_TOUT,
    MT_USB_DMA_CFG_RX_BULK_EN,
    MT_USB_DMA_CFG_TX_BULK_EN,
    MT_USB_U3DMA_CFG,
    MT_VEND_DEV_MODE,
    MT_VEND_TYPE_CFG,
)
from .transport import MT76x2UTransport

logger = logging.getLogger(__name__)

# MCU message header bitfields (4-byte little-endian).
# [SRC] driver_sources/mt76-source-v6.18/mt76x02_dma.h:32
_MT_MCU_MSG_TYPE_CMD = 1 << 30
_MT_MCU_MSG_PORT_SHIFT = 27
_CPU_TX_PORT = 2  # enum dma_msg_port

# Polling defaults (kernel uses 10 ms ticks; mt76_poll_msec=msec / 10 iters).
_POLL_TICK_MS = 10

_ASSETS = Path(__file__).parent / "assets"

# struct mt76x02_fw_header / mt76x02_patch_header [SRC] mt76x02_mcu.h:71-86
mt76x02_fw_header = struct.Struct("<IIHH4s16s")
mt76x02_patch_header = struct.Struct("<16s4s4s4s2s")


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------
def _fw_info_header(chunk_len: int) -> int:
    """Build the 4-byte mt76 MCU info that prefixes each FW chunk."""
    return (
        _MT_MCU_MSG_TYPE_CMD
        | (_CPU_TX_PORT << _MT_MCU_MSG_PORT_SHIFT)
        | (chunk_len & 0xFFFF)
    )


def _build_fw_chunk_frame(buf: bytearray, chunk: bytes) -> bytes:
    """Fill buf as __mt76x02u_mcu_fw_send_data; return its first 4 + roundup(len, 4) + 4 bytes."""
    info = _fw_info_header(len(chunk))
    buf[0:4] = struct.pack("<I", info)
    buf[4:4 + len(chunk)] = chunk
    buf[4 + len(chunk):8 + len(chunk)] = bytes(4)
    data_len = MT_CMD_HDR_LEN + ((len(chunk) + 3) & ~3) + 4
    return bytes(buf[:data_len])


async def _poll_reg32_msec(transport: MT76x2UTransport, addr: int,
                           mask: int, expected: int, timeout_ms: int) -> bool:
    """Poll `addr` every 10 ms until `(value & mask) == expected` or timeout."""
    deadline = time.monotonic() + timeout_ms / 1000
    while True:
        val = transport.read32(addr)
        if (val & mask) == expected:
            return True
        if time.monotonic() >= deadline:
            logger.error(
                "poll timeout on 0x%04x: last=0x%08x mask=0x%08x want=0x%08x",
                addr, val, mask, expected,
            )
            return False
        await asyncio.sleep(_POLL_TICK_MS / 1000)


def _enable_usb_dma_cfg(transport: MT76x2UTransport) -> None:
    """Enable bulk DMA on the chip-side USB-3 DMA controller.

    [SRC] mt76x2/usb_mcu.c:99 — same writes in both ROM-patch and main-FW
    paths. The address sits on the CFG bus so it uses bReq=0x46.
    """
    val = (
        MT_USB_DMA_CFG_RX_BULK_EN
        | MT_USB_DMA_CFG_TX_BULK_EN
        | (0x20 & MT_USB_DMA_CFG_RX_BULK_AGG_TOUT)
    )
    transport.write32(MT_VEND_TYPE_CFG | MT_USB_U3DMA_CFG, val)


def _program_fce(transport: MT76x2UTransport) -> None:
    """Program the FCE (Frontend Cmd Engine) before each FW upload section.

    Replicates the 5 register writes that follow each `fw_reset`:
      [SRC] mt76x2/usb_mcu.c:108-117
    """
    transport.write32(MT_FCE_PSE_CTRL, 0x1)
    transport.write32(MT_TX_CPU_FROM_FCE_BASE_PTR, 0x400230)
    transport.write32(MT_TX_CPU_FROM_FCE_MAX_COUNT, 0x1)
    transport.write32(MT_FCE_PDMA_GLOBAL_CONF, 0x44)
    transport.write32(MT_FCE_SKIP_FS, 0x3)


def _fw_reset(transport: MT76x2UTransport) -> None:
    """mt76x02u_mcu_fw_reset [SRC] mt76x02_usb_mcu.c:207-212; the return is ignored."""
    transport.mt76u_vendor_request(MT_VEND_DEV_MODE, usb.util.CTRL_OUT | usb.util.CTRL_TYPE_VENDOR,
                                   0x1, 0, b"")


async def _send_fw_chunks(
    transport: MT76x2UTransport, body: bytes,
    dst_base: int, max_payload: int,
    label: str,
) -> bool:
    """mt76x02u_mcu_fw_send_data + __mt76x02u_mcu_fw_send_data [SRC] mt76x02_usb_mcu.c:215-277."""
    max_len = max_payload - 8
    buf = bytearray(max_payload)
    total = len(body)
    pos = 0
    chunk_idx = 0
    while pos < total:
        clen = min(max_len, total - pos)
        chunk = body[pos:pos + clen]
        dst = dst_base + pos

        frame = _build_fw_chunk_frame(buf, chunk)
        transport.single_wr_fce(MT_FCE_DMA_ADDR, dst)
        rounded = (clen + 3) & ~3
        transport.single_wr_fce(MT_FCE_DMA_LEN, rounded << 16)
        try:
            written = await transport.async_write_bulk(transport.out_ep[MT_EP_OUT_INBAND_CMD], frame,
                                                       timeout_ms=1000)
        except Exception as e:
            logger.error("%s chunk %d: bulk write failed: %s",
                         label, chunk_idx, e)
            return False
        if written != len(frame):
            logger.error("%s chunk %d: short write %d/%d",
                         label, chunk_idx, written, len(frame))
            return False

        # Increment FCE CPU desc index — the kernel does this after each chunk.
        try:
            idx_val = transport.read32(MT_TX_CPU_FROM_FCE_CPU_DESC_IDX)
            transport.write32(MT_TX_CPU_FROM_FCE_CPU_DESC_IDX, (idx_val + 1) & 0xFFFFFFFF)
        except Exception as e:
            logger.error("%s chunk %d: FCE desc-idx update failed: %s",
                         label, chunk_idx, e)
            return False

        await asyncio.sleep(0.005)  # kernel: usleep_range(5000, 10000)
        chunk_idx += 1
        pos += clen

    logger.debug("%s: uploaded %d chunks, %d bytes", label, chunk_idx, total)
    return True


# ---------------------------------------------------------------------------
# ROM-patch helpers (mt76x2u_mcu_enable_patch / mt76x2u_mcu_reset_wmt).
# Opaque vendor payloads — copied verbatim from kernel C.
# ---------------------------------------------------------------------------
_ENABLE_PATCH_PAYLOAD = bytes([
    0x6f, 0xfc, 0x08, 0x01,
    0x20, 0x04, 0x00, 0x00,
    0x00, 0x09, 0x00,
])
_RESET_WMT_PAYLOAD = bytes([
    0x6f, 0xfc, 0x05, 0x01,
    0x07, 0x01, 0x00, 0x04,
])


def _enable_patch(transport: MT76x2UTransport) -> None:
    """mt76x2u_mcu_enable_patch [SRC] mt76x2/usb_mcu.c:28-41."""
    transport.mt76u_vendor_request(MT_VEND_DEV_MODE, usb.util.CTRL_OUT | usb.util.CTRL_TYPE_CLASS,
                                   0x12, 0, _ENABLE_PATCH_PAYLOAD)


def _reset_wmt(transport: MT76x2UTransport) -> None:
    """mt76x2u_mcu_reset_wmt [SRC] mt76x2/usb_mcu.c:43-55."""
    transport.mt76u_vendor_request(MT_VEND_DEV_MODE, usb.util.CTRL_OUT | usb.util.CTRL_TYPE_CLASS,
                                   0x12, 0, _RESET_WMT_PAYLOAD)


def _load_ivb(transport: MT76x2UTransport) -> None:
    """mt76x2u_mcu_load_ivb [SRC] mt76x2/usb_mcu.c:21-26; the return is ignored."""
    transport.mt76u_vendor_request(MT_VEND_DEV_MODE, usb.util.CTRL_OUT | usb.util.CTRL_TYPE_VENDOR,
                                   0x12, 0, b"")


# ---------------------------------------------------------------------------
# Asset loading.
# ---------------------------------------------------------------------------
def _load_asset(name: str) -> bytes:
    return (_ASSETS / name).read_bytes()


# ---------------------------------------------------------------------------
# Top-level upload routines.
# ---------------------------------------------------------------------------
async def load_rom_patch(transport: MT76x2UTransport, asic_rev: int,
                         is_mt7612: bool = True) -> bool:
    """Upload the MT7662 ROM patch.

    Returns True on success (including "already applied"). [SRC] mt76x2/usb_mcu.c:57.

    ``rom_protect = !is_mt7612`` — on non-0x7612 mt76x2 combo silicon the ROM
    patch shares MT_MCU_SEMAPHORE_03 with the on-chip BT core and must hold it
    across the load. The reference 0x7612 (``is_mt7612=True``) has no BT
    contender, so the acquire/release is skipped and its path is byte-identical.
    [SRC] mt76x2/usb_mcu.c:59,65-70,138-139.
    """
    rom_protect = not is_mt7612
    if rom_protect and not await _poll_reg32_msec(
        transport, MT_MCU_SEMAPHORE_03, 1, 1, timeout_ms=600
    ):
        logger.error("could not get hardware semaphore for ROM patch")
        return False

    rev_e3 = asic_rev >= MT76XX_REV_E3
    patch_reg = MT_MCU_CLOCK_CTL if rev_e3 else MT_MCU_COM_REG0
    patch_mask = 1 << 0 if rev_e3 else 1 << 1

    # Only rom_protect silicon checks the latch; a 0x7612 always reloads. [SRC] usb_mcu.c:80
    if rom_protect:
        cur = transport.read32(patch_reg)
        if cur & patch_mask:
            logger.info("ROM patch already applied (reg 0x%04x = 0x%08x)", patch_reg, cur)
            return True

    fw = _load_asset(MT7662_ROM_PATCH)
    if len(fw) <= mt76x02_patch_header.size:
        logger.error("failed to load firmware")
        if rom_protect:
            transport.write32(MT_MCU_SEMAPHORE_03, 1)   # release [SRC] usb_mcu.c:139
        return False
    build_time = mt76x02_patch_header.unpack_from(fw)[0]
    logger.info("ROM patch build: %s", build_time[:15].decode("ascii", "replace"))

    _enable_usb_dma_cfg(transport)
    _fw_reset(transport)
    await asyncio.sleep(0.008)  # kernel: usleep_range(5000, 10000)

    _program_fce(transport)

    ok = await _send_fw_chunks(
        transport, fw[mt76x02_patch_header.size:],
        dst_base=MT76U_MCU_ROM_PATCH_OFFSET,
        max_payload=MCU_ROM_PATCH_MAX_PAYLOAD,
        label="ROM patch",
    )
    if not ok:
        if rom_protect:
            transport.write32(MT_MCU_SEMAPHORE_03, 1)   # release [SRC] usb_mcu.c:139
        return False

    _enable_patch(transport)
    _reset_wmt(transport)
    await asyncio.sleep(0.020)  # kernel: mdelay(20)

    applied = await _poll_reg32_msec(transport, patch_reg, patch_mask, patch_mask,
                                     timeout_ms=100)
    if rom_protect:
        transport.write32(MT_MCU_SEMAPHORE_03, 1)   # release [SRC] usb_mcu.c:139
    if not applied:
        logger.error("ROM patch failed to apply (reg 0x%04x never went hot)",
                     patch_reg)
        return False
    logger.info("ROM patch applied (reg 0x%04x bit set).", patch_reg)
    return True


async def load_main_firmware(transport: MT76x2UTransport, asic_rev: int) -> bool:
    """Upload ILM + DLM, trigger IVB, poll FW-running. [SRC] mt76x2/usb_mcu.c:144."""
    fw = _load_asset(MT7662_FIRMWARE)
    if len(fw) < mt76x02_fw_header.size:
        return False
    ilm_len, dlm_len, build_ver, fw_ver, _, build_time = mt76x02_fw_header.unpack_from(fw)
    if len(fw) != mt76x02_fw_header.size + ilm_len + dlm_len:
        return False
    logger.info("Firmware Version: %d.%d.%02d", (fw_ver >> 12) & 0xF, (fw_ver >> 8) & 0xF, fw_ver & 0xF)
    logger.info("Build: %x", build_ver)
    logger.info("Build Time: %s", build_time.decode("ascii", "replace"))
    ilm = fw[mt76x02_fw_header.size:mt76x02_fw_header.size + ilm_len]
    dlm = fw[mt76x02_fw_header.size + ilm_len:]
    dlm_offset = (MT76U_MCU_DLM_OFFSET_E3 if asic_rev >= MT76XX_REV_E3
                  else MT76U_MCU_DLM_OFFSET)

    _fw_reset(transport)
    await asyncio.sleep(0.008)

    _enable_usb_dma_cfg(transport)
    _program_fce(transport)

    if not await _send_fw_chunks(
        transport, ilm,
        dst_base=MT76U_MCU_ILM_OFFSET,
        max_payload=MCU_FW_URB_MAX_PAYLOAD,
        label="ILM",
    ):
        return False
    if not await _send_fw_chunks(
        transport, dlm,
        dst_base=dlm_offset,
        max_payload=MCU_FW_URB_MAX_PAYLOAD,
        label="DLM",
    ):
        return False

    _load_ivb(transport)
    if not await _poll_reg32_msec(transport, MT_MCU_COM_REG0, 1 << 0, 1 << 0,
                                  timeout_ms=100):
        logger.error("Firmware failed to start (MT_MCU_COM_REG0 BIT(0) never set)")
        return False

    # Latch FW-running ack so the chip knows the host saw it.
    # [SRC] mt76x2/usb_mcu.c:224
    transport.rmw32(MT_MCU_COM_REG0, 1 << 1, 1 << 1)
    # Re-enable FCE for in-band MCU commands.
    transport.write32(MT_FCE_PSE_CTRL, 0x1)
    logger.info("MT7612U firmware is running.")
    return True


async def upload_firmware(transport: MT76x2UTransport, asic_rev: int,
                          is_mt7612: bool = True) -> bool:
    """Run the full 2-stage upload: ROM patch then main FW.

    ``is_mt7612`` gates the ROM-patch semaphore (see ``load_rom_patch``);
    defaults to the reference 0x7612 (semaphore skipped)."""
    if not await load_rom_patch(transport, asic_rev, is_mt7612=is_mt7612):
        return False
    return await load_main_firmware(transport, asic_rev)
