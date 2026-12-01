"""MT76x0U in-band MCU commands: mt76x02_usb_mcu.c and mt76x02_mcu.c."""
from __future__ import annotations

import logging
import struct
import threading
from typing import Optional

import usb.core

from .constants import (
    CMD_FUN_SET_OP,
    CMD_RANDOM_READ,
    CMD_RANDOM_WRITE,
    CPU_TX_PORT,
    Q_SELECT,
    EVT_CMD_DONE,
    MCU_RESP_MAX_RETRY,
    MCU_RESP_TIMEOUT_MS,
    MCU_RESP_URB_SIZE,
    MCU_SEND_TIMEOUT_MS,
    MT_EP_IN_CMD_RESP,
    MT_EP_OUT_INBAND_CMD,
    MT_MCU_MSG_CMD_SEQ_SHIFT,
    MT_MCU_MSG_CMD_TYPE_SHIFT,
    MT_MCU_MSG_LEN_MASK,
    MT_MCU_MSG_PORT_SHIFT,
    MT_MCU_MSG_TYPE_CMD,
    MT_MCU_REG_PAIRS_PER_CMD,
    MT_RX_FCE_INFO_CMD_SEQ_MASK,
    MT_RX_FCE_INFO_CMD_SEQ_SHIFT,
    MT_RX_FCE_INFO_EVT_TYPE_MASK,
    MT_RX_FCE_INFO_EVT_TYPE_SHIFT,
)
from .transport import MT76x0UTransport

logger = logging.getLogger(__name__)


class MCUError(RuntimeError):
    """An MCU command failed where mt76x02_usb_mcu.c returns -ETIMEDOUT or -EINVAL."""


class MCUChannel:
    """In-band MCU command channel: mt76x02u_mcu_send_msg and its wait_resp."""

    def __init__(self, transport: MT76x0UTransport):
        self.t = transport
        self._msg_seq = 0   # dev->mcu.msg_seq
        self._lock = threading.Lock()   # dev->mcu.mutex
        self.rp: Optional[list[int]] = None   # usb->mcu.rp regs; values in rp_values
        self.rp_values: list[int] = []
        self.base = 0   # usb->mcu.base

    def _next_seq(self) -> int:
        """`seq = ++dev->mcu.msg_seq & 0xf`, skipping 0 [SRC] mt76x02_usb_mcu.c:82-86."""
        self._msg_seq = (self._msg_seq + 1) & 0xF
        if self._msg_seq == 0:
            self._msg_seq = (self._msg_seq + 1) & 0xF
        return self._msg_seq

    def _multiple_mcu_reads(self, rp: list[int], data: bytes, length: int) -> None:
        """mt76x02u_multiple_mcu_reads [SRC] mt76x02_usb_mcu.c:20-35."""
        if length // 8 != len(rp):
            logger.warning("MCU random read: %d bytes for %d registers", length, len(rp))
        for i, reg in enumerate(rp):
            if len(data) < 8 * i + 8:
                break
            addr, val = struct.unpack_from("<II", data, 8 * i)
            if (addr - self.base) & 0xFFFFFFFF != reg:
                logger.warning("MCU random read: reg 0x%08x, expected 0x%08x", addr - self.base, reg)
            self.rp_values[i] = val

    def _wait_resp(self, seq: int) -> None:
        """mt76x02u_mcu_wait_resp [SRC] mt76x02_usb_mcu.c:37-67."""
        ret: Optional[usb.core.USBTimeoutError] = None
        for _ in range(MCU_RESP_MAX_RETRY):
            try:
                data = self.t.bulk_in(self.t.in_ep[MT_EP_IN_CMD_RESP], MCU_RESP_URB_SIZE,
                                      timeout_ms=MCU_RESP_TIMEOUT_MS)
            except usb.core.USBTimeoutError as e:
                ret = e
                continue
            ret = None

            if self.rp is not None:
                self._multiple_mcu_reads(self.rp, data[4:], len(data) - 8)

            if len(data) < 4:
                continue
            rxfce = struct.unpack_from("<I", data)[0]
            rsp_seq = (rxfce & MT_RX_FCE_INFO_CMD_SEQ_MASK) >> MT_RX_FCE_INFO_CMD_SEQ_SHIFT
            evt = (rxfce & MT_RX_FCE_INFO_EVT_TYPE_MASK) >> MT_RX_FCE_INFO_EVT_TYPE_SHIFT
            if rsp_seq == seq and evt == EVT_CMD_DONE:
                return
            logger.error("error: MCU resp evt:%x seq:%x-%x", evt, seq, rsp_seq)

        logger.error("error: mt76x02u_mcu_wait_resp failed with %s", ret)
        if ret is not None:
            raise MCUError(f"MCU resp: seq {seq} timed out") from ret

    def _send_msg(self, cmd: int, payload: bytes, wait_resp: bool) -> None:
        """__mt76x02u_mcu_send_msg [SRC] mt76x02_usb_mcu.c:69-107; caller holds _lock."""
        if self.t.removed:
            return
        seq = self._next_seq() if wait_resp else 0
        # mt76x02u_skb_dma_info [SRC] mt76x02_usb_core.c:46-62
        aligned_len = (len(payload) + 3) & ~3
        pad_bytes = (aligned_len - len(payload)) + 4
        info = (
            (CPU_TX_PORT << MT_MCU_MSG_PORT_SHIFT)
            | (cmd << MT_MCU_MSG_CMD_TYPE_SHIFT)
            | (seq << MT_MCU_MSG_CMD_SEQ_SHIFT)
            | MT_MCU_MSG_TYPE_CMD
            | (aligned_len & MT_MCU_MSG_LEN_MASK)
        )
        packet = struct.pack("<I", info) + payload + b"\x00" * pad_bytes
        self.t.bulk_out(self.t.out_ep[MT_EP_OUT_INBAND_CMD], packet, timeout_ms=MCU_SEND_TIMEOUT_MS)
        if wait_resp:
            self._wait_resp(seq)

    def send_msg(self, cmd: int, payload: bytes = b"", wait_resp: bool = True) -> None:
        """mt76x02u_mcu_send_msg [SRC] mt76x02_usb_mcu.c:109-125."""
        with self._lock:
            self._send_msg(cmd, payload, wait_resp)

    # ---- CMD_CALIBRATION_OP convenience -----------------------------
    def calibrate(self, cal_type: int, param: int) -> None:
        """Port of `mt76x02_mcu_calibrate` ([SRC] mt76x02_mcu.c:117-143).

        Sends `CMD_CALIBRATION_OP` with payload `<le32 type, le32 param>`,
        wait=True. The is_mt76x2e branch is mmio-only — never taken on USB.
        """
        from .constants import CMD_CALIBRATION_OP
        payload = struct.pack("<II", cal_type & 0xFFFFFFFF, param & 0xFFFFFFFF)
        self.send_msg(CMD_CALIBRATION_OP, payload, wait_resp=True)

    # ---- CMD_FUN_SET_OP convenience ---------------------------------
    def function_select(self, func: int, value: int) -> None:
        """Port of `mt76x02_mcu_function_select` — [SRC] mt76x02_mcu.c:82-99.

        Sends `CMD_FUN_SET_OP` with payload `<le32 func, le32 value>`.
        wait=False for Q_SELECT, True otherwise (per kernel:94).

        This is the FIRST MCU command Kali sends after MAC reset (Q_SELECT,
        value=1) — without it, the chip's MCU doesn't respond to subsequent
        commands. [WIRE] capture-2.pcap:423 payload `01000000 01000000`.
        """
        payload = struct.pack("<II", func & 0xFFFFFFFF, value & 0xFFFFFFFF)
        wait = func != Q_SELECT
        self.send_msg(CMD_FUN_SET_OP, payload, wait_resp=wait)

    # ---- CMD_RANDOM_WRITE / CMD_RANDOM_READ convenience --------------
    # Payload format for both is N×(u32 addr, u32 value) pairs. The wire
    # `addr` is always `base + reg` — kernel mt76x02u_mcu_{wr,rd}_rp line
    # `skb_put_le32(skb, base + data[i].reg)`. Callers pass logical regs
    # (e.g. MT_MAC_CSR0 = 0x1000) plus `base = MT_MCU_MEMMAP_WLAN`. For
    # READ the value field is ignored on send; the response carries
    # [base+reg, value] back.
    def random_write(
        self, base: int, reg_pairs: list[tuple[int, int]],
    ) -> None:
        """Write N (reg, value) pairs via CMD_RANDOM_WRITE.

        Chunks at MT_MCU_REG_PAIRS_PER_CMD (= MT_INBAND_PACKET_MAX_LEN / 8 = 24)
        pairs per command, matching kernel `mt76x02u_mcu_wr_rp`
        ([SRC] mt76x02_usb_mcu.c:132-163). Only the LAST chunk uses `wait_resp=true`
        (kernel: `cnt == n`); intermediate chunks fire-and-forget.

        Wire address = `base + reg` for each pair.
        """
        if not reg_pairs:
            return
        n = len(reg_pairs)
        i = 0
        while i < n:
            chunk = reg_pairs[i: i + MT_MCU_REG_PAIRS_PER_CMD]
            i += len(chunk)
            is_last = i == n
            payload = b"".join(
                struct.pack("<II", (base + reg) & 0xFFFFFFFF, val & 0xFFFFFFFF)
                for reg, val in chunk
            )
            self.send_msg(CMD_RANDOM_WRITE, payload, wait_resp=is_last)

    def random_read(self, base: int, regs: list[int]) -> list[int]:
        """mt76x02u_mcu_rd_rp [SRC] mt76x02_usb_mcu.c:165-205; values start at 0, as the callers' pairs."""
        if not regs:
            return []
        if len(regs) > MT_MCU_REG_PAIRS_PER_CMD:
            raise MCUError(f"random_read: {len(regs)} registers, -EINVAL")
        payload = b"".join(struct.pack("<II", (base + r) & 0xFFFFFFFF, 0) for r in regs)
        values = [0] * len(regs)
        with self._lock:
            self.rp = regs
            self.rp_values = values
            self.base = base
            try:
                self._send_msg(CMD_RANDOM_READ, payload, wait_resp=True)
            finally:
                self.rp = None
        return values
