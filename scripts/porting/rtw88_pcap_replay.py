"""Replay-diff engine for rtw88-FAMILY USB ports (the acceptance-gate core).

Reconstructs the exact ordered USB conversation a Realtek rtw88-family driver had
with the chip from a cold-boot capture (control reads/writes + bulk-OUT firmware
packets), then lets a port drive its bring-up against a transport that *replays
the chip's recorded read responses*. Because read-modify-writes see the real chip
values, the port must emit byte-identical writes and bulk packets or a divergence
is raised at the first mismatching op — verifying a milestone with NO hardware.

FAMILY-SPECIFIC: vendor register access is bRequest 0x05, the Realtek rtw88 USB
convention (RTL8814AU / RTL8821AU / RTL8812AU / RTL8822BU DKMS/PHYDM ports). It is NOT the convention for MT76 (MediaTek), ath9k_htc
(Atheros), or rt2x00 (Ralink RT2800/RT3070) — those ports must not reach for this
module. The bRequest, the submit/completion data-field layout, and the 0x40/0xC0
write/read direction split are all rtw88-USB-specific.

A chip's ``verify_pcap.py`` imports ``extract_ops``, ``ReplayTransport``,
``Divergence`` (and ``frame_epochs`` for per-channel window slicing) and supplies
its own capture dir, device address, frame window, start register, and the
per-milestone bring-up call sequence. Shared so every rtw88 port reuses one
engine instead of re-deriving the capture extraction.
"""
from __future__ import annotations

from array import array
from collections import Counter
from pathlib import Path

import usb.core
import usb_capture
from usb_capture import TransferType

RTW_VENDOR_REQ = 0x05  # rtw88-family vendor register access

# Errno the replay read() raises when the bulk-IN FIFO is drained. read_rx_burst
# (rtw88_base/rx_common.py) treats 110/10060 as "pipe idle" and returns None, the same as a
# real timeout, so the RX pump loop terminates instead of hanging. 110 (Linux ETIMEDOUT) is
# used verbatim rather than errno.ETIMEDOUT, which is 138 on Windows and would not match.
_BULK_IN_TIMEOUT_ERRNO = 110


def find_card_device(pcap: Path) -> int:
    """Device issuing the most Realtek vendor (bRequest 0x05) register transfers == the
    card. Auto-detected so a recipe never pins to a per-capture device number. Filters to
    vendor reads/writes (0x40/0xC0) so standard control traffic can't be mistaken for it."""
    counts: Counter = Counter()
    for record in usb_capture.read_usbmon_records(pcap):
        setup = record.setup
        if setup is not None and setup[0] in (0x40, 0xC0) and setup[1] == RTW_VENDOR_REQ:
            counts[record.device_address] += 1
    if not counts:
        raise SystemExit(f"no Realtek vendor (bRequest 0x05) traffic in {pcap.name}")
    return counts.most_common(1)[0][0]


def audit_coverage(pcap: Path, dev: int) -> bool:
    """Confront the COMPLETE card traffic so the replay can never be silently blind to an
    endpoint or transfer-type. Driver-constructed bytes (vendor control + bulk-OUT) are what
    we reproduce and verify; chip->host data (bulk-IN RX, interrupt-IN) is input we ignore.
    Any *other* channel the card uses would make a 100% PASS a lie -- this prints the full
    breakdown and returns False on any such blind spot."""
    seen: Counter = Counter()
    for record in usb_capture.read_usbmon_records(pcap):
        if record.device_address == dev:
            seen[(record.transfer_type, record.endpoint)] += 1
    print(f"  coverage audit (dev{dev}), packets incl. completions:")
    ok = True
    for (ttype, ep), n in sorted(seen.items()):
        is_in = bool(ep & 0x80)
        if ttype == TransferType.CONTROL:
            tag = "REPRODUCE  (control: vendor regs/FW; std enumeration is OS-level)"
        elif ttype == TransferType.BULK and not is_in:
            tag = "REPRODUCE  (bulk-OUT: FW/TX)"
        elif ttype == TransferType.BULK and is_in:
            tag = "input only (bulk-IN RX, chip->host)"
        else:
            tag = f"** BLIND SPOT: {ttype.name.lower()} {'IN' if is_in else 'OUT'} -- driver may use this **"
            ok = False
        print(f"     {ttype.name.lower():9} ep {f'0x{ep:02x}':>4}  {n:>7}  {tag}")
    if not ok:
        print("  !! the card uses a channel the replay does NOT reproduce -- investigate "
              "before trusting any PASS")
    return ok


def frame_epochs(pcap: Path):
    """(frame_numbers, epochs) across the whole pcap, monotonic — for the
    epoch->frame bisect that per-channel slicing keys off iw.log timestamps."""
    nums, eps = [], []
    for record in usb_capture.read_usbmon_records(pcap):
        nums.append(record.frame_number)
        eps.append(record.timestamp)
    return nums, eps


def extract_ops(pcap: Path, dev: int, window=None, start_addr=None):
    """Ordered list of {'kind','addr','width','value'|'data','frame'} ops within
    ``window`` (an inclusive (first_frame, last_frame) range; None = the whole capture).

    Vendor register access is bRequest 0x05 (RTW_VENDOR_REQ); bmRequestType 0x40 = write
    (value on the submit), 0xC0 = read (value on its completion). Bulk-OUT data is on the
    submit. A read sits at its completion, after any bulk-OUT submitted while it was in flight;
    its ``frame`` is the submit's.

    With ``start_addr`` set, the op list is trimmed to begin at the first op
    touching that register (skipping any open-time preamble). Left None, the window
    is returned verbatim — e.g. per-channel tune diffs that must surface a stray
    pre/post step as the first divergence rather than silently skipping it.
    """
    ops = []
    pending_reads: dict[int, dict] = {}
    for record in usb_capture.read_usbmon_records(pcap):
        if record.device_address != dev:
            continue
        if window is not None and not window[0] <= record.frame_number <= window[1]:
            continue
        if record.event_type == "C":
            read = pending_reads.pop(record.urb_id, None)
            if read is not None:
                read["value"] = int.from_bytes(record.data, "little")
                ops.append(read)
        elif record.transfer_type == TransferType.BULK and not record.endpoint & 0x80:
            ops.append({"kind": "B", "data": record.data, "frame": record.frame_number})
        elif record.transfer_type == TransferType.CONTROL and record.setup[1] == RTW_VENDOR_REQ:
            addr = int.from_bytes(record.setup[2:4], "little")
            width = int.from_bytes(record.setup[6:8], "little")
            if record.setup[0] == 0x40:
                ops.append({"kind": "W", "addr": addr, "width": width,
                            "value": int.from_bytes(record.data, "little"), "frame": record.frame_number})
            elif record.setup[0] == 0xC0:
                pending_reads[record.urb_id] = {"kind": "R", "addr": addr, "width": width,
                                                "frame": record.frame_number}

    if start_addr is None:
        return ops
    for i, o in enumerate(ops):
        if o.get("addr") == start_addr:
            return ops[i:]
    raise SystemExit(f"start register 0x{start_addr:04x} not found in {pcap.name}")


class Divergence(AssertionError):
    pass


class ReplayTransport:
    """Walks the pcap op list; reads return recorded chip values, writes/bulk are
    checked against the wire. Any mismatch raises Divergence with the diverging op.

    Drop-in for a chip transport's read8/16/32 + write8/16/32 + bulk_out surface,
    so the port's bring-up functions run unchanged against the replay."""

    def __init__(self, ops):
        self.ops = ops
        self.i = 0
        # Optional interleave hook(addr): drains an independent async producer's ops that the
        # wire splices into the current handler (e.g. the LED-blink timer firing mid-tune/mid-IQK).
        # Default None -> no effect. Called before each register op with the addr the port wants;
        # the hook must skip its own producer's addr so it stays non-recursive.
        self.interleave = None

    def _next(self, want):
        if self.i >= len(self.ops):
            raise Divergence(f"port emitted extra {want} past end of capture")
        op = self.ops[self.i]
        self.i += 1
        return op

    def _read(self, addr, width):
        if self.interleave is not None:
            self.interleave(addr)
        op = self._next(f"read(0x{addr:04x}/{width})")
        if op["kind"] != "R" or op["addr"] != addr or op["width"] != width:
            raise Divergence(
                f"op#{self.i - 1} frame {op['frame']}: port read "
                f"0x{addr:04x}/{width}, capture has {self._fmt(op)}")
        return op["value"]

    def _write(self, addr, width, value):
        if self.interleave is not None:
            self.interleave(addr)
        op = self._next(f"write(0x{addr:04x}/{width})")
        if (op["kind"] != "W" or op["addr"] != addr or op["width"] != width
                or op["value"] != value):
            raise Divergence(
                f"op#{self.i - 1} frame {op['frame']}: port wrote "
                f"0x{addr:04x}/{width}=0x{value:0{width * 2}x}, "
                f"capture has {self._fmt(op)}")

    @staticmethod
    def _fmt(op):
        if op["kind"] == "B":
            return f"bulk[{len(op['data'])}B]"
        return (f"{op['kind']} 0x{op['addr']:04x}/{op['width']}"
                f"=0x{op['value']:0{op['width'] * 2}x}")

    def read8(self, a):
        return self._read(a, 1)

    def read16(self, a):
        return self._read(a, 2)

    def read32(self, a):
        return self._read(a, 4)

    def write8(self, a, v):
        self._write(a, 1, v & 0xFF)
        return True

    def write16(self, a, v):
        self._write(a, 2, v & 0xFFFF)
        return True

    def write32(self, a, v):
        self._write(a, 4, v & 0xFFFFFFFF)
        return True

    def writeN(self, addr, data):
        """Arbitrary-length control write (e.g. the 196/8-byte FW page chunks).
        Checked byte-for-byte against the recorded wide write at this position."""
        data = bytes(data)
        op = self._next(f"writeN(0x{addr:04x}/{len(data)})")
        if op["kind"] != "W" or op["addr"] != addr or op["width"] != len(data):
            raise Divergence(
                f"op#{self.i - 1} frame {op['frame']}: port wrote "
                f"0x{addr:04x}/{len(data)}B, capture has {self._fmt(op)}")
        cap = op["value"].to_bytes(op["width"], "little")
        if data != cap:
            diff = next((j for j in range(len(data)) if data[j] != cap[j]), len(data))
            raise Divergence(
                f"op#{self.i - 1} frame {op['frame']}: writeN payload differs at "
                f"byte {diff} (0x{addr:04x}, {len(data)}B)")
        return True

    def write_block(self, addr, data):
        """Alias for writeN: the rtl8xxxu transports (8188eus) name the wide
        control write ``write_block`` where rtw88 names it ``writeN`` -- same op on the
        wire. Lets those ports' FW-page uploads replay against this transport unchanged."""
        return self.writeN(addr, data)

    def bulk_out(self, data):
        op = self._next(f"bulk[{len(data)}B]")
        if op["kind"] != "B":
            raise Divergence(
                f"op#{self.i - 1} frame {op['frame']}: port sent bulk[{len(data)}B], "
                f"capture has {self._fmt(op)}")
        if bytes(data) != op["data"]:
            n = min(len(data), len(op["data"]))
            diff = next((j for j in range(n) if data[j] != op["data"][j]), n)
            raise Divergence(
                f"op#{self.i - 1} frame {op['frame']}: bulk payload differs at "
                f"byte {diff} (len port={len(data)} cap={len(op['data'])})")


# ======================================================================
# Device-level replay (ctrl_transfer layer)
# ======================================================================
# ``ReplayTransport`` above REIMPLEMENTS read8/write8/... and so cannot replay a
# port whose helper reaches past the transport surface into ``t.dev.ctrl_transfer``
# directly -- which the rtl8225 RF SPI 8051 fast path does (wValue=RF-addr,
# wIndex=0x8225). ``ReplayDevice`` instead replays at the ``ctrl_transfer`` layer:
# the REAL chip transport (RTL8187Transport) drives it unchanged, so every helper
# -- register read8/16/32, the EEPROM_CMD 93cx6 bit-bang, the RF bit-bang reads, AND
# the 8051 fast-path write -- replays with zero reimplementation. This is the Realtek
# analogue of ``rt2x00_pcap_replay.ReplayDevice``.
#
# Pair with ``extract_ctrl_ops`` (NOT ``extract_ops``): its ops carry the page
# (wIndex) and are urb-id paired, so ``configure_filter``'s async ``iowrite32_async``
# (overlapping submit/completion) cannot mis-pair a following read's value.

def extract_ctrl_ops(pcap: Path, dev: int, window=None, start=None):
    """Device-level (ctrl_transfer) vendor-0x05 control op stream for ``dev``.

    Each op is ``{dir:'IN'|'OUT', breq, wval(=addr), widx(=page), width(=wLength),
    data, frame}``. Write data is on the submit; a read's value arrives on the completion
    bearing the same URB id (the rtl8187 ``configure_filter`` uses ``iowrite32_async``, so
    submit/completion are not strictly adjacent).

    Control-only: bulk-OUT TX (aireplay's injected frames on a hard-MAC card) is out of
    the bring-up gate and byte-diffed separately. ``window`` = inclusive
    (first_frame, last_frame). ``start`` = a predicate ``op -> bool``; the stream is
    trimmed to begin at the first matching op.
    """
    ops: list[dict] = []
    for usb_op in usb_capture.pair_submits_with_completions(usb_capture.read_usbmon_records(pcap)):
        if usb_op.device_address != dev or usb_op.transfer_type != TransferType.CONTROL:
            continue
        if window is not None and not window[0] <= usb_op.frame_number <= window[1]:
            continue
        if usb_op.request_type not in (0x40, 0xC0) or usb_op.request != RTW_VENDOR_REQ:
            continue
        ops.append({"dir": "IN" if usb_op.request_type == 0xC0 else "OUT", "breq": usb_op.request,
                    "wval": usb_op.value, "widx": usb_op.index, "width": usb_op.length,
                    "data": usb_op.data, "frame": usb_op.frame_number})

    if start is not None:
        for i, o in enumerate(ops):
            if start(o):
                return ops[i:]
        raise SystemExit(f"start anchor not found in {pcap.name}")
    return ops


def extract_bulk_out_ops(pcap: Path, dev: int, window=None):
    """Ordered bulk-OUT submit ops for ``dev`` (the FW/TX packets the host sends).

    Each op is ``{dir:'BULK', data, endpoint, frame}``. Merge these with ``extract_ctrl_ops`` by
    frame number (see ``merge_ops_by_frame``) to replay a download that interleaves vendor
    register writes (the iDDMA setup) with bulk FW packets against one ``ReplayDevice``.
    ``window`` = inclusive (first_frame, last_frame)."""
    ops = []
    for usb_op in usb_capture.pair_submits_with_completions(usb_capture.read_usbmon_records(pcap)):
        if (usb_op.device_address != dev or usb_op.transfer_type != TransferType.BULK
                or usb_op.is_in or not usb_op.data):
            continue
        if window is not None and not window[0] <= usb_op.frame_number <= window[1]:
            continue
        ops.append({"dir": "BULK", "data": usb_op.data, "endpoint": usb_op.endpoint,
                    "frame": usb_op.frame_number})
    return ops


def extract_bulk_in_ops(pcap: Path, dev: int, window=None) -> list[bytes]:
    """Ordered device->host bulk-IN completion payloads for ``dev`` (the recorded RX stream).

    Each entry is the raw bytes of one bulk-IN completion on the RX endpoint (0x84): a 24-byte
    rtw88 ``rx_pkt_desc`` followed by the received 802.11 frame, OR an in-band C2H firmware
    event (rtw88 flags C2H via a bit in the same ``rx_pkt_desc``, so C2H rides this endpoint,
    not a separate one). This is chip->host INPUT the port consumes through ``dev.read`` in
    ``read_rx_burst``, not host output verified against the wire, so it is returned as a plain
    ordered list -- the rtw88 mirror of the mt76 engines' ``responses``. ``ReplayDevice.read``
    serves it as a FIFO in capture order, decoupled from the OUT/ctrl positional cursor (the RX
    stream is asynchronous, never lockstep with the host ops). ``window`` = inclusive
    (first_frame, last_frame), on the completion's frame.
    """
    responses: list[bytes] = []
    for usb_op in usb_capture.pair_submits_with_completions(usb_capture.read_usbmon_records(pcap)):
        if (usb_op.device_address != dev or usb_op.transfer_type != TransferType.BULK
                or not usb_op.is_in or not usb_op.data):
            continue
        if window is not None and not window[0] <= usb_op.frame_number <= window[1]:
            continue
        responses.append(usb_op.data)
    return responses


def merge_ops_by_frame(*op_lists):
    """Stable-merge control and bulk op lists into one frame-ordered stream. The driver is
    synchronous (one transfer per frame), so frame order is wire order; a stable sort keeps
    a control op ahead of a bulk op sharing the (never-colliding) submit frame."""
    return sorted((o for lst in op_lists for o in lst), key=lambda o: o["frame"])


class ReplayDevice:
    """A fake ``usb.core.Device`` whose ``ctrl_transfer`` walks the recorded control op
    stream, returning recorded read bytes and byte-checking writes. The real chip
    transport drives it, so the whole transport surface (and the 8051 fast path's direct
    ``t.dev.ctrl_transfer``) replays unchanged. First mismatch raises ``Divergence``.

    ``write`` consumes a bulk-OUT op so a merged ctrl+bulk stream (FW download) replays:
    register writes go through ``ctrl_transfer``, FW packets through ``write``, both popping
    the same cursor in frame order.

    ``responses`` (optional) is the recorded bulk-IN RX stream from ``extract_bulk_in_ops``.
    ``read`` serves it as a separate FIFO so a port that drives ``read_rx_burst`` past the
    OUT frontier receives the captured RX descriptors + frames (and in-band C2H events). It is
    decoupled from the OUT/ctrl cursor and never advances ``self.i``; leaving it None keeps the
    prior behavior exactly (a capture with no extracted RX ops replays as before)."""

    def __init__(self, ops, responses=None):
        self.ops = ops
        self.i = 0
        self.responses = list(responses) if responses else []
        self.resp_i = 0        # bulk-IN FIFO cursor, independent of the OUT cursor self.i
        self._diverged = None   # first Divergence, re-raised on later calls (finally-blocks
        #                         in the port would otherwise cascade and mask the real op)

    def _diverge(self, msg: str):
        self._diverged = Divergence(msg)
        raise self._diverged

    def _next(self) -> dict:
        if self._diverged is not None:
            raise self._diverged
        if self.i >= len(self.ops):
            self._diverge("port issued a transfer past the end of the capture")
        op = self.ops[self.i]
        self.i += 1
        return op

    @staticmethod
    def _fmt(op: dict) -> str:
        if op.get("dir") == "BULK":
            return f"BULK[{len(op['data'])}B] @f{op['frame']}"
        d = op.get("data", b"")
        body = (f"=0x{int.from_bytes(d, 'little'):0{max(len(d) * 2, 2)}x}" if d
                else " (no data)")
        return (f"{op['dir']} 0x{op['wval']:04x}/pg{op['widx']:04x}/{op['width']}"
                f"{body} @f{op['frame']}")

    def write(self, endpoint, data, timeout=None):
        """Bulk-OUT (the transport's ``bulk_out``): byte-check the FW/TX packet."""
        op = self._next()
        if op.get("dir") != "BULK":
            self._diverge(
                f"op#{self.i - 1}: port sent bulk[{len(data)}B], capture has {self._fmt(op)}")
        payload = bytes(data)
        if op["data"] != payload:
            n = min(len(payload), len(op["data"]))
            diff = next((j for j in range(n) if payload[j] != op["data"][j]), n)
            self._diverge(
                f"op#{self.i - 1} bulk payload differs at byte {diff} "
                f"(len port={len(payload)} cap={len(op['data'])}) @f{op['frame']}")
        return len(payload)

    def read(self, endpoint, size_or_buffer, timeout=None):
        """Bulk-IN (the driver's ``dev.read`` inside ``read_rx_burst``): pop the next recorded
        device->host completion for the RX endpoint as a FIFO in capture order -- a 24-byte
        rx_pkt_desc + frame, or an in-band C2H event. Matches pyusb's ``Device.read`` signature
        and returns an ``array('B')`` the way pyusb does; the driver does ``bytes(data)`` on it.

        Decoupled from the OUT/ctrl cursor (RX is asynchronous, not lockstep with the host ops),
        like the mt76 engines' response FIFO. When the FIFO is drained, raise a timeout
        ``USBError`` so ``read_rx_burst`` returns None the same way a real idle pipe does -- the
        RX pump loop then terminates cleanly instead of hanging or crashing on empty."""
        if self.resp_i >= len(self.responses):
            raise usb.core.USBError("replay bulk-IN FIFO drained (timeout)",
                                    errno=_BULK_IN_TIMEOUT_ERRNO)
        payload = self.responses[self.resp_i]
        self.resp_i += 1
        return array("B", payload)

    def ctrl_transfer(self, bmRequestType, bRequest, wValue, wIndex,
                      data_or_wLength, timeout=None):
        op = self._next()
        if op.get("dir") == "BULK":
            exp = "IN" if (bmRequestType & 0x80) else "OUT"
            self._diverge(
                f"op#{self.i - 1}: port issued ctrl {exp} 0x{wValue:04x}, "
                f"capture has {self._fmt(op)}")
        is_in = bool(bmRequestType & 0x80)
        exp = "IN" if is_in else "OUT"
        if (op["dir"] != exp or op["breq"] != bRequest
                or op["wval"] != wValue or op["widx"] != wIndex):
            want = f"{exp} req{bRequest} 0x{wValue:04x}/pg{wIndex:04x}"
            self._diverge(
                f"op#{self.i - 1}: port issued {want}, capture has {self._fmt(op)}")
        if is_in:
            if op["width"] != data_or_wLength:
                self._diverge(
                    f"op#{self.i - 1} read 0x{wValue:04x}: port wants {data_or_wLength}B, "
                    f"capture has {op['width']}B @f{op['frame']}")
            return op["data"]                      # bytes; transport does bytes(data)[...]
        payload = bytes(data_or_wLength) if data_or_wLength else b""
        if op["data"] != payload:
            self._diverge(
                f"op#{self.i - 1} write 0x{wValue:04x}/pg{wIndex:04x}: port "
                f"{payload.hex() or '(no data)'} != capture {op['data'].hex() or '(no data)'} "
                f"@f{op['frame']}")
        return len(payload)
