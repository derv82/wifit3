"""Replay-diff engine for rt2x00-FAMILY USB ports (Ralink RT2500USB / RT2800USB).

Reconstructs the ordered USB conversation a Ralink rt2x00 driver had with the chip from a
cold-boot capture, then lets a port drive its bring-up against a transport that replays the
chip's recorded reads -- so read-modify-writes see the real values and the port must emit
byte-identical writes or a Divergence is raised at the first mismatch. No hardware.

FAMILY-SPECIFIC wire format (rt2x00usb, NOT Realtek's bRequest 0x05 / addr-in-wValue):

    bRequest 6 = USB_MULTI_WRITE, 7 = USB_MULTI_READ  -- the register access
    bRequest 9 = USB_EEPROM_READ (one-shot, wValue=wIndex=0)
    bRequest 1 = USB_DEVICE_MODE, 2 = USB_SINGLE_WRITE -- no data; value rides in wValue
    bmRequestType 0x40 = OUT/write (data on the submit), 0xC0 = IN/read (data on completion)
    register ADDRESS goes in wIndex (wValue is 0 for register access)

Unlike the Realtek ReplayTransport (which reimplements read8/write8/...), this replays at
the ctrl_transfer layer: ``ReplayDevice`` is a fake usb.core.Device whose ``ctrl_transfer``
walks the recorded ops. The REAL chip transport (RT2500USBTransport / RT3572Transport)
then drives it unchanged, so every helper -- regbusy_read, set_state's poll loop,
write*_mask, read_eeprom, the single-writes -- replays with zero reimplementation.

A chip's ``verify_pcap.py`` imports ``find_card_device``, ``extract_ops``,
``audit_coverage``, ``ReplayDevice`` and ``Divergence``, then constructs the real transport
around a ReplayDevice and drives its per-milestone bring-up call sequence.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

import usb_capture
from usb_capture import TransferType

REQ_MULTI_WRITE = 6
REQ_MULTI_READ = 7
REQ_EEPROM_READ = 9
TX_STA_FIFO = 0x1718    # rt2800.h:1931


def find_card_device(pcap: Path) -> int:
    """Device issuing the most rt2x00 register transfers (bRequest 6/7) == the card.
    Auto-detected so the harness never pins to a per-capture device number."""
    counts: Counter = Counter()
    for record in usb_capture.read_usbmon_records(pcap):
        setup = record.setup
        if (setup is not None and setup[0] in (0x40, 0xC0)
                and setup[1] in (REQ_MULTI_WRITE, REQ_MULTI_READ)):
            counts[record.device_address] += 1
    if not counts:
        raise SystemExit(f"no rt2x00 (bRequest 6/7) traffic in {pcap.name}")
    return counts.most_common(1)[0][0]


def interface_endpoints(pcap: Path, dev: int) -> list[SimpleNamespace]:
    """Interface 0 altsetting 0's endpoint descriptors, in descriptor order, from the card's
    GET_DESCRIPTOR(CONFIGURATION) completion in the capture."""
    for usb_op in usb_capture.pair_submits_with_completions(usb_capture.read_usbmon_records(pcap)):
        if (usb_op.device_address != dev or usb_op.transfer_type != TransferType.CONTROL
                or usb_op.request_type != 0x80 or usb_op.request != 6      # GET_DESCRIPTOR
                or usb_op.value >> 8 != 2):                                  # CONFIGURATION
            continue
        blob = usb_op.data
        endpoints: list[SimpleNamespace] = []
        in_interface_0 = False
        i = 0
        while i + 2 <= len(blob) and blob[i]:
            if blob[i + 1] == 4 and i + 4 <= len(blob):                        # INTERFACE
                in_interface_0 = blob[i + 2] == 0 and blob[i + 3] == 0
            elif blob[i + 1] == 5 and in_interface_0 and i + 7 <= len(blob):  # ENDPOINT
                endpoints.append(SimpleNamespace(
                    bEndpointAddress=blob[i + 2], bmAttributes=blob[i + 3],
                    wMaxPacketSize=int.from_bytes(blob[i + 4:i + 6], "little")))
            i += blob[i]
        if endpoints:
            return endpoints
    raise SystemExit(f"no GET_DESCRIPTOR(CONFIGURATION) with interface 0 endpoints for dev{dev} in {pcap.name}")


def audit_coverage(pcap: Path, dev: int) -> bool:
    """Confront ALL of the card's traffic so the replay can't be silently blind to a
    channel. Control (vendor regs + EEPROM + FW chunks) is what we reproduce; bulk-IN is
    RX input we ignore; anything else is a blind spot worth investigating before a PASS."""
    seen: Counter = Counter()
    for record in usb_capture.read_usbmon_records(pcap):
        if record.device_address == dev:
            seen[(record.transfer_type, record.endpoint)] += 1
    print(f"  coverage audit (dev{dev}):")
    ok = True
    for (ttype, ep), n in sorted(seen.items()):
        is_in = bool(ep & 0x80)
        if ttype == TransferType.CONTROL:
            tag = "REPRODUCE  (control: vendor regs + EEPROM + FW chunks)"
        elif ttype == TransferType.BULK and is_in:
            tag = "input only (bulk-IN RX, chip->host)"
        elif ttype == TransferType.BULK and not is_in:
            tag = "bulk-OUT TX URBs: compared only if the chip script rebuilds them"
        else:
            tag = f"** BLIND SPOT: {ttype.name.lower()} {'IN' if is_in else 'OUT'} **"
            ok = False
        print(f"     {ttype.name.lower():9} ep {f'0x{ep:02x}':>4}  {n:>7}  {tag}")
    return ok


def extract_ops(pcap: Path, dev: int, window=None, start=None) -> list[dict]:
    """Ordered vendor control ops for the card. Each op is one ctrl_transfer dict:
    ``{dir, breq, wval, addr (=wIndex), width (=wLength), data, frame}``.

    Vendor requests are bmRequestType 0x40 (OUT, data from the submit) / 0xC0 (IN, data
    from the completion); standard requests (GET_DESCRIPTOR is bRequest 6, same number as
    USB_MULTI_WRITE, but bmRequestType 0x80) are skipped. No-data single ops carry their
    value in ``wval`` and have ``width`` 0. ``frame`` is the submit's frame.

    ``window`` = inclusive (first_frame, last_frame). ``start`` = a predicate
    ``op -> bool``; the stream is trimmed to begin at the first matching op (skipping any
    enumeration/preamble before the milestone of interest).
    """
    ops: list[dict] = []
    for usb_op in usb_capture.pair_submits_with_completions(usb_capture.read_usbmon_records(pcap)):
        if usb_op.device_address != dev or usb_op.transfer_type != TransferType.CONTROL:
            continue
        if window and not window[0] <= usb_op.frame_number <= window[1]:
            continue
        if usb_op.request_type not in (0x40, 0xC0):
            continue
        ops.append({"dir": "IN" if usb_op.request_type == 0xC0 else "OUT",
                    "breq": usb_op.request, "wval": usb_op.value, "addr": usb_op.index,
                    "width": usb_op.length, "data": usb_op.data, "frame": usb_op.frame_number})

    if start is not None:
        for i, o in enumerate(ops):
            if start(o):
                return ops[i:]
        raise SystemExit(f"start anchor not found in {pcap.name}")
    return ops


def extract_bulk_out(pcap: Path, dev: int) -> list[dict]:
    """Ordered bulk-OUT submissions (host->chip TX frames) for the card. Each op is
    ``{ep, data (bytes), frame}``: the TX descriptor + 802.11 + pad payload the driver
    wrote to a bulk-OUT endpoint, for ``ReplayDevice.write`` to byte-diff."""
    out = []
    for usb_op in usb_capture.pair_submits_with_completions(usb_capture.read_usbmon_records(pcap)):
        if (usb_op.device_address == dev and usb_op.transfer_type == TransferType.BULK
                and not usb_op.is_in and usb_op.data):
            out.append({"ep": usb_op.endpoint, "data": usb_op.data, "frame": usb_op.frame_number})
    return out


def frame_epochs(pcap: Path) -> tuple[list[int], list[float]]:
    """(frame_numbers, epochs) across the whole pcap, for mapping a frame to a main.log step."""
    nums, eps = [], []
    for record in usb_capture.read_usbmon_records(pcap):
        nums.append(record.frame_number)
        eps.append(record.timestamp)
    return nums, eps


class Divergence(AssertionError):
    pass


class ReplayDevice:
    """A fake usb.core.Device: ``ctrl_transfer`` walks the recorded op stream, returning
    recorded read bytes and byte-checking writes. The real chip transport drives it, so
    the whole transport surface replays unchanged. First mismatch raises Divergence; the
    cursor stays on the mismatched op, and the first Divergence is kept in ``divergence``
    and re-raised on every later transfer, so a port that catches it cannot walk on.

    ``absorb(ops, i) -> (name, n) | None`` names a run of ``n`` capture ops at ``i`` that
    no port call produces (async kernel work matched by its signature). It is tried at the
    cursor when a port transfer doesn't match the op there, and on ``drain()``; absorbed ops
    are counted per name.

    ``write`` byte-diffs each port bulk-OUT against ``tx_urbs`` (``extract_bulk_out``) in
    order, endpoint included, on its own cursor ``tx_i``."""

    def __init__(self, ops: list[dict], absorb=None, tx_urbs: list[dict] | None = None):
        self.ops = ops
        self.i = 0
        self.matched = 0
        self.absorb = absorb
        self.waived_hits: Counter = Counter()
        self.waived_ops: Counter = Counter()
        self.divergence: Divergence | None = None
        self.tx_urbs = tx_urbs or []
        self.tx_i = 0

    def drain(self) -> None:
        while self.absorb is not None and self.i < len(self.ops):
            hit = self.absorb(self.ops, self.i)
            if hit is None:
                return
            name, n = hit
            self.waived_hits[name] += 1
            self.waived_ops[name] += n
            self.i += n

    @staticmethod
    def _fmt(op: dict) -> str:
        d = op.get("data", b"")
        body = (f"=0x{int.from_bytes(d, 'little'):0{max(len(d) * 2, 2)}x}" if d
                else f" wVal=0x{op['wval']:04x}")
        return f"{op['dir']} req{op['breq']} 0x{op['addr']:04x}{body} @f{op['frame']}"

    def _diverge(self, message: str) -> Divergence:
        self.divergence = Divergence(message)
        return self.divergence

    def ctrl_transfer(self, bmRequestType, bRequest, wValue, wIndex,
                      data_or_wLength, timeout=None):
        if self.divergence is not None:
            raise self.divergence
        is_in = bool(bmRequestType & 0x80)
        exp = "IN" if is_in else "OUT"
        if self.i >= len(self.ops) or (self.ops[self.i]["dir"], self.ops[self.i]["breq"],
                                       self.ops[self.i]["wval"], self.ops[self.i]["addr"]) \
                != (exp, bRequest, wValue, wIndex):
            self.drain()
        want = f"{exp} req{bRequest} 0x{wIndex:04x} wVal=0x{wValue:04x}"
        if self.i >= len(self.ops):
            raise self._diverge(f"port issued {want} past the end of the capture")
        op = self.ops[self.i]
        if (op["dir"] != exp or op["breq"] != bRequest
                or op["wval"] != wValue or op["addr"] != wIndex):
            raise self._diverge(f"port issued {want}, capture has {self._fmt(op)}")
        if is_in:
            if op["width"] != data_or_wLength:
                raise self._diverge(
                    f"read 0x{wIndex:04x}: port wants {data_or_wLength}B, capture has "
                    f"{op['width']}B @f{op['frame']}")
            self.i += 1
            self.matched += 1
            return op["data"]                    # bytes; transport does bytes(data)[...]
        payload = bytes(data_or_wLength) if data_or_wLength else b""
        if op["data"] != payload:
            raise self._diverge(
                f"write 0x{wIndex:04x}: port {payload.hex() or '(no data)'} != capture "
                f"{op['data'].hex() or '(no data)'} @f{op['frame']}")
        self.i += 1
        self.matched += 1
        return len(payload)

    def write(self, endpoint, data, timeout=None):
        if self.divergence is not None:
            raise self.divergence
        payload = bytes(data)
        if self.tx_i >= len(self.tx_urbs):
            raise self._diverge(f"port bulk-OUT ep 0x{endpoint:02x} {len(payload)}B past the "
                                "capture's last bulk-OUT URB")
        urb = self.tx_urbs[self.tx_i]
        if urb["ep"] != endpoint or urb["data"] != payload:
            k = next((n for n, (a, b) in enumerate(zip(payload, urb["data"])) if a != b),
                     min(len(payload), len(urb["data"])))
            raise self._diverge(
                f"bulk-OUT @f{urb['frame']}: port ep 0x{endpoint:02x} {len(payload)}B != capture "
                f"ep 0x{urb['ep']:02x} {len(urb['data'])}B; first differing byte {k}: port "
                f"{payload[k:k + 8].hex() or '(end)'} capture {urb['data'][k:k + 8].hex() or '(end)'}")
        self.tx_i += 1
        return len(payload)


@dataclass(frozen=True)
class Waiver:
    name: str
    reason: str
    match: Callable[[list[dict], int], int]


def _tx_status_read(ops: list[dict], i: int) -> int:
    o = ops[i]
    return 1 if o["dir"] == "IN" and o["breq"] == REQ_MULTI_READ and o["addr"] == TX_STA_FIFO else 0


TX_STATUS_READ = Waiver(
    "TX status read",
    "IN TX_STA_FIFO: rt2800usb's txstatus hrtimer after each TX URB "
    "(rt2800usb.c:143-170); wifit3 reads no TX status.",
    _tx_status_read)


TXINFO_W0_USB_DMA_TX_PKT_LEN = 0x0000FFFF   # rt2800usb.h:46
TXWI_W1_ACK = 0x00000001                    # rt2800.h:3110
TXWI_W1_MPDU_TOTAL_BYTE_COUNT = 0x0FFF0000  # rt2800.h:3114

INJECTOR_NOACK_WAIVER = (
    "TXWI ACK of an injector NOACK frame",
    "wont-fix.md \"No per-frame no-ACK\". The injector's radiotap TX_FLAGS NOACK sets "
    "IEEE80211_TX_CTL_NO_ACK (mac80211 tx.c:2157-2158), so the C leaves ENTRY_TXD_ACK clear "
    "(rt2x00queue.c:406-407) and writes TXWI_W1_ACK 0 (rt2800lib.c:828-829); the port sets ACK "
    "for a unicast addr1. Accepted only as that bit: wire ACK 0, port ACK 1, unicast addr1.")


def captured_mpdu(urb: dict) -> bytes:
    """The 802.11 frame in a captured rt2800usb TX URB: TXINFO pkt_len minus the padded MPDU is
    the TXWI."""
    d = urb["data"]
    pkt_len = int.from_bytes(d[0:4], "little") & TXINFO_W0_USB_DMA_TX_PKT_LEN
    mpdu_len = (int.from_bytes(d[8:12], "little") & TXWI_W1_MPDU_TOTAL_BYTE_COUNT) >> 16
    start = 4 + pkt_len - ((mpdu_len + 3) & ~3)
    return d[start:start + mpdu_len]


class Rt2800ReplayDevice(ReplayDevice):
    """Clears the port's TXWI_W1_ACK where INJECTOR_NOACK_WAIVER applies, then byte-diffs."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.injector_noack_waived = 0

    def write(self, endpoint, data, timeout=None):
        payload = bytes(data)
        if self.divergence is None and self.tx_i < len(self.tx_urbs):
            urb = self.tx_urbs[self.tx_i]
            port_w1 = int.from_bytes(payload[8:12], "little")
            wire_w1 = int.from_bytes(urb["data"][8:12], "little")
            addr1 = captured_mpdu(urb)[4:10]
            if (port_w1 & TXWI_W1_ACK and not wire_w1 & TXWI_W1_ACK
                    and len(addr1) == 6 and not addr1[0] & 0x01):
                payload = (payload[:8] + (port_w1 & ~TXWI_W1_ACK).to_bytes(4, "little")
                           + payload[12:])
                self.injector_noack_waived += 1
        return super().write(endpoint, payload, timeout)


class RxReaderStub:
    """The RX reader thread would race the cursor; captured bulk-IN is not served to it."""

    def __init__(self, *args, **kwargs):
        pass

    def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass
