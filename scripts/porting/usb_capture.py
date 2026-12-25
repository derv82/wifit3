"""usbmon capture reader: pcap / pcapng file -> USB ops (submit and completion paired)."""
from __future__ import annotations

import enum
import struct
from dataclasses import dataclass
from pathlib import Path

PCAPNG_SECTION_HEADER = 0x0A0D0D0A
PCAPNG_INTERFACE_DESCRIPTION = 0x00000001
PCAPNG_SIMPLE_PACKET = 0x00000003
PCAPNG_ENHANCED_PACKET = 0x00000006
PCAP_MAGIC_MICROSECONDS = 0xA1B2C3D4
PCAP_MAGIC_NANOSECONDS = 0xA1B23C4D

LINKTYPE_USB_LINUX = 189
LINKTYPE_USB_LINUX_MMAPPED = 220

USB_REQ_GET_DESCRIPTOR = 0x06
USB_DT_CONFIG = 0x02
USB_DT_INTERFACE = 0x04
USB_DT_ENDPOINT = 0x05

USBMON_HEADER = struct.Struct("<QBBBBHbbqiiII8s")
USBMON_MMAPPED_TAIL = struct.Struct("<iiII")
ISO_DESCRIPTOR_SIZE = 16


class TransferType(enum.IntEnum):
    ISOCHRONOUS = 0
    INTERRUPT = 1
    CONTROL = 2
    BULK = 3


@dataclass(frozen=True)
class UsbOp:
    """One URB. ``data`` is the OUT payload (from the submit) or the IN payload (from the completion).
    ``frame_number`` is the completion's for bulk / interrupt IN, the submit's otherwise."""
    frame_number: int
    bus: int
    device_address: int
    endpoint: int
    transfer_type: TransferType
    setup: bytes | None
    data: bytes
    status: int

    @property
    def is_in(self) -> bool:
        return bool(self.endpoint & 0x80)

    @property
    def request_type(self) -> int:
        assert self.setup is not None
        return self.setup[0]

    @property
    def request(self) -> int:
        assert self.setup is not None
        return self.setup[1]

    @property
    def value(self) -> int:
        assert self.setup is not None
        return int.from_bytes(self.setup[2:4], "little")

    @property
    def index(self) -> int:
        assert self.setup is not None
        return int.from_bytes(self.setup[4:6], "little")

    @property
    def length(self) -> int:
        assert self.setup is not None
        return int.from_bytes(self.setup[6:8], "little")


@dataclass(frozen=True)
class EndpointDescriptor:
    bEndpointAddress: int
    bmAttributes: int
    wMaxPacketSize: int


@dataclass(frozen=True)
class InterfaceDescriptor:
    bInterfaceNumber: int
    bAlternateSetting: int
    bInterfaceClass: int
    endpoints: list[EndpointDescriptor]


@dataclass(frozen=True)
class UsbmonRecord:
    """One usbmon event; ``timestamp`` is seconds since the epoch."""
    frame_number: int
    urb_id: int
    event_type: str
    transfer_type: TransferType
    endpoint: int
    device_address: int
    bus: int
    setup: bytes | None
    data: bytes
    status: int
    timestamp: float


def read_usbmon_records(path: Path) -> list[UsbmonRecord]:
    raw = path.read_bytes()
    magic = struct.unpack_from("<I", raw, 0)[0]
    if magic == PCAPNG_SECTION_HEADER:
        packets = read_pcapng_packets(raw)
    else:
        packets = read_pcap_packets(raw)
    records: list[UsbmonRecord] = []
    for frame_number, (linktype, packet) in enumerate(packets, start=1):
        records.append(parse_usbmon_packet(frame_number, linktype, packet))
    return records


def read_pcap_packets(raw: bytes) -> list[tuple[int, bytes]]:
    magic_le = struct.unpack_from("<I", raw, 0)[0]
    if magic_le in (PCAP_MAGIC_MICROSECONDS, PCAP_MAGIC_NANOSECONDS):
        endian = "<"
    else:
        endian = ">"
        magic_be = struct.unpack_from(">I", raw, 0)[0]
        if magic_be not in (PCAP_MAGIC_MICROSECONDS, PCAP_MAGIC_NANOSECONDS):
            raise ValueError(f"not a pcap or pcapng file (magic 0x{magic_le:08x})")
    linktype = struct.unpack_from(endian + "I", raw, 20)[0]
    packets: list[tuple[int, bytes]] = []
    offset = 24
    while offset + 16 <= len(raw):
        captured_length = struct.unpack_from(endian + "I", raw, offset + 8)[0]
        start = offset + 16
        packets.append((linktype, raw[start:start + captured_length]))
        offset = start + captured_length
    return packets


def read_pcapng_packets(raw: bytes) -> list[tuple[int, bytes]]:
    endian = "<"
    linktypes: list[int] = []
    packets: list[tuple[int, bytes]] = []
    offset = 0
    while offset + 12 <= len(raw):
        block_type = struct.unpack_from(endian + "I", raw, offset)[0]
        if block_type == PCAPNG_SECTION_HEADER:
            byte_order_magic = struct.unpack_from("<I", raw, offset + 8)[0]
            endian = "<" if byte_order_magic == 0x1A2B3C4D else ">"
            linktypes = []
        block_length = struct.unpack_from(endian + "I", raw, offset + 4)[0]
        body = offset + 8
        if block_type == PCAPNG_INTERFACE_DESCRIPTION:
            linktypes.append(struct.unpack_from(endian + "H", raw, body)[0])
        elif block_type == PCAPNG_ENHANCED_PACKET:
            interface_id, _, _, captured_length, _ = struct.unpack_from(endian + "IIIII", raw, body)
            start = body + 20
            packets.append((linktypes[interface_id], raw[start:start + captured_length]))
        elif block_type == PCAPNG_SIMPLE_PACKET:
            original_length = struct.unpack_from(endian + "I", raw, body)[0]
            captured_length = min(original_length, block_length - 16)
            packets.append((linktypes[0], raw[body + 4:body + 4 + captured_length]))
        offset += block_length
    return packets


def parse_usbmon_packet(frame_number: int, linktype: int, packet: bytes) -> UsbmonRecord:
    """usbmon header as written by a little-endian host (every capture so far is x86)."""
    if linktype not in (LINKTYPE_USB_LINUX, LINKTYPE_USB_LINUX_MMAPPED):
        raise ValueError(f"frame {frame_number}: linktype {linktype} is not usbmon")
    (urb_id, event_type, transfer_type, endpoint, device_address, bus, setup_flag, _data_flag,
     seconds, microseconds, status, _urb_length, _captured_length, setup) = (
        USBMON_HEADER.unpack_from(packet, 0))
    data_offset = USBMON_HEADER.size
    if linktype == LINKTYPE_USB_LINUX_MMAPPED:
        descriptor_count = USBMON_MMAPPED_TAIL.unpack_from(packet, USBMON_HEADER.size)[3]
        data_offset += USBMON_MMAPPED_TAIL.size
        if transfer_type == TransferType.ISOCHRONOUS:
            data_offset += descriptor_count * ISO_DESCRIPTOR_SIZE
    return UsbmonRecord(
        frame_number=frame_number,
        urb_id=urb_id,
        event_type=chr(event_type),
        transfer_type=TransferType(transfer_type),
        endpoint=endpoint,
        device_address=device_address,
        bus=bus,
        setup=setup if setup_flag == 0 else None,
        data=packet[data_offset:],
        status=status,
        timestamp=seconds + microseconds / 1e6,
    )


def pair_submits_with_completions(records: list[UsbmonRecord]) -> list[UsbOp]:
    """Control and OUT transfers at submit, bulk / interrupt IN at completion (their URBs are queued
    ahead); a submit that never completed stays at its submit, with no IN data."""
    submits: dict[tuple[int, int], UsbmonRecord] = {}
    ops: list[UsbOp] = []
    for record in records:
        key = (record.bus, record.urb_id)
        if record.event_type == "S":
            submits[key] = record
            continue
        submit = submits.pop(key, None)
        if submit is None:
            continue
        if submit.endpoint & 0x80 and submit.transfer_type != TransferType.CONTROL:
            frame_number = record.frame_number
        else:
            frame_number = submit.frame_number
        if submit.endpoint & 0x80:
            data = record.data
        else:
            data = submit.data
        ops.append(UsbOp(frame_number=frame_number, bus=record.bus, device_address=record.device_address,
                         endpoint=submit.endpoint, transfer_type=submit.transfer_type, setup=submit.setup,
                         data=data, status=record.status))
    for submit in submits.values():
        ops.append(UsbOp(frame_number=submit.frame_number, bus=submit.bus, device_address=submit.device_address,
                         endpoint=submit.endpoint, transfer_type=submit.transfer_type, setup=submit.setup,
                         data=b"" if submit.endpoint & 0x80 else submit.data, status=0))
    ops.sort(key=lambda op: op.frame_number)
    return ops


def parse_configuration_descriptor(ops: list[UsbOp], device_address: int) -> list[InterfaceDescriptor]:
    """Every interface / altsetting in the device's first complete GET_DESCRIPTOR(CONFIGURATION) reply
    (usbcore reads the 9-byte header first, then wTotalLength)."""
    for op in ops:
        if (op.device_address != device_address or op.transfer_type != TransferType.CONTROL
                or op.request_type != 0x80 or op.request != USB_REQ_GET_DESCRIPTOR
                or op.value >> 8 != USB_DT_CONFIG or len(op.data) < 4):
            continue
        total_length = int.from_bytes(op.data[2:4], "little")
        if len(op.data) < total_length:
            continue
        interfaces: list[InterfaceDescriptor] = []
        offset = 0
        while offset + 2 <= total_length and op.data[offset] != 0:
            descriptor = op.data[offset:offset + op.data[offset]]
            if descriptor[1] == USB_DT_INTERFACE:
                interfaces.append(InterfaceDescriptor(bInterfaceNumber=descriptor[2], bAlternateSetting=descriptor[3],
                                                      bInterfaceClass=descriptor[5], endpoints=[]))
            elif descriptor[1] == USB_DT_ENDPOINT:
                interfaces[-1].endpoints.append(EndpointDescriptor(
                    bEndpointAddress=descriptor[2], bmAttributes=descriptor[3],
                    wMaxPacketSize=int.from_bytes(descriptor[4:6], "little")))
            offset += len(descriptor)
        return interfaces
    raise ValueError(f"no complete GET_DESCRIPTOR(CONFIGURATION) reply from device {device_address}")
