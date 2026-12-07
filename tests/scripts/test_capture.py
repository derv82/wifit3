import struct
from pathlib import Path

from wifit3.scripts.capture import (
    PCAPNG_ENHANCED_PACKET,
    PCAPNG_SECTION_HEADER,
    USB_TRANSFER_BULK,
    Beacon,
    anonymize,
    beacon_channel_and_ssid,
    build_probe_request,
    bulk_data_offsets,
    parse_beacons,
    pcapng_block,
    radiotap_flags,
    usb_changes,
)

AP_BSSID = bytes.fromhex("020000000001")
OTHER_BSSID = bytes.fromhex("020000000002")
DEVICE_MAC = bytes.fromhex("020000000003")
USB_TRANSFER_CONTROL = 2


def make_beacon(bssid: bytes, ssid: bytes, channel: int) -> bytes:
    header = b"\x80\x00\x00\x00" + b"\xff" * 6 + bssid + bssid + b"\x00\x00"
    fixed = bytes(12)
    return header + fixed + bytes([0, len(ssid)]) + ssid + bytes([3, 1, channel])


def make_usbmon_event(transfer_type: int, data: bytes) -> bytes:
    header = bytearray(64)
    header[9] = transfer_type
    struct.pack_into("<I", header, 36, len(data))
    return bytes(header) + data


def make_pcapng(events: list[bytes]) -> bytes:
    pcap = pcapng_block(PCAPNG_SECTION_HEADER, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    pcap += pcapng_block(1, struct.pack("<HHI", 220, 0, 0))
    for event in events:
        body = struct.pack("<IIIII", 0, 0, 0, len(event), len(event)) + event
        pcap += pcapng_block(PCAPNG_ENHANCED_PACKET, body)
    return pcap


def test_pcapng_block_pads_to_four_bytes_and_repeats_length():
    block = pcapng_block(6, b"\x01\x02\x03")
    assert len(block) == 16
    assert struct.unpack_from("<I", block, 4)[0] == 16
    assert struct.unpack_from("<I", block, 12)[0] == 16


def test_radiotap_flags_after_tsft():
    radiotap = struct.pack("<BBHI", 0, 0, 17, 0x03) + bytes(8) + b"\x10"
    assert radiotap_flags(radiotap) == 0x10


def test_radiotap_flags_without_flags_field():
    assert radiotap_flags(struct.pack("<BBHI", 0, 0, 8, 0x04)) == 0


def test_radiotap_flags_short_frame():
    assert radiotap_flags(b"\x00\x00") == 0


def test_beacon_channel_and_ssid():
    assert beacon_channel_and_ssid(make_beacon(AP_BSSID, b"lab-ap", 6)) == (6, b"lab-ap")


def test_build_probe_request_5ghz_rate_and_addresses():
    frame = build_probe_request(AP_BSSID, DEVICE_MAC, five_ghz=True, sequence=3)
    assert frame[8] == 0x0C
    dot11 = frame[12:]
    assert dot11[0] == 0x40
    assert dot11[4:10] == AP_BSSID
    assert dot11[10:16] == DEVICE_MAC
    assert struct.unpack_from("<H", dot11, 22)[0] == 3 << 4


def test_usb_changes_reports_plug_in_reenumeration_and_removal():
    before = {"1-1": ("0bda:1a2b", "Realtek DISK [mass storage]"),
              "1-2": ("046d:c52b", "Logitech")}
    after = {"1-1": ("2001:3329", "D-Link")}
    assert usb_changes(before, after) == [
        "[+] USB device found:   2001:3329 D-Link (1-1)",
        "[-] USB device removed: 046d:c52b Logitech (1-2)",
    ]


def test_bulk_data_offsets_skip_control_transfers():
    pcap = make_pcapng([make_usbmon_event(USB_TRANSFER_CONTROL, b"ctrl"),
                        make_usbmon_event(USB_TRANSFER_BULK, b"bulk-data")])
    offsets = bulk_data_offsets(pcap)
    assert [pcap[start:end] for start, end in offsets] == [b"bulk-data"]


def test_parse_beacons_counts_each_ap():
    rx = make_beacon(AP_BSSID, b"lab-ap", 6) * 2 + make_beacon(OTHER_BSSID, b"other", 36)
    pcap = make_pcapng([make_usbmon_event(USB_TRANSFER_BULK, rx)])
    assert parse_beacons(pcap, bulk_data_offsets(pcap)) == {
        AP_BSSID: Beacon(2, 6, b"lab-ap"),
        OTHER_BSSID: Beacon(1, 36, b"other"),
    }


def test_anonymize_replaces_bulk_data_and_logs_but_not_control_transfers(tmp_path: Path):
    rx = make_beacon(AP_BSSID, b"lab-ap", 6) * 2 + make_beacon(OTHER_BSSID, b"lab-ap", 6)
    control = AP_BSSID + DEVICE_MAC
    pcap_path = tmp_path / "capture-1.pcap"
    pcap_path.write_bytes(make_pcapng([make_usbmon_event(USB_TRANSFER_CONTROL, control),
                                       make_usbmon_event(USB_TRANSFER_BULK, rx + DEVICE_MAC)]))
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    (log_dir / "main.log").write_text("    2.4 GHz ch6 lab-ap (02:00:00:00:00:01) 9.0 beacons/s\n")

    assert anonymize(pcap_path, log_dir) == 2

    pcap = pcap_path.read_bytes()
    first_ap, second_ap = bytes.fromhex("02ff06010000"), bytes.fromhex("02ff06020000")
    assert pcap.count(AP_BSSID) == 1           # only the control transfer keeps it
    assert pcap.count(first_ap) == 4 and pcap.count(second_ap) == 2
    assert b"lab-ap" not in pcap and pcap.count(b"\x00\x06s1____") == 3
    assert pcap.count(DEVICE_MAC) == 2         # the device MAC is kept
    anonymized_log = "    2.4 GHz ch6 s1____ (02:ff:06:01:00:00) 9.0 beacons/s\n"
    assert (log_dir / "main.log").read_text() == anonymized_log
