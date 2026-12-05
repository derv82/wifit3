"""Record a wireless device's USB traffic under its Linux driver, for porting the driver to wifit3.
Run as root with the device unplugged (Python 3.8+, `iw` and `ip`): sudo python3 capture.py"""

from __future__ import annotations

import ctypes
import dataclasses
import fnmatch
import lzma
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Iterator

REQUIRED_TOOLS = ("sudo", "iw", "ip", "modprobe", "rmmod", "modinfo", "dmesg")
NETWORKMANAGER_UNMANAGED_RULE = Path("/run/udev/rules.d/00-wifit3-capture-unmanaged.rules")
FIRMWARE_ROOT = Path("/lib/firmware")
FIRMWARE_SUFFIXES = ("", ".zst", ".xz")
MODPROBE_CONFIG_DIRS = (Path("/etc/modprobe.d"), Path("/run/modprobe.d"),
                        Path("/lib/modprobe.d"), Path("/usr/lib/modprobe.d"))
CAPTURES_ROOT = Path(__file__).resolve().parent

PLUG_IN_TIMEOUT_S = 60
POLL_INTERVAL_S = 0.25
INTERFACE_SETTLE_S = 2
CHANNEL_DWELL_S = 0.5
BEACON_COUNT_S = 5
PROBE_COUNT = 10
PROBE_INTERVAL_S = 0.1
REPLY_WAIT_S = 2
UNLOAD_SETTLE_S = 1
CHANNELS_2G = list(range(1, 15))
CHANNELS_5G = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132,
               136, 140, 144, 149, 153, 157, 161, 165]
RESTART_CHANNELS = (1, 6, 11)

USBMON_DEVICE = "/dev/usbmon0"
USBMON_RING_SIZE = 64 * 1024 * 1024
USBMON_DATA_MAX = 1024 * 1024
USBMON_HEADER_LEN = 64
MON_IOCX_GETX = (1 << 30) | (24 << 16) | (0x92 << 8) | 10
MON_IOCG_STATS = (2 << 30) | (8 << 16) | (0x92 << 8) | 3
MON_IOCT_RING_SIZE = (0x92 << 8) | 4
USB_TRANSFER_BULK = 3
USB_CLASS_MASS_STORAGE = "08"
PCAPNG_SECTION_HEADER = 0x0A0D0D0A
PCAPNG_INTERFACE_DESCRIPTION = 1
PCAPNG_ENHANCED_PACKET = 6
LINKTYPE_USB_LINUX_MMAPPED = 220

ETH_P_ALL = 0x0003
RADIOTAP_HEADER = bytes.fromhex("00000c000480000002001000")   # Rate + TX flags (NOSEQ)
RADIOTAP_FLAG_FCS = 0x10
RADIOTAP_FLAG_BAD_FCS = 0x40
RATE_1MBPS = 0x02
RATE_6MBPS = 0x0C
SUPPORTED_RATES_2G = bytes.fromhex("010402040b16")
SUPPORTED_RATES_5G = bytes.fromhex("01040c121824")
FRAME_BEACON = 0x80
FRAME_PROBE_RESPONSE = 0x50
FRAME_ACK = 0xD4
FRAME_FLAG_RETRY = 0x08
BEACON_PREFIX = b"\x80\x00\x00\x00\xff\xff\xff\xff\xff\xff"


class CaptureError(Exception):
    """A required step failed; the capture stops there."""


@dataclasses.dataclass
class Beacon:
    count: int
    channel: int | None
    ssid: bytes


class CaptureLog:
    """main.log, plus one terminal status line that each status() call rewrites."""

    def __init__(self, path: Path) -> None:
        self.file = open(path, "w")
        self.failed_commands: list[str] = []

    def write(self, message: str) -> None:
        """Append `message` to main.log only."""
        self.file.write(f"[{time.time():.3f}] {message}\n")
        self.file.flush()

    def status(self, message: str) -> None:
        """Log `message` and show it on the status line."""
        self.write(message)
        width = shutil.get_terminal_size().columns - 1
        print(f"\r\033[K{message[:width]}", end="", flush=True)

    def line(self, message: str) -> None:
        """Log `message` and print it as a permanent line."""
        self.write(message)
        print(f"\r\033[K{message}", flush=True)

    def close(self) -> None:
        self.file.close()


class UsbmonPcapWriter(threading.Thread):
    """Writes every usbmon event, on all USB buses, to a pcapng file as dumpcap would."""

    def __init__(self, pcap_path: Path) -> None:
        import fcntl   # Linux-only; the tests import this module on Windows

        super().__init__(daemon=True)
        self.pcap = open(pcap_path, "wb")
        self.usbmon = os.open(USBMON_DEVICE, os.O_RDONLY)
        fcntl.ioctl(self.usbmon, MON_IOCT_RING_SIZE, USBMON_RING_SIZE)
        section_header = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        interface_description = struct.pack("<HHI", LINKTYPE_USB_LINUX_MMAPPED, 0, 0)
        self.pcap.write(pcapng_block(PCAPNG_SECTION_HEADER, section_header))
        self.pcap.write(pcapng_block(PCAPNG_INTERFACE_DESCRIPTION, interface_description))
        self.event_count = 0
        self.error: OSError | None = None
        self.stopping = threading.Event()

    def run(self) -> None:
        import fcntl

        header = ctypes.create_string_buffer(USBMON_HEADER_LEN)
        data = ctypes.create_string_buffer(USBMON_DATA_MAX)
        request = struct.pack("PPN", ctypes.addressof(header), ctypes.addressof(data),
                              USBMON_DATA_MAX)
        try:
            while not self.stopping.is_set():
                if not select.select([self.usbmon], [], [], 0.2)[0]:
                    continue
                fcntl.ioctl(self.usbmon, MON_IOCX_GETX, request)
                captured_len = struct.unpack_from("<I", header.raw, 36)[0]
                event = header.raw + ctypes.string_at(ctypes.addressof(data), captured_len)
                seconds, microseconds = struct.unpack_from("<qi", header.raw, 16)
                timestamp = seconds * 1_000_000 + microseconds
                packet_header = struct.pack("<IIIII", 0, timestamp >> 32, timestamp & 0xFFFFFFFF,
                                            len(event), len(event))
                self.pcap.write(pcapng_block(PCAPNG_ENHANCED_PACKET, packet_header + event))
                self.event_count += 1
        except OSError as error:
            self.error = error

    def stop(self) -> int:
        """Stop writing and close the file; returns how many events usbmon dropped."""
        import fcntl

        self.stopping.set()
        self.join()
        stats = fcntl.ioctl(self.usbmon, MON_IOCG_STATS, bytes(8))
        os.close(self.usbmon)
        self.pcap.close()
        return struct.unpack("<II", stats)[1]


class MonitorSocket:
    """Raw socket on a monitor-mode interface: 802.11 frames with radiotap headers, in and out."""

    def __init__(self, interface: str) -> None:
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.socket.bind((interface, 0))
        self.socket.settimeout(0.1)

    def frames(self, seconds: float) -> Iterator[bytes]:
        """802.11 frames received for `seconds`, radiotap and FCS removed, bad FCS dropped."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                frame = self.socket.recv(4096)
            except socket.timeout:
                continue
            if len(frame) < 4:
                continue
            flags = radiotap_flags(frame)
            if flags & RADIOTAP_FLAG_BAD_FCS:
                continue
            dot11 = frame[struct.unpack_from("<H", frame, 2)[0]:]
            if flags & RADIOTAP_FLAG_FCS:
                dot11 = dot11[:-4]
            yield dot11

    def beacons(self, seconds: float) -> dict[bytes, Beacon]:
        """Each AP's beacons heard for `seconds`, by BSSID."""
        beacons: dict[bytes, Beacon] = {}
        for dot11 in self.frames(seconds):
            if len(dot11) < 24 or dot11[0] != FRAME_BEACON:
                continue
            bssid = dot11[16:22]
            if bssid in beacons:
                beacons[bssid].count += 1
            else:
                channel, ssid = beacon_channel_and_ssid(dot11)
                beacons[bssid] = Beacon(1, channel, ssid)
        return beacons

    def replies(self, seconds: float, receiver: bytes, bssid: bytes) -> tuple[int, int, int]:
        """(ACKs to `receiver`, probe responses from `bssid` to `receiver`, retries among them)."""
        acks, probe_responses, retries = 0, 0, 0
        for dot11 in self.frames(seconds):
            if len(dot11) >= 10 and dot11[0] == FRAME_ACK and dot11[4:10] == receiver:
                acks += 1
            elif (len(dot11) >= 24 and dot11[0] == FRAME_PROBE_RESPONSE
                  and dot11[4:10] == receiver and dot11[16:22] == bssid):
                probe_responses += 1
                if dot11[1] & FRAME_FLAG_RETRY:
                    retries += 1
        return acks, probe_responses, retries

    def send(self, frame: bytes) -> None:
        self.socket.send(frame)

    def close(self) -> None:
        self.socket.close()


def pcapng_block(block_type: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    length = len(body) + 12
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def radiotap_flags(frame: bytes) -> int:
    """The radiotap Flags field (FCS present, bad FCS, ...), or 0 when the header has none."""
    if len(frame) < 8:
        return 0
    present = struct.unpack_from("<I", frame, 4)[0]
    offset, word = 8, present
    while word & 0x80000000 and offset + 4 <= len(frame):
        word = struct.unpack_from("<I", frame, offset)[0]
        offset += 4
    if not present & 0x02:
        return 0
    if present & 0x01:
        offset = ((offset + 7) & ~7) + 8
    return frame[offset] if offset < len(frame) else 0


def beacon_channel_and_ssid(dot11: bytes) -> tuple[int | None, bytes]:
    """A beacon's channel (DS Parameter Set or HT Operation) and SSID."""
    channel, ssid, offset = None, b"", 36
    while offset + 2 <= len(dot11):
        tag, length = dot11[offset], dot11[offset + 1]
        value = dot11[offset + 2:offset + 2 + length]
        if tag == 0 and offset == 36:
            ssid = value
        elif tag in (3, 61) and length and channel is None:
            channel = value[0]
        offset += 2 + length
    return channel, ssid


def build_probe_request(bssid: bytes, source: bytes, five_ghz: bool, sequence: int) -> bytes:
    """Radiotap + a probe request for any SSID, sent to `bssid` at 6 Mbps (5 GHz) or 1 Mbps."""
    if five_ghz:
        rate, supported_rates = RATE_6MBPS, SUPPORTED_RATES_5G
    else:
        rate, supported_rates = RATE_1MBPS, SUPPORTED_RATES_2G
    radiotap = RADIOTAP_HEADER[:8] + bytes([rate]) + RADIOTAP_HEADER[9:]
    header = b"\x40\x00\x00\x00" + bssid + source + bssid + struct.pack("<H", sequence << 4)
    return radiotap + header + b"\x00\x00" + supported_rates


def read_sysfs(path: Path) -> str:
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def usb_devices() -> dict[str, str]:
    """Each USB device's port (e.g. 1-1) -> "vid:pid Manufacturer Product [mass storage]"."""
    devices = {}
    for path in Path("/sys/bus/usb/devices").iterdir():
        vendor_id = read_sysfs(path / "idVendor")
        if not vendor_id:
            continue
        description = f"{vendor_id}:{read_sysfs(path / 'idProduct')}"
        for name in (read_sysfs(path / "manufacturer"), read_sysfs(path / "product")):
            if name:
                description += f" {name}"
        if read_sysfs(path / f"{path.name}:1.0" / "bInterfaceClass") == USB_CLASS_MASS_STORAGE:
            description += " [mass storage]"
        devices[path.name] = description
    return devices


def usb_changes(before: dict[str, str], after: dict[str, str]) -> list[str]:
    """A line for each USB device plugged in or removed between two usb_devices() reads."""
    lines = []
    for port, description in after.items():
        if before.get(port) != description:
            lines.append(f"[+] USB device: {description} ({port})")
    for port, description in before.items():
        if port not in after:
            lines.append(f"[-] USB device removed: {description} ({port})")
    return lines


def wireless_interfaces() -> set[str]:
    return {path.parent.name for path in Path("/sys/class/net").glob("*/wireless")}


def wait_for_interface(log: CaptureLog, usb_before: dict[str, str], interfaces_before: set[str],
                       wait_for_plug_in: bool) -> str | None:
    """A new wireless interface that keeps its name for INTERFACE_SETTLE_S, or None after
    PLUG_IN_TIMEOUT_S, counted from the first new USB device when `wait_for_plug_in`."""
    usb_baseline, interface_baseline = dict(usb_before), set(interfaces_before)
    seen = dict(usb_before)
    deadline = None if wait_for_plug_in else time.monotonic() + PLUG_IN_TIMEOUT_S
    interface, interface_since = None, 0.0
    while deadline is None or time.monotonic() < deadline:
        current = usb_devices()
        for line in usb_changes(seen, current):
            log.line(line)
        seen = current
        usb_baseline = {port: usb_baseline[port] for port in usb_baseline if port in current}
        if deadline is None and set(current) - set(usb_baseline):
            deadline = time.monotonic() + PLUG_IN_TIMEOUT_S
            log.status(f"Waiting up to {PLUG_IN_TIMEOUT_S} s for the wireless interface...")
        interfaces = wireless_interfaces()
        interface_baseline &= interfaces
        new_interfaces = sorted(interfaces - interface_baseline)
        if new_interfaces and new_interfaces[-1] != interface:
            interface, interface_since = new_interfaces[-1], time.monotonic()
        elif interface and time.monotonic() - interface_since >= INTERFACE_SETTLE_S:
            log.line(f"[+] Interface: {interface}")
            return interface
        time.sleep(POLL_INTERVAL_S)
    return None


def wait_for_unplug(port: str) -> None:
    devices = usb_devices()
    while port in devices:
        time.sleep(POLL_INTERVAL_S)
        current = usb_devices()
        for line in usb_changes(devices, current):
            print(line)
        devices = current


def find_blacklist_file(module: str) -> Path | None:
    """The modprobe.d file with a `blacklist <module>` line."""
    blacklist_line = re.compile(rf"^\s*blacklist\s+{re.escape(module)}\s*$", re.MULTILINE)
    for directory in MODPROBE_CONFIG_DIRS:
        for path in sorted(directory.glob("*.conf")):
            if blacklist_line.search(path.read_text(errors="ignore")):
                return path
    return None


def diagnose_missing_interface(ports: list[str]) -> list[str]:
    """Why the USB devices at `ports` have no wireless interface, from sysfs and modprobe."""
    modules_alias = Path(f"/lib/modules/{os.uname().release}/modules.alias")
    usb_aliases = [line.split() for line in modules_alias.read_text(errors="ignore").splitlines()
                   if line.startswith("alias usb:")]
    modprobe_config = subprocess.run(["modprobe", "--showconfig"],
                                     capture_output=True, text=True).stdout
    reasons = []
    for port in ports:
        usb_interface = Path("/sys/bus/usb/devices") / f"{port}:1.0"
        modalias = read_sysfs(usb_interface / "modalias")
        modules = sorted({module for _, pattern, module in usb_aliases
                          if fnmatch.fnmatchcase(modalias, pattern)})
        blacklisted = [module for module in modules if f"blacklist {module}" in modprobe_config]
        if read_sysfs(usb_interface / "bInterfaceClass") == USB_CLASS_MASS_STORAGE:
            reasons.append(f"{port}: still a USB mass storage device (ZeroCD); "
                           "install usb_modeswitch or eject it")
        elif (usb_interface / "driver").exists():
            driver = Path(os.path.realpath(usb_interface / "driver")).name
            reasons.append(f"{port}: driver {driver} is bound but made no wireless interface; "
                           "see dmesg")
        elif not modules:
            reasons.append(f"{port}: no installed driver supports this device")
        elif blacklisted:
            module = blacklisted[0]
            blacklist_file = find_blacklist_file(module)
            if blacklist_file is None:
                undo = ""
            elif blacklist_file.name.startswith("wifit3-"):
                undo = f" in {blacklist_file}; uninstall it in wifit3"
            else:
                undo = f" in {blacklist_file}; delete it"
            reasons.append(f"{port}: driver {module} is blacklisted{undo} or run "
                           f"`sudo modprobe {module}`, then replug")
        else:
            reasons.append(f"{port}: driver {', '.join(modules)} is installed but did not load; "
                           "see dmesg")
    return reasons


def run_command(log: CaptureLog, *command: str, required: bool = False) -> str:
    """Run `command`, logged as `Running: ...` for pcap_slicer; a failure goes into
    log.failed_commands, and raises CaptureError when `required`."""
    log.status("Running: " + " ".join(command))
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        output = " ".join((result.stdout + result.stderr).split())
        failure = f"{' '.join(command)} (exit {result.returncode}): {output}"
        log.write(f"[!] {failure}")
        log.failed_commands.append(failure)
        if required:
            raise CaptureError(failure)
    return result.stdout


def enter_monitor_mode(log: CaptureLog, interface: str) -> None:
    run_command(log, "sudo", "ip", "link", "set", interface, "down", required=True)
    run_command(log, "sudo", "iw", "dev", interface, "set", "type", "monitor", required=True)
    run_command(log, "sudo", "ip", "link", "set", interface, "up", required=True)


def hop_all_channels(log: CaptureLog, monitor_socket: MonitorSocket, interface: str,
                     channels: list[int]) -> dict[bytes, Beacon]:
    """Tune to each channel for CHANNEL_DWELL_S; returns every AP heard, by BSSID."""
    beacons: dict[bytes, Beacon] = {}
    for channel in channels:
        run_command(log, "sudo", "iw", "dev", interface, "set", "channel", str(channel))
        for bssid, beacon in monitor_socket.beacons(CHANNEL_DWELL_S).items():
            if bssid in beacons:
                beacons[bssid].count += beacon.count
            else:
                beacons[bssid] = beacon
    return beacons


def probe_strongest_aps(log: CaptureLog, monitor_socket: MonitorSocket, interface: str,
                        beacons: dict[bytes, Beacon], device_mac: bytes, five_ghz: bool) -> None:
    """On each band, probe the most-heard AP that isn't hidden, from the device's MAC and from a
    spoofed one, and count the ACKs and probe responses."""
    bands = [("2.4 GHz", CHANNELS_2G)]
    if five_ghz:
        bands.append(("5 GHz", CHANNELS_5G))
    for band, band_channels in bands:
        visible_aps = [(beacon.count, bssid) for bssid, beacon in beacons.items()
                       if beacon.channel in band_channels and beacon.ssid.strip(b"\0")]
        if not visible_aps:
            log.line(f"[!] {band}: no AP heard")
            continue
        bssid = max(visible_aps)[1]
        channel, ssid = beacons[bssid].channel, beacons[bssid].ssid.decode(errors="replace")
        run_command(log, "sudo", "iw", "dev", interface, "set", "channel", str(channel))
        heard = monitor_socket.beacons(BEACON_COUNT_S)
        beacons_per_s = heard[bssid].count / BEACON_COUNT_S if bssid in heard else 0.0
        log.line(f"[+] {band} ch{channel} {bssid.hex(':')} '{ssid}': "
                 f"{beacons_per_s:.1f} beacons/s")
        spoofed_mac = b"\x02" + os.urandom(5)
        for source, label in ((device_mac, "device MAC"), (spoofed_mac, "spoofed MAC")):
            for sequence in range(PROBE_COUNT):
                monitor_socket.send(build_probe_request(bssid, source, channel > 14, sequence))
                time.sleep(PROBE_INTERVAL_S)
            acks, probe_responses, retries = monitor_socket.replies(REPLY_WAIT_S, source, bssid)
            log.line(f"    {label}: {PROBE_COUNT} probe requests -> {acks} ACKs, "
                     f"{probe_responses} probe responses ({retries} retries)")


def restart_driver(log: CaptureLog, module: str) -> str | None:
    """rmmod and modprobe `module`, then monitor mode and a few tunes on its new interface."""
    run_command(log, "sudo", "rmmod", module, required=True)
    interfaces_before = wireless_interfaces()
    run_command(log, "sudo", "modprobe", module, required=True)
    interface = wait_for_interface(log, usb_devices(), interfaces_before, wait_for_plug_in=False)
    if interface is None:
        log.line(f"[!] No wireless interface after modprobe {module}")
        return None
    enter_monitor_mode(log, interface)
    for channel in RESTART_CHANNELS:
        run_command(log, "sudo", "iw", "dev", interface, "set", "channel", str(channel))
        time.sleep(CHANNEL_DWELL_S)
    return interface


def save_driver_info(log_dir: Path, interface: str | None, module: str,
                     start_uptime: float) -> None:
    """driver.log: kernel, modinfo, the interface and phy, DKMS status, dmesg since plug-in."""
    uname = os.uname()
    commands = [["modinfo", module]]
    if interface:
        phy = Path(os.path.realpath(f"/sys/class/net/{interface}/phy80211")).name
        commands += [["iw", "dev", interface, "info"], ["iw", "phy", phy, "info"]]
    if shutil.which("dkms"):
        commands.append(["dkms", "status"])
    with open(log_dir / "driver.log", "w") as driver_log:
        kernel = f"{uname.sysname} {uname.release} {uname.version} {uname.machine}"
        driver_log.write(f"===== uname =====\n{kernel}\n\n")
        for command in commands:
            output = subprocess.run(command, capture_output=True, text=True)
            driver_log.write(f"===== {' '.join(command)} =====\n{output.stdout}{output.stderr}\n")
        driver_log.write("===== dmesg since plug-in =====\n")
        for line in subprocess.run(["dmesg"], capture_output=True, text=True).stdout.splitlines():
            match = re.match(r"\[\s*(\d+\.\d+)\]", line)
            if match and float(match.group(1)) >= start_uptime:
                driver_log.write(line + "\n")


def copy_firmware(firmware_dir: Path, module: str) -> None:
    """Copy the firmware files `module` declares, decompressing .xz and .zst (zst needs zstd)."""
    names = subprocess.run(["modinfo", "-F", "firmware", module],
                           capture_output=True, text=True).stdout.split()
    for name in names:
        destination = firmware_dir / Path(name).name
        for suffix in FIRMWARE_SUFFIXES:
            source = FIRMWARE_ROOT / f"{name}{suffix}"
            if not source.exists() or destination.exists():
                continue
            firmware_dir.mkdir(exist_ok=True)
            try:
                if suffix == ".xz":
                    destination.write_bytes(lzma.decompress(source.read_bytes()))
                elif suffix == ".zst" and shutil.which("zstd"):
                    subprocess.run(["zstd", "-d", "-q", "-o", str(destination), str(source)])
                else:
                    shutil.copy(source, firmware_dir / source.name)
            except (OSError, lzma.LZMAError) as error:
                print(f"[!] Firmware {source}: {error}")
            break


def find_dkms_source(module: str) -> Path | None:
    """The /usr/src DKMS tree whose dkms.conf builds `module` (the newest when several do)."""
    wanted = module.replace("-", "_").lower()
    matches = []
    for dkms_conf in sorted(Path("/usr/src").glob("*/dkms.conf")):
        built_modules = re.findall(r'^\s*BUILT_MODULE_NAME\[\d+\]\s*=\s*"?([\w-]+)',
                                   dkms_conf.read_text(errors="ignore"), re.MULTILINE)
        if wanted in [name.replace("-", "_").lower() for name in built_modules]:
            matches.append(dkms_conf.parent)
    return matches[-1] if matches else None


def bulk_data_offsets(pcap: bytes) -> list[tuple[int, int]]:
    """(start, end) file offsets of each bulk transfer's data in a usbmon pcapng: where 802.11
    frames travel, unlike control transfers (registers, firmware)."""
    offsets, offset = [], 0
    while offset + 12 <= len(pcap):
        block_type, length = struct.unpack_from("<II", pcap, offset)
        if block_type == PCAPNG_ENHANCED_PACKET:
            captured_len = struct.unpack_from("<I", pcap, offset + 20)[0]
            packet = offset + 28
            if captured_len > USBMON_HEADER_LEN and pcap[packet + 9] == USB_TRANSFER_BULK:
                offsets.append((packet + USBMON_HEADER_LEN, packet + captured_len))
        offset += length
    return offsets


def parse_beacons(pcap: bytes, offsets: list[tuple[int, int]]) -> dict[bytes, Beacon]:
    """Every AP beaconing in the bulk data at `offsets`, found by its broadcast beacon header."""
    beacons: dict[bytes, Beacon] = {}
    for start, end in offsets:
        data = bytes(pcap[start:end])
        found = data.find(BEACON_PREFIX)
        while found != -1:
            bssid = data[found + 10:found + 16]
            if bssid == data[found + 16:found + 22] and bssid in beacons:
                beacons[bssid].count += 1
            elif bssid == data[found + 16:found + 22]:
                beacons[bssid] = Beacon(1, *beacon_channel_and_ssid(data[found:found + 512]))
            found = data.find(BEACON_PREFIX, found + 1)
    return beacons


def anonymize(pcap_path: Path, log_dir: Path) -> int:
    """Replace each AP's BSSID with 02:ff:<channel>:<rank>:00:00 and its SSID with s1, s2...
    (same length) in the pcap's bulk data and the logs; returns how many APs."""
    pcap = bytearray(pcap_path.read_bytes())
    offsets = bulk_data_offsets(pcap)
    beacons = parse_beacons(pcap, offsets)
    bssid_placeholders: dict[bytes, bytes] = {}
    ssid_placeholders: dict[bytes, bytes] = {}
    rank_by_channel: dict[int, int] = {}
    for bssid, beacon in sorted(beacons.items(), key=lambda item: -item[1].count):
        channel = beacon.channel or 0
        rank_by_channel[channel] = rank_by_channel.get(channel, 0) + 1
        rank = rank_by_channel[channel] & 0xFF
        bssid_placeholders[bssid] = bytes([0x02, 0xFF, channel, rank, 0, 0])
        if beacon.ssid.strip(b"\0") and beacon.ssid not in ssid_placeholders:
            name = f"s{len(ssid_placeholders) + 1}".encode() + b"_" * len(beacon.ssid)
            ssid_placeholders[beacon.ssid] = name[:len(beacon.ssid)]
    pcap_replacements = dict(bssid_placeholders)
    for ssid, placeholder in ssid_placeholders.items():
        pcap_replacements[bytes([0, len(ssid)]) + ssid] = bytes([0, len(ssid)]) + placeholder
    for start, end in offsets:
        data = bytes(pcap[start:end])
        for original, placeholder in pcap_replacements.items():
            data = data.replace(original, placeholder)
        pcap[start:end] = data
    pcap_path.write_bytes(pcap)
    for log_path in log_dir.glob("*.log"):
        text = log_path.read_bytes()
        for bssid, placeholder in bssid_placeholders.items():
            bssid_text, placeholder_text = bssid.hex(":").encode(), placeholder.hex(":").encode()
            text = text.replace(bssid_text, placeholder_text)
            text = text.replace(bssid_text.upper(), placeholder_text.upper())
        for ssid, placeholder in ssid_placeholders.items():
            text = text.replace(b"'" + ssid + b"'", b"'" + placeholder + b"'")
        log_path.write_bytes(text)
    return len(beacons)


def run_capture_steps(log: CaptureLog, log_dir: Path, interface: str, module: str,
                      start_uptime: float) -> None:
    """Monitor mode, every channel, probes to the strongest APs, a driver restart, then rmmod."""
    enter_monitor_mode(log, interface)
    phy = Path(os.path.realpath(f"/sys/class/net/{interface}/phy80211")).name
    phy_info = subprocess.run(["iw", "phy", phy, "info"], capture_output=True, text=True).stdout
    five_ghz = "5180" in phy_info
    disabled_channels = {int(channel)
                         for channel in re.findall(r"\[(\d+)\] \(disabled\)", phy_info)}
    supported_channels = CHANNELS_2G + (CHANNELS_5G if five_ghz else [])
    channels = [channel for channel in supported_channels if channel not in disabled_channels]
    log.line(f"[+] 5 GHz: {'yes' if five_ghz else 'no'}; hopping {len(channels)} channels "
             f"({len(supported_channels) - len(channels)} disabled by the regulatory domain)")
    device_mac = bytes.fromhex(read_sysfs(Path(f"/sys/class/net/{interface}/address"))
                               .replace(":", ""))
    monitor_socket = MonitorSocket(interface)
    try:
        beacons = hop_all_channels(log, monitor_socket, interface, channels)
        probe_strongest_aps(log, monitor_socket, interface, beacons, device_mac, five_ghz)
    finally:
        monitor_socket.close()
    restarted_interface = restart_driver(log, module)
    save_driver_info(log_dir, restarted_interface, module, start_uptime)
    run_command(log, "sudo", "rmmod", module)
    time.sleep(UNLOAD_SETTLE_S)
    if log.failed_commands:
        log.line(f"[!] {len(log.failed_commands)} commands failed:")
        for failure in log.failed_commands:
            log.line(f"    {failure}")


def save_capture(temp_dir: Path, module: str, event_count: int, dropped: int) -> None:
    """Anonymize the capture and move it into captures_<module>/, with firmware and DKMS source."""
    ap_count = anonymize(temp_dir / "capture.pcap", temp_dir / "logs")
    captures_dir = CAPTURES_ROOT / f"captures_{module}"
    captures_dir.mkdir(exist_ok=True)
    number = 1
    while (captures_dir / f"capture-{number}.pcap").exists():
        number += 1
    pcap_path = captures_dir / f"capture-{number}.pcap"
    shutil.move(str(temp_dir / "capture.pcap"), str(pcap_path))
    shutil.move(str(temp_dir / "logs"), str(captures_dir / f"capture-{number}_logs"))
    copy_firmware(captures_dir / "firmware", module)
    dkms_source = find_dkms_source(module)
    if dkms_source and not (captures_dir / "driver-source").exists():
        shutil.copytree(dkms_source, captures_dir / "driver-source", symlinks=True)
    print(f"\r\033[K[+] {event_count} USB events ({dropped} dropped), "
          f"{ap_count} APs anonymized -> {pcap_path}")


def make_capture(usb_before: dict[str, str]) -> str | None:
    """Record one plug-in of the wireless device and save it; returns the device's USB port."""
    temp_dir = Path(tempfile.mkdtemp(prefix="wifit3_capture_"))
    (temp_dir / "logs").mkdir()
    log = CaptureLog(temp_dir / "logs" / "main.log")
    writer = UsbmonPcapWriter(temp_dir / "capture.pcap")
    writer.start()
    start_uptime = float(Path("/proc/uptime").read_text().split()[0])
    module, port = None, None
    try:
        log.write("--> INSERT THE USB CARD NOW <--")
        interface = wait_for_interface(log, usb_before, wireless_interfaces(),
                                       wait_for_plug_in=True)
        new_ports = sorted(set(usb_devices()) - set(usb_before))
        port = new_ports[-1] if new_ports else None
        if interface is None:
            log.line("[!] No wireless interface appeared:")
            for reason in diagnose_missing_interface(new_ports):
                log.line(f"    {reason}")
            return port
        device_path = Path(os.path.realpath(f"/sys/class/net/{interface}/device"))
        port = device_path.name.split(":")[0]
        module = Path(os.path.realpath(device_path / "driver" / "module")).name
        log.line(f"[+] Driver: {module}")
        run_capture_steps(log, temp_dir / "logs", interface, module, start_uptime)
    finally:
        dropped = writer.stop()
        if writer.error:
            log.line(f"[!] usbmon: {writer.error}")
        log.close()
        if module:
            save_capture(temp_dir, module, writer.event_count, dropped)
        shutil.rmtree(temp_dir, ignore_errors=True)
    return port


def precheck() -> None:
    """Exit with what's missing: root, a required tool, or usbmon."""
    if os.geteuid() != 0:
        sys.exit("Run as root: sudo python3 capture.py")
    missing_tools = [tool for tool in REQUIRED_TOOLS if shutil.which(tool) is None]
    if missing_tools:
        sys.exit("\n".join(f"{tool} missing, install {tool}" for tool in missing_tools))
    subprocess.run(["modprobe", "usbmon"], capture_output=True)
    if not Path(USBMON_DEVICE).exists():
        sys.exit("usbmon not available: this kernel has no USB monitoring "
                 "(WSL and Android lack it)")


def zip_captures() -> None:
    """Zip each captures_* directory next to this script, owned by the sudo user."""
    sudo_user = os.environ.get("SUDO_USER")
    captures_dirs = [path for path in sorted(CAPTURES_ROOT.glob("captures_*")) if path.is_dir()]
    for captures_dir in captures_dirs:
        # Recreated, not overwritten: in a sticky /tmp root can't reopen the sudo user's old zip.
        Path(f"{captures_dir}.zip").unlink(missing_ok=True)
        try:
            zip_path = shutil.make_archive(str(captures_dir), "zip", root_dir=CAPTURES_ROOT,
                                           base_dir=captures_dir.name)
        except OSError as error:
            print(f"[!] Zip of {captures_dir} failed: {error}")
            continue
        if sudo_user:
            subprocess.run(["chown", "-R", f"{sudo_user}:", str(captures_dir), zip_path])
        print(f"[+] {zip_path}")
    if captures_dirs:
        print("Warning: the captures and logs may still contain identifying information; "
              "share at your own risk.")


def main() -> None:
    precheck()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    NETWORKMANAGER_UNMANAGED_RULE.parent.mkdir(parents=True, exist_ok=True)
    NETWORKMANAGER_UNMANAGED_RULE.write_text(
        'ACTION=="add", SUBSYSTEM=="net", ENV{DEVTYPE}=="wlan", ENV{NM_UNMANAGED}="1"\n')
    if shutil.which("udevadm"):
        subprocess.run(["udevadm", "control", "--reload"])
    print("Plug in the wireless device (replug it if it's already plugged in); "
          "Ctrl+C quits at any time.")
    try:
        while True:
            port = make_capture(usb_devices())
            print("You can unplug the wireless device now; Ctrl+C quits.")
            if port:
                wait_for_unplug(port)
            print("Replug it to make another capture (3 are recommended).")
    except KeyboardInterrupt:
        print()
    except CaptureError as error:
        print(f"\n[!] {error}")
    finally:
        NETWORKMANAGER_UNMANAGED_RULE.unlink(missing_ok=True)
        if shutil.which("udevadm"):
            subprocess.run(["udevadm", "control", "--reload"])
        zip_captures()


if __name__ == "__main__":
    main()
