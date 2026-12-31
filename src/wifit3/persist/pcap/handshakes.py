"""Reads the 4-way handshakes in pcaps, and writes one pcap per handshake."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from wifit3.crack.handshake import CrackablePair, handshake_messages, hc22000_line, messages_label
from wifit3.crack.hc22000_format import Hc22000Line, parse_hc22000
from wifit3.crack.wpa_psk import psk_matches
from wifit3.dot11.packet import (
    AssocRequestPacket, AssocRespPacket, AuthPacket, BeaconPacket, EapolPacket, Packet, ProbeResponsePacket,
)
from wifit3.dot11.parser import WlanFrameParser
from wifit3.models import AccessPoint, ANoncePattern, Handshake, HandshakeMessage
from wifit3.persist.config import Config
from wifit3.persist.pcap.reader import read_pcap
from wifit3.persist.pcap.writer import write_pcap
from wifit3.persist.save import fresh_path
from wifit3.wlan.sink import WlanSink

ANONCE_FRAME_LEAD_S = 10.0     # hcxpcapngtool and wifit3 pair EAPOL frames up to 5 s apart


@dataclass(frozen=True)
class FourWayHandshake:
    """One 4-way of one client (one ANonce): its frames in arrival order and the AP's beacon."""
    bssid: str
    client_mac: str
    ssid: str                       # "" when unknown (hidden AP, beacon without an SSID)
    beacon: bytes
    decloak_reveal_frame: Optional[bytes]
    messages: tuple[HandshakeMessage, ...]
    authorized: bool                # CrackablePair.ap_accepted_password
    hashline: Optional[Hc22000Line] # the pair's WPA*02/04 line; None without an SSID
    anonce_frames: tuple[HandshakeMessage, ...] = ()    # AccessPoint.anonce_frames

    @classmethod
    def from_pair(cls, hs: Handshake, pair: CrackablePair, ssid: str, ssid_bytes: bytes,
                  decloak_reveal_frame: Optional[bytes],
                  anonce_frames: Iterable[HandshakeMessage] = ()) -> FourWayHandshake:
        hashline = parse_hc22000(hc22000_line(ssid_bytes, hs, pair)) if ssid_bytes else None
        return cls(hs.bssid, hs.client_mac, ssid, hs.beacon_frame or b"", decloak_reveal_frame,
                   tuple(handshake_messages(hs, pair)), pair.ap_accepted_password, hashline, tuple(anonce_frames))

    @property
    def first_seen(self) -> float:
        return self.messages[0].timestamp

    @property
    def messages_label(self) -> str:
        return messages_label(self.messages)

    def matches_psk(self, psk: str) -> bool:
        """True if the passphrase (or 64-hex raw PMK) cracks this 4-way."""
        return self.hashline is not None and psk_matches(psk, self.hashline)

    def write(self, path: Path) -> int:
        """The beacon, the anonce_frames of other associations, the client's Auth and Assoc/Reassoc frames if
        heard, then the 4-way, as a pcap at ``path``; returns the frame count."""
        records: list[tuple[bytes, float]] = []
        for message in self.messages:
            for frame in message.auth_assoc_frames:
                if frame.raw != self.decloak_reveal_frame:
                    records.append((frame.raw, frame.timestamp))
            records.append((message.raw, message.timestamp))
        anonce_records: list[tuple[bytes, float]] = []
        for message in self.anonce_frames:
            if message.nonce not in {m.nonce for m in self.messages}:
                timestamp = min(message.timestamp, self.first_seen - ANONCE_FRAME_LEAD_S)
                anonce_records.append((message.raw, timestamp))
        records = sorted(anonce_records, key=lambda record: record[1]) + records
        first_timestamp = records[0][1]
        if self.decloak_reveal_frame is not None:
            records.insert(0, (self.decloak_reveal_frame, first_timestamp))
        records.insert(0, (self.beacon, first_timestamp))
        return write_pcap(path, records)


class HandshakePcaps:
    """One pcap per handshake: the beacon and every frame of its 4-way. Rewrites the pcap when
    the handshake gains frames, for the handshakes written this session."""

    def __init__(self) -> None:
        # (bssid, client_mac, anonce) -> (pcap_path, num_messages)
        self._written: dict[tuple[str, str, bytes], tuple[Path, int]] = {}

    def save(self, ap: AccessPoint, client_mac: str) -> list[Path]:
        """Writes or rewrites the client's handshakes that gained frames; returns the paths written."""
        hs = ap.handshakes.get(client_mac)
        if hs is None:
            return []
        written: list[Path] = []
        for anonce, pair in hs.valid_pairs_by_instance().items():
            handshake = FourWayHandshake.from_pair(hs, pair, ap.ssid or "", ap.ssid_bytes or b"", ap.decloak_reveal_frame,
                                                   ap.anonce_frames)
            key = (ap.bssid, client_mac, anonce)
            if key in self._written:
                path, frame_count = self._written[key]
                if len(handshake.messages) <= frame_count:
                    continue
            else:
                path = fresh_path(Path(Config.captures_dir), ap.ssid, ap.bssid, "_handshake.pcap")
            handshake.write(path)
            self._written[key] = (path, len(handshake.messages))
            written.append(path)
        return written


def read_handshakes(bssid: str, ssid: Optional[str], paths: Iterable[Path]) -> list[FourWayHandshake]:
    """Every 4-way of ``bssid`` in ``paths``, newest first. Older wifit3 versions saved the same frame in
    several pcaps, so each frame is read once."""
    timestamps: dict[bytes, float] = {}
    for path in paths:
        for frame, timestamp in read_pcap(path):
            timestamps[frame] = max(timestamp, timestamps.get(frame, timestamp))    # anonce_frames may be dated earlier
    beacon: Optional[BeaconPacket] = None
    reveal_packet: Optional[ProbeResponsePacket | AssocRequestPacket] = None
    by_client: dict[str, Handshake] = {}
    auth_assoc_by_client: dict[str, list[Packet]] = {}
    for frame, timestamp in sorted(timestamps.items(), key=lambda item: item[1]):
        packet = WlanFrameParser.parse_80211_frame(frame, 0)
        if packet is None or packet.bssid != bssid:
            continue
        packet.timestamp = timestamp
        if isinstance(packet, (AuthPacket, AssocRequestPacket, AssocRespPacket)) and packet.client_mac:
            auth_assoc_by_client.setdefault(packet.client_mac, []).append(packet)
        if isinstance(packet, BeaconPacket):
            beacon = packet
        elif isinstance(packet, (ProbeResponsePacket, AssocRequestPacket)) and packet.ssid:
            reveal_packet = packet
        elif isinstance(packet, EapolPacket) and packet.client_mac and packet.replay_counter:
            if packet.client_mac not in by_client:
                by_client[packet.client_mac] = Handshake(bssid=bssid, client_mac=packet.client_mac)
            message = HandshakeMessage.from_packet(packet, packet.akm, timestamp)
            message.auth_assoc_frames = auth_assoc_by_client.pop(packet.client_mac, [])
            by_client[packet.client_mac].messages.append(message)
    if beacon is None:
        return []
    decloak_reveal_frame: Optional[bytes] = None
    if beacon.ssid is not None and beacon.ssid_bytes is not None:
        ssid = beacon.ssid
        ssid_bytes = beacon.ssid_bytes
    elif reveal_packet is not None and reveal_packet.ssid is not None and reveal_packet.ssid_bytes is not None:
        ssid = reveal_packet.ssid
        ssid_bytes = reveal_packet.ssid_bytes
        decloak_reveal_frame = reveal_packet.raw
    else:                                # hidden, nothing names it: the caller's SSID
        ssid = ssid or ""
        ssid_bytes = ssid.encode("utf-8")
    anonce_pattern = ANoncePattern.UNKNOWN
    anonces_by_prefix: dict[bytes, bytes] = {}      # two that share all but the last 4 bytes: incremental, as in WlanSink
    for hs in by_client.values():
        for message in hs.messages:
            if message.msg_num in (1, 3) and any(message.nonce) and anonce_pattern is ANoncePattern.UNKNOWN:
                close_anonce = anonces_by_prefix.setdefault(message.nonce[:-4], message.nonce)
                if close_anonce != message.nonce:
                    anonce_pattern = ANoncePattern.from_anonces(close_anonce, message.nonce)
    if anonce_pattern is ANoncePattern.UNKNOWN and len(anonces_by_prefix) > 1:
        anonce_pattern = ANoncePattern.RANDOM
    handshakes: list[FourWayHandshake] = []
    for hs in by_client.values():
        hs.anonce_pattern = anonce_pattern
        hs.beacon_frame = beacon.raw
        hs.akm_offered = list(beacon.elements.akm_suites)
        hs.vendor_akm_offered = beacon.elements.vendor_akm_offered
        hs.rsn_ie_seen = beacon.elements.rsn_element_raw is not None
        for pair in hs.valid_pairs_by_instance().values():
            handshakes.append(FourWayHandshake.from_pair(hs, pair, ssid, ssid_bytes, decloak_reveal_frame))
    handshakes.sort(key=lambda handshake: handshake.first_seen, reverse=True)
    return handshakes


def read_access_points(name: str, frames: Iterable[tuple[bytes, float]]) -> list[AccessPoint]:
    """Every AP in the capture with its handshakes and PMKIDs, stamped with the file's frame times.
    A hidden AP's SSID comes from the last probe response or association request in the capture."""
    sink = WlanSink()
    probe_response_by_bssid: dict[str, bytes] = {}
    reveal_packet_by_bssid: dict[str, ProbeResponsePacket | AssocRequestPacket] = {}
    for frame, timestamp in frames:
        packet = WlanFrameParser.parse_80211_frame(frame, 0)
        if packet is None:
            continue
        sink.update(packet, name, timestamp=timestamp)
        if isinstance(packet, ProbeResponsePacket):
            probe_response_by_bssid.setdefault(packet.bssid, packet.raw)
        if isinstance(packet, (ProbeResponsePacket, AssocRequestPacket)) and packet.ssid:
            reveal_packet_by_bssid[packet.bssid] = packet
    access_points = sink.get_access_points()
    for ap in access_points:
        if ap.is_hidden and ap.bssid in reveal_packet_by_bssid:
            packet = reveal_packet_by_bssid[ap.bssid]
            sink.decloak(ap, packet.ssid, packet.type, packet.ssid_bytes, packet.raw)
        for handshake in ap.handshakes.values():
            if not handshake.beacon_frame and ap.bssid in probe_response_by_bssid:
                handshake.beacon_frame = probe_response_by_bssid[ap.bssid]
    return access_points
