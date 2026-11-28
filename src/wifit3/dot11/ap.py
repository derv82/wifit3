"""AP-side 802.11 frame builders for the FakeAP responder (802.11 spec, no I/O).

``build_beacon`` / ``build_probe_response`` advertise a ``BssConfig``; ``auth_resp`` / ``assoc_resp``
/ ``eapol_m1`` answer auth/assoc then open the 4-way with our ANonce to capture the client's M2.
"""
import struct
from dataclasses import dataclass
from enum import StrEnum
from typing import Optional

from wifit3.dot11.auth_assoc import CAP_ESS, CAP_PRIVACY, CAP_SHORT_PREAMBLE, CAP_SHORT_SLOT
from wifit3.dot11.chan import channel_operating_class, is_dfs_channel
from wifit3.dot11.ie import (
    csa_ie, ds_param_ie, ecsa_ie, ext_rates_ie, iter_information_elements, rates_ie,
    secondary_channel_offset_ie, ssid_ie,
)
from wifit3.dot11.eapol import data_header, eapol_key, LLC_SNAP_EAPOL
from wifit3.dot11.mac import BROADCAST_MAC, mac_header
from wifit3.dot11.rsn import CIPHER_CCMP, parse_rsn_element

_BEACON_HEAD = 36               # 24B MAC header + 12B fixed (timestamp, interval, capability)
_ELEMID_SSID = 0x00
_ELEMID_COUNTRY = 0x07
_ELEMID_POWER_CONSTRAINT = 0x20
_ELEMID_TPC_REPORT = 0x23
_ELEMID_RSN = 0x30
_ELEMID_HT_OP = 0x3D            # 61 HT Operation (primary channel + secondary-channel offset)
_AID_FIELD_BITS = 0xC000        # 802.11: the AID field's two MSBs are set
_M1_KEY_INFO = 0x008A          # Pairwise + Key ACK + key descriptor version 2 (HMAC-SHA1, PSK)
_CCMP_KEY_LEN = 16
_CAP_SPECTRUM_MANAGEMENT = 0x0100
_BEACON_INTERVAL_TU = 100
_TIM = bytes.fromhex("050400010000")             # DTIM count 0, period 1, no buffered traffic
_ERP = bytes.fromhex("2a0100")
_RSN_HEAD = bytes.fromhex("30140100000fac")       # version 1, group cipher OUI
_RSN_TAIL = bytes.fromhex("0100000fac040100000fac020000")   # CCMP pairwise, PSK AKM, PMF off
_HT_CAPABILITIES = bytes.fromhex("2d1a0c0000ff" + "00" * 22)  # SMPS disabled, 20 MHz, MCS 0-7
_HT_OPERATION_LEN = 22
_WMM_PARAMETER = bytes.fromhex("dd180050f20201010000" "03a40000" "27a40000" "42435e00" "62322f00")


class Encryption(StrEnum):
    OPEN = "open"          # no RSN element, Privacy 0
    WPA2_PSK = "wpa2-psk"  # RSN: CCMP pairwise, PSK AKM, PMF off


@dataclass(frozen=True)
class BssConfig:
    """The BSS a beacon / probe response advertises. ``country``, ``power_constraint`` and
    ``tpc_report`` are whole elements from the target, or b"" when it sent none."""
    bssid: bytes
    ssid: bytes
    channel: int
    encryption: Encryption
    group_cipher: int = CIPHER_CCMP  # ignored when OPEN
    country: bytes = b""
    power_constraint: bytes = b""
    tpc_report: bytes = b""


@dataclass(frozen=True)
class ChannelSwitch:
    new_channel: int
    count: int = 0


def build_beacon(bss: BssConfig, tsf: int, switch: Optional[ChannelSwitch] = None) -> bytes:
    """Beacon for ``bss`` with timestamp ``tsf`` (µs); the driver stamps the sequence number."""
    return (mac_header(b"\x80\x00", BROADCAST_MAC, bss.bssid, bss.bssid)
            + _fixed_fields(bss, tsf) + _elements(bss, tim=True, switch=switch))


def build_probe_response(bss: BssConfig, client: bytes, tsf: int) -> bytes:
    """Probe response to ``client``: the beacon's fields and elements, minus TIM."""
    return (mac_header(b"\x50\x00", client, bss.bssid, bss.bssid)
            + _fixed_fields(bss, tsf) + _elements(bss, tim=False))


def _capability(bss: BssConfig) -> int:
    capability = CAP_ESS
    if bss.encryption is not Encryption.OPEN:
        capability |= CAP_PRIVACY
    if bss.channel <= 14:
        capability |= CAP_SHORT_PREAMBLE | CAP_SHORT_SLOT
    if is_dfs_channel(bss.channel):
        capability |= _CAP_SPECTRUM_MANAGEMENT
    return capability


def _fixed_fields(bss: BssConfig, tsf: int) -> bytes:
    return struct.pack("<QHH", tsf, _BEACON_INTERVAL_TU, _capability(bss))


def _ht_operation(channel: int) -> bytes:
    """HT Operation: ``channel`` as the primary, 20 MHz, no protection, empty basic MCS set."""
    return bytes([_ELEMID_HT_OP, _HT_OPERATION_LEN, channel]) + bytes(_HT_OPERATION_LEN - 1)


def _elements(bss: BssConfig, tim: bool, switch: Optional[ChannelSwitch] = None) -> bytes:
    elements = ssid_ie(bss.ssid) + rates_ie(bss.channel)
    if bss.channel <= 14:
        elements += ds_param_ie(bss.channel)
    if tim:
        elements += _TIM
    elements += bss.country + bss.power_constraint + bss.tpc_report
    if switch is not None:
        elements += csa_ie(switch.new_channel, count=switch.count)
    if bss.channel <= 14:
        elements += _ERP
    elements += ext_rates_ie(bss.channel)
    if bss.encryption is Encryption.WPA2_PSK:
        elements += _RSN_HEAD + bytes([bss.group_cipher]) + _RSN_TAIL
    elements += _HT_CAPABILITIES + _ht_operation(bss.channel)
    if switch is not None:
        # ECSA carries the new channel's operating class, so a cross-band switch is unambiguous.
        elements += ecsa_ie(switch.new_channel, count=switch.count,
                            operating_class=channel_operating_class(switch.new_channel))
        elements += secondary_channel_offset_ie(0)       # SCN: the new channel is 20 MHz
    return elements + _WMM_PARAMETER


def _resp_header(fc: bytes, bssid: bytes, client: bytes) -> bytes:
    return mac_header(fc, client, bssid, bssid)


def auth_resp(bssid: bytes, client: bytes, algorithm: int = 0, status: int = 0) -> bytes:
    """Authentication response: ``algorithm``, sequence 2, ``status``."""
    return _resp_header(b"\xb0\x00", bssid, client) + struct.pack("<HHH", algorithm, 2, status)


def assoc_resp(bss: BssConfig, client: bytes, aid: int = 1, status: int = 0,
               reassoc: bool = False) -> bytes:
    """(Re)Association Response: ``bss``'s capability, ``status`` and AID, then the rates, HT and
    WMM elements its beacon advertises."""
    body = (struct.pack("<HHH", _capability(bss), status, aid | _AID_FIELD_BITS)
            + rates_ie(bss.channel) + ext_rates_ie(bss.channel)
            + _HT_CAPABILITIES + _ht_operation(bss.channel) + _WMM_PARAMETER)
    return _resp_header(b"\x30\x00" if reassoc else b"\x10\x00", bss.bssid, client) + body


def eapol_m1(bssid: bytes, client: bytes, anonce: bytes, replay: int = 1) -> bytes:
    """4-way message 1 (AP->client): our ANonce, no MIC."""
    payload = eapol_key(key_info=_M1_KEY_INFO, key_len=_CCMP_KEY_LEN, replay=replay, nonce=anonce)
    return data_header(to_ds=False, bssid=bssid, client=client) + LLC_SNAP_EAPOL + payload


def parse_bss_config(frame: bytes, channel: int, bssid: Optional[bytes] = None, *,
                     encryption: Encryption, ssid: Optional[bytes] = None) -> BssConfig:
    """The BSS that ``frame`` advertises, but on ``channel`` under ``encryption``.
    ``bssid`` and ``ssid`` (b"" = hidden) default to the frame's."""
    if len(frame) < _BEACON_HEAD:
        raise ValueError(f"frame too short to parse: {len(frame)} bytes")
    target_ssid = b""
    group_cipher = CIPHER_CCMP
    country = b""
    power_constraint = b""
    tpc_report = b""
    for tag_id, body, elem in iter_information_elements(frame, _BEACON_HEAD):
        if tag_id == _ELEMID_SSID:
            target_ssid = body
        elif tag_id == _ELEMID_COUNTRY:
            country = elem
        elif tag_id == _ELEMID_POWER_CONSTRAINT:
            power_constraint = elem
        elif tag_id == _ELEMID_TPC_REPORT:
            tpc_report = elem
        elif tag_id == _ELEMID_RSN:
            rsn = parse_rsn_element(body)
            if rsn is not None and rsn.group_cipher_suite is not None:
                group_cipher = rsn.group_cipher_suite
    return BssConfig(
        bssid=frame[16:22] if bssid is None else bssid,
        ssid=target_ssid if ssid is None else ssid,
        channel=channel, encryption=encryption, group_cipher=group_cipher, country=country,
        power_constraint=power_constraint, tpc_report=tpc_report)
