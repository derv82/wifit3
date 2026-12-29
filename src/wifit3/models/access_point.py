"""Scan-registry models: an access point and its per-AP sub-data (WEP IV counters,
previously-saved capture artifacts).
"""
import time
from collections import deque
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Dict, List, Optional, Set

from wifit3.dot11.ie import ChannelSwitchAnnouncement, SaePwe
from wifit3.dot11.pmf import PmfPosture
from wifit3.dot11.rsn import AKM_OWE, ENTERPRISE_AKM_SUITES, SAE_AKM_SUITES
from wifit3.dot11.sae import SaeCommit, SaeCommitStatus
from wifit3.text import displayable_ssid

from .handshake import Handshake
from .identity import ApIdentity, IdKey, IdSource

_NO_PASSPHRASE_AKM_SUITES = ENTERPRISE_AKM_SUITES | {AKM_OWE}


class ANoncePattern(IntEnum):
    """How an AP picks the ANonce of each new association, as the bits it sets in a hashline's message pair."""
    RANDOM = 0x00
    UNKNOWN = 0x80          # nonce correction, both byte orders
    INCREMENTAL_LE = 0xA0   # hashcat's detected_le: the ANonce's last byte goes up
    INCREMENTAL_BE = 0xC0   # hashcat's detected_be: the ANonce's 4th byte from the end goes up


@dataclass
class WepStats:
    """WEP IV counter for one AP: unique IVs seen."""
    unique_ivs: int = 0


class CaptureType(StrEnum):
    """Kind of a saved capture artifact, one member per on-disk file kind. Distinct
    from the watchers.ap_watcher.ApEvent classes, which are live AP events."""
    HS = "HS"
    PMKID = "PMKID"
    SAE = "SAE"                   # an AP's group-19 SAE Commit, crackable once its PWE is recovered
    WEP = "WEP"
    WPS_PIN = "WPS_PIN"
    WPS_PBC = "WPS_PBC"
    WPA_PSK = "WPA_PSK"           # passphrase recovered from a handshake/PMKID (e.g. hashcat)


WPS_CAPTURE_TYPES = frozenset({CaptureType.WPS_PIN, CaptureType.WPS_PBC})
HASHLINE_CAPTURE_TYPES = frozenset({CaptureType.HS, CaptureType.PMKID})   # crackable as .hc22000
PSK_CAPTURE_TYPES = frozenset({CaptureType.WPA_PSK, *WPS_CAPTURE_TYPES})    # value is a WPA PSK
# A WEP key cracked from the AP's IVs, or WPS credentials the AP sent.
AP_RECOVERED_CAPTURE_TYPES = frozenset({CaptureType.WEP, *WPS_CAPTURE_TYPES})
# A stored key's type as it reads in a sentence: ``WPS PIN 12345670``.
CREDENTIAL_NAMES = {CaptureType.WPA_PSK: "PSK", CaptureType.WPS_PIN: "WPS PIN", CaptureType.WEP: "WEP key"}
MEDIATEK_CHIPSET = "MediaTek"


@dataclass
class PersistedCapture:
    """One previously-saved capture artifact found under captures/."""
    type: CaptureType
    timestamp: int                  # epoch seconds, parsed from the filename
    path: str                       # source file under captures/
    bssid: str                      # AP this capture belongs to (colon form)
    value: Optional[str] = None     # WEP key (hex) / WPS PSK; None for HS/PMKID
    ssid: Optional[str] = None      # parsed from the filename, for display (VAULT)
    pin: Optional[str] = None       # WPS PIN (WPS_PIN captures only)
    ssid_bytes: Optional[bytes] = None  # .hc22000: the first hashline's ESSID when its SSID names the
                                        # file; _sae.json: the SSID the commit was captured under


@dataclass
class AccessPoint:
    bssid: str
    ssid: Optional[str] = None
    # The SSID element as sent: hashlines and transmitted frames use these, not ssid. None while hidden.
    ssid_bytes: Optional[bytes] = None
    # What the UI shows: displayable_ssid(ssid_bytes). Log lines and filenames use ssid.
    ssid_displayable: Optional[str] = None
    channel: int = 1
    encryption: str = "Unknown"
    # Structured security fields from the RSN IE; `encryption` (above) is the airodump-style string.
    akms: List[str] = field(default_factory=list)
    # AKM suite numbers (00-0F-AC:N) from the RSN IE; vendor-OUI AKMs appear only in `akms`.
    akm_suites: List[int] = field(default_factory=list)
    rsn_valid: bool = False
    vendor_akm_offered: bool = False  # an AKM outside 00-0F-AC (DPP, OSEN, ...)
    pairwise_cipher: Optional[str] = None
    beacons: int = 0
    # Most recent beacon/probe-resp timestamp.
    last_seen: float = field(default_factory=time.time)
    wpa3: bool = False
    transition_mode: bool = False
    sae_pwe: SaePwe = SaePwe.HUNT_AND_PECK_ONLY
    pmf_capable: bool = False
    pmf_required: bool = False
    beacon_protection: bool = False
    channel_switch: Optional[ChannelSwitchAnnouncement] = None   # from the latest beacon / probe response
    # Passively observed EAP method Type numbers (EAPOL-Type-0), aggregated across clients.
    observed_eap_methods: Set[int] = field(default_factory=set)
    # Passively observed SAE Commit statuses, to or from the AP.
    observed_sae_methods: Set[SaeCommitStatus] = field(default_factory=set)

    chipset: Optional[str] = None  # from a chipset driver's vendor IE

    # WPS state decoded from the WPS vendor IE (tag 221, OUI 00:50:F2 type 4).
    wps: bool = False
    wps_locked: bool = False
    wps_version: Optional[str] = None  # "1.0" / "2.0"
    wps_device_password_id: Optional[int] = None  # 0x0004 = PBC
    identity: ApIdentity = field(default_factory=ApIdentity)
    # Set while the AP is advertising an active Registrar (PIN or, with
    # DevPwId 0x0004, a Push-Button walk window). Drives wps_pbc_active.
    wps_selected_registrar: bool = False

    # Most recent raw beacon bytes, and the monotonic clock when it arrived.
    last_beacon_frame: Optional[bytes] = None
    last_beacon_time: float = 0

    # Raw RSN IE bytes (tag 48, incl. the 2-byte tag header) as advertised in the AP's beacons.
    rsn_ie: Optional[bytes] = None

    # How this AP's SSID was learned, if it was ever hidden.
    # None = we never saw it hidden, or it's still hidden.
    decloak_method: Optional[str] = None
    decloak_reveal_frame: Optional[bytes] = None  # Frame that names a hidden AP

    # BSSIDs we believe are virtual interfaces of the same physical radio (Main + Guest +
    # IoT on one router). Bidirectional.
    siblings: List[str] = field(default_factory=list)

    # Per-client handshake captures, keyed by client MAC (clients can capture simultaneously).
    handshakes: Dict[str, Handshake] = field(default_factory=dict)
    anonce_pattern: ANoncePattern = ANoncePattern.UNKNOWN   # until two different ANonces are heard

    # The AP's own SAE Commits, keyed by scalar hex so retransmits collapse into one.
    sae_commits: Dict[str, SaeCommit] = field(default_factory=dict)

    # WEP IV counters, populated for WEP APs on the first encrypted Data frame (None otherwise).
    wep: Optional[WepStats] = None

    # Recovered WEP key (the cracker's payoff).
    wep_key: Optional[bytes] = None

    # Recovered WPS PSK from a successful Push-Button (PBC) capture.
    wps_pbc_psk: Optional[str] = None

    # Recovered WPS PIN + the passphrase it yielded, from a successful PIN brute-force.
    # Kept distinct from wps_pbc_psk (PIN vs Push-Button).
    wps_pin: Optional[str] = None
    wps_pin_psk: Optional[str] = None

    # Smoothed RSSI per receiving card (card name -> dBm), written by WlanSink.
    signal_by_card: Dict[str, int] = field(default_factory=dict)
    signal_history: Dict[str, deque[int]] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if self.ssid_bytes is None and self.ssid:
            self.ssid_bytes = self.ssid.encode("utf-8")
        if self.ssid_displayable is None and self.ssid_bytes is not None:
            self.ssid_displayable = displayable_ssid(self.ssid_bytes)
        if self.bssid and not self.identity.get_source_value(IdKey.MANUFACTURER, IdSource.OUI):
            from wifit3.id.common import vendor_for_mac
            vendor = vendor_for_mac(self.bssid)
            if vendor:
                self.identity.set(IdSource.OUI, IdKey.MANUFACTURER, vendor)

    @property
    def signal(self) -> int:
        """Strongest smoothed RSSI (dBm) across the cards that hear this AP; -100 if none yet."""
        return max(self.signal_by_card.values(), default=-100)

    @property
    def wps_pbc_active(self) -> bool:
        """True during a WPS Push-Button walk window: the AP advertises PBC
        (Device Password ID 0x0004) with an active Selected Registrar."""
        return (
            self.wps
            and self.wps_selected_registrar
            and self.wps_device_password_id == 0x0004
        )

    @property
    def is_hidden(self) -> bool:
        """No usable SSID: never seen, or only hidden (empty or NUL-filled) SSID elements."""
        return self.ssid_bytes is None

    @property
    def pmf_posture(self) -> PmfPosture:
        """802.11w posture from the advertised MFPC (`pmf_capable`) / MFPR (`pmf_required`) bits."""
        if self.pmf_required:
            return PmfPosture.REQUIRED if self.pmf_capable else PmfPosture.INVALID
        return PmfPosture.OPTIONAL if self.pmf_capable else PmfPosture.DISABLED


def eap_only(ap: AccessPoint) -> bool:
    """True when every advertised AKM is 802.1X/EAP or FILS (no PSK, no SAE)."""
    return (bool(ap.akm_suites) and not ap.vendor_akm_offered
            and set(ap.akm_suites) <= ENTERPRISE_AKM_SUITES)


def no_passphrase(ap: AccessPoint) -> bool:
    """True when every advertised AKM is 802.1X/EAP, FILS or OWE."""
    return (bool(ap.akm_suites) and not ap.vendor_akm_offered
            and set(ap.akm_suites) <= _NO_PASSPHRASE_AKM_SUITES)


def is_mediatek_sae(ap: AccessPoint) -> bool:
    """True when AP is WPA3/SAE and has a MediaTek chipset."""
    return ap.chipset == MEDIATEK_CHIPSET and bool(SAE_AKM_SUITES.intersection(ap.akm_suites))
