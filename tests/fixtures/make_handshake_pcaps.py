"""The 4-way handshake cases of tests/crack/test_four_way_handshake.py, one small pcap each in tests/fixtures/handshakes/.

Run from the repo root to write the pcaps:
    PYTHONPATH=src:. python tests/fixtures/make_handshake_pcaps.py

A frame line is ``seconds message counter ANonce``, then any options:

    0.00  M1 c1 A
    0.01  M2 c1 A            the MIC is really made with ANonce A
    1.00 (M1 c2 A)           sent, but not heard: not in the pcap
    1.01  M2 c2 A snonce=2   the client's second SNonce (default: one per ANonce)

``A+3`` is the ANonce 3 after A, ``A3`` is unrelated to A. Every MIC is real, so a test can check that a hashline cracks.
The other options:

    client=2                 another client
    password=wrong           the client uses another password than the AP
    nonce=client, nonce=zero an M4 with the SNonce, an M1 or M2 without a nonce
    akm=8, version=1         another AKM, another key descriptor version (0-3)
    rsn=2_8                  the AKMs an M2 names
    key_data=rsn, =none      an M1 with an RSN element, an M2 without one
    cut=10, mic=no           the last 10 bytes missing, no MIC
    r0khid=no                an FT-PSK M2 without its R0KH-ID
    relayed=yes              through a repeater: the keys are made with another MAC than the BSSID
"""
from __future__ import annotations

import functools
import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path

from wifit3.dot11.ap import BssConfig, Encryption, build_beacon
from wifit3.dot11.eapol import (
    AES_128_CMAC, HMAC_MD5_RC4, HMAC_SHA1_AES, LLC_SNAP_EAPOL, MIC_LEN, NONCE_LEN, data_header, eapol_key, set_mic,
)
from wifit3.dot11.ie import GENERIC_RSN_IE
from wifit3.dot11.rsn import AKM_FT_PSK, AKM_PSK, AKM_PSK_SHA256, RSN_OUI
from wifit3.dot11.wpa import (
    KCK_LEN, derive_ft_pmk_r0, derive_ft_pmk_r1, derive_ft_ptk, derive_pmk, derive_ptk, derive_ptk_sha256, eapol_mic,
    eapol_mic_aes_cmac, eapol_mic_hmac_md5,
)
from wifit3.models import ANoncePattern
from wifit3.persist.pcap.writer import write_pcap

FOLDER = Path(__file__).parent / "handshakes"
SSID = b"handshake-test"
BSSID = bytes.fromhex("020000000a01")
REPEATED_AP = bytes.fromhex("020000000a02")     # the source of a relayed=yes frame, and the MAC its keys are made with
CLIENTS = {number: bytes.fromhex(f"020000000c{number:02x}") for number in range(1, 10)}
PASSWORD = "correct password"
WRONG_PASSWORD = "an old password"
START = 1_700_000_000.0

_KEY_INFO = {1: 0x0088, 2: 0x0108, 3: 0x13C8, 4: 0x0308}
_FRAME = re.compile(r"(?P<time>[\d.]+)\s+(?P<missed>\(?)M(?P<message>[1-4]) c(?P<counter>\d+) (?P<anonce>[A-Z]\d*)"
                    r"(?:\+(?P<step>\d+))?(?P<options>(?: [a-z_\d]+=\w+)*)\)?(?:\s+#.*)?")
_MDID, _R0KH_ID, _R1KH_ID = b"\x12\x34", b"r0kh.test", bytes.fromhex("020000000a01")


class HandshakeLabel(Enum):
    CRACKABLE = auto()          # its ANonce is certain
    MIGHT_NOT_CRACK = auto()    # its ANonce can be another connection's
    NOT_CRACKABLE = auto()      # its AKM can't be cracked


@dataclass(frozen=True)
class ExpectedHandshake:
    label: HandshakeLabel
    anonce: str
    ap_accepted_password: bool = False
    cracks: bool = True             # one of its hashlines cracks with the password the client used


def crackable(anonce: str, *, accepted: bool = False) -> ExpectedHandshake:
    return ExpectedHandshake(HandshakeLabel.CRACKABLE, anonce, accepted)


def might_not_crack(anonce: str, *, accepted: bool = False, cracks: bool = True) -> ExpectedHandshake:
    return ExpectedHandshake(HandshakeLabel.MIGHT_NOT_CRACK, anonce, accepted, cracks)


def not_crackable(anonce: str, *, accepted: bool = False) -> ExpectedHandshake:
    return ExpectedHandshake(HandshakeLabel.NOT_CRACKABLE, anonce, accepted, cracks=False)


@dataclass(frozen=True)
class HandshakeCase:
    """``anonce_pattern`` other than UNKNOWN: a minute earlier the AP sent M1s to another client that show it."""
    name: str
    anonce_pattern: ANoncePattern
    frames: str
    expected: tuple[ExpectedHandshake, ...]
    akms: tuple[int, ...] = (AKM_PSK,)      # the AP's
    hcx_difference: str = ""                # why hcxpcapngtool --all --nonce-error-corrections=8 writes other ANonces
    only_hcx_cracks: bool = False           # hcxpcapngtool writes a hashline that cracks, and we don't
    # What each MIC was made with, once records() has run.
    passwords: dict[bytes, str] = field(default_factory=dict, init=False, compare=False, repr=False)
    anonces: dict[bytes, bytes] = field(default_factory=dict, init=False, compare=False, repr=False)

    @property
    def path(self) -> Path:
        return FOLDER / f"{self.name}.pcap"

    def anonce(self, name: str) -> bytes:
        """``A`` or ``A+3`` as this AP sends it."""
        letter, _, step = name.partition("+")
        base = hashlib.sha256(b"ANonce " + (b"" if self._counts_up else letter.encode())).digest()
        byte_order = "little" if self.anonce_pattern is ANoncePattern.INCREMENTAL_BE else "big"
        start = 0x20000000 + 1000 * (ord(letter[0]) - ord("A")) if self._counts_up else 0x20000000
        return base[:-4] + (start + int(step or 0)).to_bytes(4, byte_order)

    @property
    def _counts_up(self) -> bool:
        return self.anonce_pattern in (ANoncePattern.INCREMENTAL_LE, ANoncePattern.INCREMENTAL_BE)

    def records(self) -> list[tuple[bytes, float]]:
        """The pcap's (frame, time) records: a beacon, the M1s that show the pattern, and the frames that were heard."""
        records = [(self._beacon(), START - 61)]
        if self.anonce_pattern is not ANoncePattern.UNKNOWN:
            earlier = ("A+900", "A+901") if self._counts_up else ("Y", "Z")
            for i, name in enumerate(earlier):
                m1 = eapol_key(key_info=_KEY_INFO[1] | HMAC_SHA1_AES, key_len=16, replay=1, nonce=self.anonce(name))
                records.append((data_header(to_ds=False, bssid=BSSID, client=CLIENTS[9]) + LLC_SNAP_EAPOL + m1, START - 60 + 10 * i))
        for line in self.frames.strip().splitlines():
            match = _FRAME.fullmatch(line.strip())
            if match is None:
                raise ValueError(f"{self.name}: can't read {line!r}")
            frame = self._frame(match)
            if not match["missed"]:
                records.append((frame, START + float(match["time"])))
        return records

    def _beacon(self) -> bytes:
        beacon = build_beacon(BssConfig(bssid=BSSID, ssid=SSID, channel=1, encryption=Encryption.WPA2_PSK), tsf=0)
        return beacon.replace(GENERIC_RSN_IE, _rsn_ie(self.akms))

    def _frame(self, match: re.Match[str]) -> bytes:
        options = dict(option.split("=") for option in match["options"].split())
        message, counter = int(match["message"]), int(match["counter"])
        anonce_name = match["anonce"] + (f"+{match['step']}" if match["step"] else "")
        anonce = self.anonce(anonce_name)
        client = CLIENTS[int(options.pop("client", "1"))]
        akm = int(options.pop("akm", str(self.akms[0])))
        default_version = AES_128_CMAC if akm in (AKM_PSK_SHA256, AKM_FT_PSK) else HMAC_SHA1_AES if akm == AKM_PSK else 0
        version = int(options.pop("version", str(int(default_version))))
        snonce = hashlib.sha256(f"SNonce {options.pop('snonce', anonce_name)}".encode() + client).digest()
        password = WRONG_PASSWORD if options.pop("password", "") == "wrong" else PASSWORD
        nonce_option = options.pop("nonce", "")
        cut_off = int(options.pop("cut", "0"))
        has_mic = options.pop("mic", "yes") == "yes"
        has_r0khid = options.pop("r0khid", "yes") == "yes"
        key_data_option = options.pop("key_data", "")
        authenticator = REPEATED_AP if options.pop("relayed", "no") == "yes" else BSSID
        rsn_akms = tuple(int(number) for number in options.pop("rsn", str(akm)).split("_"))
        if options:
            raise ValueError(f"{self.name}: unknown options {options}")

        key_data = b""
        if key_data_option == "rsn":
            key_data = _rsn_ie(self.akms)
        elif message == 2 and key_data_option != "none":
            key_data = _rsn_ie(rsn_akms) + (_ft_elements(has_r0khid) if akm == AKM_FT_PSK else b"")
        elif message == 3:
            key_data = hashlib.sha256(b"encrypted key data" + anonce).digest() + bytes(range(24))
        nonce = {1: anonce, 2: snonce, 3: anonce, 4: snonce if nonce_option == "client" else bytes(NONCE_LEN)}[message]
        if nonce_option == "zero":
            nonce = bytes(NONCE_LEN)
        payload = eapol_key(key_info=_KEY_INFO[message] | version, key_len=16 if message in (1, 3) else 0, replay=counter,
                            nonce=nonce, key_data=key_data)
        if message != 1 and has_mic:
            mic = _mic(akm, version, password, authenticator, client, anonce, snonce, payload)
            payload = set_mic(payload, mic)
            self.passwords[mic] = password
            self.anonces[mic] = anonce
        header = data_header(to_ds=message in (2, 4), bssid=BSSID, client=client)
        frame = header[:16] + authenticator + header[22:] + LLC_SNAP_EAPOL + payload
        return frame[:-cut_off] if cut_off else frame


def _rsn_ie(akms: tuple[int, ...]) -> bytes:
    body = bytes.fromhex("0100000fac040100000fac04") + len(akms).to_bytes(2, "little")
    body += b"".join(RSN_OUI + bytes([akm]) for akm in akms) + bytes(2)
    return bytes([48, len(body)]) + body


def _ft_elements(has_r0khid: bool) -> bytes:
    mobility_domain = bytes([54, 3]) + _MDID + b"\x00"
    ft = bytes(82) + bytes([1, len(_R1KH_ID)]) + _R1KH_ID
    if has_r0khid:
        ft += bytes([3, len(_R0KH_ID)]) + _R0KH_ID
    return mobility_domain + bytes([55, len(ft)]) + ft


_derive_pmk = functools.cache(derive_pmk)


def _mic(akm: int, version: int, password: str, authenticator: bytes, client: bytes, anonce: bytes, snonce: bytes,
         payload: bytes) -> bytes:
    if akm not in (AKM_PSK, AKM_PSK_SHA256, AKM_FT_PSK) or version == 0:
        return hashlib.sha256(b"a MIC of another key" + payload).digest()[:MIC_LEN]
    pmk = _derive_pmk(password, SSID)
    if akm == AKM_FT_PSK:
        pmk_r0, _ = derive_ft_pmk_r0(pmk, SSID, _MDID, _R0KH_ID, client)
        return eapol_mic_aes_cmac(derive_ft_ptk(derive_ft_pmk_r1(pmk_r0, _R1KH_ID, client), snonce, anonce, authenticator, client, KCK_LEN), payload)
    if version == AES_128_CMAC:
        return eapol_mic_aes_cmac(derive_ptk_sha256(pmk, authenticator, client, anonce, snonce, KCK_LEN), payload)
    if version == HMAC_MD5_RC4:
        return eapol_mic_hmac_md5(derive_ptk(pmk, authenticator, client, anonce, snonce, KCK_LEN), payload)
    return eapol_mic(derive_ptk(pmk, authenticator, client, anonce, snonce, KCK_LEN), payload)


def main() -> None:
    from tests.fixtures.handshake_cases import CASES
    from tests.fixtures.simulated_handshakes import SIMULATED_CASES
    FOLDER.mkdir(exist_ok=True)
    for path in FOLDER.glob("*.pcap"):
        path.unlink()
    for case in CASES + SIMULATED_CASES:
        write_pcap(case.path, case.records())
    print(f"{len(CASES + SIMULATED_CASES)} pcaps in {FOLDER}")


if __name__ == "__main__":
    main()
