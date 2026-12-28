"""Single source of truth for WPA/WPA2 4-way handshake crackability + hc22000.

The "did we capture a handshake?" verdict AND the hc22000 hashline build both route
through ``crackable_pairs()``, so a banner can never claim a capture that ``save``
then silently refuses: they are literally the same code path.

Ground truth: what each 4-way message carries and what hashcat needs
---------------------------------------------------------------------
hashcat (mode 22000) cracks by guessing the PMK, deriving the PTK from
``ANonce + SNonce + AP_MAC + STA_MAC``, recomputing the MIC over a captured
EAPOL frame, and comparing. So it needs ANonce, SNonce, a MIC, and the exact
802.1X bytes that MIC covered.

    Msg  Dir      Nonce field      MIC   Gives hashcat
    M1   AP->STA  ANonce           no    ANonce only
    M2   STA->AP  SNonce           yes   SNonce + MIC + EAPOL
    M3   AP->STA  ANonce (repeat)  yes   ANonce (its own MIC/EAPOL are unused)
    M4   STA->AP  usually ZERO     yes   MIC + EAPOL; SNonce only if not zeroed

hashcat reads the SNonce out of the *MIC frame's* embedded nonce, so the MIC
frame must actually contain the SNonce. That means the MIC frame is always M2
(SNonce present) or M4 (only when the client didn't zero its nonce), never M3
(its nonce is the ANonce) and never M1 (no MIC). hashcat's MESSAGEPAIR table:

    0x00  M1+M2, EAPOL from M2   always crackable (M2 complete)
    0x02  M2+M3, EAPOL from M2   always crackable (M2 complete; M3 = ANonce)
    0x05  M3+M4, EAPOL from M4   only if M4's nonce != 0 (echoed SNonce)
    0x01  M1+M4, EAPOL from M4   only if M4's nonce != 0
    0x03/0x04 (EAPOL from M3)    marked "unused" by hashcat, never emitted here

So a "captured handshake" requires a complete M2 (or, rarely, a complete M4 with a
non-zero nonce) plus an M1 or M3 from the same association.

References:
  - hashcat 22000 hashline format + MESSAGEPAIR semantics:
    https://github.com/hashcat/hashcat/issues/1816
    https://github.com/hashcat/hashcat/blob/master/src/modules/module_22000.c
  - Pairing + tolerance heuristics mirrored from hcxpcapngtool (EAPOLTIMEOUT 5 s,
    --nonce-error-corrections 8, the MESSAGEPAIR table):
    https://github.com/ZerBea/hcxtools
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional

from wifit3.models import AccessPoint, HandshakeMessage, Handshake
from wifit3.dot11.eapol import AES_128_CMAC, HMAC_SHA1_AES, KEY_DESCRIPTOR_VERSION_MASK
from wifit3.dot11.rsn import (
    AKM_FT_PSK,
    AKM_FT_PSK_SHA384,
    AKM_OWE,
    AKM_PSK,
    AKM_PSK_SHA256,
    AKM_PSK_SHA384,
    ENTERPRISE_AKM_SUITES,
    SAE_AKM_SUITES,
)

# hashcat module_22000 MESSAGEPAIR bytes (EAPOL-source encoded in the low bits).
_PAIR_M1M2_E2 = 0x00
_PAIR_M1M4_E4 = 0x01
_PAIR_M2M3_E2 = 0x02
_PAIR_M3M4_E4 = 0x05

_KEY_INFO_OFFSET = 5

# MIC sits at offset 81 within the 802.1X payload; a usable MIC frame's payload
# must reach at least through it (81 + 16).
_MIC_OFFSET = 81
_MIC_LEN = 16
_FULL_EAPOL = _MIC_OFFSET + _MIC_LEN
_NONCE_LEN = 32
_ZERO_NONCE = b"\x00" * _NONCE_LEN
_ZERO_MIC = b"\x00" * _MIC_LEN

# Coarse wall-clock backstop matching hcxpcapngtool's EAPOLTIMEOUT (5 s): two
# frames whose replay counters line up but that arrived farther apart than this
# aren't paired. The precise binding is arrival order in crackable_pairs; this is
# skipped when timestamps are unset (fixtures / round-tripped pcaps).
_EAPOL_PAIR_WINDOW_S = 5.0
# How far apart an M2 and its M1 or M3 may be when their replay counters match exactly.
_EAPOL_ANSWER_WINDOW_S = 0.5

# hcxpcapngtool/hashcat --nonce-error-corrections default and MESSAGEPAIR bit 7.
NONCE_ERROR_CORRECTIONS = 8
NONCE_CORRECTION_BIT = 0x80
# MESSAGEPAIR bits 5 and 6: which end of the ANonce's last 4 bytes the AP counts up.
LE_ROUTER_BIT = 0x20
BE_ROUTER_BIT = 0x40

# ----- AKM crackability (00-0F-AC suite numbers) -----------------------------
# A capture is worth emitting only if hashcat -m 22000 can crack the *specific
# artifact*: the PMK must be passphrase-derived (PBKDF2) AND hashcat must support
# the resulting hashline. SAE (ephemeral PMK), EAP (PMK from the 802.1X MSK, no
# passphrase), OWE (no password) fail the first test. FT-PSK-SHA384 passes it but
# fails the second (-m 22000's FT path is the SHA-256 KDF only), so the artifacts
# gate differently:
#
#   EAPOL: hashcat reads the Key Descriptor Version from the embedded frame, so plain
#     PSK (keyver 2) AND PSK-SHA256 (keyver 3 / AES-CMAC) both crack as WPA*02.
#     FT-PSK (AKM 4) cracks as WPA*04, which needs an M2 of keyver 3 carrying the
#     MDID, R0KH-ID and R1KH-ID; any other FT-PSK pair is withheld as "FT".
#     → uncrackable AKMs = SAE | FT-PSK-SHA384 | PSK-SHA384 | EAP | OWE.
#   PMKID: plain PSK (AKM 2, HMAC-SHA1) and PSK-SHA256 (AKM 6, HMAC-SHA256, flagged
#     by MESSAGEPAIR "03") as WPA*01; FT-PSK (AKM 4, PMKR1Name) as WPA*03, once an M2
#     of the same client supplied the three FT identifiers.
#
# SAE, FT, PSK-SHA384, EAP, and OWE are *strict* (withhold on an unconfirmed transition AP); an
# FT-PSK capture also needs its AKM known, since that picks WPA*04 over WPA*02.
# A PMKID of unknown AKM takes the algorithm from its M1's key descriptor version
# (3 = SHA256, 2 = SHA1); failing that, SHA1 unless the AP offers no plain PSK.
_FT_PSK_AKMS = frozenset({AKM_FT_PSK, AKM_FT_PSK_SHA384})
_FT_KEY_DESCRIPTOR_VERSION = AES_128_CMAC   # hashcat rejects a WPA*04 of any other keyver
_FT_KEY_HOLDER_ID_MAX_LEN = 48
# PSK (HMAC-SHA1 PMKID) and PSK-SHA256 (HMAC-SHA256 PMKID): plain WPA*01 / WPA*02.
_WPA2_PSK_AKMS = frozenset({AKM_PSK, AKM_PSK_SHA256})
_PMKID_AKM_BY_KEY_DESCRIPTOR_VERSION = {HMAC_SHA1_AES: AKM_PSK, AES_128_CMAC: AKM_PSK_SHA256}

# Supported PSK capture AKMs: PSK, FT-PSK (additionally gated), PSK-SHA256.
PSK_CAPTURE_AKMS = _WPA2_PSK_AKMS | {AKM_FT_PSK}
_EAP_LABEL = "EAP/Enterprise"               # badge for a captured-but-worthless EAP 4-way
_OWE_LABEL = "OWE"                          # badge for a captured-but-worthless OWE (open) 4-way
_PSK_SHA384_LABEL = "PSK-SHA384"
_UNSUPPORTED_LABEL = "Unsupported AKM"
_SAE_LABEL = "SAE"                          # an SAE 4-way: the PMK comes from the PWE, nothing to crack


def eapol_verdict(akm: Optional[int], hs: Handshake) -> str:
    """EAPOL crackability for a negotiated ``akm``, falling back to the AP's offered AKMs when
    unknown: crackable only if no RSN IE was seen or plain PSK/PSK-SHA256 alone is offered."""
    if akm is not None:
        return "crackable" if akm in PSK_CAPTURE_AKMS else "uncrackable"
    off = set(hs.akm_offered)
    if not off and not hs.vendor_akm_offered and not hs.rsn_ie_seen:
        return "crackable"            # no RSN IE (WPA1 / pre-beacon)
    if not off & _WPA2_PSK_AKMS:
        return "uncrackable"          # no plain-PSK AKM offered (SAE/FT/EAP/OWE/vendor/reserved)
    if off <= _WPA2_PSK_AKMS and not hs.vendor_akm_offered:
        return "crackable"
    return "unknown"                  # plain PSK mixed with others → can't tell, withhold


def crackable_pmkid_akm(hs: Handshake) -> Optional[int]:
    """The AKM the PMKID was derived under when hashcat ``-m 22000`` cracks it: 2 (PSK,
    HMAC-SHA1), 6 (PSK-SHA256, HMAC-SHA256) or 4 (FT-PSK). None when uncrackable."""
    if hs.pmkid_akm == AKM_FT_PSK:
        return AKM_FT_PSK if ft_identifiers_frame(hs) is not None else None
    if hs.pmkid_akm is not None:
        return hs.pmkid_akm if hs.pmkid_akm in _WPA2_PSK_AKMS else None
    offered = set(hs.akm_offered)
    if hs.vendor_akm_offered or not offered <= _WPA2_PSK_AKMS:
        return None                   # another AKM could be the negotiated one → withhold
    if not offered and hs.rsn_ie_seen:
        return None                   # RSN IE with no standard AKM, or malformed
    psk_offered = offered or _WPA2_PSK_AKMS  # none: fixtures / pre-RSN
    m1_akm = _PMKID_AKM_BY_KEY_DESCRIPTOR_VERSION.get(hs.pmkid_key_descriptor_version)
    if m1_akm in psk_offered:
        return m1_akm                 # the M1's key descriptor version, as hcxpcapngtool reads it
    return AKM_PSK if AKM_PSK in psk_offered else AKM_PSK_SHA256


def pmkid_crackable(hs: Handshake) -> bool:
    """True for a PSK (AKM 2), PSK-SHA256 (AKM 6) or complete FT-PSK (AKM 4) PMKID."""
    return crackable_pmkid_akm(hs) is not None


def uncrackable_label(akm: Optional[int], hs: Handshake) -> Optional[str]:
    """Named AKM family or ``"Unsupported AKM"`` for an uncrackable EAPOL capture;
    None when the capture is crackable or its selected AKM is unknown."""
    if eapol_verdict(akm, hs) != "uncrackable":
        return None
    if akm is not None:
        if akm in ENTERPRISE_AKM_SUITES:
            return _EAP_LABEL
        if akm == AKM_OWE:
            return _OWE_LABEL
        if akm == AKM_PSK_SHA384:
            return _PSK_SHA384_LABEL
        if akm in _FT_PSK_AKMS:
            return "FT"
        if akm in SAE_AKM_SUITES:
            return _SAE_LABEL
        return _UNSUPPORTED_LABEL
    # AKM unknown → reached only when every offered AKM is uncrackable, so
    # name it by the dominant family.
    off = set(hs.akm_offered)
    has_eap = bool(off & ENTERPRISE_AKM_SUITES)
    has_owe = AKM_OWE in off
    has_ft = bool(off & _FT_PSK_AKMS)
    has_sae = bool(off & SAE_AKM_SUITES)
    if has_eap and not (has_sae or has_ft or has_owe):
        return _EAP_LABEL
    if has_owe and not (has_sae or has_ft or has_eap):
        return _OWE_LABEL
    if has_ft and not has_sae:
        return "FT"
    if AKM_PSK_SHA384 in off and not (has_sae or has_ft):
        return _PSK_SHA384_LABEL
    if has_sae:
        return _SAE_LABEL
    return _UNSUPPORTED_LABEL


@dataclass(frozen=True)
class MessageInfo:
    """Per-frame content descriptor: the hashcat-relevant fields, for logging."""
    has_nonce: bool       # a real 32-byte, non-zero nonce
    has_mic: bool         # a real 16-byte, non-zero MIC (M1 legitimately has none)
    eapol_complete: bool  # 802.1X payload reaches through the MIC (>= 97 bytes)


def describe(f: HandshakeMessage) -> MessageInfo:
    """Content descriptor for one EAPOL frame."""
    return MessageInfo(
        has_nonce=len(f.nonce) == _NONCE_LEN and f.nonce != _ZERO_NONCE,
        has_mic=len(f.mic) == _MIC_LEN and f.mic != _ZERO_MIC,
        eapol_complete=len(f.eapol_payload) >= _FULL_EAPOL,
    )


@dataclass(frozen=True)
class CrackablePair:
    """A pair that yields a hashcat-crackable WPA*02 or WPA*04 line.

    ``anonce_frame`` (M1 or M3) has the ANonce; ``mic_frame`` (M2 or a non-zeroed M4) has
    the MIC, the SNonce, and the EAPOL bytes."""
    anonce_frame: HandshakeMessage
    mic_frame: HandshakeMessage
    pair_byte: int

    @property
    def instance_key(self) -> bytes:
        """ANonce: fresh per association, so it identifies one 4-way instance."""
        return self.anonce_frame.nonce


def _replay(f: HandshakeMessage) -> int:
    return int.from_bytes(bytes.fromhex(f.replay_hex), "big")


def _within_window(a: HandshakeMessage, b: HandshakeMessage, seconds: float = _EAPOL_PAIR_WINDOW_S) -> bool:
    """True if two frames are close enough in time to be one handshake. Skipped
    when either timestamp is unset (0.0), keeps fixtures / pre-timestamp
    captures working off the replay-counter rules alone."""
    if a.timestamp <= 0 or b.timestamp <= 0:
        return True
    return abs(a.timestamp - b.timestamp) <= seconds


def _mic_frame_usable(f: HandshakeMessage) -> bool:
    """Can this frame be the hashline's MIC/EAPOL source? It must carry a real
    MIC, a complete 802.1X payload, AND its embedded nonce (the SNonce hashcat
    reads back), which is why a zero-nonce M4 is rejected here."""
    i = describe(f)
    return i.has_mic and i.eapol_complete and i.has_nonce


def _ft_identifiers_complete(f: HandshakeMessage) -> bool:
    return (len(f.mdid) == 2 and 0 < len(f.r0khid) <= _FT_KEY_HOLDER_ID_MAX_LEN
            and 0 < len(f.r1khid) <= _FT_KEY_HOLDER_ID_MAX_LEN)


def ft_identifiers_frame(hs: Handshake) -> Optional[HandshakeMessage]:
    """The first frame carrying a complete MDID / R0KH-ID / R1KH-ID, or None."""
    return next((f for f in hs.messages if _ft_identifiers_complete(f)), None)


def _ft_pair_incomplete(pair: CrackablePair) -> bool:
    """An FT-PSK pair WPA*04 can't carry: its mic_frame must be an M2 of keyver 3 with all
    three FT identifiers."""
    f = pair.mic_frame
    if f.akm != AKM_FT_PSK:
        return False
    key_info = int.from_bytes(f.eapol_payload[_KEY_INFO_OFFSET:_KEY_INFO_OFFSET + 2], "big")
    return not (f.msg_num == 2 and key_info & KEY_DESCRIPTOR_VERSION_MASK == _FT_KEY_DESCRIPTOR_VERSION
                and _ft_identifiers_complete(f))


def crackable_pairs(hs: Handshake) -> List[CrackablePair]:
    """Every hashcat-crackable handshake instance: the structural pairs of
    ``_pairs_ignoring_akm`` kept only when the M2/M4's AKM cracks."""
    return [p for p in _pairs_ignoring_akm(hs)
            if not p.mic_frame.akm_selection_rejected
            and eapol_verdict(p.mic_frame.akm, hs) == "crackable"
            and not _ft_pair_incomplete(p)]


def handshake_messages(hs: Handshake, pair: CrackablePair) -> List[HandshakeMessage]:
    """Every frame of the pair's 4-way, in arrival order: M1/M3 carrying its ANonce, M2s
    carrying its SNonce that answer one of those M1/M3s by replay counter, M4s carrying its
    SNonce, and each zero-nonce M4 answering one of those M3s with no other ANonce in between."""
    anonce = pair.anonce_frame.nonce
    snonce = pair.mic_frame.nonce
    answering_m2_replays: set[int] = set()
    for f in hs.messages:
        if f.nonce == anonce and _within_window(f, pair.mic_frame):
            if f.msg_num == 1:
                answering_m2_replays.add(_replay(f))
            elif f.msg_num == 3:
                answering_m2_replays.add(_replay(f) - 1)
    messages: List[HandshakeMessage] = []
    latest_anonce = b""
    for f in hs.messages:
        if f.msg_num in (1, 3):
            latest_anonce = f.nonce
        if not _within_window(f, pair.mic_frame):
            continue
        if f.msg_num in (1, 3) and f.nonce == anonce:
            messages.append(f)
        elif f is pair.mic_frame:
            messages.append(f)
        elif f.msg_num == 2 and f.nonce == snonce and _replay(f) in answering_m2_replays:
            messages.append(f)
        elif f.msg_num == 4 and f.nonce == snonce:
            messages.append(f)
        elif f.msg_num == 4 and f.nonce == _ZERO_NONCE and latest_anonce == anonce:
            for m3 in messages:
                if m3.msg_num == 3 and abs(_replay(m3) - _replay(f)) <= NONCE_ERROR_CORRECTIONS:
                    messages.append(f)
                    break
    return messages


def messages_label(messages: Iterable[HandshakeMessage]) -> str:
    """``M1+M2+M3+M4``: the message numbers present, ascending."""
    return "+".join(f"M{n}" for n in sorted({m.msg_num for m in messages}))


def crackable_captures(ap: AccessPoint) -> set[tuple[str, bytes]]:
    """(client, ANonce or PMKID) per crackable capture on ``ap``."""
    captures = set()
    for client, hs in ap.handshakes.items():
        captures |= {(client, pair.instance_key) for pair in crackable_pairs(hs)}
        if hs.pmkid and pmkid_crackable(hs):
            captures.add((client, hs.pmkid))
    return captures


def withheld_capture_label(hs: Handshake) -> Optional[str]:
    """Badge (SAE/FT/EAP/OWE) for the first captured 4-way instance whose AKM has no
    ``-m 22000`` crack path, or None. Per instance (a mixed capture still names it)."""
    for p in _pairs_ignoring_akm(hs):
        if p.mic_frame.akm_selection_rejected:
            return _UNSUPPORTED_LABEL
        if _ft_pair_incomplete(p):
            return "FT"
        label = uncrackable_label(p.mic_frame.akm, hs)
        if label:
            return label
    return None


def handshake_uncrackable_label(hs: Handshake) -> Optional[str]:
    """Badge (SAE/FT/EAP/OWE) for this handshake's negotiated AKM, from its frames (no
    complete pair required, unlike withheld_capture_label), or None if crackable/unknown."""
    selection = next((f for f in reversed(hs.messages)
                      if f.akm is not None or f.akm_selection_rejected), None)
    if selection is None:
        return uncrackable_label(None, hs)
    if selection.akm_selection_rejected:
        return _UNSUPPORTED_LABEL
    return uncrackable_label(selection.akm, hs)


def handshake_akm_is_sae(hs: Handshake) -> bool:
    """True when this 4-way's AKM is SAE, selected or (unknown) the only family the AP offers."""
    return handshake_uncrackable_label(hs) == _SAE_LABEL


def _anonce_byte_order(message: HandshakeMessage, ap_messages: List[HandshakeMessage]) -> int:
    """LE_ROUTER_BIT or BE_ROUTER_BIT, as hcxpcapngtool picks it, when the AP sent another ANonce that
    differs only in the last 4 bytes, the ones that nonce-error-correction corrects; else 0."""
    for other in ap_messages:
        if other.nonce[:-4] == message.nonce[:-4] and other.nonce != message.nonce:
            if other.nonce[-2:] != message.nonce[-2:]:
                return LE_ROUTER_BIT
            return BE_ROUTER_BIT
    return 0


def _pairs_ignoring_akm(hs: Handshake) -> List[CrackablePair]:
    """Every M1/M3 + M2/M4 pair that fits, best first, each message and ANonce used once.
    Includes pairs whose AKM can't be cracked: use ``crackable_pairs`` for the ones that can."""
    pos = {id(f): i for i, f in enumerate(hs.messages)}
    by_msg: dict[int, List[HandshakeMessage]] = {1: [], 2: [], 3: [], 4: []}
    for f in hs.messages:
        if f.msg_num in by_msg:
            by_msg[f.msg_num].append(f)

    # confidence: 0/2 = AP-confirmed pairs, 1/3 = challenge, lower sorts first.
    cands: list = []                  # (sort_order, anonce_frame, mic_frame, pair_byte)
    for mic_frame in by_msg[2] + by_msg[4]:
        if not _mic_frame_usable(mic_frame):
            continue
        rc = _replay(mic_frame)
        if mic_frame.msg_num == 2:    # M3 (authorized) or M1 (challenge)
            options = ((by_msg[3], rc + 1, _PAIR_M2M3_E2, 0),
                       (by_msg[1], rc,     _PAIR_M1M2_E2, 1))
        else:                         # M4: M3 (authorized) or M1 (challenge)
            options = ((by_msg[3], rc,     _PAIR_M3M4_E4, 2),
                       (by_msg[1], rc - 1, _PAIR_M1M4_E4, 3))
        matching_anonce_frames: list = []
        for anonce_frames, exp_rc, pair_byte, confidence in options:
            for anonce_frame in anonce_frames:
                if len(anonce_frame.nonce) != _NONCE_LEN or anonce_frame.nonce == _ZERO_NONCE:
                    continue
                if anonce_frame.msg_num < mic_frame.msg_num:
                    lo, hi = anonce_frame, mic_frame
                else:
                    lo, hi = mic_frame, anonce_frame
                if pos[id(lo)] > pos[id(hi)]:
                    continue          # lower-numbered message must arrive first
                if not _within_window(anonce_frame, mic_frame):
                    continue
                if anonce_frame.msg_num < mic_frame.msg_num:
                    counter_went_down = _replay(anonce_frame) > exp_rc
                else:
                    counter_went_down = _replay(anonce_frame) < exp_rc
                rcgap = abs(_replay(anonce_frame) - exp_rc)
                if rcgap > NONCE_ERROR_CORRECTIONS:
                    continue
                if ((rcgap == 0 or counter_went_down)
                        and not _within_window(anonce_frame, mic_frame, _EAPOL_ANSWER_WINDOW_S)
                        and not _anonce_byte_order(anonce_frame, by_msg[1] + by_msg[3])):
                    continue          # the counter restarts with each attempt: this ANonce is from another one
                dist = abs(pos[id(anonce_frame)] - pos[id(mic_frame)])
                if anonce_frame.timestamp > 0 and mic_frame.timestamp > 0:
                    time_apart = abs(anonce_frame.timestamp - mic_frame.timestamp)
                else:
                    time_apart = dist
                matching_anonce_frames.append((rcgap, time_apart, confidence, dist, anonce_frame, pair_byte))
        if not matching_anonce_frames:
            continue
        # Of the M1/M3s with the smallest replay gap, the one heard closest to this M2/M4.
        anonce_closest_in_time = min(matching_anonce_frames, key=lambda m: m[:2])[4].nonce
        for rcgap, _time_apart, confidence, dist, anonce_frame, pair_byte in matching_anonce_frames:
            sort_order = (mic_frame.akm_selection_rejected, rcgap, anonce_frame.nonce != anonce_closest_in_time,
                          confidence, dist)
            cands.append((sort_order, anonce_frame, mic_frame, pair_byte))

    cands.sort(key=lambda c: c[0])
    out: List[CrackablePair] = []
    used_snonces: set[bytes] = set()        # a client's resent M2s all have the same one
    seen_anonce: set[bytes] = set()
    for _sort_order, anonce_frame, mic_frame, pair_byte in cands:
        if mic_frame.nonce in used_snonces or anonce_frame.nonce in seen_anonce:
            continue
        used_snonces.add(mic_frame.nonce)
        seen_anonce.add(anonce_frame.nonce)
        out.append(CrackablePair(anonce_frame, mic_frame, pair_byte))
    return out


# ----- hc22000 emission ------------------------------------------------------

def mac_compact(mac: str) -> str:
    """``aa:bb:cc:dd:ee:ff`` -> ``aabbccddeeff`` (hashcat MAC encoding)."""
    return mac.replace(":", "").replace("-", "").lower()


def hc22000_line(ssid_bytes: bytes, hs: Handshake, pair: CrackablePair) -> str:
    """The ``WPA*02*…`` hashline for a crackable pair (``WPA*04*…`` plus MDID, R0KH-ID
    and R1KH-ID for FT-PSK), MIC field zeroed.

    The message-pair byte carries the NC bit (0x80), so hashcat applies
    nonce-error-correction by default (it's off unless this bit is set) and
    fixes the small ANonce/replay drift the pairing tolerated, matching how
    hcxpcapngtool flags its output."""
    payload = bytearray(pair.mic_frame.eapol_payload)
    payload[_MIC_OFFSET: _MIC_OFFSET + _MIC_LEN] = _ZERO_MIC
    f = pair.mic_frame
    is_ft = f.akm == AKM_FT_PSK
    byte_order_bit = _anonce_byte_order(pair.anonce_frame, [m for m in hs.messages if m.msg_num in (1, 3)])
    line = (
        f"WPA*{'04' if is_ft else '02'}"
        f"*{f.mic.hex()}"
        f"*{mac_compact(hs.bssid)}"
        f"*{mac_compact(hs.client_mac)}"
        f"*{ssid_bytes.hex()}"
        f"*{pair.anonce_frame.nonce.hex()}"
        f"*{bytes(payload).hex()}"
        f"*{pair.pair_byte | NONCE_CORRECTION_BIT | byte_order_bit:02x}"
    )
    if is_ft:
        line += f"*{f.mdid.hex()}*{f.r0khid.hex()}*{f.r1khid.hex()}"
    return line
