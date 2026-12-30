"""Finds the 4-way handshakes in the EAPOL messages heard between one AP and one client.

To crack a handshake, hashcat needs a client's M2 and the ANonce the AP sent for it, which is in the M1 and again in the M3:

    M1  AP to client    ANonce    replay counter 1
    M2  client to AP    MIC       replay counter 1, copied from the M1
    M3  AP to client    ANonce    replay counter 2, sent only when the M2's password was right
    M4  client to AP    MIC       replay counter 2, copied from the M3

The AP makes a new ANonce for each connection, and we miss messages all the time. So the M1 heard just before an M2 can be
from an earlier connection, and that pair never cracks.

An AP that gets no M2 resends its M1 with the counter one higher. The counter starts over with each connection, so two
messages with matching counters can still be from different connections.

This is not a port of hcxpcapngtool, which pairs messages by replay counter and time. We first look for the same ANonce on
both sides of the M2, and only then go by the counter.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum, auto
from typing import Optional

from wifit3.dot11.packet import EapolPacket
from wifit3.dot11.rsn import AKM_FT_PSK, AKM_PSK, AKM_PSK_SHA256
from wifit3.models import ANoncePattern


class ANonceHeard(Enum):
    """When we heard the ANonce, compared to its M2. If it's another connection's and the AP counts its ANonces up, the
    right one is higher than an ANonce heard before the M2, and lower than one heard after it."""
    BEFORE_AND_AFTER = auto()       # certain: the same ANonce both times
    BEFORE = auto()
    AFTER = auto()


@dataclass(frozen=True)
class Handshake:
    m2: EapolPacket                 # or an M4 with the client's nonce, when we missed the M2
    anonce_message: EapolPacket     # the M1 or M3 with the M2's ANonce
    anonce_heard: ANonceHeard
    m4: Optional[EapolPacket] = None    # when we missed the M3

    @property
    def is_exact(self) -> bool:
        """Whether the replay counters fit without a missed resend: an M1's is the same as the M2's, an M3's is 1 higher."""
        counter_diff = _be_int(self.anonce_message.replay_counter) - _be_int(self.m2.replay_counter)
        return counter_diff == (1 if self.anonce_message.msg_num == 3 else 0)

    @property
    def seconds_apart(self) -> float:
        return abs(self.anonce_message.timestamp - self.m2.timestamp)

    @property
    def ap_accepted_password(self) -> bool:
        """The AP only sends an M3 when the M2's password was right, and a client only sends an M4 after an M3.
        False when that M3 can be from another connection."""
        if self.m2.msg_num == 4 or self.m4:
            return True
        if self.anonce_message.msg_num != 3 or self.anonce_heard is ANonceHeard.BEFORE:
            return False
        return self.anonce_heard is ANonceHeard.BEFORE_AND_AFTER or self.is_exact and self.seconds_apart <= 0.5

    @property
    def is_akm_crackable(self) -> bool:
        """Whether hashcat and CpuCrackTool can crack the AKM the M2 names. True when it doesn't name one."""
        if self.m2.akm == AKM_FT_PSK:
            return bool(self.m2.mdid and self.m2.r0khid and self.m2.r1khid)
        return not self.m2.akm_selection_rejected and self.m2.akm in (None, AKM_PSK, AKM_PSK_SHA256)


def find_handshakes(packets: list[EapolPacket], anonce_pattern: ANoncePattern = ANoncePattern.UNKNOWN) -> list[Handshake]:
    """The handshakes in one client's EAPOL messages. ``packets`` are in the order we heard them."""
    packets = [packet for packet in packets if is_usable(packet) or packet.msg_num == 4]
    candidates = find_same_anonce(packets) + find_m1_m2(packets) + find_m2_first(packets)
    candidates.sort(key=lambda handshake: (
        handshake.anonce_heard is not ANonceHeard.BEFORE_AND_AFTER, not handshake.is_exact, handshake.seconds_apart))
    candidates += find_m4(packets)
    if anonce_pattern in (ANoncePattern.INCREMENTAL_LE, ANoncePattern.INCREMENTAL_BE):
        candidates += find_nearby_anonce(packets)

    # The best match first. A connection has one ANonce and one SNonce, so each is used once.
    handshakes = []
    used_nonces = set()
    for handshake in candidates:
        nonces = {handshake.anonce_message.nonce, handshake.m2.nonce}
        if not nonces & used_nonces:
            used_nonces |= nonces
            handshakes.append(handshake)
    return handshakes


def is_usable(packet: EapolPacket) -> bool:
    """Whether it has a nonce, and for an M2 or M4 also a MIC and all of its bytes. Most M4s have no nonce."""
    has_nonce = bool(packet.nonce and any(packet.nonce))        # any(): not all zeros
    if packet.msg_num in (2, 4):
        return bool(has_nonce and packet.mic and any(packet.mic) and packet.payload)
    return has_nonce


def find_same_anonce(packets: list[EapolPacket]) -> list[Handshake]:
    """Each M2 with the same ANonce before and after it: M1 M2 M3, or M1 M2 and the M1 resent.
    Whatever we missed in between, it's all one connection. An M2 with a lower replay counter than the first message with
    that ANonce doesn't count: it's a late answer to an M1 that had another ANonce."""
    found = {}
    first = m2 = None       # the first M1 or M3 with the current ANonce, and the last M2 after it
    for packet in packets:
        if packet.msg_num == 2:
            m2 = packet
        elif packet.msg_num in (1, 3):
            if not first or first.nonce != packet.nonce:
                first, m2 = packet, None
            elif m2 and _be_int(first.replay_counter) <= _be_int(m2.replay_counter) <= _be_int(packet.replay_counter):
                found[packet.nonce] = Handshake(m2, packet, ANonceHeard.BEFORE_AND_AFTER)    # an M3 replaces a resent M1
    return list(found.values())


def find_m1_m2(packets: list[EapolPacket]) -> list[Handshake]:
    """Each M2 with the last M1 that has its replay counter. If there's none, with the last M1: we missed a resend, or the AP
    just resent it before the client answered. A guess: that M1 can be from an earlier connection."""
    found = []
    last_m1 = None
    m1_by_counter = {}      # the last M1 with each replay counter
    last_m3_time = float("-inf")
    for packet in packets:
        if packet.msg_num == 1:
            last_m1 = packet
            m1_by_counter[packet.replay_counter] = packet
        elif packet.msg_num == 3:
            last_m3_time = packet.timestamp
        elif packet.msg_num == 2 and last_m1:
            for m1 in (m1_by_counter.get(packet.replay_counter, last_m1), last_m1):
                counter_diff = _be_int(packet.replay_counter) - _be_int(m1.replay_counter)
                seconds_apart = packet.timestamp - m1.timestamp
                is_own_m1 = 0 <= counter_diff <= 8 and seconds_apart <= min(counter_diff + 1.5, 5)     # a resend takes about a second
                is_just_resent = -2 <= counter_diff < 0 and seconds_apart <= 0.5
                # An M3 after that M1 ended its connection, unless this M2 is a Wi-Fi retry.
                is_finished = m1.timestamp < last_m3_time < packet.timestamp - 0.05
                if (is_own_m1 or is_just_resent) and not is_finished:
                    found.append(Handshake(packet, m1, ANonceHeard.BEFORE))
                    break
        elif packet.msg_num == 4 and found and last_m1:
            handshake = found[-1]
            is_next_message = max(last_m1.timestamp, last_m3_time) < handshake.m2.timestamp
            counter_diff = _be_int(packet.replay_counter) - _be_int(handshake.m2.replay_counter)
            seconds_apart = packet.timestamp - handshake.m2.timestamp
            if is_next_message and counter_diff == 1 and seconds_apart <= 0.5 and handshake.is_exact and handshake.seconds_apart <= 0.5:
                found[-1] = replace(handshake, m4=packet)
    return found


def find_m2_first(packets: list[EapolPacket]) -> list[Handshake]:
    """Each M2 with the M1 or M3 after it, when that has a higher replay counter. An M3 is 1 higher, and each resend adds 1.
    A guess: that M1 or M3 can be from the next connection."""
    found = []
    m2 = None
    for packet in packets:
        if packet.msg_num == 2:
            m2 = packet
        elif packet.msg_num in (1, 3) and m2:
            counter_diff = _be_int(packet.replay_counter) - _be_int(m2.replay_counter)
            seconds_apart = packet.timestamp - m2.timestamp
            if packet.msg_num == 1 and counter_diff == 0 and seconds_apart <= 0.05:
                continue        # the M2's own M1, heard late, or already the next connection's: only an M3 can tell
            if 1 <= counter_diff <= 8 and seconds_apart <= 5:
                found.append(Handshake(m2, packet, ANonceHeard.AFTER))
            m2 = None
    return found


def find_m4(packets: list[EapolPacket]) -> list[Handshake]:
    """Each M4 with the client's nonce, with the M3 or M1 before it. For when we missed the M2."""
    found = []
    ap_message = None       # the last M1 or M3
    for packet in packets:
        if packet.msg_num in (1, 3):
            ap_message = packet
        elif packet.msg_num == 4 and ap_message and is_usable(packet):
            counter_diff = _be_int(packet.replay_counter) - _be_int(ap_message.replay_counter)
            seconds_apart = packet.timestamp - ap_message.timestamp
            if counter_diff == (0 if ap_message.msg_num == 3 else 1) and seconds_apart <= 5:
                found.append(Handshake(packet, ap_message, ANonceHeard.BEFORE))
    return found


def find_nearby_anonce(packets: list[EapolPacket]) -> list[Handshake]:
    """Each M2 with the ANonce heard just before it and the one just after it, whatever their replay counters.
    Only for an AP that counts its ANonces up: nonce correction reaches from one connection's ANonce to the next one's."""
    found = []
    ap_message = m2 = None      # the last M1 or M3, and the M2 after it
    for packet in packets:
        if packet.msg_num == 2:
            m2 = packet
            if ap_message and m2.timestamp - ap_message.timestamp <= 5:
                found.append(Handshake(m2, ap_message, ANonceHeard.BEFORE))
        elif packet.msg_num in (1, 3):
            if m2 and packet.timestamp - m2.timestamp <= 5:
                found.append(Handshake(m2, packet, ANonceHeard.AFTER))
            ap_message, m2 = packet, None
    return found


def _be_int(replay_counter: Optional[bytes]) -> int:
    return int.from_bytes(replay_counter or b"", "big")
