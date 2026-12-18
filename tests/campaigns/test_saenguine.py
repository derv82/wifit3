"""Eliciting one AP SAE Commit: hunting-and-pecking first, hash-to-element as the fallback.

The AP's reply reaches the campaign the long way round -- the driver's RX callback feeds the sink,
which parses the Commit into ``ap.sae_commits``; the campaign only reads the raw frames to see the
statuses the sink discards (anti-clogging token, group unsupported).
"""
import enum
import struct
from typing import Optional

from wifit3.campaigns.saenguine import SaeCommitCampaign, SaeCommitFail
from wifit3.chips.driver import FakeMacSupport
from wifit3.dot11.parser import WlanFrameParser
from wifit3.dot11.rsn import AKM_PSK, AKM_SAE
from wifit3.dot11.sae import PweMethod
from wifit3.models import AccessPoint
from wifit3.wlan.array import WlanArray

from tests.wlan_interface import wlan_interface

_BSSID = "aa:bb:cc:dd:ee:01"
_ELEMENT_X = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
_ELEMENT_Y = 0xdeadbeef00000000000000000000000000000000000000000000000000000001


class Reply(enum.Enum):
    """What the simulated AP answers one received Commit with."""
    COMMIT_HUNTING = "commit_hunting"
    COMMIT_HASH_TO_ELEMENT = "commit_hash_to_element"
    TOKEN_REQUIRED = "token_required"
    GROUP_UNSUPPORTED = "group_unsupported"
    REFUSED = "refused"
    SILENCE = "silence"


def _target(akm_suites: tuple[int, ...] = (AKM_SAE,),
            chipset: Optional[str] = "MediaTek") -> AccessPoint:
    return AccessPoint(bssid=_BSSID, channel=36, ssid="TESTNET", ssid_bytes=b"TESTNET",
                       chipset=chipset, akm_suites=list(akm_suites))


class _SimulatedAp:
    """Answers each Commit we send with the next entry of ``replies``."""

    def __init__(self, iface, replies: list[Reply]) -> None:
        self.sent: list[bytes] = []
        self.commits_received = 0
        self._sequence = 0
        self._replies = list(replies)
        self._deliver_rx = iface.driver.register_rx_callback.call_args.args[0]
        iface.driver.inject_frame.side_effect = self._inject
        iface.driver.inject_frame_slow_retry.side_effect = self._inject

    def _frame(self, our_mac: bytes, bssid: bytes, status: int, body: bytes) -> bytes:
        """``seq_ctrl`` steps per reply: the array dedupes on it, so a fixed 0 would make every
        reply after the first look like a retransmission of it."""
        self._sequence += 1
        seq_ctrl = struct.pack("<H", (self._sequence << 4) & 0xFFFF)
        return (b"\xb0\x00\x00\x00" + our_mac + bssid + bssid + seq_ctrl
                + struct.pack("<HHHH", 3, 1, status, 19) + body)

    def _commit(self, our_mac: bytes, bssid: bytes, status: int, scalar: int) -> bytes:
        element = b"".join(v.to_bytes(32, "big") for v in (scalar, _ELEMENT_X, _ELEMENT_Y))
        return self._frame(our_mac, bssid, status, element)

    def _reply_frame(self, reply: Reply, our_mac: bytes, bssid: bytes) -> Optional[bytes]:
        if reply is Reply.COMMIT_HUNTING:
            return self._commit(our_mac, bssid, 0, 0x1000 + self.commits_received)
        if reply is Reply.COMMIT_HASH_TO_ELEMENT:
            return self._commit(our_mac, bssid, 126, 0x2000 + self.commits_received)
        if reply is Reply.TOKEN_REQUIRED:
            return self._frame(our_mac, bssid, 76, b"\xab\xcd\xef\x01")
        if reply is Reply.GROUP_UNSUPPORTED:
            return self._frame(our_mac, bssid, 77, b"")
        if reply is Reply.REFUSED:
            return self._frame(our_mac, bssid, 1, b"")
        return None

    def _inject(self, frame: bytes, *args, **kwargs) -> bool:
        self.sent.append(bytes(frame))
        if frame[0] != 0xB0:
            return True
        self.commits_received += 1
        our_mac, bssid = bytes(frame[10:16]), bytes(frame[4:10])
        reply = self._replies.pop(0) if self._replies else Reply.SILENCE
        raw = self._reply_frame(reply, our_mac, bssid)
        if raw is not None:
            self._deliver_rx(WlanFrameParser.parse_80211_frame(raw, -40))
        return True


def _array(target: AccessPoint, replies: list[Reply]) -> tuple[WlanArray, _SimulatedAp]:
    iface = wlan_interface("RTL8812AU", supported_channels=(target.channel,),
                           fake_mac=FakeMacSupport.SPOOFABLE)
    iface.driver.enter_active_monitor.return_value = bytes.fromhex("02aabbccddee")
    simulated_ap = _SimulatedAp(iface, replies)
    array = WlanArray()
    array.attach(iface)
    array.access_points[target.bssid] = target
    return array, simulated_ap


def _campaign(array: WlanArray, target: AccessPoint) -> SaeCommitCampaign:
    return SaeCommitCampaign(array, target, reply_timeout=0.05)


def _commits_sent(simulated_ap: _SimulatedAp) -> list[bytes]:
    return [f for f in simulated_ap.sent if f[0] == 0xB0]


def _deauths(simulated_ap: _SimulatedAp) -> list[bytes]:
    return [f for f in simulated_ap.sent if f[0] == 0xC0]


# ----- eligibility -------------------------------------------------------------

def test_visible_only_for_a_mediatek_ap_offering_sae():
    assert SaeCommitCampaign.visible(_target()) is True
    assert SaeCommitCampaign.visible(_target(chipset="Broadcom")) is False
    assert SaeCommitCampaign.visible(_target(chipset=None)) is False
    assert SaeCommitCampaign.visible(_target(akm_suites=(AKM_PSK,))) is False


def test_a_hidden_ap_is_ineligible_because_the_pwe_is_salted_with_the_ssid():
    target = _target()
    assert SaeCommitCampaign.ineligible_reason(target) is None
    target.ssid_bytes = None
    assert "hidden SSID" in (SaeCommitCampaign.ineligible_reason(target) or "")


async def test_a_non_mediatek_ap_is_refused_without_transmitting():
    target = _target(chipset="Broadcom")
    array, simulated_ap = _array(target, [])
    campaign = _campaign(array, target)
    await campaign._loop()
    assert campaign.fail_reason is SaeCommitFail.NOT_MEDIATEK
    assert simulated_ap.sent == []


async def test_an_ap_without_an_sae_akm_is_refused_without_transmitting():
    target = _target(akm_suites=(AKM_PSK,))
    array, simulated_ap = _array(target, [])
    campaign = _campaign(array, target)
    await campaign._loop()
    assert campaign.fail_reason is SaeCommitFail.NO_SAE_AKM
    assert simulated_ap.sent == []


# ----- eliciting ---------------------------------------------------------------

async def test_a_hunting_and_pecking_commit_is_kept_and_the_session_is_torn_down():
    target = _target()
    array, simulated_ap = _array(target, [Reply.COMMIT_HUNTING])
    campaign = _campaign(array, target)
    await campaign._loop()

    assert campaign.commit_key is not None
    assert campaign.fail_reason is None
    assert target.sae_commits[campaign.commit_key].method == PweMethod.HUNT_AND_PECK
    assert len(_commits_sent(simulated_ap)) == 1        # no hash-to-element fallback needed
    assert len(_deauths(simulated_ap)) == 3


async def test_silence_on_hunting_and_pecking_falls_back_to_hash_to_element():
    target = _target()
    array, simulated_ap = _array(target, [Reply.SILENCE, Reply.COMMIT_HASH_TO_ELEMENT])
    campaign = _campaign(array, target)
    await campaign._loop()

    assert campaign.commit_key is not None
    assert campaign.fail_reason is None
    assert target.sae_commits[campaign.commit_key].method == PweMethod.HASH_TO_ELEMENT
    statuses = [struct.unpack_from("<H", f, 28)[0] for f in _commits_sent(simulated_ap)]
    assert statuses == [0, 126]


async def test_an_anti_clogging_token_is_sent_back_once():
    target = _target()
    array, simulated_ap = _array(target, [Reply.TOKEN_REQUIRED, Reply.COMMIT_HUNTING])
    campaign = _campaign(array, target)
    await campaign._loop()

    assert campaign.commit_key is not None
    sent = _commits_sent(simulated_ap)
    assert len(sent) == 2
    assert sent[1][32:36] == b"\xab\xcd\xef\x01"        # H&P carries the token before the scalar
    assert len(sent[1]) == len(sent[0]) + 4


async def test_a_token_the_ap_keeps_refusing_gives_up_after_one_resend():
    target = _target()
    array, simulated_ap = _array(target, [Reply.TOKEN_REQUIRED, Reply.TOKEN_REQUIRED,
                                          Reply.TOKEN_REQUIRED, Reply.TOKEN_REQUIRED])
    campaign = _campaign(array, target)
    await campaign._loop()

    assert campaign.commit_key is None
    assert campaign.fail_reason is SaeCommitFail.TOKEN_REFUSED
    assert len(_commits_sent(simulated_ap)) == 4        # two per status, not an endless retry


async def test_an_ap_without_group_19_is_not_asked_a_second_time():
    target = _target()
    array, simulated_ap = _array(target, [Reply.GROUP_UNSUPPORTED])
    campaign = _campaign(array, target)
    await campaign._loop()

    assert campaign.commit_key is None
    assert campaign.fail_reason is SaeCommitFail.NO_GROUP_19
    assert len(_commits_sent(simulated_ap)) == 1        # no hash-to-element fallback


async def test_a_refused_commit_reports_rejected():
    target = _target()
    array, _ = _array(target, [Reply.REFUSED, Reply.REFUSED])
    campaign = _campaign(array, target)
    await campaign._loop()
    assert campaign.fail_reason is SaeCommitFail.REJECTED


async def test_a_silent_ap_reports_no_response():
    target = _target()
    array, simulated_ap = _array(target, [])
    campaign = _campaign(array, target)
    await campaign._loop()
    assert campaign.fail_reason is SaeCommitFail.NO_RESPONSE
    assert len(_commits_sent(simulated_ap)) == 2        # one per status
