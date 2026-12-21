"""SAEnguine against a simulated AP that answers each Commit from a list of replies."""
import enum
import struct
from typing import Optional

from wifit3.campaigns.saenguine import SaeCommitCampaign
from wifit3.chips.driver import FakeMacSupport
from wifit3.dot11.mac import str_to_mac
from wifit3.dot11.parser import WlanFrameParser
from wifit3.dot11.rsn import AKM_PSK, AKM_SAE
from wifit3.dot11.sae import SaeCommitStatus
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
    """Answers each Commit we send with the next entry of ``replies``; once they run out, stays
    silent and stops the campaign."""

    def __init__(self, iface, replies: list[Reply]) -> None:
        self.sent: list[bytes] = []
        self.commits_received = 0
        self._sequence = 0
        self._replies = list(replies)
        self.campaign: Optional[SaeCommitCampaign] = None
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
        if self._replies:
            reply = self._replies.pop(0)
        else:
            reply = Reply.SILENCE
            if self.campaign is not None:
                self.campaign.request_stop()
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


def _campaign(array: WlanArray, target: AccessPoint, simulated_ap: _SimulatedAp) -> SaeCommitCampaign:
    campaign = SaeCommitCampaign(array, target, reply_timeout=0)
    simulated_ap.campaign = campaign
    return campaign


def _beacon(rates: bytes) -> bytes:
    bssid = str_to_mac(_BSSID)
    return (b"\x80\x00\x00\x00" + b"\xff" * 6 + bssid + bssid + b"\x00\x00"
            + bytes(8) + b"\x64\x00" + b"\x11\x00" + b"\x00\x07TESTNET"
            + bytes([1, len(rates)]) + rates)


def _commits_sent(simulated_ap: _SimulatedAp) -> list[bytes]:
    return [f for f in simulated_ap.sent if f[0] == 0xB0]


def _statuses_sent(simulated_ap: _SimulatedAp) -> list[int]:
    return [struct.unpack_from("<H", f, 28)[0] for f in _commits_sent(simulated_ap)]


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
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()
    assert campaign.commit_key is None
    assert simulated_ap.sent == []


async def test_an_ap_without_an_sae_akm_is_refused_without_transmitting():
    target = _target(akm_suites=(AKM_PSK,))
    array, simulated_ap = _array(target, [])
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()
    assert campaign.commit_key is None
    assert simulated_ap.sent == []


# ----- eliciting ---------------------------------------------------------------

async def test_a_hunting_and_pecking_commit_is_kept_and_the_session_is_torn_down():
    target = _target()
    array, simulated_ap = _array(target, [Reply.COMMIT_HUNTING])
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()

    assert campaign.commit_key is not None
    assert campaign.refusal_status is None
    assert target.sae_commits[campaign.commit_key].method == SaeCommitStatus.HUNT_AND_PECK
    assert _statuses_sent(simulated_ap) == [SaeCommitStatus.HUNT_AND_PECK]
    assert len(_deauths(simulated_ap)) == 3


async def test_silence_resends_hunting_and_pecking():
    target = _target()
    array, simulated_ap = _array(target, [Reply.SILENCE, Reply.SILENCE, Reply.COMMIT_HUNTING])
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()

    assert campaign.commit_key is not None
    assert _statuses_sent(simulated_ap) == [SaeCommitStatus.HUNT_AND_PECK] * 3


async def test_an_h2e_only_beacon_sends_hash_to_element():
    target = _target()
    target.last_beacon_frame = _beacon(bytes.fromhex("3048606cfb"))
    array, simulated_ap = _array(target, [Reply.COMMIT_HASH_TO_ELEMENT])
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()

    assert target.sae_commits[campaign.commit_key or ""].method == SaeCommitStatus.HASH_TO_ELEMENT
    assert _statuses_sent(simulated_ap) == [SaeCommitStatus.HASH_TO_ELEMENT]


async def test_a_beacon_without_the_h2e_only_selector_sends_hunting_and_pecking():
    target = _target()
    target.last_beacon_frame = _beacon(bytes.fromhex("0c183060"))
    array, simulated_ap = _array(target, [Reply.COMMIT_HUNTING])
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()

    assert _statuses_sent(simulated_ap) == [SaeCommitStatus.HUNT_AND_PECK]


async def test_an_anti_clogging_token_is_sent_back():
    target = _target()
    array, simulated_ap = _array(target, [Reply.TOKEN_REQUIRED, Reply.COMMIT_HUNTING])
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()

    assert campaign.commit_key is not None
    sent = _commits_sent(simulated_ap)
    assert len(sent) == 2
    assert sent[1][32:36] == b"\xab\xcd\xef\x01"        # H&P carries the token before the scalar
    assert len(sent[1]) == len(sent[0]) + 4


async def test_a_group_19_refusal_stops_with_its_status():
    target = _target()
    array, simulated_ap = _array(target, [Reply.GROUP_UNSUPPORTED])
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()

    assert campaign.commit_key is None
    assert campaign.refusal_status == 77
    assert len(_commits_sent(simulated_ap)) == 1


async def test_a_refused_commit_stops_with_its_status():
    target = _target()
    array, simulated_ap = _array(target, [Reply.REFUSED])
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()

    assert campaign.refusal_status == 1
    assert len(_commits_sent(simulated_ap)) == 1
    assert len(_deauths(simulated_ap)) == 3


async def test_a_silent_ap_is_asked_until_stop():
    target = _target()
    array, simulated_ap = _array(target, [Reply.SILENCE, Reply.SILENCE])
    campaign = _campaign(array, target, simulated_ap)
    await campaign._loop()

    assert campaign.commit_key is None
    assert campaign.refusal_status is None
    assert len(_commits_sent(simulated_ap)) == 3        # the third finds no reply left and stops
    assert len(_deauths(simulated_ap)) == 3
