"""VerifySaeCampaign against an AP that answers SAE the way hostapd does."""
import struct
from typing import Optional
from unittest.mock import MagicMock

import pytest

from wifit3.campaigns import treelog
from wifit3.campaigns.verify.campaign import VerifyOutcome
from wifit3.campaigns.verify.sae import VerifySaeCampaign
from wifit3.crack import sae
from wifit3.dot11 import str_to_mac
from wifit3.dot11.ie import SaePwe
from wifit3.dot11.mac import mac_header
from wifit3.dot11.packet import AuthPacket, Packet
from wifit3.dot11.parser import WlanFrameParser
from wifit3.dot11.sae import SaeCommit, SaeCommitStatus, SaeConfirm, SaeGroup, build_sae_commit, build_sae_confirm
from wifit3.models import AccessPoint
from wifit3.wlan.array import WlanArray

from tests.wlan_interface import wlan_interface

BSSID = "00:11:22:33:44:55"
OUR_MAC = "00:aa:bb:cc:dd:ee"
SSID = b"TestNet"
_BSSID_MAC, _OUR_MAC = str_to_mac(BSSID), str_to_mac(OUR_MAC)
_RAND, _MASK = 33333, 44444
_COMMIT, _CONFIRM = 1, 2


@pytest.fixture(autouse=True)
def _no_leaving_echo_wait(monkeypatch):
    monkeypatch.setattr("wifit3.campaigns.verify.campaign._LEAVING_ECHO_S", 0)


class _WlanArrayShortTimeout(WlanArray):
    async def next_frame(self, match, timeout: float) -> Optional[Packet]:
        return await super().next_frame(match, 0.2)


def _refusal(transaction_sequence: int, status: int, body: bytes = b"") -> bytes:
    return (mac_header(b"\xb0\x00", _OUR_MAC, _BSSID_MAC, _BSSID_MAC)
            + struct.pack("<HHH", 3, transaction_sequence, status) + body)


class _SaeAccessPoint:
    """Answers each Commit and Confirm as it is sent; ``scripted`` replies go out first, b"" being silence."""

    def __init__(self, password: bytes, scripted: Optional[dict[int, list[bytes]]] = None,
                 sae_pwe: SaePwe = SaePwe.HUNT_AND_PECK_ONLY) -> None:
        self.password = password
        self.scripted = scripted or {}
        self.received: list[bytes] = []
        self.confirms_before_checking = False   # as mt_wifi does
        self.iface = wlan_interface("RTL8812AU", mac_address=OUR_MAC)
        self.iface.driver.inject_frame.side_effect = self._on_frame
        self.array = _WlanArrayShortTimeout()
        self.array.attach(self.iface)
        self.array.access_points[BSSID] = AccessPoint(bssid=BSSID, ssid="TestNet", ssid_bytes=SSID, channel=1,
                                                      sae_pwe=sae_pwe)

    def _on_frame(self, frame: bytes) -> None:
        packet = WlanFrameParser.parse_80211_frame(frame, 0)
        if not isinstance(packet, AuthPacket):
            return
        self.received.append(frame)
        scripted = self.scripted.get(packet.transaction_sequence)
        if scripted:
            reply = scripted.pop(0)
        elif packet.transaction_sequence == _COMMIT:
            reply = self._commit(frame, packet.status)
        else:
            reply = self._confirm(frame)
        if reply:
            # addr3 is the AP's BSSID; numbered, or the array drops it as a duplicate
            reply = reply[:16] + _BSSID_MAC + struct.pack("<H", len(self.received) << 4) + reply[24:]
            self.array._ingest(self.iface, WlanFrameParser.parse_80211_frame(reply, 0))

    def _commit(self, frame: bytes, status: int) -> bytes:
        if status == SaeCommitStatus.HASH_TO_ELEMENT:
            self.pwe = sae.derive_pwe_from_pt(sae.derive_pt(self.password, SSID), _OUR_MAC, _BSSID_MAC)
        else:
            self.pwe = sae.derive_pwe_hunting_and_pecking(self.password, _OUR_MAC, _BSSID_MAC)
        scalar, x, y = (int.from_bytes(frame[-96 + 32 * i:len(frame) - 64 + 32 * i], "big") for i in range(3))
        self.their_commit = SaeCommit(_OUR_MAC, _BSSID_MAC, SaeCommitStatus(status), SaeGroup.P256, scalar, x, y)
        x, y = sae.point_negate(sae.point_multiply(_MASK, self.pwe))
        self.commit = SaeCommit(_BSSID_MAC, _OUR_MAC, SaeCommitStatus(status), SaeGroup.P256, _RAND + _MASK, x, y)
        return build_sae_commit(self.commit)

    def _confirm(self, frame: bytes) -> bytes:
        kck = sae.derive_kck(self.pwe, _RAND, self.commit, self.their_commit)
        is_right = frame[32:64] == sae.derive_confirm(kck, 1, self.their_commit, self.commit)
        if not is_right and not self.confirms_before_checking:
            return _refusal(_CONFIRM, 15)
        confirm = sae.derive_confirm(kck, 7, self.commit, self.their_commit)
        return build_sae_confirm(SaeConfirm(_BSSID_MAC, _OUR_MAC, 7, confirm))

    async def verify(self, password: str) -> tuple[VerifyOutcome, Optional[str]]:
        campaign = VerifySaeCampaign(self.array, self.array.access_points[BSSID], password)
        campaign.log = MagicMock()
        await campaign._loop()
        self.log_lines = [call.args[0] for call in campaign.log.call_args_list]
        return campaign.outcome, campaign.error


@pytest.mark.parametrize("sae_pwe, method", [
    (SaePwe.HUNT_AND_PECK_ONLY, SaeCommitStatus.HUNT_AND_PECK),
    (SaePwe.HASH_TO_ELEMENT_ONLY, SaeCommitStatus.HASH_TO_ELEMENT),
    (SaePwe.BOTH, SaeCommitStatus.HASH_TO_ELEMENT),
])
@pytest.mark.parametrize("password, outcome", [("password", VerifyOutcome.VERIFIED), ("wrong", VerifyOutcome.REJECTED)])
async def test_the_ap_decides_the_password(sae_pwe, method, password, outcome):
    ap = _SaeAccessPoint(b"password", sae_pwe=sae_pwe)

    assert await ap.verify(password) == (outcome, None)
    assert struct.unpack_from("<H", ap.received[0], 28)[0] == method


async def test_a_token_request_is_answered_with_the_same_commit():
    ap = _SaeAccessPoint(b"password", {_COMMIT: [_refusal(_COMMIT, 76, struct.pack("<H", 19) + b"TOKEN")]})

    assert await ap.verify("password") == (VerifyOutcome.VERIFIED, None)
    first, second = ap.received[:2]
    assert second == first[:32] + b"TOKEN" + first[32:]


@pytest.mark.parametrize("transaction_sequence", [_COMMIT, _CONFIRM])
async def test_a_lost_reply_is_retried(transaction_sequence):
    ap = _SaeAccessPoint(b"password", {transaction_sequence: [b""]})

    assert await ap.verify("password") == (VerifyOutcome.VERIFIED, None)


@pytest.mark.parametrize("scripted, error", [
    ({_COMMIT: [b""] * 4}, "no SAE Commit received"),
    ({_CONFIRM: [b""] * 4}, "no SAE Confirm received"),
    ({_COMMIT: [_refusal(_COMMIT, 77, struct.pack("<H", 19))]},
     "AP refused our SAE Commit (finite-cyclic-group-unsupported)"),
    ({_CONFIRM: [_refusal(_CONFIRM, 17)]}, "AP refused our SAE Confirm (assoc-denied-ap-busy)"),
])
async def test_errors(scripted, error):
    assert await _SaeAccessPoint(b"password", scripted).verify("password") == (VerifyOutcome.ERROR, error)


async def test_an_ap_confirm_made_from_another_password_is_rejected():
    ap = _SaeAccessPoint(b"password")
    ap.confirms_before_checking = True

    assert await ap.verify("wrong") == (VerifyOutcome.REJECTED, None)


@pytest.mark.parametrize("refusals, outcome", [(4, VerifyOutcome.REJECTED), (1, VerifyOutcome.VERIFIED)])
async def test_status_1_rejects_only_when_every_attempt_gets_it(refusals, outcome):
    """hostapd 2.10 sends it for a wrong password, newer ones also before trying us against another password."""
    ap = _SaeAccessPoint(b"password", {_CONFIRM: [_refusal(_CONFIRM, 1)] * refusals})

    assert await ap.verify("password") == (outcome, None)


@pytest.mark.parametrize("password, confirms_before_checking, refusals, last_step", [
    ("password", False, 0, "received: password matches"),
    ("wrong", True, 0, "received: password does not match"),
    ("wrong", False, 0, "refused by AP"),
    ("wrong", False, 4, "refused by AP"),
])
async def test_each_step_is_logged_once(password, confirms_before_checking, refusals, last_step):
    ap = _SaeAccessPoint(b"password", {_CONFIRM: [_refusal(_CONFIRM, 1)] * refusals})
    ap.confirms_before_checking = confirms_before_checking

    await ap.verify(password)

    assert ap.log_lines == [treelog.branch(step) for step in (
        "[cyan bold]SAE Commit[/] sent", "[cyan bold]SAE Commit[/] received",
        "[cyan bold]SAE Confirm[/] sent", f"[cyan bold]SAE Confirm[/] {last_step}")]
