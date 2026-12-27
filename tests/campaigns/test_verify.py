"""Tests for the Verify campaigns."""
from typing import Optional, Sequence
from unittest.mock import AsyncMock, MagicMock

import pytest

from wifit3.campaigns import treelog
from wifit3.campaigns.verify.campaign import VerifyOutcome
from wifit3.campaigns.verify.pin import VerifyPinCampaign
from wifit3.campaigns.verify.psk import VerifyPskCampaign
from wifit3.campaigns.verify.wep import VerifyWepCampaign
from wifit3.campaigns.wps.registrar import AttemptOutcome, PinResult
from wifit3.crack.wep import rc4_keystream
from wifit3.dot11 import str_to_mac
from wifit3.dot11.eapol import AES_128_CMAC, HMAC_MD5_RC4, HMAC_SHA1_AES, LLC_SNAP_EAPOL, KeyDescriptorVersion
from wifit3.dot11.ie import GENERIC_RSN_IE, force_psk_akm
from wifit3.dot11.packet import DeauthPacket, EapolPacket, Packet, WepDataPacket
from wifit3.dot11.parser import WlanFrameParser
from wifit3.dot11.rsn import AKM_PSK, AKM_PSK_SHA256
from wifit3.dot11.wep.crypto import icv
from wifit3.dot11.wpa import KCK_LEN, derive_pmk, derive_ptk, derive_ptk_sha256, eapol_mic, eapol_mic_aes_cmac
from wifit3.models import AccessPoint
from wifit3.wlan.array import WlanArray

from tests.wlan_interface import wlan_interface

BSSID = "00:11:22:33:44:55"
OUR_MAC = "00:aa:bb:cc:dd:ee"


@pytest.fixture(autouse=True)
def _no_leaving_echo_wait(monkeypatch):
    monkeypatch.setattr("wifit3.campaigns.verify.campaign._LEAVING_ECHO_S", 0)


class _WlanArrayScriptedRx(WlanArray):
    """``next_frame`` hands out ``frames`` in order (None = a timeout; None once they run out);
    ``wait_until`` evaluates once, since its waits are wall-clock."""

    def __init__(self, frames: list[Optional[Packet]]) -> None:
        super().__init__()
        self._frames = list(frames)

    async def next_frame(self, match, timeout: float) -> Optional[Packet]:
        if not self._frames:
            return None
        frame = self._frames.pop(0)
        if frame is None or not match(frame):
            return None
        return frame

    async def wait_until(self, condition, timeout: float, poll: float = 0.05) -> bool:
        return bool(condition())


def _array(*, frames: Sequence[Optional[Packet]] = (), acked: bool = True, heard: bool = True) -> WlanArray:
    iface = wlan_interface("RTL8812AU", mac_address=OUR_MAC)
    iface.driver.inject_frame_slow_retry.return_value = acked
    array = _WlanArrayScriptedRx(list(frames))
    array.attach(iface)
    ap = AccessPoint(bssid=BSSID, ssid="TestNet", channel=1)
    if not heard:
        ap.last_seen = 0.0
    array.access_points[BSSID] = ap
    return array


def _eapol_from_ap(msg_num: int, replay: int,
                   key_descriptor_version: KeyDescriptorVersion = HMAC_SHA1_AES) -> EapolPacket:
    return EapolPacket(type="eapol", type_id=2, subtype_id=0, bssid=BSSID, source=BSSID, dest=OUR_MAC,
                       to_ds=False, from_ds=True, rssi=-50, raw=b"\x00" * 30, msg_num=msg_num,
                       key_info=0x0088 | key_descriptor_version,
                       nonce=b"\x11" * 32, replay_counter=replay.to_bytes(8, "big"))


def _associates(monkeypatch, associated: bool = True):
    monkeypatch.setattr("wifit3.wlan.station.Association.associate", AsyncMock(return_value=associated))


async def _run(campaign_class, array, value):
    campaign = campaign_class(array, array.access_points[BSSID], value)
    campaign.log = MagicMock()
    await campaign._loop()
    return campaign


async def test_verify_runs_on_a_lease_of_the_targets_channel(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, 1), _eapol_from_ap(3, 2)])
    iface = array.members[0]
    _associates(monkeypatch)

    await _run(VerifyPskCampaign, array, "pw")

    iface.driver.set_channel.assert_awaited_once_with(1, scan=False)


async def test_verify_psk_m3_is_verified(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, 1), _eapol_from_ap(3, 2)])
    _associates(monkeypatch)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.VERIFIED, None)
    steps = [call.args[0] for call in campaign.log.call_args_list]
    assert steps == [treelog.branch(step) for step in
                     ("associated", "[cyan bold]M1 → M2[/]: sending our MIC", "[cyan bold]M3[/]: AP accepted our MIC")]


async def test_verify_psk_m2_takes_the_m1s_key_descriptor_version(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, 1, key_descriptor_version=HMAC_MD5_RC4),
                                              _eapol_from_ap(3, 2, key_descriptor_version=HMAC_MD5_RC4)])
    iface = array.members[0]
    _associates(monkeypatch)

    await _run(VerifyPskCampaign, array, "pw")

    m2 = WlanFrameParser.parse_80211_frame(iface.driver.inject_frame_slow_retry.await_args.args[0], rssi=0)
    assert m2.key_info == 0x0109


async def test_verify_psk_claims_pmf_when_the_ap_supports_it(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, 1), _eapol_from_ap(3, 2)])
    array.access_points[BSSID].pmf_capable = True
    iface = array.members[0]
    _associates(monkeypatch)

    await _run(VerifyPskCampaign, array, "pw")

    m2 = iface.driver.inject_frame_slow_retry.await_args.args[0]
    assert m2.endswith(force_psk_akm(GENERIC_RSN_IE, pmf_capable=True))


async def test_verify_psk_on_a_psk_sha256_only_ap(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, 1, key_descriptor_version=AES_128_CMAC),
                           _eapol_from_ap(3, 2, key_descriptor_version=AES_128_CMAC)])
    array.access_points[BSSID].akm_suites = [AKM_PSK_SHA256]
    array.access_points[BSSID].ssid_bytes = b"TestNet"
    iface = array.members[0]
    _associates(monkeypatch)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert campaign.outcome is VerifyOutcome.VERIFIED
    m2_frame = iface.driver.inject_frame_slow_retry.await_args.args[0]
    assert m2_frame.endswith(force_psk_akm(GENERIC_RSN_IE, AKM_PSK_SHA256))
    eapol = m2_frame[m2_frame.index(LLC_SNAP_EAPOL) + len(LLC_SNAP_EAPOL):]
    snonce, mic = eapol[17:49], eapol[81:97]
    kck = derive_ptk_sha256(derive_pmk("pw", b"TestNet"), str_to_mac(BSSID), str_to_mac(OUR_MAC), b"\x11" * 32, snonce,
                            KCK_LEN)
    assert eapol_mic_aes_cmac(kck, eapol[:81] + bytes(16) + eapol[97:]) == mic


async def test_verify_psk_claims_psk_when_the_ap_offers_both(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, 1), _eapol_from_ap(3, 2)])
    array.access_points[BSSID].akm_suites = [AKM_PSK_SHA256, AKM_PSK]
    iface = array.members[0]
    _associates(monkeypatch)

    await _run(VerifyPskCampaign, array, "pw")

    assert iface.driver.inject_frame_slow_retry.await_args.args[0].endswith(force_psk_akm(GENERIC_RSN_IE, AKM_PSK))


async def test_verify_psk_m3_after_a_resent_m1_is_verified(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, 1), _eapol_from_ap(1, 2), _eapol_from_ap(3, 3)])
    _associates(monkeypatch)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert campaign.outcome is VerifyOutcome.VERIFIED


async def test_verify_psk_m1_resent_after_each_m2_is_rejected(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, replay) for replay in (1, 2, 3, 4)])
    iface = array.members[0]
    _associates(monkeypatch)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.REJECTED, None)
    assert iface.driver.inject_frame_slow_retry.await_count == 3


def _deauth_from_ap(reason: int) -> DeauthPacket:
    return DeauthPacket(type="deauth", type_id=0, subtype_id=12, bssid=BSSID, source=BSSID, dest=OUR_MAC,
                        to_ds=False, from_ds=False, rssi=-50, raw=b"\x00" * 26, reason=reason)


async def test_verify_psk_deauth_after_a_resent_m1_is_rejected(monkeypatch):
    """hostapd answers its first bad M2s by re-sending M1, then deauths (reason 15) at its retry limit."""
    array = _array(frames=[_eapol_from_ap(1, 2), _eapol_from_ap(1, 3), _deauth_from_ap(15)])
    _associates(monkeypatch)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.REJECTED, None)


async def test_verify_psk_deauth_after_a_resent_m1_for_another_reason_is_an_error(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, 2), _eapol_from_ap(1, 3), _deauth_from_ap(2)])
    _associates(monkeypatch)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.ERROR, "AP sent deauth (reason 2) after M2")


async def test_verify_psk_prev_auth_invalid_deauth_after_the_last_m2_is_rejected(monkeypatch):
    """mt_wifi re-sends M1 after the first two bad M2s, then deauths with reason 2."""
    array = _array(frames=[_eapol_from_ap(1, 1), _eapol_from_ap(1, 2), _eapol_from_ap(1, 3), _deauth_from_ap(2)])
    _associates(monkeypatch)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.REJECTED, None)


async def test_verify_psk_deauth_before_any_resent_m1_is_an_error(monkeypatch):
    array = _array(frames=[_eapol_from_ap(1, 1), _deauth_from_ap(15)])
    _associates(monkeypatch)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.ERROR, "AP sent deauth (reason 15) after M2")


@pytest.mark.parametrize("acked, frames, error", [
    (True, [_eapol_from_ap(1, 1), None], "no reply after M2"),
    (False, [_eapol_from_ap(1, 1)], "AP never ACKed M2"),
    (True, [None], "AP never sent M1"),
])
async def test_verify_psk_errors(monkeypatch, acked, frames, error):
    array = _array(frames=frames, acked=acked)
    _associates(monkeypatch)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.ERROR, error)


async def test_verify_errors_when_the_association_fails(monkeypatch):
    array = _array()
    _associates(monkeypatch, associated=False)

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.ERROR, "association rejected")


async def test_verify_errors_when_the_ap_is_not_heard():
    array = _array(heard=False)
    iface = array.members[0]

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.ERROR, "AP not heard on channel 1")
    iface.driver.set_channel.assert_not_awaited()


async def test_a_crashed_exchange_is_an_error_and_still_sends_the_leaving_deauth(monkeypatch):
    array = _array()
    iface = array.members[0]
    monkeypatch.setattr("wifit3.wlan.station.Association.associate",
                        AsyncMock(side_effect=OSError("USB gone")))

    campaign = await _run(VerifyPskCampaign, array, "pw")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.ERROR, "USB gone")
    leaving = iface.driver.inject_frame.await_args.args[0]
    assert (leaving[0], leaving[4:10], leaving[10:16]) == (0xC0, str_to_mac(BSSID), str_to_mac(OUR_MAC))


@pytest.mark.parametrize("result, outcome", [
    (PinResult.SUCCESS, VerifyOutcome.VERIFIED),
    (PinResult.FIRST_HALF_WRONG, VerifyOutcome.REJECTED),
    (PinResult.SECOND_HALF_WRONG, VerifyOutcome.REJECTED),
])
async def test_verify_pin(monkeypatch, result, outcome):
    array = _array()
    _associates(monkeypatch)
    try_pin = AsyncMock(return_value=AttemptOutcome(result, pin="12345670"))
    monkeypatch.setattr("wifit3.campaigns.verify.pin.WpsRegistrar.try_pin", try_pin)

    campaign = await _run(VerifyPinCampaign, array, "12345670")

    assert (campaign.outcome, campaign.error) == (outcome, None)
    try_pin.assert_awaited_once_with("12345670")


async def test_verify_pin_tries_an_empty_pin(monkeypatch):
    array = _array()
    _associates(monkeypatch)
    try_pin = AsyncMock(return_value=AttemptOutcome(PinResult.SUCCESS, pin=""))
    monkeypatch.setattr("wifit3.campaigns.verify.pin.WpsRegistrar.try_pin", try_pin)

    campaign = await _run(VerifyPinCampaign, array, "")

    assert campaign.outcome is VerifyOutcome.VERIFIED
    try_pin.assert_awaited_once_with("")


async def test_verify_pin_session_failure_is_an_error(monkeypatch):
    array = _array()
    _associates(monkeypatch)
    monkeypatch.setattr("wifit3.campaigns.verify.pin.WpsRegistrar.try_pin",
                        AsyncMock(return_value=AttemptOutcome(PinResult.PROTO_ERROR, pin="1", detail="AP locked")))

    campaign = await _run(VerifyPinCampaign, array, "12345670")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.ERROR, "AP locked")


def _wep_data_from_ap(key_hex: str) -> WepDataPacket:
    iv = b"\x01\x02\x03"
    plain = b"\xaa\xaa\x03\x00\x00\x00" + b"\x08\x06" + b"arp-body"
    blob = plain + icv(plain)
    keystream = rc4_keystream(iv + bytes.fromhex(key_hex), len(blob))
    return WepDataPacket(type="wep_data", type_id=2, subtype_id=0, bssid=BSSID, source=BSSID,
                         dest="ff:ff:ff:ff:ff:ff", to_ds=False, from_ds=True, rssi=-50, raw=b"\x00" * 30,
                         iv=iv, cipher=bytes(b ^ k for b, k in zip(blob, keystream)))


async def test_verify_wep_key_decrypting_passive_data_is_verified():
    packet = _wep_data_from_ap("1234567890")
    array = _array(frames=[packet, packet])

    campaign = await _run(VerifyWepCampaign, array, "1234567890")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.VERIFIED, None)


async def test_verify_wep_key_that_decrypts_nothing_is_rejected(monkeypatch):
    packet = _wep_data_from_ap("1234567890")
    array = _array(frames=[packet, packet])
    _associates(monkeypatch)
    monkeypatch.setattr("wifit3.campaigns.verify.wep.asyncio.sleep", AsyncMock())

    campaign = await _run(VerifyWepCampaign, array, "0987654321")

    assert (campaign.outcome, campaign.error) == (VerifyOutcome.REJECTED, None)


@pytest.mark.parametrize("campaign_class", [VerifyPskCampaign, VerifyPinCampaign, VerifyWepCampaign])
def test_verify_is_ineligible_on_a_hidden_ssid(campaign_class):
    assert campaign_class.ineligible_reason(AccessPoint(bssid=BSSID, ssid=None, channel=1)) == "hidden SSID: can't associate"
    assert campaign_class.ineligible_reason(AccessPoint(bssid=BSSID, ssid="TestNet", channel=1)) is None


# (SSID element, ap.ssid as the parser decodes it)
@pytest.mark.parametrize(("ssid_bytes", "ssid"), [
    pytest.param(b"Caf\xc3\xa9", "Café", id="utf-8"),
    pytest.param(b"Caf\xe9", "Caf", id="latin-1"),
])
async def test_verify_psk_m2_mic_is_keyed_by_the_ssid_bytes(monkeypatch, ssid_bytes, ssid):
    array = _array(frames=[_eapol_from_ap(1, 1), _eapol_from_ap(3, 2)])
    iface = array.members[0]
    array.access_points[BSSID] = AccessPoint(bssid=BSSID, ssid=ssid, ssid_bytes=ssid_bytes, channel=1)
    _associates(monkeypatch)

    await _run(VerifyPskCampaign, array, "pw")

    sent = [call.args[0] for call in iface.driver.inject_frame_slow_retry.call_args_list + iface.driver.inject_frame.call_args_list]
    [m2_frame] = [frame for frame in sent if LLC_SNAP_EAPOL in frame]
    eapol = m2_frame[m2_frame.index(LLC_SNAP_EAPOL) + len(LLC_SNAP_EAPOL):]
    snonce, mic = eapol[17:49], eapol[81:97]
    kck = derive_ptk(derive_pmk("pw", ssid_bytes), str_to_mac(BSSID), str_to_mac(OUR_MAC), b"\x11" * 32, snonce,
                     KCK_LEN)
    assert eapol_mic(kck, eapol[:81] + bytes(16) + eapol[97:]) == mic
