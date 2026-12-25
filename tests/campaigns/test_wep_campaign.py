"""Tests for the WEP Generate IVs campaign orchestrator."""
import asyncio

import pytest

from wifit3.campaigns.campaign import Campaign
from wifit3.chips.driver import FakeMacSupport
from wifit3.dot11 import mac_to_str
from wifit3.models import AccessPoint
from wifit3.wlan.array import WlanArray
from wifit3.campaigns.wep import WepCampaign

from tests.wlan_interface import wlan_interface

_ACTIVE_MONITOR_MAC = "02:aa:bb:cc:dd:ee"


def _array(fake_mac: FakeMacSupport = FakeMacSupport.UNIMPLEMENTED) -> WlanArray:
    iface = wlan_interface("RTL8812AU", fake_mac=fake_mac)
    iface.driver.enter_active_monitor.return_value = bytes.fromhex(_ACTIVE_MONITOR_MAC.replace(":", ""))
    array = WlanArray()
    array.attach(iface)
    return array


def _ap() -> AccessPoint:
    return AccessPoint(bssid="11:22:33:44:55:66", ssid="W", channel=6, encryption="WEP")


async def _start(campaign: WepCampaign) -> None:
    """run() and yield until _loop has leased and started fake-auth + replay (sleeps are collapsed)."""
    campaign.run(lambda _message: None)
    for _ in range(100):
        if campaign.replay is not None and campaign.replay.is_active:
            return
        await asyncio.sleep(0)
    raise AssertionError("fake-auth / replay never started")


@pytest.fixture(autouse=True)
def _reset_active():
    """The radio mutex is a Campaign class var: reset it around each test."""
    Campaign.active = None
    yield
    Campaign.active = None


async def test_campaign_starts_and_stops_both_subattacks():
    campaign = WepCampaign(_array(), _ap())
    await _start(campaign)
    assert campaign.is_active
    assert campaign.fake_auth.is_active
    assert campaign.replay.is_active

    await campaign.stop()               # cooperative stop + await teardown
    assert not campaign.is_active
    assert not campaign.fake_auth.is_active
    assert not campaign.replay.is_active


async def test_subattacks_run_on_the_leased_device_as_the_leases_sta():
    """SPOOFABLE card: fake-auth and replay are built after the lease, on its device and as its
    active-monitor MAC, and replay authenticates through that fake-auth. stop() releases the lease."""
    array = _array(FakeMacSupport.SPOOFABLE)
    campaign = WepCampaign(array, _ap())
    await _start(campaign)
    iface = array.members[0]
    assert campaign.fake_auth.iface is iface and campaign.replay.iface is iface
    assert mac_to_str(campaign.fake_auth.source_mac) == _ACTIVE_MONITOR_MAC
    assert mac_to_str(campaign.replay.source_mac) == _ACTIVE_MONITOR_MAC
    assert campaign.replay.fake_auth is campaign.fake_auth
    assert _ACTIVE_MONITOR_MAC in array.forged_macs            # registered as own

    await campaign.stop()
    iface.driver.exit_active_monitor.assert_awaited_once()     # lease released: active monitor exited
    assert campaign._lease is None


async def test_campaign_registers_random_sta_on_non_am_card():
    """A card that can't active-monitor: the lease registers a random STA (the IV guard), and
    the campaign shares it to fake-auth."""
    array = _array()
    campaign = WepCampaign(array, _ap())
    await _start(campaign)
    assert mac_to_str(campaign.fake_auth.source_mac) in array.forged_macs

    await campaign.stop()
    assert campaign._lease is None


@pytest.mark.slow
async def test_campaign_recovers_key_from_collected_samples():
    """End-to-end: seed the collector with synthetic crack samples under a
    known key, run the campaign's crack loop, and confirm it recovers it."""
    import asyncio
    import random
    from wifit3.crack.wep import rc4_keystream, ARP_REQUEST_PLAINTEXT

    array = _array()
    ap = _ap()

    key = bytes.fromhex("6162636465")   # "abcde"
    rng = random.Random(5)
    for _ in range(40_000):
        iv = bytes(rng.randrange(256) for _ in range(3))
        ks = rc4_keystream(iv + key, 16)
        cipher = bytes(ks[i] ^ ARP_REQUEST_PLAINTEXT[i] for i in range(16))
        array.wep_store.record_crack_sample(ap.bssid, iv, cipher)

    campaign = WepCampaign(array, ap)
    # Drive the crack loop directly (no real fake-auth/replay needed here).
    campaign._active = True
    samples = array.wep_store.crack_samples(ap.bssid)
    for iv, cipher in samples:
        from wifit3.crack.wep import keystream_from_arp_cipher
        campaign.cracker.feed(iv, keystream_from_arp_cipher(cipher))
    key_out = await asyncio.get_event_loop().run_in_executor(None, campaign.cracker.recover)
    assert key_out == key
