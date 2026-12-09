"""Deauth campaign: round-robin clients then broadcast each round, stopping only on
a NEW crackable handshake (a pre-existing one must not end the campaign instantly).

No hardware: the fake array vends a recording radio and a non-blocking ``wait_until``.
A crackable capture is modelled as a plain-PSK PMKID (AKM 2), which ``pmkid_crackable``
counts, so the loop's stop condition fires without building a real 4-way.
"""
from types import SimpleNamespace

from wifit3.campaigns.deauth import (BCAST_COUNT, CSA_COUNT, DeauthCampaign, deauth_broadcast,
                                     deauth_client)
from wifit3.dot11.mac import mac_to_str
from wifit3.models import AccessPoint, Handshake
from wifit3.wlan.interface import WlanInterface
from wifit3.wlan.lease import Lease

_BSSID = "aa:bb:cc:dd:ee:01"
_CLIENT_1 = "02:00:00:00:00:01"
_CLIENT_2 = "02:00:00:00:00:02"


def _pmkid_hs(client_mac: str) -> Handshake:
    """A crackable capture: plain-PSK PMKID (AKM 2)."""
    return Handshake(bssid=_BSSID, client_mac=client_mac, pmkid=b"\x11" * 16, pmkid_akm=2)


def _mixed_offer_pmkid_hs(client_mac: str) -> Handshake:
    return Handshake(bssid=_BSSID, client_mac=client_mac, pmkid=b"\x11" * 16,
                     pmkid_akm=None, akm_offered=[1, 2])


class _FakeRadio:
    """Records the deauth and CSA frames sent, every one ACKed; the lease tunes it (channel-only)."""

    def __init__(self):
        self.current_channel = 6
        self.client_calls: list = []    # client MAC of each deauth_client burst
        self.bcast_frames: list = []
        self.csa_frames: list = []
        self.on_client = None       # test hook: fired after each deauth_client burst
        self.on_bcast = None        # test hook: fired after each broadcast deauth frame
        self.on_csa = None          # test hook: fired after each CSA beacon
        self.events: list = []      # "client" / "bcast" / "csa", in send order
        self._burst_frames: list = []

    async def set_channel(self, ch, scan=False):
        self.current_channel = ch
        return True

    async def enable_rx_acks(self):
        self._burst_frames = []

    async def send_until_ack(self, frame, max_retries=0):
        self._burst_frames.append(frame)
        return True

    async def disable_rx_acks(self):
        self.client_calls.append(mac_to_str(self._burst_frames[0][4:10]))
        self.events.append("client")
        if self.on_client:
            self.on_client()

    async def send_no_wait(self, frame):
        if frame[0] == 0xC0:
            self.bcast_frames.append(frame)
            self.events.append("bcast")
            if self.on_bcast:
                self.on_bcast()
        else:
            self.csa_frames.append(frame)
            self.events.append("csa")
            if self.on_csa:
                self.on_csa()
        return True


class _FakeArray:
    """Vends the radio and a non-blocking wait_until; holds the sink dicts the campaign reads."""

    def __init__(self, radio, ap, clients):
        self._radio = radio
        self.access_points = {_BSSID: ap}
        self.clients = clients
        self.forged_macs = set()

    def select_iface(self, channel):
        return self._radio

    def lease(self, channel=None, fake_mac=False, bssid=None, ack_tally=False, iface=None):
        return Lease(self, iface or self._radio, channel=channel, fake_mac=fake_mac,
                     bssid=bssid, ack_tally=ack_tally)

    async def wait_until(self, condition, timeout, poll=0.05):
        return bool(condition())   # no real waiting: evaluate the predicate once


_BEACON = bytes.fromhex("80000000" + "ff" * 6 + "aabbccddee01" * 2 + "0000"
                        + "00" * 8 + "64001104" + "0007" + b"TESTNET".hex() + "030106")


def _target(pmf_required: bool = False, pmf_capable: bool = False,
            beacon: bytes | None = _BEACON) -> AccessPoint:
    return AccessPoint(bssid=_BSSID, channel=6, ssid="TESTNET",
                       pmf_required=pmf_required, pmf_capable=pmf_capable,
                       akm_suites=[2], last_beacon_frame=beacon)


def _client(bssid=_BSSID):
    return SimpleNamespace(bssid=bssid)


async def test_round_robins_clients_then_broadcasts_and_stops_on_capture():
    """Two clients get a targeted burst each (in order), then a broadcast; the broadcast
    provokes the handshake, so the campaign stops with captured=True."""
    ap = SimpleNamespace(bssid=_BSSID, handshakes={})
    radio = _FakeRadio()
    array = _FakeArray(radio, ap, {_CLIENT_1: _client(), _CLIENT_2: _client()})
    camp = DeauthCampaign(array, _target())
    radio.on_bcast = lambda: ap.handshakes.__setitem__("c1", _pmkid_hs("c1"))

    await camp._loop()

    assert radio.client_calls == [_CLIENT_1, _CLIENT_2]            # round-robin, in order
    assert len(radio.bcast_frames) == BCAST_COUNT                  # one broadcast that round
    assert camp.captured is True
    assert camp.client_sent == 40 and camp.client_acks == 40       # 2 clients x 10 rounds x 2 dirs
    assert camp.bcast_sent == 20


async def test_pre_existing_handshake_does_not_stop_instantly():
    """A handshake captured BEFORE the campaign starts is the baseline: the loop still
    runs (deauths its client) rather than exiting at once. It ends here via a stop hook."""
    ap = SimpleNamespace(bssid=_BSSID, handshakes={"old": _pmkid_hs("old")})
    radio = _FakeRadio()
    array = _FakeArray(radio, ap, {_CLIENT_1: _client()})
    camp = DeauthCampaign(array, _target())
    radio.on_client = lambda: setattr(camp, "stopped", True)       # end after one burst

    await camp._loop()

    assert radio.client_calls == [_CLIENT_1]                       # it DID deauth, not short-circuit
    assert radio.bcast_frames == []                                # stopped before the broadcast
    assert camp.captured is False                                  # no NEW capture beyond baseline


async def test_no_clients_broadcasts_each_round():
    """With no known clients the campaign still broadcasts; the broadcast provokes the
    capture and it stops."""
    ap = SimpleNamespace(bssid=_BSSID, handshakes={})
    radio = _FakeRadio()
    array = _FakeArray(radio, ap, {})
    camp = DeauthCampaign(array, _target())
    radio.on_bcast = lambda: ap.handshakes.__setitem__("c1", _pmkid_hs("c1"))

    await camp._loop()

    assert radio.client_calls == []                               # no clients to target
    assert len(radio.bcast_frames) == BCAST_COUNT
    assert camp.captured is True


async def test_a_replaced_capture_is_new_though_the_count_stays_the_same():
    ap = SimpleNamespace(bssid=_BSSID, handshakes={"c1": _pmkid_hs("c1")})
    radio = _FakeRadio()
    array = _FakeArray(radio, ap, {_CLIENT_1: _client()})
    camp = DeauthCampaign(array, _target())
    fresh = Handshake(bssid=_BSSID, client_mac="c1", pmkid=b"\x22" * 16, pmkid_akm=2)
    bursts = []

    def on_client():
        bursts.append(1)
        if len(bursts) == 1:
            ap.handshakes["c1"] = fresh
        else:
            camp.stopped = True

    radio.on_client = on_client

    await camp._loop()

    assert camp.captured is True


async def test_mixed_offer_pmkid_is_not_a_campaign_capture():
    ap = SimpleNamespace(bssid=_BSSID, handshakes={"c1": _mixed_offer_pmkid_hs("c1")})
    radio = _FakeRadio()
    array = _FakeArray(radio, ap, {_CLIENT_1: _client()})
    camp = DeauthCampaign(array, _target())
    assert camp._crackable_captures() == set()
    radio.on_client = lambda: setattr(camp, "stopped", True)
    await camp._loop()
    assert camp.captured is False


def test_visible_requires_psk():
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[2])) is True
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[4])) is True    # FT-PSK (WPA*04)
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[0x13])) is False  # FT-PSK-SHA384: no mode
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[8])) is False   # SAE
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[])) is False    # WEP/open
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=True, akm_suites=[2])) is True     # PMF: CSA


def test_pmf_required_without_a_beacon_is_ineligible():
    assert DeauthCampaign.ineligible_reason(
        _target(pmf_required=True, pmf_capable=True, beacon=None))
    assert DeauthCampaign.ineligible_reason(
        _target(pmf_required=True, pmf_capable=True)) is None
    assert DeauthCampaign.ineligible_reason(_target(beacon=None)) is None


def test_invalid_pmf_without_mfpc_needs_a_beacon_for_csa():
    assert DeauthCampaign.ineligible_reason(
        _target(pmf_required=True, pmf_capable=False, beacon=None))


async def test_csa_burst_follows_the_deauths():
    ap = SimpleNamespace(bssid=_BSSID, handshakes={})
    radio = _FakeRadio()
    array = _FakeArray(radio, ap, {_CLIENT_1: _client()})
    camp = DeauthCampaign(array, _target())
    radio.on_csa = lambda: ap.handshakes.__setitem__("c1", _pmkid_hs("c1"))

    await camp._loop()

    assert radio.events == ["client"] + ["bcast"] * BCAST_COUNT + ["csa"] * CSA_COUNT
    assert camp.captured is True
    assert radio.csa_frames[0][:2] == bytes.fromhex("8000") and bytes.fromhex("2503") in radio.csa_frames[0]


async def test_pmf_required_sends_csa_only():
    ap = SimpleNamespace(bssid=_BSSID, handshakes={})
    radio = _FakeRadio()
    array = _FakeArray(radio, ap, {_CLIENT_1: _client()})
    camp = DeauthCampaign(array, _target(pmf_required=True, pmf_capable=True))
    radio.on_csa = lambda: setattr(camp, "stopped", True) if len(radio.csa_frames) == 3 else None

    await camp._loop()

    assert radio.client_calls == [] and radio.bcast_frames == []
    assert camp.csa_sent == 3 and set(radio.events) == {"csa"}


async def test_invalid_pmf_sends_csa_only():
    ap = SimpleNamespace(bssid=_BSSID, handshakes={})
    radio = _FakeRadio()
    array = _FakeArray(radio, ap, {_CLIENT_1: _client()})
    camp = DeauthCampaign(array, _target(pmf_required=True, pmf_capable=False))
    radio.on_csa = lambda: setattr(camp, "stopped", True) if len(radio.csa_frames) == 3 else None
    await camp._loop()
    assert radio.client_calls == [] and radio.bcast_frames == []
    assert camp.csa_sent == 3 and set(radio.events) == {"csa"}


async def test_deauth_sets_unicast_ack_nav(mocker):
    """A client-targeted deauth burst carries the unicast-ACK NAV (0x013A) in the duration
    of both spoofed frames: the destination (addr1) ACKs, so we reserve SIFS + a 1 Mbps
    ACK."""
    driver = mocker.MagicMock()
    driver.inject_frame_slow_retry = mocker.AsyncMock(return_value=True)
    driver.enable_rx_acks = mocker.AsyncMock()
    driver.disable_rx_acks = mocker.AsyncMock()
    iface = WlanInterface(driver_instance=driver, name="wlan0", description="t")

    await deauth_client(iface, "aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", rounds=1)

    frames = [c.args[0] for c in driver.inject_frame_slow_retry.call_args_list]
    client_deauth, ap_deauth = frames[0], frames[1]
    # client_deauth addr1 = client (unicast) → NAV 0x013A (little-endian)
    assert client_deauth[4:10] == bytes.fromhex("001122334455")
    assert client_deauth[2:4] == b"\x3a\x01"
    # ap_deauth addr1 = AP (unicast) → NAV 0x013A
    assert ap_deauth[4:10] == bytes.fromhex("aabbccddeeff")
    assert ap_deauth[2:4] == b"\x3a\x01"


async def test_deauth_client_tallies_per_direction_acks(mocker):
    """deauth_client arms TX-ACK detection and returns a per-direction ACK tally: an
    AP→Client frame ACKed = the CLIENT heard us; a Client→AP frame ACKed = the AP heard us.
    Here the client ACKs every AP→Client frame but the AP ACKs none."""
    driver = mocker.MagicMock()
    driver.enable_rx_acks = mocker.AsyncMock()
    driver.disable_rx_acks = mocker.AsyncMock()
    # slow-retry returns True (ACKed) for the AP->Client frame (addr2 = AP), False otherwise.
    async def _inject(frame, max_resends=0):
        return frame[10:16] == bytes.fromhex("aabbccddeeff")   # addr2 = spoofed AP
    driver.inject_frame_slow_retry = mocker.AsyncMock(side_effect=_inject)
    iface = WlanInterface(driver_instance=driver, name="wlan0", description="t")

    res = await deauth_client(iface, "aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", rounds=4)

    driver.enable_rx_acks.assert_awaited_once()
    driver.disable_rx_acks.assert_awaited_once()
    assert res.measured and res.client_sent == 4 and res.ap_sent == 4
    assert res.client_acks == 4 and res.ap_acks == 0      # client heard us, AP silent
    assert res.total_acked == 4 and res.total_sent == 8


async def test_broadcast_deauth_only_group_frame_nav_zero(mocker):
    """'Deauth all' sends a single AP→ff:ff:ff:ff:ff:ff wave: a group address that is never
    ACKed, so NAV is 0. One direction only: there is NO reverse (broadcast→AP) frame: that
    would de-auth nobody. Broadcast is fire-and-forget (never arms TX-ACK detection)."""
    driver = mocker.MagicMock()
    driver.inject_frame = mocker.AsyncMock(return_value=True)
    iface = WlanInterface(driver_instance=driver, name="wlan0", description="t")

    sent = await deauth_broadcast(iface, "aa:bb:cc:dd:ee:ff", count=3)

    frames = [c.args[0] for c in driver.inject_frame.call_args_list]
    assert sent == 3 and len(frames) == 3                 # one direction, no reverse frame
    driver.enable_rx_acks.assert_not_called()
    for f in frames:
        assert f[4:10] == b"\xff\xff\xff\xff\xff\xff"      # addr1 = broadcast
        assert f[10:16] == bytes.fromhex("aabbccddeeff")   # addr2 = AP (spoofed source)
        assert f[2:4] == b"\x00\x00"                       # group dest → NAV 0
