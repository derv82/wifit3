"""Association: wait for the Auth Resp before the Assoc Req.

An AP drops an Assoc from a not-yet-authenticated STA, so the old blind 0.1s gap
raced cold/slow APs and whiffed first contact (the ~50/50 first-WPS-PBC timeout).
associate() now waits for the Open-System Auth Resp (status 0), then sends Assoc,
falling back to sending it anyway if no matchable Auth Resp arrives.
"""
import struct

import pytest

from wifit3.dot11.ie import STATION_HT_CAP_IE, WMM_INFORMATION_IE
from wifit3.dot11.parser import WlanFrameParser
from wifit3.models import AccessPoint

from wifit3.wlan.station import Association, WlanTransport

_BSSID = "34:21:09:00:01:ff"
_BSSID_B = bytes.fromhex("3421090001ff")
_US = bytes.fromhex("02aabbccddee")
_AP = AccessPoint(bssid=_BSSID, ssid="Net", channel=1)


def _auth_resp(status: int = 0) -> bytes:
    # mgmt/auth (0xB0); addr1=us, addr2/3=AP; body: algo, seq=2, status (@28:30).
    return (b"\xb0\x00\x00\x00" + _US + _BSSID_B + _BSSID_B + b"\x00\x00"
            + b"\x00\x00" + b"\x02\x00" + struct.pack("<H", status))


def _assoc_resp(status: int = 0) -> bytes:
    # mgmt/assoc-resp (0x10); addr1=us; body: cap, status (@26:28), aid.
    return (b"\x10\x00\x00\x00" + _US + _BSSID_B + _BSSID_B + b"\x00\x00"
            + b"\x00\x00" + struct.pack("<H", status) + b"\x01\x00")


class _RespIface:
    """Replies to our auth_req with an Auth Resp and our assoc_req with an Assoc
    Resp, by invoking the registered rx callback (the AP 'answering')."""

    def __init__(self, *, answer_auth: bool = True, answer_assoc: bool = True):
        self.current_channel = 1
        self._cb = None
        self._answer_auth = answer_auth
        self._answer_assoc = answer_assoc
        self.sent = []

    def register_rx_callback(self, cb):
        self._cb = cb

    def unregister_rx_callback(self, cb):
        self._cb = None

    async def set_channel(self, ch):
        self.current_channel = ch

    async def send_no_wait(self, frame, *, use_no_ack=True):
        return await self.send_raw(frame, use_no_ack=use_no_ack)

    async def send_raw(self, frame, use_no_ack=True):
        self.sent.append(bytes(frame))
        subtype = (frame[0] & 0xF0) >> 4
        if subtype == 0x0B and self._answer_auth and self._cb:        # auth req
            self._cb(WlanFrameParser.parse_80211_frame(_auth_resp(), -40))
        elif subtype == 0x00 and self._answer_assoc and self._cb:     # assoc req
            self._cb(WlanFrameParser.parse_80211_frame(_assoc_resp(), -40))
        return True


def _subtypes(iface):
    return [(f[0] & 0xF0) >> 4 for f in iface.sent]


async def test_transport_queue_keeps_only_recent_frames():
    transport = WlanTransport(_RespIface(), _BSSID_B, _US)

    for index in range(WlanTransport.RX_QUEUE_SIZE + 5):
        transport._enqueue_frame(index.to_bytes(2, "big"))

    assert transport._q.qsize() == WlanTransport.RX_QUEUE_SIZE
    assert await transport.recv(0.01) == (5).to_bytes(2, "big")


async def test_waits_for_auth_resp_then_sends_assoc():
    iface = _RespIface()
    a = Association(iface, _BSSID, b"Net", _AP, our_mac=_US)
    a.start()
    assert await a.associate() is True
    assert a._auth_ok and a._assoc_ok
    assert _subtypes(iface) == [0x0B, 0x00]      # one auth, then one assoc; no retries


async def test_falls_back_to_assoc_when_no_auth_resp():
    # AP answers Assoc but not Auth. We still associate, via the auth_timeout fallback.
    iface = _RespIface(answer_auth=False)
    a = Association(iface, _BSSID, b"Net", _AP, our_mac=_US, auth_timeout=0.05)
    a.start()
    assert await a.associate() is True
    assert a._auth_ok is False                   # never saw an Auth Resp
    assert _subtypes(iface) == [0x0B, 0x00]


def _deauth(reason: int = 6) -> bytes:
    # mgmt/deauth (0xC0); addr1=us, addr2/3=AP; reason (@24:26).
    return (b"\xc0\x00\x00\x00" + _US + _BSSID_B + _BSSID_B + b"\x00\x00"
            + struct.pack("<H", reason))


def _disassoc(reason: int = 7) -> bytes:
    # mgmt/disassoc (0xA0); addr1=us, addr2/3=AP; reason (@24:26).
    return (b"\xa0\x00\x00\x00" + _US + _BSSID_B + _BSSID_B + b"\x00\x00"
            + struct.pack("<H", reason))


def test_rx_cb_sets_auth_ok_on_status0_resp():
    a = Association(_RespIface(), _BSSID, b"Net", _AP, our_mac=_US)
    a._active = True
    a._rx_cb(WlanFrameParser.parse_80211_frame(_auth_resp(0), -40))
    assert a._auth_ok is True
    a._auth_ok = False
    a._rx_cb(WlanFrameParser.parse_80211_frame(_auth_resp(1), -40))            # status != 0 → not ok, records reason
    assert a._auth_ok is False
    assert "Auth rejected" in (a.fail_reason or "")
    assert "unspecified-failure" in (a.fail_reason or "")


def test_rx_cb_decodes_assoc_rejected_status():
    a = Association(_RespIface(), _BSSID, b"Net", _AP, our_mac=_US)
    a._active = True
    a._rx_cb(WlanFrameParser.parse_80211_frame(_assoc_resp(18), -40))
    assert a._assoc_ok is False
    assert "basic-rates-unsupported" in (a.fail_reason or "")


def test_rx_cb_decodes_deauth_and_disassoc_reason():
    a = Association(_RespIface(), _BSSID, b"Net", _AP, our_mac=_US)
    a._active = True
    a.associated = True
    a._rx_cb(WlanFrameParser.parse_80211_frame(_deauth(6), -40))
    assert not a.associated
    assert "deauth" in (a.fail_reason or "")
    assert "class2-from-nonauth" in (a.fail_reason or "")

    a.associated = True
    a._rx_cb(WlanFrameParser.parse_80211_frame(_disassoc(7), -40))
    assert not a.associated
    assert "disassoc" in (a.fail_reason or "")
    assert "class3-from-nonassoc" in (a.fail_reason or "")


def test_assoc_req_rates_per_band():
    from wifit3.dot11.auth_assoc import assoc_req
    f_24 = assoc_req(_BSSID_B, _US, b"Net", channel=6)
    # 2.4 GHz has DSSS basic rate 0x82 (1 Mbps) and extended rates tag 50
    assert b"\x82" in f_24
    assert b"\x32\x04" in f_24       # Tag 50, len 4

    f_5g = assoc_req(_BSSID_B, _US, b"Net", channel=36)
    # 5 GHz has OFDM basic rate 0x8C (6 Mbps), no tag 50
    assert b"\x8c" in f_5g
    assert b"\x82" not in f_5g
    assert b"\x32" not in f_5g       # No Tag 50 on 5 GHz


@pytest.mark.parametrize("rate_elements, ht_required", [
    pytest.param("010882848b960c121824" "32043048606c", False, id="HT not required"),
    pytest.param("010882848b960c121824" "32053048606cff", True, id="HT required, in Extended Supported Rates"),
    pytest.param("01088c129824b04860ff", True, id="HT required, in Supported Rates"),
])
def test_assoc_req_sends_ht_caps_and_wmm_only_when_the_ap_requires_ht(rate_elements, ht_required):
    from wifit3.dot11.auth_assoc import assoc_req
    header = b"\x80\x00\x00\x00" + b"\xff" * 6 + _BSSID_B + _BSSID_B + b"\x00\x00"
    beacon = header + bytes(8) + b"\x64\x00" + b"\x11\x04" + b"\x00\x03Net" + bytes.fromhex(rate_elements)
    request = assoc_req(_BSSID_B, _US, b"Net", beacon_frame=beacon)
    assert (STATION_HT_CAP_IE in request) == ht_required
    assert (WMM_INFORMATION_IE in request) == ht_required


def test_assoc_req_dynamic_privacy():
    from wifit3.dot11.auth_assoc import assoc_req
    wps_trailer = b"\xdd\x08\x00\x50\xf2\x04\x00\x01\x00\x01"
    rsn_trailer = b"\x30\x14\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02\x00\x00"

    f_wps = assoc_req(_BSSID_B, _US, b"Net", trailer_ies=wps_trailer)
    cap_wps = struct.unpack("<H", f_wps[24:26])[0]
    assert (cap_wps & 0x0010) == 0   # Privacy bit CLEAR for WPS

    f_rsn = assoc_req(_BSSID_B, _US, b"Net", trailer_ies=rsn_trailer)
    cap_rsn = struct.unpack("<H", f_rsn[24:26])[0]
    assert (cap_rsn & 0x0010) != 0   # Privacy bit SET for RSN


_OTHER_AP = bytes.fromhex("020000000001")


def _auth_resp_from(bssid: bytes, status: int = 0) -> bytes:
    # Same shape as _auth_resp, but addr2/addr3 name a different AP.
    return (b"\xb0\x00\x00\x00" + _US + bssid + bssid + b"\x00\x00"
            + b"\x00\x00" + b"\x02\x00" + struct.pack("<H", status))


def test_rx_cb_ignores_a_response_from_another_bssid():
    a = Association(_RespIface(), _BSSID, b"Net", _AP, our_mac=_US)
    a._active = True
    a._rx_cb(WlanFrameParser.parse_80211_frame(_auth_resp_from(_OTHER_AP), -40))
    assert a._auth_ok is False and a.fail_reason is None
    a._rx_cb(WlanFrameParser.parse_80211_frame(_auth_resp_from(_BSSID_B), -40))
    assert a._auth_ok is True


async def test_authenticate_tunes_to_the_aps_channel_after_it_switches():
    ap = AccessPoint(bssid=_BSSID, ssid="Net", channel=1)
    iface = _RespIface()
    a = Association(iface, _BSSID, b"Net", ap, our_mac=_US)
    a.start()
    ap.channel = 6                               # the AP announced a switch; the sink saw it on 6
    assert await a.authenticate()
    assert iface.current_channel == 6
