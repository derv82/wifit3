"""802.11 Probe Request builder (pure spec). The AP side is ``dot11.ap.build_probe_response``."""
from wifit3.dot11.ie import ssid_ie, rates_ie, ext_rates_ie
from wifit3.dot11.mac import mac_header


def probe_req(bssid: bytes, our_mac: bytes, ssid: str, channel: int = 1) -> bytes:
    """Directed Probe Request for ``ssid``, addressed to ``bssid`` (RA/BSSID), from our
    forged STA. The AP answers only if the SSID matches (or it responds broadly)."""
    hdr = mac_header(b"\x40\x00", bssid, our_mac, bssid)
    return hdr + ssid_ie(ssid.encode("utf-8")) + rates_ie(channel) + ext_rates_ie(channel)
