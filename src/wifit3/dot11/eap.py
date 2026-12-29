"""EAP (802.1X EAPOL-Type-0) codes, method names, and a passive method lookup.

Spec only (RFC 3748, IANA's EAP registry): classify an EAP header's Code and Type, never the credential body.
Methods with known problems: EAP.md.
"""
from typing import Optional

# EAP Codes (RFC 3748 section 4). RFC 6696 adds 5 (Initiate) and 6 (Finish).
EAP_REQUEST = 1
EAP_RESPONSE = 2
EAP_SUCCESS = 3
EAP_FAILURE = 4

# EAP Types: a subset of https://www.iana.org/assignments/eap-numbers, named as in hostapd's eap_defs.h.

# Not login methods (RFC 3748 section 5: "The first 3 Types are considered special case Types")
EAP_TYPE_IDENTITY = 1
EAP_TYPE_NOTIFICATION = 2
EAP_TYPE_NAK = 3            # Response only: the client refuses the method and names others
EAP_SPECIAL_CASE_TYPES = frozenset({EAP_TYPE_IDENTITY, EAP_TYPE_NOTIFICATION, EAP_TYPE_NAK})

# RFC 3748's own basic methods
EAP_TYPE_MD5 = 4
EAP_TYPE_OTP = 5
EAP_TYPE_GTC = 6

# TLS: a client certificate (TLS), or a tunnel around another login (the rest)
EAP_TYPE_TLS = 13           # RFC 5216
EAP_TYPE_TTLS = 21          # RFC 5281
EAP_TYPE_PEAP = 25
EAP_TYPE_FAST = 43          # RFC 4851
EAP_TYPE_TEAP = 55          # RFC 9930

# The phone's SIM card
EAP_TYPE_SIM = 18           # RFC 4186
EAP_TYPE_AKA = 23           # RFC 4187
EAP_TYPE_AKA_PRIME = 50     # RFC 9048

# A password or shared key, without a TLS tunnel of its own
EAP_TYPE_LEAP = 17
EAP_TYPE_MSCHAPV2 = 26      # Microsoft's, used inside PEAP. IANA's "EAP-MSCHAP-V2" is another one, 29
EAP_TYPE_PAX = 46           # RFC 4746
EAP_TYPE_PSK = 47           # RFC 4764
EAP_TYPE_SAKE = 48          # RFC 4763
EAP_TYPE_IKEV2 = 49         # RFC 5106
EAP_TYPE_GPSK = 51          # RFC 5433
EAP_TYPE_PWD = 52           # RFC 5931
EAP_TYPE_EKE = 53           # RFC 6124

# RFC 3748 sections 5.7 and 5.8
EAP_TYPE_EXPANDED = 254     # a vendor ID and type follow. WPS uses it, and stays on the EapolPacket path
EAP_TYPE_EXPERIMENTAL = 255

EAP_METHOD_NAMES = {
    EAP_TYPE_IDENTITY: "Identity",
    EAP_TYPE_NOTIFICATION: "Notification",
    EAP_TYPE_NAK: "Nak",

    EAP_TYPE_MD5: "MD5-Challenge",
    EAP_TYPE_OTP: "OTP",
    EAP_TYPE_GTC: "GTC",

    EAP_TYPE_TLS: "EAP-TLS",
    EAP_TYPE_TTLS: "EAP-TTLS",
    EAP_TYPE_PEAP: "PEAP",
    EAP_TYPE_FAST: "EAP-FAST",
    EAP_TYPE_TEAP: "TEAP",

    EAP_TYPE_SIM: "EAP-SIM",
    EAP_TYPE_AKA: "EAP-AKA",
    EAP_TYPE_AKA_PRIME: "EAP-AKA'",

    EAP_TYPE_LEAP: "LEAP",
    EAP_TYPE_MSCHAPV2: "MSCHAPv2",
    EAP_TYPE_PAX: "EAP-PAX",
    EAP_TYPE_PSK: "EAP-PSK",
    EAP_TYPE_SAKE: "EAP-SAKE",
    EAP_TYPE_IKEV2: "EAP-IKEv2",
    EAP_TYPE_GPSK: "EAP-GPSK",
    EAP_TYPE_PWD: "EAP-pwd",
    EAP_TYPE_EKE: "EAP-EKE",

    EAP_TYPE_EXPANDED: "Expanded",
    EAP_TYPE_EXPERIMENTAL: "Experimental",
}


def method_name(eap_type: Optional[int]) -> Optional[str]:
    """Human-readable EAP method for a Type byte, or None when absent or not in EAP_METHOD_NAMES."""
    return None if eap_type is None else EAP_METHOD_NAMES.get(eap_type)
