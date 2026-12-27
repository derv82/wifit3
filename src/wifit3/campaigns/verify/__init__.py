"""Verify campaigns: one per stored credential type, checked live against the target."""
from wifit3.dot11.rsn import PSK_AKM_SUITES, SAE_AKM_SUITES
from wifit3.models import AccessPoint, CaptureType

from .campaign import VerifyCampaign
from .pin import VerifyPinCampaign
from .psk import VerifyPskCampaign
from .sae import VerifySaeCampaign
from .wep import VerifyWepCampaign

_VERIFY_CAMPAIGNS = {CaptureType.WPA_PSK: VerifyPskCampaign,
                     CaptureType.WPS_PIN: VerifyPinCampaign,
                     CaptureType.WEP: VerifyWepCampaign}


def verify_campaign(credential_type: CaptureType, ap: AccessPoint) -> type[VerifyCampaign]:
    """The campaign that checks a stored credential against ``ap``.
    A PSK goes over SAE only when the AP offers no PSK AKM."""
    offers_sae = bool(SAE_AKM_SUITES.intersection(ap.akm_suites))
    offers_psk = bool(PSK_AKM_SUITES.intersection(ap.akm_suites))
    if credential_type == CaptureType.WPA_PSK and offers_sae and not offers_psk:
        return VerifySaeCampaign
    return _VERIFY_CAMPAIGNS[credential_type]
