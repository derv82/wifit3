"""VerifySaeCampaign: exchange Commits, send a Confirm made from the password; the AP's own Confirm means it's right."""
from __future__ import annotations

import asyncio
import secrets
from typing import Optional

from wifit3.crack import sae
from wifit3.dot11 import status_description, str_to_mac
from wifit3.dot11.ie import SaePwe
from wifit3.dot11.packet import AuthPacket
from wifit3.dot11.sae import (AUTH_SAE, AUTH_TR_SEQ_SAE_COMMIT, AUTH_TR_SEQ_SAE_CONFIRM,
                              STATUS_ANTI_CLOGGING_TOKEN_REQUIRED, STATUS_CHALLENGE_FAILURE,
                              STATUS_UNSPECIFIED_FAILURE, SaeCommit, SaeCommitStatus, SaeConfirm, SaeGroup,
                              anti_clogging_token, build_sae_commit, build_sae_confirm, parse_sae_commit,
                              parse_sae_confirm)
from wifit3.dot11.wpa import psk_bytes
from wifit3.models import CaptureType

from .campaign import VerifyCampaign, VerifyOutcome

_ATTEMPTS = 4            # Commits sent, counting the one that answers a token request
_REPLY_TIMEOUT_S = 1.0
_SEND_CONFIRM = 1


class VerifySaeCampaign(VerifyCampaign):
    credential_type = CaptureType.WPA_PSK

    async def _exchange(self, iface, our_mac: bytes, our_mac_str: str) -> tuple[VerifyOutcome, Optional[str]]:
        ap = self.ap
        bssid = ap.bssid.lower()
        bssid_mac = str_to_mac(bssid)
        password = psk_bytes(self.value)
        if ap.sae_pwe == SaePwe.HUNT_AND_PECK_ONLY:
            method = SaeCommitStatus.HUNT_AND_PECK
            pwe = sae.derive_pwe_hunting_and_pecking(password, our_mac, bssid_mac)
        else:
            method = SaeCommitStatus.HASH_TO_ELEMENT
            pwe = sae.derive_pwe_from_pt(sae.derive_pt(password, ap.ssid_bytes or b""), our_mac, bssid_mac)
        rand = secrets.randbelow(sae.P256_ORDER - 2) + 2
        mask = secrets.randbelow(sae.P256_ORDER - 2) + 2
        element_x, element_y = sae.point_negate(sae.point_multiply(mask, pwe))
        our_commit = SaeCommit(sender=our_mac, receiver=bssid_mac, method=method, group=SaeGroup.P256,
                               scalar=(rand + mask) % sae.P256_ORDER, element_x=element_x, element_y=element_y)

        async def send_and_wait(frame: bytes, transaction_sequence: int) -> Optional[AuthPacket]:
            def is_reply(p) -> bool:
                return (isinstance(p, AuthPacket) and p.source == bssid and p.dest == our_mac_str
                        and p.algorithm == AUTH_SAE and p.transaction_sequence == transaction_sequence)
            # gather() starts next_frame first: the AP can answer before the send returns
            reply, _ = await asyncio.gather(self.array.next_frame(is_reply, timeout=_REPLY_TIMEOUT_S),
                                            iface.send_no_wait(frame))
            return reply

        logged_steps: set[str] = set()

        def log_step_once(step: str) -> None:
            """A retry repeats the same steps."""
            if step not in logged_steps:
                logged_steps.add(step)
                self._log_step(step)

        outcome, error = VerifyOutcome.ERROR, "no SAE Commit received"
        token = b""
        for _ in range(_ATTEMPTS):
            log_step_once("[cyan bold]SAE Commit[/] sent")
            reply = await send_and_wait(build_sae_commit(our_commit, token), AUTH_TR_SEQ_SAE_COMMIT)
            if reply is None:
                continue
            if reply.status == STATUS_ANTI_CLOGGING_TOKEN_REQUIRED:
                token = anti_clogging_token(reply)
                continue
            ap_commit = parse_sae_commit(reply)
            if ap_commit is None:
                return VerifyOutcome.ERROR, f"AP refused our SAE Commit ({status_description(reply.status)})"
            kck = sae.derive_kck(pwe, rand, our_commit, ap_commit)
            if kck is None:
                return VerifyOutcome.ERROR, "AP sent an invalid SAE Commit"
            log_step_once("[cyan bold]SAE Commit[/] received")

            confirm = SaeConfirm(sender=our_mac, receiver=bssid_mac, send_confirm=_SEND_CONFIRM,
                                 confirm=sae.derive_confirm(kck, _SEND_CONFIRM, our_commit, ap_commit))
            log_step_once("[cyan bold]SAE Confirm[/] sent")
            reply = await send_and_wait(build_sae_confirm(confirm), AUTH_TR_SEQ_SAE_CONFIRM)
            if reply is None:
                outcome, error = VerifyOutcome.ERROR, "no SAE Confirm received"
                continue
            # hostapd 2.10 means a wrong password; with sae_track_password, newer ones mean "try again"
            if reply.status == STATUS_UNSPECIFIED_FAILURE:
                log_step_once("[cyan bold]SAE Confirm[/] refused by AP")
                outcome, error = VerifyOutcome.REJECTED, None
                continue
            if reply.status == STATUS_CHALLENGE_FAILURE:
                log_step_once("[cyan bold]SAE Confirm[/] refused by AP")
                return VerifyOutcome.REJECTED, None
            ap_confirm = parse_sae_confirm(reply)
            if ap_confirm is None:
                return VerifyOutcome.ERROR, f"AP refused our SAE Confirm ({status_description(reply.status)})"
            if ap_confirm.confirm != sae.derive_confirm(kck, ap_confirm.send_confirm, ap_commit, our_commit):
                log_step_once("[cyan bold]SAE Confirm[/] received: password does not match")
                return VerifyOutcome.REJECTED, None     # mt_wifi sends its Confirm before checking ours
            log_step_once("[cyan bold]SAE Confirm[/] received: password matches")
            return VerifyOutcome.VERIFIED, None
        return outcome, error
