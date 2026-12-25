"""Starter, stopper, and maintainer of the currently-active campaign."""
from __future__ import annotations

from typing import Callable, Optional

from wifit3.campaigns.campaign import Campaign


class CampaignControls:
    def __init__(self) -> None:
        self._campaign: Optional[Campaign] = None   # current campaign

    @property
    def current(self) -> Optional[Campaign]:
        """Current active campaign, or None."""
        return self._campaign

    def start(self, campaign: type[Campaign], array, ap, *inputs,
              log: Callable[[str], None]) -> Optional[Campaign]:
        """Construct and run one campaign, None if another campaign is active."""
        if Campaign.active is not None or self._campaign is not None:
            return None
        inst = campaign(array, ap, *inputs)
        inst.run(log)
        self._campaign = inst
        return inst

    def request_stop(self) -> None:
        """Ask the running campaign to stop; keep it so ``reap()`` still logs its result."""
        if self._campaign is not None:
            self._campaign.request_stop()

    def stop(self) -> None:
        """Stop and forget immediately (leaving the screen); no result is reaped."""
        if self._campaign is not None:
            self._campaign.request_stop()
            self._campaign = None

    def reap(self) -> Optional[Campaign]:
        """The just-finished campaign (cleared), or None while it is still running."""
        camp = self._campaign
        if camp is not None and camp.done:
            self._campaign = None
            return camp
        return None
