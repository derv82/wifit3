"""Unit tests for ui/pmkid_log.py: the active PMKID harvest tree markup."""
from wifit3.campaigns.pmkid import PmkidFail
from wifit3.ui.pmkid_log import render_failure, render_success

_ESSID = "TESTNET"
_HEADER = "[bold]Harvesting PMKID[/bold] from [bold cyan]TESTNET[/bold cyan]"


def test_success_tree_full_action_trace():
    lines = render_success(_ESSID, "[dim]saved: captures/TESTNET_…_pmkid.hc22000[/dim]")
    assert lines[0] == _HEADER
    assert "Auth request (Client→AP)" in lines[1]
    assert "Assoc. request (Client→AP)" in lines[2]
    assert "M1 Message (AP→Client) PMKID[green]✓[/green]" in lines[3]
    assert "├─►" in lines[4] and "✓ PMKID Harvested" in lines[4]
    assert "└─►" in lines[5] and "saved: captures/" in lines[5]


def test_success_without_save_hint_closes_on_the_badge():
    lines = render_success(_ESSID, None)
    assert len(lines) == 5                                      # no save leaf
    assert "└─►" in lines[4] and "PMKID Harvested" in lines[4]


def test_no_kde_echoes_tx_then_red_m1_and_orange_badge_leaf():
    lines = render_failure(_ESSID, PmkidFail.NO_KDE)
    assert lines[0] == _HEADER
    assert "Auth request" in lines[1] and "Assoc. request" in lines[2]
    assert "M1 Message (AP→Client) PMKID[red]✗[/red]" in lines[3]
    assert "└─►" in lines[4]                                    # neutral leaf, not └─╳
    assert "[black bold on #ffaf00] No PMKID in M1 [/black bold on #ffaf00]" in lines[4]
    assert "AP does not send PMKID in M1" in lines[4]


def test_no_response_echoes_tx_but_has_no_m1():
    lines = render_failure(_ESSID, PmkidFail.NO_RESPONSE)
    assert "Auth request" in lines[1] and "Assoc. request" in lines[2]
    assert not any("M1 Message" in ln for ln in lines)         # no M1 ever arrived
    assert "└─►" in lines[-1]                                   # neutral leaf, not └─╳
    assert "[bold #ffffff on #d70000] M1 never received [/bold #ffffff on #d70000]" in lines[-1]
    assert "AP did not respond" in lines[-1]


def test_pmf_and_no_psk_are_header_plus_leaf_only():
    pmf = render_failure(_ESSID, PmkidFail.PMF_REQUIRED)
    assert len(pmf) == 2                                        # bailed before any TX
    assert "[black bold on #ffaf00] PMF Required [/black bold on #ffaf00]" in pmf[1]
    invalid = render_failure(_ESSID, PmkidFail.PMF_INVALID)
    assert len(invalid) == 2
    assert "[black bold on #ffaf00] PMF Invalid [/black bold on #ffaf00]" in invalid[1]
    no_psk = render_failure(_ESSID, PmkidFail.NO_PSK_AKM)
    assert len(no_psk) == 2
    assert "No PSK " in no_psk[1]


def test_unknown_reason_falls_back():
    lines = render_failure(_ESSID, None)
    assert "Harvest failed" in lines[-1]
