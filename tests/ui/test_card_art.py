"""Card-art selection: which .ans a pooled card shows and the BreathingArt runtime art swap. Pure
logic, no mounting (BreathingArt is driven by hand, as in test_focus_v2_layout)."""
from wifit3.chips.products import ALFA, Panda, Realtek, TPLink
from wifit3.ui.screens.focus_v2 import art
from tests.wlan_interface import wlan_interface

_AR9271_SHARED = (TPLink.TL_WN722N_V1, ALFA.AWUS036NHA)


# --- art_path_for: product -> chipset -> generic ----------------------------

def test_art_path_for_product_hit():
    assert art.art_path_for(wlan_interface("NOPE", products=(Panda.PAU05_06,))) == "cards/card-pau06.ans"


def test_every_mapped_art_file_exists():
    for tier, mapping in (("product", art._ART_BY_PRODUCT), ("chipset", art._ART_BY_CHIPSET)):
        for key, path in mapping.items():
            assert art._exists(path), f"{tier} {key!r} -> {path!r} is missing on disk"


def test_art_path_for_wn722n_v1_shares_v23_art():
    assert art.art_path_for(wlan_interface("NOPE", products=(TPLink.TL_WN722N_V1,))) == "cards/card-tpwn722nv23.ans"


def test_art_path_for_shared_vidpid_follows_the_oui():
    assert art.art_path_for(wlan_interface("AR9271", products=_AR9271_SHARED, mac_address="00:c0:ca:00:00:01"))         == "cards/card-awus036nha.ans"
    assert art.art_path_for(wlan_interface("AR9271", products=_AR9271_SHARED, mac_address="f4:ec:38:00:00:01"))         == "cards/card-tpwn722nv23.ans"


def test_art_path_for_shared_vidpid_without_a_matching_oui_is_generic():
    assert art.art_path_for(wlan_interface("AR9271", products=_AR9271_SHARED)) == art._GENERIC
    assert art.art_path_for(wlan_interface("AR9271", products=_AR9271_SHARED, mac_address="02:00:00:00:00:01"))         == art._GENERIC


def test_art_path_for_chipset_fallback():
    # A row with no product_name (e.g. RT5370 / LOTEKOO) resolves via the chipset tier.
    assert art.art_path_for(wlan_interface("RT5370")) == "cards/card-lotekoo150.ans"


def test_art_path_for_generic_fallback():
    assert art.art_path_for(wlan_interface("NOPE", products=(Realtek.RTL8188CU,))) == art._GENERIC


def test_card_art_skips_missing_file(monkeypatch):
    # A map entry pointing at a not-yet-drawn .ans is skipped, not crashed on.
    monkeypatch.setitem(art._ART_BY_PRODUCT, Realtek.RTL8188CU, "cards/card-does-not-exist.ans")
    art._exists.cache_clear()
    iface = wlan_interface("NOPE", products=(Realtek.RTL8188CU,))   # no chipset art -> generic
    assert art._card_art(iface) is None
    assert art.art_path_for(iface) == art._GENERIC


# --- pool pick + label ------------------------------------------------------

def test_pick_primary_prefers_a_card_with_art():
    no_art = wlan_interface("NOPE", products=(Realtek.RTL8188CU,))
    has_art = wlan_interface("NOPE", products=(ALFA.AWUS036H,))
    assert art.pick_primary([no_art, has_art]) is has_art
    assert art.pick_primary([no_art]) is no_art          # none have art -> first member
    assert art.pick_primary([]) is None


def test_pool_art_empty_is_generic():
    assert art.pool_art([]) == art._GENERIC
    assert art.pool_art([wlan_interface("NOPE", products=(ALFA.AWUS036H,))]) == "cards/card-awus036h.ans"


# --- BreathingArt.set_art (runtime swap) ------------------------------------

def test_breathing_art_set_art_swaps_and_noops():
    ba = art.BreathingArt("focus-card.ans")             # unmounted; drive by hand
    repaints = []
    ba._repaint = lambda: repaints.append(1)            # avoid update() on an unmounted widget

    ba.set_art("cards/card-pau06.ans")
    assert ba._name == "cards/card-pau06.ans"
    assert len(repaints) == 1

    ba.set_art("cards/card-pau06.ans")                  # same name -> no-op, no repaint
    assert len(repaints) == 1


# --- every supported device resolves loadable art (no crashes) --------------

def test_every_supported_device_renders_art():
    """Every VID:PID in every chip's SUPPORTED_IDS must resolve to a real, loadable
    card art (its own or the generic fallback) without raising, so no supported
    device can crash the card endpoint."""
    from wifit3.device import manager

    manager.supported_ids.cache_clear()
    ids = manager.supported_ids()
    assert ids, "no supported devices were discovered"

    for (vid, pid), (entry, _key, _import) in sorted(ids.items()):
        who = f"{vid:#06x}:{pid:#06x} ({entry.description})"
        path = art.art_path_for(wlan_interface(entry.chipset, products=entry.products))
        assert isinstance(path, str) and path, f"{who}: no art path"
        assert art._exists(path), f"{who}: art {path!r} is missing on disk"
        assert art.art_size(path)[0] > 0, f"{who}: art {path!r} rendered empty"
