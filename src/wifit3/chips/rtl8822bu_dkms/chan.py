"""RTL8822BU channel tune — per-channel RF retune (the airodump hop primitive).

Ports config_phydm_switch_channel_8822b `[SRC] phydm_hal_api8822b.c:1808` (2.4 + 5 GHz, 20 MHz),
its inline helpers (phydm_igi_toggle_8822b, phydm_ccapar_by_rfe_8822b), and the channel-change
spur reset (phydm_spur_calibration_8822b -> phydm_dsde_init). This is the work a single
`iw set channel N` triggers in the vendor driver — verified hop-by-hop against the cold-boot
capture's airodump `--band abg` sweep (see scripts/chips/rtl8822bu_dkms/verify_channels.py).

The band switch (config_phydm_switch_band_8822b, first tune and 2.4<->5 crossings) and the bandwidth
re-apply (mac_switch_bandwidth=HALMAC cfg_bw + config_phydm_switch_bandwidth_8822b) complete
switch_chnl_and_set_bw and are ported below (`switch_band`, `_mac_switch_bandwidth`,
`_switch_bandwidth_20`). The per-channel DPK the vendor runs after TXAGC is the lone deferred tail
(TX pre-distortion, not RX). wifit3 stays 20 MHz primary by design.

This card is 2T2R (rf_type 2 -> rx/tx_ant_status = BB_PATH_AB); the pcap-gated reference is
rfe_type 3 (iFEM), D-cut. The FEM-dependent steps (`_ccapar_by_rfe`, `_rfe_pinmux`, the switch_band
RxHP arm) branch on the RUNTIME rfe_type/cut, so a non-reference burn (eFEM 1/2/6/7/9, rfe 4/11,
other iFEM) runs its own path while the reference stays byte-identical. The PSD-based spur eliminator
(phydm_dynamic_spur_det_eliminate) runs the full read-dependent PSD sweep + NBI/CSI notch on the
spur-prone channels (2.4 GHz 5-8/13, 5 GHz 153/161 at 20 MHz); on the replay the 0xF44 PSD reads
are fed back, so the threshold branch reproduces the capture's notch byte-for-byte.
"""
from __future__ import annotations

import logging

from . import dm_watchdog, sipi, txpower
from .constants import (
    KFREE_FLAG_ON,
    KFREE_FLAG_ON_2G,
    KFREE_FLAG_ON_5G,
    MASKLWORD,
    PHYDM_2G,
    PHYDM_5GHB,
    PHYDM_5GLB1,
    PHYDM_5GLB2,
    PHYDM_5GMB1,
    PHYDM_5GMB2,
    RF_1T1R,
)

logger = logging.getLogger(__name__)

BB_PATH_A, BB_PATH_B, BB_PATH_AB = 1, 2, 3
RF_0x18, RF_0xbe, RF_0xdf, RF_0xb8, RF_0xb3 = 0x18, 0xBE, 0xDF, 0xB8, 0xB3
RF_0x55, RF_0x65, RF_0xde = 0x55, 0x65, 0xDE
ODM_CUT_B = 1                      # [SRC] phydm_pre_define.h:754 (B-cut eFEM/ccapar sub-branch)
_REF_RFE_TYPE = 3                  # the pcap-gated card's rfe_type (iFEM); other burns are runtime-gated

# HALMAC mac_switch_bandwidth (cfg_ch_bw_88xx) registers
REG_DATA_SC = 0x0483               # cfg_pri_ch_idx: TXSC_40M<<4 | TXSC_20M
REG_WMAC_TRXPTCL_CTL = 0x0668      # cfg_bw: clear BIT7/8 for BW20
REG_AFE_CTRL1 = 0x0024             # cfg_mac_clk: MAC_CLK_SEL[21:20]
REG_USTIME_TSF, REG_USTIME_EDCA = 0x055C, 0x0638
REG_CCK_CHECK = 0x0454             # cfg_ch: BIT7 = 5 GHz band marker
MAC_CLK_SPEED = 0x50               # MAC clock 80 MHz scaler ([WIRE] 0x55c/0x638)

# [SRC] cca_ifem_ccut_rfe[3][4] (rfe_type 3/5/12/15/16/17/19) — Reg82C/830/838 by column (1R/2R x 2G/5G).
_CCA_IFEM_RFE = (
    (0x75DA8010, 0x75DA8010, 0x75DA8010, 0x75DA8010),   # 0x82C
    (0x79A0EAAA, 0x97A0EAAC, 0x79A0EAAA, 0x79A0EAAA),   # 0x830
    (0x87765541, 0x86666341, 0x87765561, 0x86666361),   # 0x838
)
# [SRC] cca_ifem_ccut[3][4] — plain-iFEM CCA table (rfe not in the iFEM-RFE set above).
_CCA_IFEM = (
    (0x75C97010, 0x75C97010, 0x75C97010, 0x75C97010),   # 0x82C
    (0x79A0EAAA, 0x79A0EAAC, 0x79A0EAAA, 0x79A0EAAA),   # 0x830
    (0x87765541, 0x87746341, 0x87765541, 0x87746341),   # 0x838
)
# [SRC] cca_efem_ccut[3][4] — eFEM CCA table (rfe 1/4/6/7/11, and the 5G half of hybrid rfe 2/9).
_CCA_EFEM = (
    (0x75B86010, 0x75B76010, 0x75B86010, 0x75B76010),   # 0x82C
    (0x79A0EAA8, 0x79A0EAAC, 0x79A0EAA8, 0x79A0EAAA),   # 0x830
    (0x87766451, 0x87766431, 0x87766451, 0x87766431),   # 0x838
)
# [SRC] phydm_ccapar_by_rfe_8822b — which rfe types index cca_ifem_ccut_rfe (else cca_ifem_ccut).
_RFE_IFEM_RFE = (3, 5, 12, 15, 16, 17, 19)
_RFE_EFEM_CCA = (1, 4, 6, 7, 11)          # eFEM CCA (both bands)
_RFE_HYBRID_CCA = (2, 9)                  # 2G iFEM / 5G eFEM (rfe 2); 5G eFEM (rfe 9)
# [SRC] phydm_rfe_8822b — RFE-pinmux dispatch groups (the arms compiled in this build).
_RFE_EFEM_PINMUX = (1, 2, 6, 7, 9)
_RFE_4_11 = (4, 11)
_RFE_IFEM_PINMUX = (0, 3, 5, 8, 10, 12, 13, 14, 16, 17, 19)
# [SRC] config_phydm_switch_channel_8822b RF_0xBE phase-noise table (5 GHz, ch>=36 by (ch-base)>>1)
_LOW_BAND = (0x7, 0x6, 0x6, 0x5, 0x0, 0x0, 0x7, 0xFF, 0x6, 0x5, 0x0, 0x0, 0x7, 0x6, 0x6)
_MID_BAND = (0x6, 0x5, 0x0, 0x0, 0x7, 0x6, 0x6, 0xFF, 0x0, 0x0, 0x7, 0x6, 0x6, 0x5, 0x0, 0xFF,
             0x7, 0x6, 0x6, 0x5, 0x0, 0x0, 0x7)
_HIGH_BAND = (0x5, 0x5, 0x0, 0x7, 0x7, 0x6, 0x5, 0xFF, 0x0, 0x7, 0x7, 0x6, 0x5, 0x5, 0x0)

# [SRC] phydm_dynamic_spur_det_eliminate (phydm_hal_api8822b.c:1342) — PSD probe freq points by
# spur idx (the |+/-1| neighbours are computed at use). Path-B reuses the 2G/5G point | BIT(16).
_FREQ_2G = (0xFC67, 0xFC27, 0xFFE6, 0xFFA6, 0xFC67, 0xFCE7, 0xFCA7, 0xFC67, 0xFC27, 0xFFE6,
            0xFFA6, 0xFF66, 0xFF26, 0xFCE7)
_FREQ_5G = (0xFFC0, 0xFFC0, 0xFC81, 0xFC81, 0xFC41, 0xFC40, 0xFF80, 0xFF80, 0xFF40, 0xFD42)
_PSD_NBI_TH = 0x8D                 # PSD >= this on either path => apply the NBI + CSI notch
# [SRC] phydm_set_nbi_reg nbi_128[] (phydm_api.c:992) — FFT-128 tone boundaries (tone_idx x 10);
# reg_idx = 1 + index of the first boundary the tone is below. 8822b BW20/40 uses FFT-128.
_NBI_128 = (25, 55, 85, 115, 135, 155, 185, 205, 225, 245, 265, 285, 305, 335, 355,
            375, 395, 415, 435, 455, 485, 505, 525, 555, 585, 615, 635)


def _igi_toggle(t) -> None:
    """[SRC] phydm_igi_toggle_8822b: read IGI from 0xC50, bump down then back, both paths."""
    igi = sipi.get_bb_reg(t, 0x0C50, 0x7F)
    sipi.set_bb_reg(t, 0x0C50, 0x7F, igi - 2)
    sipi.set_bb_reg(t, 0x0C50, 0x7F, igi)
    sipi.set_bb_reg(t, 0x0E50, 0x7F, igi - 2)
    sipi.set_bb_reg(t, 0x0E50, 0x7F, igi)


def _ccapar_by_rfe(t, ch: int, bw20: bool, rfe_type: int = _REF_RFE_TYPE,
                   cut: int = 3, ant_2r: bool = True) -> None:
    """[SRC] phydm_ccapar_by_rfe_8822b: per-(band,Nrx) CCA params. rfe_type selects the FEM CCA
    table — iFEM-RFE (rfe 3/5/12/15/16/17/19, the reference), plain-iFEM, eFEM, or the 2G-iFEM/
    5G-eFEM hybrid (rfe 2/9). `ant_2r` picks the 2R column (BB_PATH_AB); a B-cut/rfe-5/col-3 board
    substitutes the 0x830 bw40 value, and an eFEM board also seeds 0x83c. Reference rfe 3 -> the
    iFEM-RFE columns only (byte-identical)."""
    is_rfe_type = rfe_type in _RFE_IFEM_RFE
    cca_ifem = _CCA_IFEM_RFE if is_rfe_type else _CCA_IFEM
    is2g = ch <= 14
    col = (1 if ant_2r else 0) if is2g else (3 if ant_2r else 2)
    is_ifem_cca = is_efem_cca = False
    if rfe_type in _RFE_EFEM_CCA:                            # eFEM
        reg82c, reg830, reg838 = _CCA_EFEM[0][col], _CCA_EFEM[1][col], _CCA_EFEM[2][col]
        is_efem_cca = True
    elif rfe_type in _RFE_HYBRID_CCA and not is2g:          # rfe 2/9: 5G side is eFEM
        reg82c, reg830, reg838 = _CCA_EFEM[0][col], _CCA_EFEM[1][col], _CCA_EFEM[2][col]
        is_efem_cca = True
    else:                                                   # iFEM (incl. rfe 2/9 2G side)
        reg82c, reg830, reg838 = cca_ifem[0][col], cca_ifem[1][col], cca_ifem[2][col]
        is_ifem_cca = True
    sipi.set_bb_reg(t, 0x082C, 0xFFFFFFFF, reg82c)
    if is_ifem_cca and (
            (cut == ODM_CUT_B and col in (1, 3) and not bw20)
            or (not is_rfe_type and col == 3 and not bw20)
            or (rfe_type == 5 and col == 3)):
        sipi.set_bb_reg(t, 0x0830, 0xFFFFFFFF, 0x79A0EA28)
    else:
        sipi.set_bb_reg(t, 0x0830, 0xFFFFFFFF, reg830)
    sipi.set_bb_reg(t, 0x0838, 0xFFFFFFFF, reg838)
    if is_efem_cca and cut != ODM_CUT_B:
        sipi.set_bb_reg(t, 0x083C, 0xFFFFFFFF, 0x9194B2B9)
    if rfe_type == 16 and is2g:                             # enlarge big-jump for the MS case
        sipi.set_bb_reg(t, 0x08C8, (1 << 3) | (1 << 2) | (1 << 1), 0x3)
    # DFS 20 MHz tweak (ch 52-64 / 100-144). 2.4 GHz never hits it.
    if bw20 and ((52 <= ch <= 64) or (100 <= ch <= 144)):
        sipi.set_bb_reg(t, 0x0838, 0xF0, 0x5)


def _spur_reset(t, ch: int, bw20: bool, rf_2t2r: bool = True, rfe_type: int = 3) -> None:
    """[SRC] phydm_spur_calibration_8822b. Its *dm->is_scan_in_process early return never fires here:
    bScanInProcess is false in monitor mode (no WIFI_UNDER_SURVEY, hal_dm.c:1876-1879)."""
    sipi.set_bb_reg(t, 0x087C, 1 << 13, 0x0)
    sipi.set_bb_reg(t, 0x0C20, 1 << 28, 0x0)
    sipi.set_bb_reg(t, 0x0E20, 1 << 28, 0x0)
    _dynamic_spur_det_eliminate(t, ch, bw20, rf_2t2r, rfe_type)


def _dsde_init(t) -> None:
    """[SRC] phydm_dsde_init: clear the NBI/CSI notch mask (0x880-0x89C) + the CSI-mask enable
    (0x874[0]) on every channel/BW/band change."""
    for addr in (0x0880, 0x0884, 0x0888, 0x088C, 0x0890, 0x0894, 0x0898, 0x089C):
        sipi.set_bb_reg(t, addr, 0xFFFFFFFF, 0)
    sipi.set_bb_reg(t, 0x0874, 1 << 0, 0x0)


def _dynamic_spur_det_eliminate(t, ch: int, bw20: bool, rf_2t2r: bool, rfe_type: int) -> None:
    """[SRC] phydm_dynamic_spur_det_eliminate: reset the notch, then on a spur channel (idx <= 13)
    sweep the PSD at the spur freq point (+/-1 neighbours, both paths, PSD_SMP_NUM x PSD_VAL_NUM)
    and, if the peak crosses the threshold on either path, apply the NBI + CSI notch.

    The PSD is read from 0xF44; on the replay every read is fed back, so the threshold branch (and
    thus whether the notch fires) reproduces the capture exactly. On hardware it measures live spur."""
    _dsde_init(t)
    idx = _dsde_ch_idx(ch, bw20)
    if idx > 13:
        return                                       # no spur freq point on this channel
    rx_ant = BB_PATH_AB if rf_2t2r else BB_PATH_A
    base = _FREQ_2G[idx] if ch <= 14 else _FREQ_5G[idx]
    peak_a = peak_b = 0
    for k in range(3):                               # PSD_SMP_NUM: f-1, f, f+1
        f_pt = (base + (k - 1)) & 0xFFFF
        f_pt_b = f_pt | (1 << 16)
        smp_a = smp_b = 0
        for _ in range(3):                           # PSD_VAL_NUM samples per point
            sipi.set_bb_reg(t, 0x0C00, 0xFF, 0x4)    # disable 3-wire, both paths
            sipi.set_bb_reg(t, 0x0E00, 0xFF, 0x4)
            saved = sipi.get_bb_reg(t, 0x0910, 0xF000)
            if rx_ant & BB_PATH_A:
                sipi.set_bb_reg(t, 0x0808, 0xFF, (BB_PATH_A << 4) | BB_PATH_A)
                sipi.set_bb_reg(t, 0x0910, 0xFFFFFFFF, (1 << 22) | f_pt)   # start PSD @ f_pt
                smp_a = max(smp_a, sipi.get_bb_reg(t, 0x0F44, 0xFFFF))
                sipi.set_bb_reg(t, 0x0910, 1 << 22, 0x0)                   # stop PSD
            if rx_ant & BB_PATH_B:
                sipi.set_bb_reg(t, 0x0808, 0xFF, (BB_PATH_B << 4) | BB_PATH_B)
                sipi.set_bb_reg(t, 0x0910, 0xFFFFFFFF, (1 << 22) | f_pt_b)
                smp_b = max(smp_b, sipi.get_bb_reg(t, 0x0F44, 0xFFFF))
                sipi.set_bb_reg(t, 0x0910, 1 << 22, 0x0)
            sipi.set_bb_reg(t, 0x0C00, 0xFF, 0x7)    # re-enable 3-wire
            sipi.set_bb_reg(t, 0x0E00, 0xFF, 0x7)
            sipi.set_bb_reg(t, 0x0910, 0xF000, saved)
            sipi.set_bb_reg(t, 0x0808, 0xFF, (rx_ant << 4) | rx_ant)
            _igi_toggle(t)                           # let RF re-enter RX mode
        peak_a, peak_b = max(peak_a, smp_a), max(peak_b, smp_b)
    if peak_a >= _PSD_NBI_TH or peak_b >= _PSD_NBI_TH:
        _dsde_nbi(t, ch, bw20, rf_2t2r, rfe_type)
        _dsde_csi(t, ch, bw20)


def _spur_f_intf(ch: int) -> int | None:
    """[SRC] phydm_dsde_nbi/phydm_dsde_csi (20 MHz) — the interference freq (MHz) per spur channel."""
    if ch == 153:
        return 5760
    if ch == 161:
        return 5800
    if ch == 13:
        return 2480
    return 2440 if 5 <= ch <= 8 else None


def _find_fc(ch: int) -> int | None:
    """[SRC] phydm_find_fc (20 MHz primary) — channel centre freq (MHz)."""
    if 1 <= ch <= 14:
        return 2412 + (ch - 1) * 5
    if 36 <= ch <= 177:
        return 5180 + (ch - 36) * 5
    return None


def _find_intf_distance(fc: int, f_intf: int, bw: int = 20) -> int | None:
    """[SRC] phydm_find_intf_distance — tone index (x10) for an interferer inside the band, else None."""
    if fc - bw // 2 <= f_intf <= fc + bw // 2:
        return abs(fc - f_intf) << 5                 # 10 * (dist / 0.3125)
    return None


def _set_nbi_reg(t, tone_idx: int) -> None:
    """[SRC] phydm_set_nbi_reg (8822b FFT-128): map the tone index to reg_idx, write 0x87C[19:14]."""
    reg_idx = 0
    for i, bound in enumerate(_NBI_128):
        if tone_idx < bound:
            reg_idx = i + 1
            break
    sipi.set_bb_reg(t, 0x087C, 0xFC000, reg_idx)


def _nbi_enable(t, enable: bool, rf_2t2r: bool) -> None:
    """[SRC] phydm_nbi_enable (8822b): NBI on/off at 0x87C[13] + 0xC20[28] (+ 0xE20[28] for 2T)."""
    val = 1 if enable else 0
    sipi.set_bb_reg(t, 0x087C, 1 << 13, val)
    sipi.set_bb_reg(t, 0x0C20, 1 << 28, val)
    if rf_2t2r:
        sipi.set_bb_reg(t, 0x0E20, 1 << 28, val)


def _dsde_nbi(t, ch: int, bw20: bool, rf_2t2r: bool, rfe_type: int) -> None:
    """[SRC] phydm_dsde_nbi: CCA-param tweak for NBI, then phydm_nbi_setting at the spur freq."""
    sipi.set_bb_reg(t, 0x082C, 0xFF000, 0x86 if rfe_type in (15, 16) else 0x97)
    if rfe_type in (12, 19):
        if bw20 and 5 <= ch <= 7:
            sipi.set_bb_reg(t, 0x082C, 0xF000, 0x3)
    else:
        sipi.set_bb_reg(t, 0x082C, 0xF000, 0x7)
    f_intf = _spur_f_intf(ch) if bw20 else None
    fc = _find_fc(ch)
    tone = _find_intf_distance(fc, f_intf) if (f_intf is not None and fc is not None) else None
    if tone is not None:                             # phydm_nbi_setting: SUCCESS path
        _set_nbi_reg(t, tone)
        _nbi_enable(t, True, rf_2t2r)
    else:
        _nbi_enable(t, False, rf_2t2r)


def _set_csi_mask(t, tone_idx: int, positive: bool) -> None:
    """[SRC] phydm_set_csi_mask (8822b, 128-tone): set one mask bit at 0x880 (pos) / 0x890 (neg)."""
    tone = tone_idx + 10 if (tone_idx % 10) >= 5 else tone_idx
    tone //= 10
    if positive:
        tone = min(tone, 127)
        reg, bit = 0x0880 + (tone >> 3), tone & 0x7
    else:
        tone = 128 - min(tone, 128)
        reg, bit = 0x0890 + (tone >> 3), tone & 0x7
    t.write8(reg, t.read8(reg) | (1 << bit))


def _dsde_csi(t, ch: int, bw20: bool) -> None:
    """[SRC] phydm_dsde_csi -> phydm_csi_mask_setting: mask the spur tone, then enable at 0x874[0]."""
    f_intf = _spur_f_intf(ch) if bw20 else None
    fc = _find_fc(ch)
    tone = _find_intf_distance(fc, f_intf) if (f_intf is not None and fc is not None) else None
    if tone is not None:
        _set_csi_mask(t, tone, f_intf >= fc)
        sipi.set_bb_reg(t, 0x0874, 1 << 0, 0x1)      # phydm_csi_mask_enable
    else:
        sipi.set_bb_reg(t, 0x0874, 1 << 0, 0x0)


def _dsde_ch_idx(ch: int, bw20: bool) -> int:
    """[SRC] phydm_dsde_ch_idx: maps a channel to its spur freq-point index (16 == no spur)."""
    if 1 <= ch <= 14:
        if bw20:
            if 5 <= ch <= 8:
                return ch - 5
            return 4 if ch == 13 else 16
        return ch + 2 if 3 <= ch <= 11 else 16
    return {153: 0, 161: 1, 54: 2, 118: 3, 151: 4, 159: 5, 58: 6, 122: 7, 155: 8}.get(ch, 16)


def _rxagc_switch(t, ch: int) -> None:
    """[SRC] phydm_rxagc_switch_8822b(dm, false): dm->brxagcswitch is only set true under
    CONFIG_DYNAMIC_BYPASS (phydm_rtl8822b.c:471-537), off in this build."""
    if 36 <= ch <= 64:
        sipi.set_bb_reg(t, 0x0958, 1 << 4, 0x1)
        sipi.set_bb_reg(t, 0x0C1C, 0xF00, 0x1)
        sipi.set_bb_reg(t, 0x0E1C, 0xF00, 0x1)
    elif 100 <= ch <= 144:
        sipi.set_bb_reg(t, 0x0958, 1 << 4, 0x1)
        sipi.set_bb_reg(t, 0x0C1C, 0xF00, 0x2)
        sipi.set_bb_reg(t, 0x0E1C, 0xF00, 0x2)
    elif ch >= 149:
        sipi.set_bb_reg(t, 0x0958, 1 << 4, 0x1)
        sipi.set_bb_reg(t, 0x0C1C, 0xF00, 0x3)
        sipi.set_bb_reg(t, 0x0E1C, 0xF00, 0x3)


def switch_channel(t, ch: int, rf_2t2r: bool = True, bw20: bool = True,
                   rfe_type: int = _REF_RFE_TYPE, cut: int = 3) -> None:
    """[SRC] config_phydm_switch_channel_8822b — set RF channel + per-channel BB, both paths."""
    band_index = 1 if ch <= 14 else 2
    if t.rfe_hwsetting_band != band_index:
        _rfe_pinmux(t, ch, rfe_type, cut)
    if rfe_type in (15, 18):
        _rfe_pinmux(t, ch, rfe_type, cut)
    rf18 = sipi.read_rf_reg(t, sipi.RF_PATH_A, RF_0x18)
    if logger.isEnabledFor(logging.DEBUG):
        logger.debug("[CHAN] switch_channel ch%d: RF18 read=0x%05x", ch, rf18)
    rf18 &= ~((1 << 18) | (1 << 17) | 0xFF)        # clear band/byte0, keep BW bits

    if ch <= 14:                                   # 2.4 GHz
        rf18 |= ch
        sipi.set_bb_reg(t, 0x0958, 0x1F, 0x0)      # AGC table 0
        t.dm_dig_table.agc_table_idx = 0x0
        sipi.set_bb_reg(t, 0x0860, 0x1FFE0000, 0x96A)
        if ch == 14:
            sipi.set_bb_reg(t, 0x0A24, 0xFFFFFFFF, 0x00006577)
            sipi.set_bb_reg(t, 0x0A28, 0x0000FFFF, 0x0000)
        else:
            sipi.set_bb_reg(t, 0x0A24, 0xFFFFFFFF, 0x384F6577)
            sipi.set_bb_reg(t, 0x0A28, 0x0000FFFF, 0x1525)
    else:                                          # 5 GHz
        rf18 |= ch
        if rfe_type not in (15, 16):
            if 36 <= ch <= 64:
                sipi.set_bb_reg(t, 0x0958, 0x1F, 0x1)
                t.dm_dig_table.agc_table_idx = 0x1
            elif 100 <= ch <= 144:
                sipi.set_bb_reg(t, 0x0958, 0x1F, 0x2)
                t.dm_dig_table.agc_table_idx = 0x2
            elif ch >= 149:
                sipi.set_bb_reg(t, 0x0958, 0x1F, 0x3)
                t.dm_dig_table.agc_table_idx = 0x3
        else:
            _rxagc_switch(t, ch)
        if 36 <= ch <= 48:
            sipi.set_bb_reg(t, 0x0860, 0x1FFE0000, 0x494)
        elif 52 <= ch <= 64:
            sipi.set_bb_reg(t, 0x0860, 0x1FFE0000, 0x453)
        elif 100 <= ch <= 116:
            sipi.set_bb_reg(t, 0x0860, 0x1FFE0000, 0x452)
        elif 118 <= ch <= 177:
            sipi.set_bb_reg(t, 0x0860, 0x1FFE0000, 0x412)

    rf_be = _rf_0xbe(ch)                            # phase-noise RF_0xBE[17:15]
    sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0xbe, (1 << 17) | (1 << 16) | (1 << 15), rf_be)

    if ch == 144:                                  # ch-144 synth workaround
        sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0xdf, 1 << 18, 0x1)
        rf18 |= (1 << 17)
    else:
        sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0xdf, 1 << 18, 0x0)
        if ch > 144:
            rf18 |= (1 << 18)
        elif ch >= 80:
            rf18 |= (1 << 17)

    sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0x18, sipi.RFREGOFFSETMASK, rf18)
    if rf_2t2r:
        sipi.set_rf_reg(t, sipi.RF_PATH_B, RF_0x18, sipi.RFREGOFFSETMASK, rf18)

    sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0xb8, 1 << 19, 0)   # RF read-error debug toggle
    sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0xb8, 1 << 19, 1)

    _igi_toggle(t)
    _ccapar_by_rfe(t, ch, bw20, rfe_type, cut, rf_2t2r)
    _spur_reset(t, ch, bw20, rf_2t2r, rfe_type)


def _rfe_pinmux(t, ch: int, rfe_type: int, cut: int) -> None:
    """[SRC] phydm_rfe_8822b — the per-channel RFE pin/antenna mux by rfe_type; ch 0 / 15-35 and an rfe
    outside the C's lists write nothing. switch_band's abort on that false is unreachable here."""
    if (14 < ch < 36) or ch == 0:
        return
    t.rfe_hwsetting_band = 1 if ch <= 14 else 2
    if rfe_type in _RFE_4_11:
        _rfe_4_11(t, ch)
    elif rfe_type in _RFE_EFEM_PINMUX:
        _rfe_efem(t, ch, cut, rfe_type)
    elif rfe_type in _RFE_IFEM_PINMUX:
        _rfe_ifem(t, ch)
    elif rfe_type == 15:
        _type15_rfe(t, ch)
    elif rfe_type == 18:
        _type18_rfe(t, ch)


def _type18_rfe(t, ch: int) -> None:
    """[SRC] phydm_8822b_type18_rfe: rfe 18 (eFEM for Roku, 5G low/high band at S0/S1)."""
    if ch <= 14:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x745774)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x745774)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF00, 0x57)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF00, 0x57)
    elif 35 < ch <= 64:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x177517)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x177517)
        sipi.set_bb_reg(t, 0x0CB4, 0xFFFF, 0x7577)
        sipi.set_bb_reg(t, 0x0EB4, 0xFFFF, 0x7577)
        sipi.set_bb_reg(t, 0x0CB8, 1 << 5, 0)
        sipi.set_bb_reg(t, 0x0EB8, 1 << 5, 0)
    elif ch > 64:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x177517)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x177517)
        sipi.set_bb_reg(t, 0x0CB4, 0xFFFF, 0x7577)
        sipi.set_bb_reg(t, 0x0EB4, 0xFFFF, 0x7577)
        sipi.set_bb_reg(t, 0x0CB8, 1 << 5, 0)
        sipi.set_bb_reg(t, 0x0EB8, 1 << 5, 0)
    if ch <= 14:
        sipi.set_bb_reg(t, 0x0CBC, 0x3F, 0x8)
        sipi.set_bb_reg(t, 0x0CBC, (1 << 11) | (1 << 10), 0x2)
        sipi.set_bb_reg(t, 0x0EBC, 0x3F, 0x8)
        sipi.set_bb_reg(t, 0x0EBC, (1 << 11) | (1 << 10), 0x2)
        if t.rxpath == BB_PATH_AB or t.txpath == BB_PATH_AB:      # 2TX or 2RX
            ant = 0xF050
        elif t.rxpath == t.txpath:                                # TXA+RXA or TXB+RXB
            ant = 0xF055
        else:                                                     # TXB+RXA or TXA+RXB
            ant = 0xF550
        sipi.set_bb_reg(t, 0x0CA0, 0xFFFF, ant)
        sipi.set_bb_reg(t, 0x0EA0, 0xFFFF, ant)
    elif ch > 35:
        sipi.set_bb_reg(t, 0x0CBC, 0x3F, 0x0)
        sipi.set_bb_reg(t, 0x0CBC, 0xF00, 0x0)
        sipi.set_bb_reg(t, 0x0EBC, 0x3F, 0x0)
        sipi.set_bb_reg(t, 0x0EBC, 0xF00, 0x0)
        if ch <= 64:
            sipi.set_bb_reg(t, 0x0CBC, 1 << 9, 0x1)
        else:
            sipi.set_bb_reg(t, 0x0CBC, 1 << 8, 0x1)
        if t.rxpath == BB_PATH_AB or t.txpath == BB_PATH_AB:
            ant = 0x0501
        elif t.rxpath == t.txpath:
            ant = 0xA500
        else:
            ant = 0xA005
        sipi.set_bb_reg(t, 0x0CA0, 0xFFFF, ant)
        sipi.set_bb_reg(t, 0x0EA0, 0xFFFF, ant)


def _type15_rfe(t, ch: int) -> None:
    """[SRC] phydm_8822b_type15_rfe: rfe 15 (iFEM for Microsoft, 5G low/high band at S0)."""
    if ch <= 14:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x777777)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x777777)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF00, 0x77)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF00, 0x77)
    elif 35 < ch <= 64:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x777747)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x777747)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF, 0x57)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF, 0x57)
    elif ch > 64:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x777747)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x777747)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF, 0x75)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF, 0x75)
    else:
        return
    sipi.set_bb_reg(t, 0x0CBC, 0x3F, 0x0)
    sipi.set_bb_reg(t, 0x0CBC, 0xF00, 0x0)
    sipi.set_bb_reg(t, 0x0EBC, 0x3F, 0x0)
    sipi.set_bb_reg(t, 0x0EBC, 0xF00, 0x0)
    if ch <= 14:
        if t.rxpath == BB_PATH_AB or t.txpath == BB_PATH_AB:      # 2TX or 2RX
            ant = 0xA501
        elif t.rxpath == t.txpath:                                # TXA+RXA or TXB+RXB
            ant = 0xA500
        else:                                                     # TXB+RXA or TXA+RXB
            ant = 0xA005
        sipi.set_bb_reg(t, 0x0CA0, 0xFFFF, ant)
        sipi.set_bb_reg(t, 0x0EA0, 0xFFFF, ant)
    elif ch > 35:
        sipi.set_bb_reg(t, 0x0CA0, 0xFFFF, 0xA5A5)
        sipi.set_bb_reg(t, 0x0EA0, 0xFFFF, 0xA5A5)


def _rfe_efem(t, ch: int, cut: int, rfe_type: int) -> None:
    """[SRC] phydm_rfe_efem: external-FEM pinmux (rfe 1/2/6/7/9). A B-cut rfe<2 board takes the
    early 0x704570 / 0x810-PAPE arm; every other cut/rfe uses the 0x705770 (2G) / 0x177517 (5G) arm."""
    if cut == ODM_CUT_B and rfe_type < 2:
        src, cb4 = (0x704570, 0x45) if ch <= 14 else (0x174517, 0x45)
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, src)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, src)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF00, cb4)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF00, cb4)
        sipi.set_bb_reg(t, 0x0810, 0xFFF00000, 0x211)      # delay 400ns for PAPE
        sipi.set_bb_reg(t, 0x0CA0, 0xFFFF, 0xA555)
        sipi.set_bb_reg(t, 0x0EA0, 0xFFFF, 0xA555)
        for inv in (0x0CBC, 0x0EBC):
            sipi.set_bb_reg(t, inv, 0x3F, 0x0)
            sipi.set_bb_reg(t, inv, (1 << 11) | (1 << 10), 0x0)
        return
    if ch <= 14:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x705770)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x705770)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF00, 0x57)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF00, 0x57)
        sipi.set_bb_reg(t, 0x0CB8, 1 << 4, 0x0)
        sipi.set_bb_reg(t, 0x0EB8, 1 << 4, 0x0)
    else:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x177517)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x177517)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF00, 0x75)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF00, 0x75)
        sipi.set_bb_reg(t, 0x0CB8, 1 << 5, 0x0)
        sipi.set_bb_reg(t, 0x0EB8, 1 << 5, 0x0)
    for inv in (0x0CBC, 0x0EBC):
        sipi.set_bb_reg(t, inv, 0x3F, 0x0)
        sipi.set_bb_reg(t, inv, (1 << 11) | (1 << 10), 0x0)
    if t.rxpath == BB_PATH_AB or t.txpath == BB_PATH_AB:          # 2TX or 2RX
        ant = 0xA501
    elif t.rxpath == t.txpath:                                    # TXA+RXA or TXB+RXB
        ant = 0xA500
    else:                                                         # TXB+RXA or TXA+RXB
        ant = 0xA005
    sipi.set_bb_reg(t, 0x0CA0, 0xFFFF, ant)
    sipi.set_bb_reg(t, 0x0EA0, 0xFFFF, ant)


def _rfe_4_11(t, ch: int) -> None:
    """[SRC] phydm_rfe_4_11: rfe 4/11 (eFEM with BT-GNT TRSW) pinmux for both paths."""
    if ch <= 14:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x745774)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x745774)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF00, 0x57)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF00, 0x57)
        sipi.set_bb_reg(t, 0x0CBC, 0x3F, 0x8)
        sipi.set_bb_reg(t, 0x0CBC, (1 << 11) | (1 << 10), 0x2)
        sipi.set_bb_reg(t, 0x0EBC, 0x3F, 0x8)
        sipi.set_bb_reg(t, 0x0EBC, (1 << 11) | (1 << 10), 0x2)
        if t.rxpath == BB_PATH_AB or t.txpath == BB_PATH_AB:      # 2TX or 2RX
            ant = 0xF050
        elif t.rxpath == t.txpath:                                # TXA+RXA or TXB+RXB
            ant = 0xF055
        else:                                                     # TXB+RXA or TXA+RXB
            ant = 0xF550
    else:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x477547)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x477547)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF00, 0x75)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF00, 0x75)
        sipi.set_bb_reg(t, 0x0CBC, 0x3F, 0x0)
        sipi.set_bb_reg(t, 0x0CBC, (1 << 11) | (1 << 10), 0x0)
        sipi.set_bb_reg(t, 0x0EBC, 0x3F, 0x0)
        sipi.set_bb_reg(t, 0x0EBC, (1 << 11) | (1 << 10), 0x0)
        if t.rxpath == BB_PATH_AB or t.txpath == BB_PATH_AB:
            ant = 0xA501
        elif t.rxpath == t.txpath:
            ant = 0xA500
        else:
            ant = 0xA005
    sipi.set_bb_reg(t, 0x0CA0, 0xFFFF, ant)
    sipi.set_bb_reg(t, 0x0EA0, 0xFFFF, ant)


def _rfe_ifem(t, ch: int) -> None:
    """[SRC] phydm_rfe_ifem: RFE pinmux/inv/antenna-switch for both paths (iFEM; reference rfe 3)."""
    if ch <= 14:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x745774)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x745774)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF00, 0x57)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF00, 0x57)
    else:
        sipi.set_bb_reg(t, 0x0CB0, 0xFFFFFF, 0x477547)
        sipi.set_bb_reg(t, 0x0EB0, 0xFFFFFF, 0x477547)
        sipi.set_bb_reg(t, 0x0CB4, 0xFF00, 0x75)
        sipi.set_bb_reg(t, 0x0EB4, 0xFF00, 0x75)
    for inv in (0x0CBC, 0x0EBC):
        sipi.set_bb_reg(t, inv, 0x3F, 0x0)
        sipi.set_bb_reg(t, inv, (1 << 11) | (1 << 10), 0x0)
    if ch <= 14:
        if t.rxpath == BB_PATH_AB or t.txpath == BB_PATH_AB:      # 2TX or 2RX
            ant = 0xA501
        elif t.rxpath == t.txpath:                                # TXA+RXA or TXB+RXB
            ant = 0xA500
        else:                                                     # TXB+RXA or TXA+RXB
            ant = 0xA005
    else:
        ant = 0xA5A5
    sipi.set_bb_reg(t, 0x0CA0, 0xFFFF, ant)
    sipi.set_bb_reg(t, 0x0EA0, 0xFFFF, ant)


def _switch_band_rxhp(t, ch: int, soml_on: bool, rfe_type: int) -> None:
    """[SRC] config_phydm_switch_band_8822b RxHP block — the SoML-dependent 0x8cc/0x8d8 seed +
    the rfe 12/19 RF-0xb3 write, split by band. Reference rfe 3: 2.4 GHz SoML-on -> 0x08108492/
    0x8d8[27]=1, 5 GHz SoML-on -> 0x08108000/0x8d8[27]=0 (byte-identical)."""
    if ch <= 14:                                   # 2.4 GHz
        if soml_on:
            hi = rfe_type in (3, 5, 8, 17)         # keep RxHP high-to-low (0x08108492)
            sipi.set_bb_reg(t, 0x08CC, 0xFFFFFFFF, 0x08108492 if hi else 0x08108000)
            sipi.set_bb_reg(t, 0x08D8, 1 << 19, 0x0)
            sipi.set_bb_reg(t, 0x08D8, 1 << 27, 0x1 if hi else 0x0)
        else:
            lo = rfe_type in (1, 6, 7, 9)          # eFEM RxHP always low
            sipi.set_bb_reg(t, 0x08CC, 0xFFFFFFFF, 0x08108000 if lo else 0x08108492)
            sipi.set_bb_reg(t, 0x08D8, 1 << 19, 0x0)
            sipi.set_bb_reg(t, 0x08D8, 1 << 27, 0x0 if lo else 0x1)
        if rfe_type in (12, 19):
            sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0xb3, sipi.RFREGOFFSETMASK, 0x3C360)
            sipi.set_rf_reg(t, sipi.RF_PATH_B, RF_0xb3, sipi.RFREGOFFSETMASK, 0x3C360)
    else:                                          # 5 GHz
        if soml_on:
            sipi.set_bb_reg(t, 0x08CC, 0xFFFFFFFF, 0x08108000)
            sipi.set_bb_reg(t, 0x08D8, 1 << 27, 0x0)
        else:
            lo = rfe_type in (1, 6, 7, 9)
            sipi.set_bb_reg(t, 0x08CC, 0xFFFFFFFF, 0x08108000 if lo else 0x08108492)
            sipi.set_bb_reg(t, 0x08D8, 1 << 19, 0x0)
            sipi.set_bb_reg(t, 0x08D8, 1 << 27, 0x0 if lo else 0x1)
        if rfe_type in (12, 19):
            sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0xb3, sipi.RFREGOFFSETMASK, 0xFC760)
            sipi.set_rf_reg(t, sipi.RF_PATH_B, RF_0xb3, sipi.RFREGOFFSETMASK, 0xFC760)


def switch_band(t, ch: int, rf_2t2r: bool, rfe_type: int = _REF_RFE_TYPE, cut: int = 3) -> None:
    """[SRC] config_phydm_switch_band_8822b — 2.4<->5 band swap (first tune and every crossing).

    The SoML branch reads 0x19a8[31] (the replay feeds it), then the RxHP seed + RFE pinmux both
    resolve by rfe_type. Reference rfe 3, SoML-on: 2.4 GHz -> 0x08108492, 5 GHz -> 0x08108000.
    """
    rf18 = sipi.read_rf_reg(t, sipi.RF_PATH_A, RF_0x18)
    if logger.isEnabledFor(logging.DEBUG):
        logger.debug("[CHAN] switch_band  ch%d: RF18 read=0x%05x", ch, rf18)
    if ch <= 14:                                   # 2.4 GHz
        sipi.set_bb_reg(t, 0x0808, 1 << 28, 0x1)   # enable CCK block
        sipi.set_bb_reg(t, 0x0454, 1 << 7, 0x0)    # disable MAC CCK check
        sipi.set_bb_reg(t, 0x0A80, 1 << 18, 0x0)   # disable BB CCK check
        sipi.set_bb_reg(t, 0x0814, 0x0000FC00, 15)
        rf18 &= ~((1 << 16) | (1 << 9) | (1 << 8))
    else:                                          # 5 GHz
        sipi.set_bb_reg(t, 0x0A80, 1 << 18, 0x1)
        sipi.set_bb_reg(t, 0x0454, 1 << 7, 0x1)
        sipi.set_bb_reg(t, 0x0808, 1 << 28, 0x0)
        sipi.set_bb_reg(t, 0x0814, 0x0000FC00, 34)
        rf18 &= ~((1 << 16) | (1 << 9) | (1 << 8))
        rf18 |= (1 << 8) | (1 << 16)
    soml_on = sipi.get_bb_reg(t, 0x19A8, 1 << 31) == 0x1   # RxHP / SoML dynamic control
    sipi.set_bb_reg(t, 0x0C04, (1 << 18) | (1 << 21), 0x0)
    sipi.set_bb_reg(t, 0x0E04, (1 << 18) | (1 << 21), 0x0)
    _switch_band_rxhp(t, ch, soml_on, rfe_type)
    if logger.isEnabledFor(logging.DEBUG):
        logger.debug("[CHAN] switch_band  ch%d: RF18 write=0x%05x soml_on=%s", ch, rf18, soml_on)
    sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0x18, sipi.RFREGOFFSETMASK, rf18)
    if rf_2t2r:
        sipi.set_rf_reg(t, sipi.RF_PATH_B, RF_0x18, sipi.RFREGOFFSETMASK, rf18)
    _rfe_pinmux(t, ch, rfe_type, cut)
    _spur_reset(t, ch, True, rf_2t2r, rfe_type)


def _wifi_only_switch_antenna(t, ch: int) -> None:
    """[SRC] hal8822b_wifi_only_switch_antenna (halbtc8822bwifionly.c:69) — the wifi-only coex
    band-notify's antenna mux. 0xCBC[9:8] selects the RX antenna path per band: 2.4 GHz = 2,
    5 GHz = 1. It is the band-dependent antenna selection (fired on every scan/band/connect
    notify), so the RX front end is only routed to the band's antenna once this runs — the
    cold-init tables leave 0xCBC[9:8] at 0, which is neither band's path."""
    sipi.set_bb_reg(t, 0x0CBC, (1 << 9) | (1 << 8), 0x2 if ch <= 14 else 0x1)


def phydm_set_kfree_to_rf_8822b(t, e_rf_path: int, data: int) -> None:
    """halrf_kfree.c:453-471."""
    gain_bmask = (1 << 18) | (1 << 17) | (1 << 16) | (1 << 15) | (1 << 14)
    sipi.set_rf_reg(t, e_rf_path, RF_0xde, 1 << 0, 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0xde, 1 << 4, 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0x65, MASKLWORD, 0x9000)
    sipi.set_rf_reg(t, e_rf_path, RF_0x55, 1 << 5, 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0x55, 1 << 19, data & 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0x55, gain_bmask, (data & 0x1F) >> 1)


def phydm_clear_kfree_to_rf_8822b(t, e_rf_path: int, data: int) -> None:
    """halrf_kfree.c:473-498."""
    gain_bmask = (1 << 18) | (1 << 17) | (1 << 16) | (1 << 15) | (1 << 14)
    sipi.set_rf_reg(t, e_rf_path, RF_0xde, 1 << 0, 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0xde, 1 << 4, 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0x65, MASKLWORD, 0x9000)
    sipi.set_rf_reg(t, e_rf_path, RF_0x55, 1 << 5, 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0x55, 1 << 19, data & 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0x55, gain_bmask, (data & 0x1F) >> 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0xde, 1 << 0, 0)
    sipi.set_rf_reg(t, e_rf_path, RF_0xde, 1 << 4, 1)
    sipi.set_rf_reg(t, e_rf_path, RF_0x65, MASKLWORD, 0x9000)
    sipi.set_rf_reg(t, e_rf_path, RF_0x55, 1 << 5, 0)
    sipi.set_rf_reg(t, e_rf_path, RF_0x55, 1 << 7, 0)


def phydm_do_kfree(t, channel_to_sw: int) -> None:
    """halrf_kfree.c:3790-3898, the ODM_RTL8822B arms (max_path 2; phydm_set/clear_kfree_to_rf dispatch,
    :3661-3696). *dm->band_type is hal->current_band_type, set from the channel (rtl8822b_phy.c:749-759)."""
    pwrtrim = t.power_trim_data
    channel_idx = 0
    max_path = 2
    if channel_to_sw <= 14 and pwrtrim.flag & KFREE_FLAG_ON_2G:
        if 1 <= channel_to_sw <= 14:
            channel_idx = PHYDM_2G
        for rfpath in range(sipi.RF_PATH_A, max_path):
            phydm_set_kfree_to_rf_8822b(t, rfpath, pwrtrim.bb_gain[channel_idx][rfpath])
    elif channel_to_sw > 14 and pwrtrim.flag & KFREE_FLAG_ON_5G:
        if 36 <= channel_to_sw <= 48:
            channel_idx = PHYDM_5GLB1
        if 52 <= channel_to_sw <= 64:
            channel_idx = PHYDM_5GLB2
        if 100 <= channel_to_sw <= 120:
            channel_idx = PHYDM_5GMB1
        if 122 <= channel_to_sw <= 144:
            channel_idx = PHYDM_5GMB2
        if 149 <= channel_to_sw <= 177:
            channel_idx = PHYDM_5GHB
        for rfpath in range(sipi.RF_PATH_A, max_path):
            phydm_set_kfree_to_rf_8822b(t, rfpath, pwrtrim.bb_gain[channel_idx][rfpath])
    else:
        for rfpath in range(sipi.RF_PATH_A, max_path):
            phydm_clear_kfree_to_rf_8822b(t, rfpath, 1)


def phydm_config_kfree(t, channel_to_sw: int) -> None:
    """halrf_kfree.c:3919-3949. reg_rf_kfree_enable is rtw_pwrtrim_enable = 1 (os_intfs.c:214, hal_dm.c:426)."""
    if not (t.power_trim_data.flag & KFREE_FLAG_ON):
        return
    phydm_do_kfree(t, channel_to_sw)


def _mac_switch_bandwidth(t, ch: int, pri_idx: int = 0) -> None:
    """[SRC] mac_switch_bandwidth -> HALMAC cfg_ch_bw_88xx: pri-ch-idx + bw + mac-clk + band marker.

    20 MHz / primary-index 0: REG_DATA_SC = TXSC_40M(10)<<4 (0xA0); clear BW bits in
    REG_WMAC_TRXPTCL_CTL; cfg_mac_clk (80 MHz); REG_CCK_CHECK band marker (BIT7 = 5 GHz).
    """
    txsc40 = 9 if pri_idx in (1, 3) else 10
    t.write8(REG_DATA_SC, (pri_idx & 0xF) | ((txsc40 & 0xF) << 4))          # cfg_pri_ch_idx
    sipi.set_bb_reg(t, REG_WMAC_TRXPTCL_CTL, (1 << 7) | (1 << 8), 0x0)      # cfg_bw (BW20)
    sipi.set_bb_reg(t, REG_AFE_CTRL1, (1 << 21) | (1 << 20), 0x0)          # cfg_mac_clk: 80 MHz
    t.write8(REG_USTIME_TSF, MAC_CLK_SPEED)
    t.write8(REG_USTIME_EDCA, MAC_CLK_SPEED)
    v = t.read8(REG_CCK_CHECK) & ~0x80                                      # cfg_ch: band marker
    t.write8(REG_CCK_CHECK, (v | 0x80) if ch > 35 else v)


def _switch_bandwidth_20(t, ch: int, rf_2t2r: bool, rx_ant: int, rfe_type: int = _REF_RFE_TYPE,
                         cut: int = 3) -> None:
    """[SRC] config_phydm_switch_bandwidth_8822b (CHANNEL_WIDTH_20) + its tail helpers."""
    rf18 = sipi.read_rf_reg(t, sipi.RF_PATH_A, RF_0x18)
    val32 = (t.read32(0x08AC) & 0xFFCFFC00)            # | CHANNEL_WIDTH_20 (== 0)
    t.write32(0x08AC, val32)
    sipi.set_bb_reg(t, 0x08C4, 1 << 30, 0x1)           # ADC buffer clock
    rf18 |= (1 << 11) | (1 << 10)                      # RF BW = 20 MHz
    sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_0x18, sipi.RFREGOFFSETMASK, rf18)
    if rf_2t2r:
        sipi.set_rf_reg(t, sipi.RF_PATH_B, RF_0x18, sipi.RFREGOFFSETMASK, rf18)
    # phydm_rxdfirpar_by_bw_8822b (BW20)
    sipi.set_bb_reg(t, 0x0948, (1 << 29) | (1 << 28), 0x2)
    sipi.set_bb_reg(t, 0x094C, (1 << 29) | (1 << 28), 0x2)
    sipi.set_bb_reg(t, 0x0C20, 1 << 31, 0x1)
    sipi.set_bb_reg(t, 0x0E20, 1 << 31, 0x1)
    _ccapar_by_rfe(t, ch, True, rfe_type, cut, rx_ant == BB_PATH_AB)
    _spur_reset(t, ch, True, rf_2t2r, rfe_type)
    dm_watchdog.phydm_bw_fixed_setting(t)
    # Toggle RX path to avoid the RX dead-zone, then IGI to enter RX mode
    sipi.set_bb_reg(t, 0x0808, 0xFF, 0x0)
    sipi.set_bb_reg(t, 0x0808, 0xFF, rx_ant | (rx_ant << 4))
    _igi_toggle(t)


def set_channel_bw(t, ch: int, prev_ch: int | None = None,
                   txpwr_pg: "txpower.TxpwrPG | None" = None, rfe_type: int = _REF_RFE_TYPE,
                   cut: int = 3) -> None:
    """Runtime hop (20 MHz): band switch (when the band changes) + channel + bandwidth + TX power.

    [SRC] switch_chnl_and_set_bw_by_drv steps 1-3, then rtl8822b_set_tx_power_level.
    The first tune (`prev_ch` None) always switches band: init_hw_mlme_ext starts current_band_type
    at BAND_MAX (rtw_mlme_ext.c:1293), so need_switch_band is true (rtl8822b_phy.c:742-765).
    `txpwr_pg` drives the per-channel TXAGC write; pass None to stop before it. The per-channel DPK
    the vendor runs after TXAGC is deferred (TX pre-distortion).
    `rfe_type`/`cut` are the runtime EFUSE/chip-cut discriminators (default = the pcap card's iFEM,
    D-cut); they select the FEM CCA table + RFE pinmux + SoML RxHP arm for a non-reference board.
    """
    t.current_channel = ch                         # rtl8822b_handle_sw_chnl_and_set_bw (rtl8822b_phy.c:1060-1063)
    rf_2t2r = t.rf_type > RF_1T1R                  # dm->rf_type
    rx_ant = t.rxpath                              # dm->rx_ant_status, set by config_phydm_trx_mode_8822b
    band_changed = prev_ch is None or (prev_ch > 14) != (ch > 14)
    if band_changed:
        switch_band(t, ch, rf_2t2r, rfe_type, cut)
    switch_channel(t, ch, rf_2t2r=rf_2t2r, rfe_type=rfe_type, cut=cut)
    _mac_switch_bandwidth(t, ch)
    _switch_bandwidth_20(t, ch, rf_2t2r, rx_ant, rfe_type, cut)
    if band_changed:                                 # wifi-only coex band-notify (after the channel
        _wifi_only_switch_antenna(t, ch)             # set, matching the wire) — routes RX to the
                                                     # band's antenna (0xCBC[9:8]); without it the
                                                     # 2.4 GHz RX path is left deaf
    phydm_config_kfree(t, ch)                        # rtl8822b_phy.c:983
    dm_watchdog.odm_clear_txpowertracking_state(t)   # rtl8822b_phy.c:986
    if txpwr_pg is not None:
        txpower.set_tx_power_level(t, ch, txpwr_pg, rf_2t2r)


def _rf_0xbe(ch: int) -> int:
    if ch <= 14:
        return 0x0
    if 36 <= ch <= 64:
        return _LOW_BAND[(ch - 36) >> 1]
    if 100 <= ch <= 144:
        return _MID_BAND[(ch - 100) >> 1]
    if 149 <= ch <= 177:
        return _HIGH_BAND[(ch - 149) >> 1]
    return 0xFF
