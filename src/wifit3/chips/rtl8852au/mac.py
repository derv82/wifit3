"""MAC setup of the rtw89 driver (mac.c)."""
import errno
import logging
import time
from typing import Callable, NamedTuple, Optional

from .bitfield import u32_encode_bits, u32_get_bits, u32_replace_bits
from .cam import rtw89_cam_init
from .chan import rtw89_set_entity_state
from .constants import (
    BCN_ERLY_DEF, BCN_HOLD_DEF, BCN_INTERVAL, BCN_MASK_DEF, BCN_SETUP_DEF, B_AX_ADDR_CAM_CLR, B_AX_ADDR_CAM_EN,
    B_AX_ADDR_CAM_RANGE_MASK, B_AX_AMPDU_MAX_LEN_VHT_MASK, B_AX_APFN_ONMAC, B_AX_APPEND_FCS, B_AX_APPEND_ICV,
    B_AX_APPEND_MIC, B_AX_APP_MAC_INFO_RPT, B_AX_APP_PLCP_HDR_RPT, B_AX_AUTO_WLPON, B_AX_AVAL_PG_MASK, B_AX_A_ICV_ERR,
    B_AX_BACAM_RST_MASK, B_AX_BBRPT_CHINFO_IMR_CLR, B_AX_BBRPT_CLK_EN, B_AX_BBRPT_COM_NULL_PLPKTID_ERR_INT_EN,
    B_AX_BBRPT_DFS_TO_ERR_INT_EN, B_AX_BCAID_P0_MASK, B_AX_BCNERLY_MASK, B_AX_BCNTX_EN, B_AX_BCN_MSK_AREA_MASK,
    B_AX_BCN_SPACE_MASK, B_AX_BC_DEC, B_AX_BOOT_MODE, B_AX_BRK_SETUP, B_AX_BSS_COLOB_AX_PORT_0_MASK,
    B_AX_BSS_COLOB_AX_PORT_1_MASK, B_AX_BSS_COLOB_AX_PORT_2_MASK, B_AX_BSS_COLOB_AX_PORT_3_MASK,
    B_AX_BSS_COLOB_AX_PORT_4_MASK, B_AX_BTCCA_BRK_TXOP_EN, B_AX_BTCCA_EN, B_AX_BTMODE_MASK, B_AX_BT_CNT_RST,
    B_AX_BT_RPT_SAMPLE_RATE_MASK, B_AX_CCK_CRC_CHK, B_AX_CCK_SIG_CHK, B_AX_CHECK_CCK_EN, B_AX_CH_EN_MASK,
    B_AX_CLK_EN_CGCMP, B_AX_CLK_EN_WAPI, B_AX_CLK_EN_WEP_TKIP, B_AX_CMAC1_FEN, B_AX_CMAC_CKEN, B_AX_CMAC_CRPRT,
    B_AX_CMAC_DMA_CKEN, B_AX_CMAC_DMA_EN, B_AX_CMAC_EN, B_AX_CMAC_RXEN, B_AX_CMAC_TXEN, B_AX_CMAC_TX_MODE_0,
    B_AX_CMAC_TX_MODE_1, B_AX_CPUIO_IMR_CLR, B_AX_CPUIO_IMR_SET, B_AX_CTN_CHK_BASIC_NAV, B_AX_CTN_CHK_BTCCA,
    B_AX_CTN_CHK_CCA_P20, B_AX_CTN_CHK_CCA_S20, B_AX_CTN_CHK_CCA_S40, B_AX_CTN_CHK_CCA_S80, B_AX_CTN_CHK_EDCCA,
    B_AX_CTN_CHK_INTRA_NAV, B_AX_CTN_CHK_TXNAV, B_AX_CTN_TXEN_ALL_MASK, B_AX_DISPATCHER_CLK_EN, B_AX_DISPATCHER_EN,
    B_AX_DLE_CPUIO_CLK_EN, B_AX_DLE_CPUIO_EN, B_AX_DLE_PLE_CLK_EN, B_AX_DLE_PLE_EN, B_AX_DLE_WDE_CLK_EN,
    B_AX_DLE_WDE_EN, B_AX_DMAC_CRPRT, B_AX_DMAC_FUNC_EN, B_AX_DMAC_TBL_EN, B_AX_DTIM_NUM_MASK, B_AX_ENBT,
    B_AX_FEN_BBRSTB, B_AX_FEN_BB_GLB_RSTN, B_AX_FSM_TIMEOUT_ERR_INT_EN, B_AX_FWD_PPDU_STAT_MASK, B_AX_G0_AVAL_PG_MASK,
    B_AX_G0_USE_PG_MASK, B_AX_G1_AVAL_PG_MASK, B_AX_G1_USE_PG_MASK, B_AX_GETPKTID_ERR_INT_EN, B_AX_GNT_BT_BB_S0_SW_CTRL,
    B_AX_GNT_BT_BB_S0_SW_VAL, B_AX_GNT_BT_BB_S1_SW_CTRL, B_AX_GNT_BT_BB_S1_SW_VAL, B_AX_GNT_BT_POLARITY,
    B_AX_GNT_BT_RFC_S0_SW_CTRL, B_AX_GNT_BT_RFC_S0_SW_VAL, B_AX_GNT_BT_RFC_S1_SW_CTRL, B_AX_GNT_BT_RFC_S1_SW_VAL,
    B_AX_GNT_WL_BB_S0_SW_CTRL, B_AX_GNT_WL_BB_S0_SW_VAL, B_AX_GNT_WL_BB_S1_SW_CTRL, B_AX_GNT_WL_BB_S1_SW_VAL,
    B_AX_GNT_WL_RFC_S0_SW_CTRL, B_AX_GNT_WL_RFC_S0_SW_VAL, B_AX_GNT_WL_RFC_S1_SW_CTRL, B_AX_GNT_WL_RFC_S1_SW_VAL,
    B_AX_GRP, B_AX_HCI_FC_CH12_EN, B_AX_HCI_FC_CH12_FULL_COND_MASK, B_AX_HCI_FC_EN, B_AX_HCI_FC_MODE_MASK,
    B_AX_HCI_FC_WD_FULL_COND_MASK, B_AX_HCI_FC_WP_CH07_FULL_COND_MASK, B_AX_HCI_FC_WP_CH811_FULL_COND_MASK,
    B_AX_HCI_RXDMA_EN, B_AX_HCI_TXDMA_EN, B_AX_HE_SIGB_CRC_CHK, B_AX_LA_IMR_DATA_LOSS_ERR, B_AX_LSIG_PARITY_CHK_EN,
    B_AX_LTE_MUX_CTRL_PATH, B_AX_MACLBK_EN, B_AX_MAC_FUNC_EN, B_AX_MAC_SEC_CLK_EN, B_AX_MAC_SEC_EN, B_AX_MAX_PG_MASK,
    B_AX_MC_DEC, B_AX_MHDRLEN_ERR_INT_EN, B_AX_MIN_PG_MASK, B_AX_MPDU_PROC_EN, B_AX_NET_TYPE_MASK, B_AX_OCP_L1_MASK,
    B_AX_P0MB_ALL_MASK, B_AX_PHYINTF_CKEN, B_AX_PHYINTF_EN, B_AX_PKTIN_GETPKTID_ERR_INT_EN, B_AX_PKT_BUF_EN,
    B_AX_PKT_IN_CLK_EN, B_AX_PKT_IN_EN, B_AX_PLCP_SRC_EN, B_AX_PLE_B_PKTID_ERR_INT_EN, B_AX_PLE_EMPTY_QTA_DMAC_B0_TXPL,
    B_AX_PLE_EMPTY_QTA_DMAC_B1_TXPL, B_AX_PLE_EMPTY_QTA_DMAC_CPUIO, B_AX_PLE_EMPTY_QTA_DMAC_H2C,
    B_AX_PLE_EMPTY_QTA_DMAC_MPDU_TX, B_AX_PLE_EMPTY_QTA_DMAC_WLAN_CPU, B_AX_PLE_EMPTY_QUE_DMAC_MPDU_TX,
    B_AX_PLE_EMPTY_QUE_DMAC_SEC_TX, B_AX_PLE_FREE_PAGE_NUM_MASK, B_AX_PLE_MAX_SIZE_MASK, B_AX_PLE_MIN_SIZE_MASK,
    B_AX_PLE_PAGE_SEL_MASK, B_AX_PLE_START_BOUND_MASK, B_AX_PLT_EN, B_AX_PORT_DROP_4_0_MASK, B_AX_PORT_FUNC_EN,
    B_AX_PPDU_STAT_RPT_CRC32, B_AX_PPDU_STAT_RPT_EN, B_AX_PREBKF_TIME_MASK, B_AX_PREC_PAGE_CH011_MASK,
    B_AX_PREC_PAGE_CH12_MASK, B_AX_PREC_PAGE_WP_CH07_MASK, B_AX_PREC_PAGE_WP_CH811_MASK, B_AX_PTA_WL_TX_EN,
    B_AX_PTCLTOP_CKEN, B_AX_PTCLTOP_EN, B_AX_PTCL_TRIGGER_SS_EN_0, B_AX_PTCL_TRIGGER_SS_EN_1,
    B_AX_PTCL_TRIGGER_SS_EN_UL, B_AX_PUBPG_ALL_MASK, B_AX_PUBPG_G0_MASK, B_AX_PUBPG_G1_MASK, B_AX_PUB_AVAL_PG_MASK,
    B_AX_RLSRPT0_AGGNUM_MASK, B_AX_RLSRPT0_FLTR_MAP_MASK, B_AX_RLSRPT0_TO_MASK, B_AX_RMAC_CKEN, B_AX_RMAC_EN,
    B_AX_RPT_ERR_INT_EN, B_AX_RPT_HANG_TIMEOUT_INT_EN, B_AX_RRSR_RATE_EN_MASK, B_AX_RSP_CHK_BASIC_NAV,
    B_AX_RSP_CHK_BTCCA, B_AX_RSP_CHK_CCA, B_AX_RSP_CHK_EDCCA, B_AX_RSP_CHK_INTRA_NAV, B_AX_RSP_CHK_SEC_CCA_20,
    B_AX_RSP_CHK_SEC_CCA_40, B_AX_RSP_CHK_SEC_CCA_80, B_AX_RSP_CHK_TXNAV, B_AX_RTK_BT_ENABLE, B_AX_RTS_LEN_TH_MASK,
    B_AX_RTS_LIMIT_IN_OFDM6, B_AX_RTS_TXTIME_TH_MASK, B_AX_RXBCN_RPT_EN, B_AX_RXTRIG_FCSCHK_EN, B_AX_RX_BSSID_FIT_EN,
    B_AX_RX_DLK_CCA_TIME_MASK, B_AX_RX_DLK_DATA_TIME_MASK, B_AX_RX_FLTR_CFG_MASK, B_AX_RX_MPDU_MAX_LEN_MASK,
    B_AX_RX_PLT_GNT_BT_RX, B_AX_RX_PLT_GNT_BT_TX, B_AX_RX_PLT_GNT_LTE_RX, B_AX_RX_PLT_GNT_WL, B_AX_R_DIS_PRST,
    B_AX_SCHEDULER_CKEN, B_AX_SCHEDULER_EN, B_AX_SEARCH_HANG_TIMEOUT_INT_EN, B_AX_SEC_RX_DEC, B_AX_SEC_TX_ENC,
    B_AX_SIFS_CHK_BTCCA, B_AX_SIFS_CHK_CCA_P20, B_AX_SIFS_CHK_CCA_S20, B_AX_SIFS_CHK_CCA_S40, B_AX_SIFS_CHK_CCA_S80,
    B_AX_SIFS_CHK_EDCCA, B_AX_SIFS_MACTXEN_T1_MASK, B_AX_SIGA_CRC_CHK, B_AX_SORT_NON_IDLE_ERR_INT_EN,
    B_AX_SPE_RPT_PATH_MASK, B_AX_SR_EN, B_AX_SSN_SEL, B_AX_SS_EN, B_AX_SS_INIT_DONE_1, B_AX_SS_NONEMPTY_SS2FINFO_EN,
    B_AX_SS_WARM_INIT_FLG, B_AX_STATIS_BT_EN, B_AX_STA_SCH_CLK_EN, B_AX_STA_SCH_EN, B_AX_TBTTERLY_MASK,
    B_AX_TBTT_AGG_NUM_MASK, B_AX_TBTT_HOLD_MASK, B_AX_TBTT_PROHIB_EN, B_AX_TBTT_SETUP_MASK, B_AX_TB_CHK_BASIC_NAV,
    B_AX_TB_CHK_BTCCA, B_AX_TB_CHK_CCA_P20, B_AX_TB_CHK_CCA_S20, B_AX_TB_CHK_CCA_S40, B_AX_TB_CHK_CCA_S80,
    B_AX_TB_CHK_EDCCA, B_AX_TB_CHK_TX_NAV, B_AX_TCR_UDF_THSD_MASK, B_AX_TMAC_CKEN, B_AX_TMAC_EN, B_AX_TOGGLE,
    B_AX_TSFTR_RST, B_AX_TSF_UDT_EN, B_AX_TXBCN_RPT_EN, B_AX_TXDFIFO_HIGH_MCS_THRE_MASK, B_AX_TXDFIFO_LOW_MCS_THRE_MASK,
    B_AX_TXPKT_CTRL_CLK_EN, B_AX_TXPKT_CTRL_EN, B_AX_TXSC_20M_MASK, B_AX_TXSC_40M_MASK, B_AX_TXSC_80M_MASK,
    B_AX_TX_GET_ERRPKTID_INT_EN, B_AX_TX_HDR3_SIZE_ERR_INT_EN, B_AX_TX_MPDU_SIZE_ZERO_INT_EN,
    B_AX_TX_NXT_ERRPKTID_INT_EN, B_AX_TX_OFFSET_ERR_INT_EN, B_AX_TX_PARTIAL_MODE, B_AX_TX_PLT_GNT_BT_RX,
    B_AX_TX_PLT_GNT_BT_TX, B_AX_TX_PLT_GNT_LTE_RX, B_AX_TX_PLT_GNT_WL, B_AX_UPD_HGQMD, B_AX_UPD_TIMIE, B_AX_USE_PG_MASK,
    B_AX_VHT_MU_SIGB_CRC_CHK, B_AX_VHT_SU_SIGB_CRC_CHK, B_AX_WDE_EMPTY_QTA_DMAC_CPUIO, B_AX_WDE_EMPTY_QTA_DMAC_DATA_CPU,
    B_AX_WDE_EMPTY_QTA_DMAC_HIF, B_AX_WDE_EMPTY_QTA_DMAC_PKTIN, B_AX_WDE_EMPTY_QTA_DMAC_WLAN_CPU,
    B_AX_WDE_EMPTY_QUE_CMAC0_ALL_AC, B_AX_WDE_EMPTY_QUE_CMAC0_MBH, B_AX_WDE_EMPTY_QUE_CMAC0_WMM0,
    B_AX_WDE_EMPTY_QUE_CMAC0_WMM1, B_AX_WDE_EMPTY_QUE_CMAC1_MBH, B_AX_WDE_EMPTY_QUE_DMAC_PKTIN,
    B_AX_WDE_EMPTY_QUE_OTHERS, B_AX_WDE_FREE_PAGE_NUM_MASK, B_AX_WDE_MAX_SIZE_MASK, B_AX_WDE_MIN_SIZE_MASK,
    B_AX_WDE_PAGE_SEL_MASK, B_AX_WDE_START_BOUND_MASK, B_AX_WDRLS_IMR_EN_CLR, B_AX_WDRLS_MODE_MASK, B_AX_WD_RLS_CLK_EN,
    B_AX_WD_RLS_EN, B_AX_WLMAC_PWR_STE_MASK, B_AX_WLRF1_CTRL_1, B_AX_WLRF1_CTRL_7, B_AX_WLRF_CTRL_1, B_AX_WLRF_CTRL_7,
    B_AX_WL_ACT_MSK, B_AX_WL_RX_CTRL, B_AX_WMAC_NAV_UPPER_EN, B_AX_WMAC_NAV_UPPER_MASK, B_AX_WMAC_PLCP_UP_NAV_EN,
    B_AX_WMAC_RFMOD_MASK, B_AX_WMAC_SPEC_SIFS_CCK_MASK, B_AX_WMAC_SPEC_SIFS_OFDM_MASK, B_AX_WMAC_TF_UP_NAV_EN,
    B_AX_WP_AVAL_PG_MASK, B_AX_WP_THRD_MASK, B_MAC_AX_BTGS1_NOTIFY, B_MAC_AX_SB_DRV_MASK, B_MAC_AX_SB_FW_MASK,
    CCTL_INFO_SIZE, CHIP_CBV, CMAC0_ERR_IMR_EN, CMAC1_END_ADDR_AX, CMAC1_ERR_IMR_EN, CMAC1_START_ADDR_AX,
    CMAC_TBL_BASE_ADDR, DLE_BOUND_UNIT, DMAC_ERR_IMR_EN, DMAC_TBL_BASE_ADDR, FWD_TO_WLCPU, MAC_AX_BT_MODE_0_3,
    MAC_AX_LEN_TH_DEF, MAC_AX_LEN_TH_MAX, MAC_AX_LEN_TH_SH, MAC_AX_MAC_ON, MAC_AX_NOTIFY_PWR_MAJOR,
    MAC_AX_NOTIFY_TP_MAJOR, MAC_AX_RTK_RATE, MAC_AX_TIME_TH_DEF, MAC_AX_TIME_TH_MAX, MAC_AX_TIME_TH_SH, NAV_25MS,
    PHYREG_SET_ALL_CYCLE, PLD_RLS_MAX_PG, PLE_MGN_INI_RDY, PWR_CMD_DELAY, PWR_CMD_END, PWR_CMD_POLL, PWR_CMD_WRITE,
    PWR_DELAY_US, PWR_INTF_MSK_USB, PWR_POLL_CNT, RF_B, RRSR_OFDM_CCK_EN, RTW89_C2HREG_PHYCAP_W0_RX_NSS,
    RTW89_C2HREG_PHYCAP_W1_TX_NSS, RTW89_C2HREG_PHYCAP_W3_ANT_RX_NUM, RTW89_C2HREG_PHYCAP_W3_ANT_TX_NUM, RTW89_CMAC_SEL,
    RTW89_CTRL, RTW89_DATA, RTW89_DMAC_SEL, RTW89_DMA_ACH0, RTW89_DMA_CH_NUM, RTW89_DMA_H2C, RTW89_FLAG_CMAC0_FUNC,
    RTW89_FLAG_CMAC0_PWR, RTW89_FLAG_CMAC1_FUNC, RTW89_FLAG_CMAC1_PWR, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_FW_RDY,
    RTW89_FLAG_POWERON, RTW89_FLAG_PROBE_DONE, RTW89_FWCMD_C2HREG_FUNC_PHY_CAP, RTW89_FWCMD_C2HREG_FUNC_TX_PAUSE_RPT,
    RTW89_FWCMD_H2CREG_FUNC_GET_FEATURE, RTW89_FWCMD_H2CREG_FUNC_SCH_TX_EN, RTW89_FWD_DONT_CARE, RTW89_FWD_TO_HOST,
    RTW89_FWD_TO_WLAN_CPU, RTW89_H2CREG_HDR_LEN, RTW89_H2CREG_SCH_TX_EN_W0_EN, RTW89_H2CREG_SCH_TX_EN_W1_MASK,
    RTW89_MAC_0, RTW89_MAC_1, RTW89_MAC_AX_PLT_GNT_BT_RX, RTW89_MAC_AX_PLT_GNT_BT_TX, RTW89_MAC_AX_PLT_GNT_WL,
    RTW89_MAC_AX_PLT_LTE_RX, RTW89_MAC_C2H_CLASS_AP, RTW89_MAC_C2H_CLASS_FWDBG, RTW89_MAC_C2H_CLASS_INFO,
    RTW89_MAC_C2H_CLASS_MCC, RTW89_MAC_C2H_CLASS_MISC, RTW89_MAC_C2H_CLASS_MLO, RTW89_MAC_C2H_CLASS_MRC,
    RTW89_MAC_C2H_CLASS_OFLD, RTW89_MAC_C2H_CLASS_ROLE, RTW89_MAC_C2H_CLASS_WOW, RTW89_MAC_C2H_FUNC_AOAC_REPORT,
    RTW89_MAC_C2H_FUNC_BCNFLTR_RPT, RTW89_MAC_C2H_FUNC_BCN_CNT, RTW89_MAC_C2H_FUNC_BCN_RESEND,
    RTW89_MAC_C2H_FUNC_BCN_UPD_DONE, RTW89_MAC_C2H_FUNC_C2H_LOG, RTW89_MAC_C2H_FUNC_DONE_ACK,
    RTW89_MAC_C2H_FUNC_MACID_PAUSE, RTW89_MAC_C2H_FUNC_MCC_RCV_ACK, RTW89_MAC_C2H_FUNC_MCC_REQ_ACK,
    RTW89_MAC_C2H_FUNC_MCC_STATUS_RPT, RTW89_MAC_C2H_FUNC_MCC_TSF_RPT, RTW89_MAC_C2H_FUNC_MLO_LINK_CFG_STAT,
    RTW89_MAC_C2H_FUNC_MRC_STATUS_RPT, RTW89_MAC_C2H_FUNC_MRC_TSF_RPT, RTW89_MAC_C2H_FUNC_PKT_OFLD_RSP,
    RTW89_MAC_C2H_FUNC_PWR_INT_NOTIFY, RTW89_MAC_C2H_FUNC_REC_ACK, RTW89_MAC_C2H_FUNC_SCANOFLD_RSP,
    RTW89_MAC_C2H_FUNC_TSF32_TOGL_RPT, RTW89_MAC_C2H_FUNC_TX_DUTY_RPT, RTW89_MAC_C2H_FUNC_TX_REPORT, RTW89_MGNT,
    RTW89_NET_TYPE_AD_HOC, RTW89_NET_TYPE_AP_MODE, RTW89_NET_TYPE_INFRA, RTW89_NET_TYPE_NO_LINK, RTW89_PHY_0,
    RTW89_PHY_1, RTW89_PLE_PG_128, RTW89_PLE_PG_256, RTW89_PORT_0, RTW89_PORT_NUM, RTW89_PRPT_DEST_HOST, RTW89_QTA_DLFW,
    RTW89_QTA_INVALID, RTW89_QTA_SCC, RTW89_QUIRK_1ANT, RTW89_R32_DEAD, RTW89_R32_EA, RTW89_ROLE_CREATE,
    RTW89_RPR_MODE_STF, RTW89_WDE_PG_128, RTW89_WDE_PG_256, RX_FLTR_FRAME_DROP, RX_FLTR_FRAME_TO_HOST,
    RX_FLTR_FRAME_TO_WLCPU, RX_MAX_LEN_UNIT, RX_SPEC_MAX_LEN, R_AX_ACTION_FWD0, R_AX_ADDR_CAM_CTRL, R_AX_AGG_LEN_HT_0,
    R_AX_AGG_LEN_VHT_0, R_AX_BSSID_SRC_CTRL, R_AX_BTC_FUNC_EN, R_AX_BT_COEX_CFG_2, R_AX_BT_COEX_CFG_5, R_AX_BT_PLT,
    R_AX_CCA_CFG_0, R_AX_CCA_CONTROL, R_AX_CK_EN, R_AX_CMAC_ERR_IMR, R_AX_CMAC_ERR_IMR_C1, R_AX_CMAC_FUNC_EN,
    R_AX_CPUIO_ERR_IMR, R_AX_CPU_DISPATCHER_ERR_IMR, R_AX_CSR_MODE, R_AX_CTN_TXEN, R_AX_CTRL_FLTR, R_AX_CUT_AMSDU_CTRL,
    R_AX_DATA_FLTR, R_AX_DLE_EMPTY0, R_AX_DLK_PROTECT_CTL, R_AX_DMAC_CLK_EN, R_AX_DMAC_ERR_IMR, R_AX_DMAC_FUNC_EN,
    R_AX_FILTER_MODEL_ADDR, R_AX_GPIO_MUXCFG, R_AX_HOST_DISPATCHER_ERR_IMR, R_AX_HW_RPT_FWD, R_AX_IC_PWR_STATE,
    R_AX_INDIR_ACCESS_ENTRY, R_AX_LA_ERRFLAG, R_AX_LTE_CTRL, R_AX_LTE_RDATA, R_AX_LTE_SW_CFG_1, R_AX_LTE_SW_CFG_2,
    R_AX_LTE_WDATA, R_AX_MAC_LOOPBACK, R_AX_MGNT_FLTR, R_AX_MPDU_PROC, R_AX_MPDU_RX_ERR_IMR, R_AX_MPDU_TX_ERR_IMR,
    R_AX_OTHER_DISPATCHER_ERR_IMR, R_AX_PHYREG_SET, R_AX_PKTIN_ERR_IMR, R_AX_PLCP_HDR_FLTR, R_AX_PLE_ERR_IMR,
    R_AX_PLE_INI_STATUS, R_AX_PLE_PKTBUF_CFG, R_AX_PLE_QTA0_CFG, R_AX_PLE_QTA10_CFG, R_AX_PLE_QTA1_CFG,
    R_AX_PLE_QTA2_CFG, R_AX_PLE_QTA3_CFG, R_AX_PLE_QTA4_CFG, R_AX_PLE_QTA5_CFG, R_AX_PLE_QTA6_CFG, R_AX_PLE_QTA7_CFG,
    R_AX_PLE_QTA8_CFG, R_AX_PLE_QTA9_CFG, R_AX_PPDU_STAT, R_AX_PREBKF_CFG_0, R_AX_PREBKF_CFG_1, R_AX_PTCLRPT_FULL_HDL,
    R_AX_PTCL_COMMON_SETTING_0, R_AX_PTCL_IMR0, R_AX_PTCL_RRSR1, R_AX_PWR_RATE_CTRL, R_AX_RCR, R_AX_RESPBA_CAM_CTRL,
    R_AX_RLSRPT0_CFG0, R_AX_RLSRPT0_CFG1, R_AX_RSP_CHK_SIG, R_AX_RSV_CTRL, R_AX_RXTRIG_TEST_USER_2, R_AX_RX_FLTR_OPT,
    R_AX_RX_SR_CTRL, R_AX_SCHEDULE_ERR_IMR, R_AX_SEC_ENG_CTRL, R_AX_SEC_MPDU_PROC, R_AX_SPS_DIG_ON_CTRL0, R_AX_SS_CTRL,
    R_AX_STA_SCHEDULER_ERR_IMR, R_AX_SYS_FUNC_EN, R_AX_SYS_ISO_CTRL_EXTEND, R_AX_SYS_PW_CTRL, R_AX_SYS_SDIO_CTRL,
    R_AX_SYS_STATUS1, R_AX_TCR0, R_AX_TDMA_MODE, R_AX_TF_FWD, R_AX_TRXPTCL_RESP_0, R_AX_TXD_FIFO_CTRL, R_AX_TXRATE_CHK,
    R_AX_TX_SUB_CARRIER_VALUE, R_AX_WDE_ERR_IMR, R_AX_WDE_INI_STATUS, R_AX_WDE_PKTBUF_CFG, R_AX_WDE_QTA0_CFG,
    R_AX_WDE_QTA1_CFG, R_AX_WDE_QTA3_CFG, R_AX_WDE_QTA4_CFG, R_AX_WDRLS_CFG, R_AX_WDRLS_ERR_IMR, R_AX_WLRF_CTRL,
    R_AX_WMAC_NAV_CTL, R_AX_WMAC_RFMOD, SCH_PREBKF_24US, SIFS_MACTXEN_T1, S_AX_BACAM_RST_ALL, S_AX_PLE_PAGE_SEL_128,
    S_AX_PLE_PAGE_SEL_256, S_AX_WDE_PAGE_SEL_128, S_AX_WDE_PAGE_SEL_64, TBTT_AGG_DEF, TBTT_ERLY_DEF, TCR_UDF_THSD,
    TRXCFG_MPDU_PROC_ACT_FRWD, TRXCFG_MPDU_PROC_CUT_CTRL, TRXCFG_MPDU_PROC_TF_FRWD, TRXCFG_RMAC_CCA_TO,
    TRXCFG_RMAC_DATA_TO, TRXCFG_WAIT_CNT, TXDFIFO_HIGH_MCS_THRE, TXDFIFO_LOW_MCS_THRE, WDE_MGN_INI_RDY,
    WMAC_SPEC_SIFS_CCK, WMAC_SPEC_SIFS_OFDM_52A, grp_num,
)
from .efuse import rtw89_efuse_read_fw_secure_ax
from .firmware import (
    rtw89_fw_c2h_dummy_handler, rtw89_fw_download, rtw89_fw_h2c_cam, rtw89_fw_h2c_default_cmac_tbl,
    rtw89_fw_h2c_join_info, rtw89_fw_h2c_macid_pause, rtw89_fw_h2c_role_maintain, rtw89_fw_h2c_set_ofld_cfg,
    rtw89_fw_log_dump, rtw89_fw_msg_reg, rtw89_mac_c2h_info, rtw89_mac_h2c_info,
)
from .iopoll import read_poll_timeout, read_poll_timeout_atomic
from .state import (
    rtw89_chan, rtw89_dev, rtw89_fw_c2h_attr, rtw89_hfc_ch_info, rtw89_hfc_pub_info, rtw89_info_once, rtw89_vif_link,
)
from .tables import rtw89_dle_mem, rtw89_ple_quota, rtw89_port_base_ax, rtw89_pwr_cfg, rtw89_wde_quota

logger = logging.getLogger(__name__)


def rtw89_mac_write_lte(rtwdev: rtw89_dev, offset: int, val: int) -> int:
    ready, _ = read_poll_timeout(lambda: rtwdev.read8(R_AX_LTE_CTRL + 3), lambda lte_ctrl: lte_ctrl & 1 << 5 != 0, 50,
                                 50000)
    if not ready:
        logger.error("[ERR]lte not ready(W)")
    rtwdev.write32(R_AX_LTE_WDATA, val)
    rtwdev.write32(R_AX_LTE_CTRL, 0xC00F0000 | offset)
    return 0 if ready else -errno.ETIMEDOUT


def rtw89_mac_read_lte(rtwdev: rtw89_dev, offset: int) -> tuple[int, int]:
    """Returns (ret, val)."""
    ready, _ = read_poll_timeout(lambda: rtwdev.read8(R_AX_LTE_CTRL + 3), lambda lte_ctrl: lte_ctrl & 1 << 5 != 0, 50,
                                 50000)
    if not ready:
        logger.error("[ERR]lte not ready(W)")
    rtwdev.write32(R_AX_LTE_CTRL, 0x800F0000 | offset)
    val = rtwdev.read32(R_AX_LTE_RDATA)
    return 0 if ready else -errno.ETIMEDOUT, val


def rtw89_mac_check_mac_en_ax(rtwdev: rtw89_dev, mac_idx: int, sel: int) -> int:
    if sel == RTW89_DMAC_SEL:
        r_val = rtwdev.read32(R_AX_DMAC_FUNC_EN)
        val = B_AX_MAC_FUNC_EN | B_AX_DMAC_FUNC_EN
    elif sel == RTW89_CMAC_SEL and mac_idx == RTW89_MAC_0:
        r_val = rtwdev.read32(R_AX_CMAC_FUNC_EN)
        val = B_AX_CMAC_EN
    elif sel == RTW89_CMAC_SEL and mac_idx == RTW89_MAC_1:
        r_val = rtwdev.read32(R_AX_SYS_ISO_CTRL_EXTEND)
        val = B_AX_CMAC1_FEN
    else:
        return -errno.EINVAL
    if r_val in (RTW89_R32_EA, RTW89_R32_DEAD) or (val & r_val) != val:
        return -errno.EFAULT
    return 0


def hfc_reset_param(rtwdev: rtw89_dev) -> int:
    param = rtwdev.mac.hfc_param
    param_inis = rtwdev.chip.qta_def.hfc_param_ini[rtwdev.hci.dle_type]
    if param_inis is None:
        return -errno.EINVAL
    param_ini = param_inis[rtwdev.mac.dle_info.qta_mode]
    param.en = False
    if param_ini.pub_cfg is not None:
        param.pub_cfg = param_ini.pub_cfg
    if param_ini.prec_cfg is not None:
        param.prec_cfg = param_ini.prec_cfg
    if param_ini.ch_cfg is not None:
        param.ch_cfg = param_ini.ch_cfg
    param.ch_info = [rtw89_hfc_ch_info() for _ in range(RTW89_DMA_CH_NUM)]
    param.pub_info = rtw89_hfc_pub_info()
    param.mode = param_ini.mode
    return 0


def hfc_ch_cfg_chk(rtwdev: rtw89_dev, ch: int) -> int:
    param = rtwdev.mac.hfc_param
    cfg = param.ch_cfg[ch]
    if (cfg.min and cfg.min < param.prec_cfg.ch011_prec) or cfg.max > param.pub_cfg.pub_max:
        return -errno.EINVAL
    if cfg.grp >= grp_num:
        return -errno.EINVAL
    return 0


def hfc_pub_cfg_chk(rtwdev: rtw89_dev) -> int:
    pub_cfg = rtwdev.mac.hfc_param.pub_cfg
    if pub_cfg.grp0 + pub_cfg.grp1 != pub_cfg.pub_max:
        return -errno.EFAULT
    return 0


def hfc_ch_ctrl(rtwdev: rtw89_dev, ch: int) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret
    ret = hfc_ch_cfg_chk(rtwdev, ch)
    if ret:
        return ret
    cfg = rtwdev.mac.hfc_param.ch_cfg[ch]
    val = u32_encode_bits(cfg.min, B_AX_MIN_PG_MASK) | u32_encode_bits(cfg.max, B_AX_MAX_PG_MASK)
    if cfg.grp:
        val |= B_AX_GRP
    rtwdev.write32(rtwdev.chip.page_regs.ach_page_ctrl + ch * 4, val)
    return 0


def hfc_upd_ch_info(rtwdev: rtw89_dev, ch: int) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret
    val = rtwdev.read32(rtwdev.chip.page_regs.ach_page_info + ch * 4)
    info = rtwdev.mac.hfc_param.ch_info[ch]
    info.aval = u32_get_bits(val, B_AX_AVAL_PG_MASK)
    info.used = u32_get_bits(val, B_AX_USE_PG_MASK)
    return 0


def hfc_pub_ctrl(rtwdev: rtw89_dev) -> int:
    regs = rtwdev.chip.page_regs
    cfg = rtwdev.mac.hfc_param.pub_cfg
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret
    ret = hfc_pub_cfg_chk(rtwdev)
    if ret:
        return ret
    rtwdev.write32(regs.pub_page_ctrl1, u32_encode_bits(cfg.grp0, B_AX_PUBPG_G0_MASK)
                   | u32_encode_bits(cfg.grp1, B_AX_PUBPG_G1_MASK))
    rtwdev.write32(regs.wp_page_ctrl2, u32_encode_bits(cfg.wp_thrd, B_AX_WP_THRD_MASK))
    return 0


def hfc_get_mix_info_ax(rtwdev: rtw89_dev) -> None:
    regs = rtwdev.chip.page_regs
    param = rtwdev.mac.hfc_param
    info = param.pub_info

    val = rtwdev.read32(regs.pub_page_info1)
    info.g0_used = u32_get_bits(val, B_AX_G0_USE_PG_MASK)
    info.g1_used = u32_get_bits(val, B_AX_G1_USE_PG_MASK)
    val = rtwdev.read32(regs.pub_page_info3)
    info.g0_aval = u32_get_bits(val, B_AX_G0_AVAL_PG_MASK)
    info.g1_aval = u32_get_bits(val, B_AX_G1_AVAL_PG_MASK)
    info.pub_aval = u32_get_bits(rtwdev.read32(regs.pub_page_info2), B_AX_PUB_AVAL_PG_MASK)
    info.wp_aval = u32_get_bits(rtwdev.read32(regs.wp_page_info1), B_AX_WP_AVAL_PG_MASK)

    val = rtwdev.read32(regs.hci_fc_ctrl)
    param.en = bool(val & B_AX_HCI_FC_EN)
    param.h2c_en = bool(val & B_AX_HCI_FC_CH12_EN)
    param.mode = u32_get_bits(val, B_AX_HCI_FC_MODE_MASK)
    param.prec_cfg = param.prec_cfg._replace(
        ch011_full_cond=u32_get_bits(val, B_AX_HCI_FC_WD_FULL_COND_MASK),
        h2c_full_cond=u32_get_bits(val, B_AX_HCI_FC_CH12_FULL_COND_MASK),
        wp_ch07_full_cond=u32_get_bits(val, B_AX_HCI_FC_WP_CH07_FULL_COND_MASK),
        wp_ch811_full_cond=u32_get_bits(val, B_AX_HCI_FC_WP_CH811_FULL_COND_MASK))

    val = rtwdev.read32(regs.ch_page_ctrl)
    param.prec_cfg = param.prec_cfg._replace(
        ch011_prec=u32_get_bits(val, B_AX_PREC_PAGE_CH011_MASK),
        h2c_prec=u32_get_bits(val, B_AX_PREC_PAGE_CH12_MASK))

    val = rtwdev.read32(regs.pub_page_ctrl2)
    param.pub_cfg = param.pub_cfg._replace(pub_max=u32_get_bits(val, B_AX_PUBPG_ALL_MASK))

    val = rtwdev.read32(regs.wp_page_ctrl1)
    param.prec_cfg = param.prec_cfg._replace(
        wp_ch07_prec=u32_get_bits(val, B_AX_PREC_PAGE_WP_CH07_MASK),
        wp_ch811_prec=u32_get_bits(val, B_AX_PREC_PAGE_WP_CH811_MASK))

    val = rtwdev.read32(regs.wp_page_ctrl2)
    param.pub_cfg = param.pub_cfg._replace(wp_thrd=u32_get_bits(val, B_AX_WP_THRD_MASK))

    val = rtwdev.read32(regs.pub_page_ctrl1)
    param.pub_cfg = param.pub_cfg._replace(
        grp0=u32_get_bits(val, B_AX_PUBPG_G0_MASK), grp1=u32_get_bits(val, B_AX_PUBPG_G1_MASK))


def hfc_upd_mix_info(rtwdev: rtw89_dev) -> int:
    """No hfc_pub_info_chk: it accepts any page counts on the 8852A (mac.c:952)."""
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret
    hfc_get_mix_info_ax(rtwdev)
    return 0


def hfc_h2c_cfg_ax(rtwdev: rtw89_dev) -> None:
    regs = rtwdev.chip.page_regs
    prec_cfg = rtwdev.mac.hfc_param.prec_cfg
    rtwdev.write32(regs.ch_page_ctrl, u32_encode_bits(prec_cfg.h2c_prec, B_AX_PREC_PAGE_CH12_MASK))
    rtwdev.write32_mask(regs.hci_fc_ctrl, B_AX_HCI_FC_CH12_FULL_COND_MASK, prec_cfg.h2c_full_cond)


def hfc_mix_cfg_ax(rtwdev: rtw89_dev) -> None:
    regs = rtwdev.chip.page_regs
    param = rtwdev.mac.hfc_param
    prec_cfg = param.prec_cfg
    rtwdev.write32(regs.ch_page_ctrl, u32_encode_bits(prec_cfg.ch011_prec, B_AX_PREC_PAGE_CH011_MASK)
                   | u32_encode_bits(prec_cfg.h2c_prec, B_AX_PREC_PAGE_CH12_MASK))
    rtwdev.write32(regs.pub_page_ctrl2, u32_encode_bits(param.pub_cfg.pub_max, B_AX_PUBPG_ALL_MASK))
    rtwdev.write32(regs.wp_page_ctrl1, u32_encode_bits(prec_cfg.wp_ch07_prec, B_AX_PREC_PAGE_WP_CH07_MASK)
                   | u32_encode_bits(prec_cfg.wp_ch811_prec, B_AX_PREC_PAGE_WP_CH811_MASK))

    val = u32_replace_bits(rtwdev.read32(regs.hci_fc_ctrl), param.mode, B_AX_HCI_FC_MODE_MASK)
    val = u32_replace_bits(val, prec_cfg.ch011_full_cond, B_AX_HCI_FC_WD_FULL_COND_MASK)
    val = u32_replace_bits(val, prec_cfg.h2c_full_cond, B_AX_HCI_FC_CH12_FULL_COND_MASK)
    val = u32_replace_bits(val, prec_cfg.wp_ch07_full_cond, B_AX_HCI_FC_WP_CH07_FULL_COND_MASK)
    val = u32_replace_bits(val, prec_cfg.wp_ch811_full_cond, B_AX_HCI_FC_WP_CH811_FULL_COND_MASK)
    rtwdev.write32(regs.hci_fc_ctrl, val)


def hfc_func_en_ax(rtwdev: rtw89_dev, en: bool, h2c_en: bool) -> None:
    regs = rtwdev.chip.page_regs
    param = rtwdev.mac.hfc_param
    val = rtwdev.read32(regs.hci_fc_ctrl)
    param.en = en
    param.h2c_en = h2c_en
    if en:
        val |= B_AX_HCI_FC_EN
    else:
        val &= ~B_AX_HCI_FC_EN
    if h2c_en:
        val |= B_AX_HCI_FC_CH12_EN
    else:
        val &= ~B_AX_HCI_FC_CH12_EN
    rtwdev.write32(regs.hci_fc_ctrl, val)


def rtw89_mac_hfc_init(rtwdev: rtw89_dev, reset: bool, en: bool, h2c_en: bool) -> int:
    if reset:
        ret = hfc_reset_param(rtwdev)
        if ret:
            return ret
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret

    hfc_func_en_ax(rtwdev, False, False)

    if not en and h2c_en:
        hfc_h2c_cfg_ax(rtwdev)
        hfc_func_en_ax(rtwdev, en, h2c_en)
        return 0

    channels = [ch for ch in range(RTW89_DMA_ACH0, RTW89_DMA_H2C) if not rtwdev.chip.dma_ch_mask & 1 << ch]
    for ch in channels:
        ret = hfc_ch_ctrl(rtwdev, ch)
        if ret:
            return ret
    ret = hfc_pub_ctrl(rtwdev)
    if ret:
        return ret
    hfc_mix_cfg_ax(rtwdev)
    if en or h2c_en:
        hfc_func_en_ax(rtwdev, en, h2c_en)
    for ch in channels:
        ret = hfc_upd_ch_info(rtwdev, ch)
        if ret:
            return ret
    return hfc_upd_mix_info(rtwdev)


def pwr_cmd_poll(rtwdev: rtw89_dev, cfg: rtw89_pwr_cfg) -> int:
    done, val = read_poll_timeout(lambda: rtwdev.read8(cfg.addr), lambda val: not ((val ^ cfg.val) & cfg.msk),
                                  1000, 1000 * PWR_POLL_CNT)
    if done:
        return 0
    logger.warning("[ERR] Polling timeout: addr: %X, val: %X, %X", cfg.addr, val, cfg.val)
    return -errno.EBUSY


def rtw89_mac_sub_pwr_seq(rtwdev: rtw89_dev, cv_msk: int, intf_msk: int, cfg: tuple[rtw89_pwr_cfg, ...]) -> int:
    for cur_cfg in cfg:
        if cur_cfg.cmd == PWR_CMD_END:
            break
        if not cur_cfg.intf_msk & intf_msk or not cur_cfg.cv_msk & cv_msk:
            continue
        if cur_cfg.cmd == PWR_CMD_WRITE:
            val = rtwdev.read8(cur_cfg.addr)
            val &= ~cur_cfg.msk
            val |= cur_cfg.val & cur_cfg.msk
            rtwdev.write8(cur_cfg.addr, val)
        elif cur_cfg.cmd == PWR_CMD_POLL:
            if pwr_cmd_poll(rtwdev, cur_cfg):
                return -errno.EBUSY
        elif cur_cfg.cmd == PWR_CMD_DELAY:
            if cur_cfg.val != PWR_DELAY_US:
                time.sleep(cur_cfg.addr / 1000)
        else:
            return -errno.EINVAL
    return 0


def rtw89_mac_pwr_seq(rtwdev: rtw89_dev, cfg_seq: tuple[Optional[tuple[rtw89_pwr_cfg, ...]], ...]) -> int:
    for cfg in cfg_seq:
        if cfg is None:
            break
        if rtw89_mac_sub_pwr_seq(rtwdev, 1 << rtwdev.hal.cv, PWR_INTF_MSK_USB, cfg):
            return -errno.EBUSY
    return 0


def rtw89_mac_power_switch_boot_mode(rtwdev: rtw89_dev) -> None:
    boot_mode = rtwdev.read32_mask(R_AX_GPIO_MUXCFG, B_AX_BOOT_MODE)
    if not boot_mode:
        return
    rtwdev.write32_clr(R_AX_SYS_PW_CTRL, B_AX_APFN_ONMAC)
    rtwdev.write32_clr(R_AX_SYS_STATUS1, B_AX_AUTO_WLPON)
    rtwdev.write32_clr(R_AX_GPIO_MUXCFG, B_AX_BOOT_MODE)
    rtwdev.write32_clr(R_AX_RSV_CTRL, B_AX_R_DIS_PRST)


def rtw89_mac_update_scoreboard(rtwdev: rtw89_dev, val: int) -> None:
    for n in rtwdev.chip.btc_sb.n:
        if n.cfg:
            rtwdev.write8(n.cfg + 3, val)


def rtw89_mac_reset_pwr_state_ax(rtwdev: rtw89_dev) -> int:
    val = rtwdev.read32_mask(R_AX_IC_PWR_STATE, B_AX_WLMAC_PWR_STE_MASK)
    if val == MAC_AX_MAC_ON:
        # The card can stay powered on after its USB mass-storage stage: rtw89_mac_pwr_on switches it off and on.
        if RTW89_FLAG_PROBE_DONE not in rtwdev.flags:
            return -errno.EAGAIN
        logger.error("MAC has already powered on")
        return -errno.EBUSY
    return 0


def rtw89_mac_power_switch(rtwdev: rtw89_dev, on: bool) -> int:
    rtw89_mac_power_switch_boot_mode(rtwdev)

    if on:
        ret = rtw89_mac_reset_pwr_state_ax(rtwdev)
        if ret:
            return ret
        cfg_seq = rtwdev.chip.pwr_on_seq
    else:
        cfg_seq = rtwdev.chip.pwr_off_seq
    ret = rtw89_mac_pwr_seq(rtwdev, cfg_seq)
    if ret:
        return ret

    if on:
        if RTW89_FLAG_PROBE_DONE not in rtwdev.flags:
            rtw89_efuse_read_fw_secure_ax(rtwdev)
        rtwdev.flags |= {RTW89_FLAG_POWERON, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_CMAC0_FUNC}
        rtw89_mac_update_scoreboard(rtwdev, MAC_AX_NOTIFY_TP_MAJOR)
    else:
        rtwdev.flags -= {RTW89_FLAG_POWERON, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_CMAC0_FUNC, RTW89_FLAG_CMAC1_FUNC,
                         RTW89_FLAG_CMAC0_PWR, RTW89_FLAG_CMAC1_PWR, RTW89_FLAG_FW_RDY}
        rtw89_mac_update_scoreboard(rtwdev, MAC_AX_NOTIFY_PWR_MAJOR)
        rtw89_set_entity_state(rtwdev, RTW89_PHY_0, False)
        rtw89_set_entity_state(rtwdev, RTW89_PHY_1, False)
    return 0


def rtw89_mac_pwr_on(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_power_switch(rtwdev, True)
    if ret:
        rtw89_mac_power_switch(rtwdev, False)
        ret = rtw89_mac_power_switch(rtwdev, True)
    return ret


def rtw89_mac_pwr_off(rtwdev: rtw89_dev) -> None:
    rtwdev.hal.thermal_prot_vlv = 0     # rtw89_mac_set_vcore_reset: AX chips have no set_vcore_cfg (mac_gen_ax)
    rtw89_mac_power_switch(rtwdev, False)


def cmac_func_en_ax(rtwdev: rtw89_dev) -> None:
    """Enables CMAC0. CMAC1 is only for dbcc_enable_ax (mac.c:3990), and no 8852A USB quota has a second band."""
    rtwdev.write32_set(R_AX_CK_EN, B_AX_CMAC_CKEN | B_AX_PHYINTF_CKEN | B_AX_CMAC_DMA_CKEN | B_AX_PTCLTOP_CKEN
                       | B_AX_SCHEDULER_CKEN | B_AX_TMAC_CKEN | B_AX_RMAC_CKEN)
    rtwdev.write32_set(R_AX_CMAC_FUNC_EN, B_AX_CMAC_EN | B_AX_CMAC_TXEN | B_AX_CMAC_RXEN | B_AX_PHYINTF_EN
                       | B_AX_CMAC_DMA_EN | B_AX_PTCLTOP_EN | B_AX_SCHEDULER_EN | B_AX_TMAC_EN | B_AX_RMAC_EN
                       | B_AX_CMAC_CRPRT)


def dmac_func_en_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.write32(R_AX_DMAC_FUNC_EN,
                   B_AX_MAC_FUNC_EN | B_AX_DMAC_FUNC_EN | B_AX_MAC_SEC_EN | B_AX_DISPATCHER_EN | B_AX_DLE_CPUIO_EN
                   | B_AX_PKT_IN_EN | B_AX_DMAC_TBL_EN | B_AX_PKT_BUF_EN | B_AX_STA_SCH_EN | B_AX_TXPKT_CTRL_EN
                   | B_AX_WD_RLS_EN | B_AX_MPDU_PROC_EN | B_AX_DMAC_CRPRT)
    rtwdev.write32(R_AX_DMAC_CLK_EN,
                   B_AX_MAC_SEC_CLK_EN | B_AX_DISPATCHER_CLK_EN | B_AX_DLE_CPUIO_CLK_EN | B_AX_PKT_IN_CLK_EN
                   | B_AX_STA_SCH_CLK_EN | B_AX_TXPKT_CTRL_CLK_EN | B_AX_WD_RLS_CLK_EN | B_AX_BBRPT_CLK_EN)


def chip_func_en_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.write32_set(R_AX_SPS_DIG_ON_CTRL0, B_AX_OCP_L1_MASK)


def sys_init_ax(rtwdev: rtw89_dev) -> None:
    dmac_func_en_ax(rtwdev)
    cmac_func_en_ax(rtwdev)
    chip_func_en_ax(rtwdev)


def get_dle_mem_cfg(rtwdev: rtw89_dev, mode: int) -> Optional[rtw89_dle_mem]:
    """Also sets mac.dle_info, which hfc_reset_param reads next. The rsvd_qt, dle_input and ple_free_pg of
    the C's dle_info are read on BE chips only."""
    dle_info = rtwdev.mac.dle_info
    cfgs = rtwdev.chip.qta_def.dle_mem[rtwdev.hci.dle_type]
    if cfgs is None:
        return None
    cfg = cfgs[mode]
    if cfg.mode != mode:
        logger.warning("qta mode unmatch!")
        return None
    dle_info.ple_pg_size = cfg.ple_size.pge_size
    dle_info.qta_mode = mode
    dle_info.c0_rx_qta = cfg.ple_min_qt.cma0_dma
    dle_info.c1_rx_qta = cfg.ple_min_qt.cma1_dma
    return cfg


def dle_used_size(cfg: rtw89_dle_mem) -> int:
    """The 8852A has no rsvd0_size / rsvd1_size to add."""
    wde = cfg.wde_size
    ple = cfg.ple_size
    return (wde.pge_size * (wde.lnk_pge_num + wde.unlnk_pge_num)
            + ple.pge_size * (ple.lnk_pge_num + ple.unlnk_pge_num))


def dle_func_en_ax(rtwdev: rtw89_dev, enable: bool) -> None:
    if enable:
        rtwdev.write32_set(R_AX_DMAC_FUNC_EN, B_AX_DLE_WDE_EN | B_AX_DLE_PLE_EN)
    else:
        rtwdev.write32_clr(R_AX_DMAC_FUNC_EN, B_AX_DLE_WDE_EN | B_AX_DLE_PLE_EN)


def dle_clk_en_ax(rtwdev: rtw89_dev, enable: bool) -> None:
    if enable:
        rtwdev.write32_set(R_AX_DMAC_CLK_EN, B_AX_DLE_WDE_CLK_EN | B_AX_DLE_PLE_CLK_EN)
    else:
        rtwdev.write32_clr(R_AX_DMAC_CLK_EN, B_AX_DLE_WDE_CLK_EN | B_AX_DLE_PLE_CLK_EN)


def dle_mix_cfg_ax(rtwdev: rtw89_dev, cfg: rtw89_dle_mem) -> int:
    val = rtwdev.read32(R_AX_WDE_PKTBUF_CFG)
    size_cfg = cfg.wde_size
    if size_cfg.pge_size == RTW89_WDE_PG_256:
        logger.error("[ERR]WDE DLE doesn't support 256 byte!")
        return -errno.EINVAL
    if size_cfg.pge_size == RTW89_WDE_PG_128:
        val = u32_replace_bits(val, S_AX_WDE_PAGE_SEL_128, B_AX_WDE_PAGE_SEL_MASK)
    else:
        val = u32_replace_bits(val, S_AX_WDE_PAGE_SEL_64, B_AX_WDE_PAGE_SEL_MASK)
    val = u32_replace_bits(val, 0, B_AX_WDE_START_BOUND_MASK)
    val = u32_replace_bits(val, size_cfg.lnk_pge_num, B_AX_WDE_FREE_PAGE_NUM_MASK)
    rtwdev.write32(R_AX_WDE_PKTBUF_CFG, val)

    val = rtwdev.read32(R_AX_PLE_PKTBUF_CFG)
    bound = (size_cfg.lnk_pge_num + size_cfg.unlnk_pge_num) * size_cfg.pge_size // DLE_BOUND_UNIT
    size_cfg = cfg.ple_size
    if size_cfg.pge_size == RTW89_PLE_PG_128:
        val = u32_replace_bits(val, S_AX_PLE_PAGE_SEL_128, B_AX_PLE_PAGE_SEL_MASK)
    elif size_cfg.pge_size == RTW89_PLE_PG_256:
        val = u32_replace_bits(val, S_AX_PLE_PAGE_SEL_256, B_AX_PLE_PAGE_SEL_MASK)
    else:
        logger.error("[ERR]PLE DLE doesn't support 64 byte!")
        return -errno.EINVAL
    val = u32_replace_bits(val, bound, B_AX_PLE_START_BOUND_MASK)
    val = u32_replace_bits(val, size_cfg.lnk_pge_num, B_AX_PLE_FREE_PAGE_NUM_MASK)
    rtwdev.write32(R_AX_PLE_PKTBUF_CFG, val)
    return 0


def chk_dle_rdy_ax(rtwdev: rtw89_dev, wde_or_ple: bool) -> int:
    if wde_or_ple:
        reg = R_AX_WDE_INI_STATUS
        mask = WDE_MGN_INI_RDY
    else:
        reg = R_AX_PLE_INI_STATUS
        mask = PLE_MGN_INI_RDY
    ready, _ini = read_poll_timeout(lambda: rtwdev.read32(reg), lambda ini: (ini & mask) == mask, 1, 2000)
    return 0 if ready else -errno.ETIMEDOUT


def wde_quota_cfg_ax(rtwdev: rtw89_dev, min_cfg: rtw89_wde_quota, max_cfg: rtw89_wde_quota,
                     ext_wde_min_qt_wcpu: Optional[int]) -> None:
    """ext_wde_min_qt_wcpu: None for the C's INVALID_QT_WCPU."""
    min_qt_wcpu = min_cfg.wcpu if ext_wde_min_qt_wcpu is None else ext_wde_min_qt_wcpu
    for reg, min_x, max_x in (
        (R_AX_WDE_QTA0_CFG, min_cfg.hif, max_cfg.hif),
        (R_AX_WDE_QTA1_CFG, min_qt_wcpu, max_cfg.wcpu),
        (R_AX_WDE_QTA3_CFG, min_cfg.pkt_in, max_cfg.pkt_in),
        (R_AX_WDE_QTA4_CFG, min_cfg.cpu_io, max_cfg.cpu_io),
    ):
        rtwdev.write32(reg, u32_encode_bits(min_x, B_AX_WDE_MIN_SIZE_MASK)
                       | u32_encode_bits(max_x, B_AX_WDE_MAX_SIZE_MASK))


def ple_quota_cfg_ax(rtwdev: rtw89_dev, min_cfg: rtw89_ple_quota, max_cfg: rtw89_ple_quota) -> None:
    for reg, min_x, max_x in (
        (R_AX_PLE_QTA0_CFG, min_cfg.cma0_tx, max_cfg.cma0_tx),
        (R_AX_PLE_QTA1_CFG, min_cfg.cma1_tx, max_cfg.cma1_tx),
        (R_AX_PLE_QTA2_CFG, min_cfg.c2h, max_cfg.c2h),
        (R_AX_PLE_QTA3_CFG, min_cfg.h2c, max_cfg.h2c),
        (R_AX_PLE_QTA4_CFG, min_cfg.wcpu, max_cfg.wcpu),
        (R_AX_PLE_QTA5_CFG, min_cfg.mpdu_proc, max_cfg.mpdu_proc),
        (R_AX_PLE_QTA6_CFG, min_cfg.cma0_dma, max_cfg.cma0_dma),
        (R_AX_PLE_QTA7_CFG, min_cfg.cma1_dma, max_cfg.cma1_dma),
        (R_AX_PLE_QTA8_CFG, min_cfg.bb_rpt, max_cfg.bb_rpt),
        (R_AX_PLE_QTA9_CFG, min_cfg.wd_rel, max_cfg.wd_rel),
        (R_AX_PLE_QTA10_CFG, min_cfg.cpu_io, max_cfg.cpu_io),
    ):
        rtwdev.write32(reg, u32_encode_bits(min_x, B_AX_PLE_MIN_SIZE_MASK)
                       | u32_encode_bits(max_x, B_AX_PLE_MAX_SIZE_MASK))


def rtw89_mac_dle_init(rtwdev: rtw89_dev, mode: int, ext_mode: int) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret
    ret = _dle_cfg(rtwdev, mode, ext_mode)
    if ret:
        dle_func_en_ax(rtwdev, False)
        logger.error("[ERR]trxcfg wde 0x8900 = %x", rtwdev.read32(R_AX_WDE_INI_STATUS))
        logger.error("[ERR]trxcfg ple 0x8D00 = %x", rtwdev.read32(R_AX_PLE_INI_STATUS))
        return ret

    dle_func_en_ax(rtwdev, True)

    ret = chk_dle_rdy_ax(rtwdev, True)
    if ret:
        logger.error("[ERR]WDE cfg ready")
        return ret
    ret = chk_dle_rdy_ax(rtwdev, False)
    if ret:
        logger.error("[ERR]PLE cfg ready")
        return ret
    return 0


def _dle_cfg(rtwdev: rtw89_dev, mode: int, ext_mode: int) -> int:
    """The part of rtw89_mac_dle_init whose failures go to its error label (mac.c:2286-2318)."""
    cfg = get_dle_mem_cfg(rtwdev, mode)
    if cfg is None:
        logger.error("[ERR]get_dle_mem_cfg")
        return -errno.EINVAL

    ext_wde_min_qt_wcpu = None
    if mode == RTW89_QTA_DLFW:
        ext_cfg = get_dle_mem_cfg(rtwdev, ext_mode)
        if ext_cfg is None:
            logger.error("[ERR]get_dle_ext_mem_cfg %d", ext_mode)
            return -errno.EINVAL
        ext_wde_min_qt_wcpu = ext_cfg.wde_min_qt.wcpu

    # dle_expected_used_size (mac.c:2058): on USB the whole FIFO in every mode.
    if dle_used_size(cfg) != rtwdev.chip.fifo_size:
        logger.error("[ERR]wd/dle mem cfg")
        return -errno.EINVAL

    dle_func_en_ax(rtwdev, False)
    dle_clk_en_ax(rtwdev, True)

    ret = dle_mix_cfg_ax(rtwdev, cfg)
    if ret:
        logger.error("[ERR] dle mix cfg")
        return ret
    wde_quota_cfg_ax(rtwdev, cfg.wde_min_qt, cfg.wde_max_qt, ext_wde_min_qt_wcpu)
    ple_quota_cfg_ax(rtwdev, cfg.ple_min_qt, cfg.ple_max_qt)
    return 0


def rtw89_mac_ctrl_hci_dma_trx(rtwdev: rtw89_dev, enable: bool) -> None:
    if enable:
        rtwdev.write32_set(rtwdev.chip.hci_func_en_addr, B_AX_HCI_TXDMA_EN | B_AX_HCI_RXDMA_EN)
    else:
        rtwdev.write32_clr(rtwdev.chip.hci_func_en_addr, B_AX_HCI_TXDMA_EN | B_AX_HCI_RXDMA_EN)


def rtw89_mac_hci_func_en_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.write32(R_AX_DMAC_FUNC_EN,
                   B_AX_MAC_FUNC_EN | B_AX_DMAC_FUNC_EN | B_AX_DISPATCHER_EN | B_AX_PKT_BUF_EN)


def rtw89_mac_dmac_func_pre_en_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.write32(R_AX_DMAC_CLK_EN, B_AX_DISPATCHER_CLK_EN)


def rtw89_mac_dmac_pre_init(rtwdev: rtw89_dev) -> int:
    rtw89_mac_hci_func_en_ax(rtwdev)
    rtw89_mac_dmac_func_pre_en_ax(rtwdev)

    ret = rtw89_mac_dle_init(rtwdev, RTW89_QTA_DLFW, rtwdev.mac.qta_mode)
    if ret:
        logger.error("[ERR]DLE pre init %d", ret)
        return ret
    ret = rtw89_mac_hfc_init(rtwdev, True, False, True)
    if ret:
        logger.error("[ERR]HCI FC pre init %d", ret)
        return ret
    return 0


def rtw89_mac_read_phycap(rtwdev: rtw89_dev, c2h_info: rtw89_mac_c2h_info) -> int:
    """Part 0, the only part on AX chips. PART_NUM 0 and content_len 0 leave the H2C with its header alone."""
    h2c_info = rtw89_mac_h2c_info(id=RTW89_FWCMD_H2CREG_FUNC_GET_FEATURE, content_len=0)
    ret = rtw89_fw_msg_reg(rtwdev, h2c_info, c2h_info)
    if ret:
        return ret
    if c2h_info.id != RTW89_FWCMD_C2HREG_FUNC_PHY_CAP:
        return -errno.EINVAL
    return 0


def rtw89_mac_setup_phycap(rtwdev: rtw89_dev) -> int:
    """rtw89_mac_setup_phycap_part0 (mac.c:3222): AX chips have no part 1."""
    chip, hal = rtwdev.chip, rtwdev.hal
    c2h_info = rtw89_mac_c2h_info()
    ret = rtw89_mac_read_phycap(rtwdev, c2h_info)
    if ret:
        return ret

    w0, w1, _, w3 = c2h_info.c2hreg
    tx_nss = u32_get_bits(w1, RTW89_C2HREG_PHYCAP_W1_TX_NSS)
    rx_nss = u32_get_bits(w0, RTW89_C2HREG_PHYCAP_W0_RX_NSS)
    tx_ant = u32_get_bits(w3, RTW89_C2HREG_PHYCAP_W3_ANT_TX_NUM)
    rx_ant = u32_get_bits(w3, RTW89_C2HREG_PHYCAP_W3_ANT_RX_NUM)

    if rtwdev.quirks & 1 << RTW89_QUIRK_1ANT:
        tx_ant = 1
        rx_ant = 1

    hal.tx_nss = min(tx_nss, chip.tx_nss) if tx_nss else chip.tx_nss
    hal.rx_nss = min(rx_nss, chip.rx_nss) if rx_nss else chip.rx_nss

    if tx_ant == 1:
        hal.antenna_tx = RF_B
    if rx_ant == 1:
        hal.antenna_rx = RF_B

    if tx_nss == 1 and tx_ant == 2 and rx_ant == 2:
        hal.antenna_tx = RF_B
        hal.tx_path_diversity = True

    logger.debug("phycap hal/phy/chip: tx_nss=0x%x/0x%x/0x%x rx_nss=0x%x/0x%x/0x%x",
                 hal.tx_nss, tx_nss, chip.tx_nss, hal.rx_nss, rx_nss, chip.rx_nss)
    logger.debug("ant num/bitmap: tx=%d/0x%x rx=%d/0x%x", tx_ant, hal.antenna_tx, rx_ant, hal.antenna_rx)
    logger.debug("TX path diversity=%d", hal.tx_path_diversity)
    return 0


def rtw89_hw_sch_tx_en_h2c(rtwdev: rtw89_dev, tx_en: int, mask: int) -> int:
    """content_len: struct rtw89_h2creg_sch_tx_en, 8 bytes with the H2C register header. band stays RTW89_MAC_0."""
    h2c_info = rtw89_mac_h2c_info(id=RTW89_FWCMD_H2CREG_FUNC_SCH_TX_EN, content_len=8 - RTW89_H2CREG_HDR_LEN)
    h2c_info.h2creg[0] = u32_encode_bits(tx_en, RTW89_H2CREG_SCH_TX_EN_W0_EN)
    h2c_info.h2creg[1] = u32_encode_bits(mask, RTW89_H2CREG_SCH_TX_EN_W1_MASK)
    c2h_info = rtw89_mac_c2h_info()
    ret = rtw89_fw_msg_reg(rtwdev, h2c_info, c2h_info)
    if ret:
        return ret
    if c2h_info.id != RTW89_FWCMD_C2HREG_FUNC_TX_PAUSE_RPT:
        return -errno.EINVAL
    return 0


def rtw89_set_hw_sch_tx_en(rtwdev: rtw89_dev, tx_en: int, tx_en_mask: int) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    if RTW89_FLAG_FW_RDY in rtwdev.flags:
        return rtw89_hw_sch_tx_en_h2c(rtwdev, tx_en, tx_en_mask)
    val = rtwdev.read16(R_AX_CTN_TXEN)
    rtwdev.write16(R_AX_CTN_TXEN, (val & ~tx_en_mask) | (tx_en & tx_en_mask))
    return 0


def rtw89_mac_stop_sch_tx(rtwdev: rtw89_dev) -> tuple[int, int]:
    """Returns (ret, tx_en). No sel: always RTW89_SCH_TX_SEL_ALL. No mac_idx, here or in rtw89_mac_resume_sch_tx: always
    RTW89_MAC_0."""
    tx_en = rtwdev.read16(R_AX_CTN_TXEN)
    return rtw89_set_hw_sch_tx_en(rtwdev, 0, B_AX_CTN_TXEN_ALL_MASK), tx_en


def rtw89_mac_resume_sch_tx(rtwdev: rtw89_dev, tx_en: int) -> int:
    return rtw89_set_hw_sch_tx_en(rtwdev, tx_en, B_AX_CTN_TXEN_ALL_MASK)


def rtw89_mac_partial_init(rtwdev: rtw89_dev) -> int:
    """No include_bb / bb_preinit: the 8852A has no BB MCU (bbmcu_nr 0). The AX MACs have no fwdl_preconfig."""
    rtw89_mac_ctrl_hci_dma_trx(rtwdev, True)
    ret = rtw89_mac_dmac_pre_init(rtwdev)
    if ret:
        return ret
    rtwdev.ops_mac_pre_init()
    return rtw89_fw_download(rtwdev)


def sta_sch_init_ax(rtwdev: rtw89_dev) -> int:
    """No _patch_ss2f_path: it returns at once on the 8852A (mac.c:2418)."""
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret
    rtwdev.write8_set(R_AX_SS_CTRL, B_AX_SS_EN)
    done, _p_val = read_poll_timeout(lambda: rtwdev.read32(R_AX_SS_CTRL),
                                     lambda p_val: bool(p_val & B_AX_SS_INIT_DONE_1), 1, TRXCFG_WAIT_CNT)
    if not done:
        logger.error("[ERR]STA scheduler init")
        return -errno.ETIMEDOUT
    rtwdev.write32_set(R_AX_SS_CTRL, B_AX_SS_WARM_INIT_FLG)
    rtwdev.write32_clr(R_AX_SS_CTRL, B_AX_SS_NONEMPTY_SS2FINFO_EN)
    return 0


def mpdu_proc_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret
    rtwdev.write32(R_AX_ACTION_FWD0, TRXCFG_MPDU_PROC_ACT_FRWD)
    rtwdev.write32(R_AX_TF_FWD, TRXCFG_MPDU_PROC_TF_FRWD)
    rtwdev.write32_set(R_AX_MPDU_PROC, B_AX_APPEND_FCS | B_AX_A_ICV_ERR)
    rtwdev.write32(R_AX_CUT_AMSDU_CTRL, TRXCFG_MPDU_PROC_CUT_CTRL)
    return 0


def sec_eng_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret
    val = rtwdev.read32(R_AX_SEC_ENG_CTRL)
    val |= B_AX_CLK_EN_CGCMP | B_AX_CLK_EN_WAPI | B_AX_CLK_EN_WEP_TKIP
    val |= B_AX_SEC_TX_ENC | B_AX_SEC_RX_DEC
    val |= B_AX_MC_DEC | B_AX_BC_DEC
    val &= ~B_AX_TX_PARTIAL_MODE
    rtwdev.write32(R_AX_SEC_ENG_CTRL, val)
    rtwdev.write32_set(R_AX_SEC_MPDU_PROC, B_AX_APPEND_ICV | B_AX_APPEND_MIC)
    return 0


def dmac_init_ax(rtwdev: rtw89_dev) -> int:
    """No rtw89_mac_preload_init: it returns at once on the 8852A (mac.c:2381)."""
    ret = rtw89_mac_dle_init(rtwdev, rtwdev.mac.qta_mode, RTW89_QTA_INVALID)
    if ret:
        logger.error("[ERR]DLE init %d", ret)
        return ret
    ret = rtw89_mac_hfc_init(rtwdev, True, True, True)
    if ret:
        logger.error("[ERR]HCI FC init %d", ret)
        return ret
    ret = sta_sch_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]STA SCH init %d", ret)
        return ret
    ret = mpdu_proc_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]MPDU Proc init %d", ret)
        return ret
    ret = sec_eng_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]Security Engine init %d", ret)
    return ret


def rtw89_mac_is_qta_dbcc(rtwdev: rtw89_dev, mode: int) -> bool:
    cfg = get_dle_mem_cfg(rtwdev, mode)
    if cfg is None:
        logger.error("[ERR]get_dle_mem_cfg")
        return False
    return bool(cfg.ple_min_qt.cma1_dma and cfg.ple_max_qt.cma1_dma)


def scheduler_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    rtwdev.write32_mask(R_AX_PREBKF_CFG_1, B_AX_SIFS_MACTXEN_T1_MASK, SIFS_MACTXEN_T1)
    rtwdev.write32_clr(R_AX_CCA_CFG_0, B_AX_BTCCA_EN)
    rtwdev.write32_mask(R_AX_PREBKF_CFG_0, B_AX_PREBKF_TIME_MASK, SCH_PREBKF_24US)
    return 0


def addr_cam_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    val = rtwdev.read32(R_AX_ADDR_CAM_CTRL)
    val |= u32_encode_bits(0x7F, B_AX_ADDR_CAM_RANGE_MASK) | B_AX_ADDR_CAM_CLR | B_AX_ADDR_CAM_EN
    rtwdev.write32(R_AX_ADDR_CAM_CTRL, val)
    done, _p_val = read_poll_timeout(lambda: rtwdev.read16(R_AX_ADDR_CAM_CTRL),
                                     lambda p_val: not p_val & B_AX_ADDR_CAM_CLR, 1, TRXCFG_WAIT_CNT)
    if not done:
        logger.error("[ERR]ADDR_CAM reset")
        return -errno.ETIMEDOUT
    return 0


def rtw89_mac_typ_fltr_opt_ax(rtwdev: rtw89_dev, type_: int, fwd_target: int) -> int:
    if fwd_target == RTW89_FWD_DONT_CARE:
        val = RX_FLTR_FRAME_DROP
    elif fwd_target == RTW89_FWD_TO_HOST:
        val = RX_FLTR_FRAME_TO_HOST
    elif fwd_target == RTW89_FWD_TO_WLAN_CPU:
        val = RX_FLTR_FRAME_TO_WLCPU
    else:
        logger.error("[ERR]set rx filter fwd target err")
        return -errno.EINVAL

    if type_ == RTW89_MGNT:
        reg = R_AX_MGNT_FLTR
    elif type_ == RTW89_CTRL:
        reg = R_AX_CTRL_FLTR
    elif type_ == RTW89_DATA:
        reg = R_AX_DATA_FLTR
    else:
        logger.error("[ERR]set rx filter type err")
        return -errno.EINVAL
    rtwdev.write32(reg, val)
    return 0


def rtw89_mac_set_rx_fltr(rtwdev: rtw89_dev, rx_fltr: int) -> None:
    val = rtwdev.read32(R_AX_RX_FLTR_OPT)
    val = (val & ~B_AX_RX_FLTR_CFG_MASK) | (rx_fltr & B_AX_RX_FLTR_CFG_MASK)
    rtwdev.write32(R_AX_RX_FLTR_OPT, val)


def rx_fltr_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    for i in range(RTW89_MGNT, RTW89_DATA + 1):
        ret = rtw89_mac_typ_fltr_opt_ax(rtwdev, i, RTW89_FWD_TO_HOST)
        if ret:
            return ret
    plcp_ftlr = (B_AX_CCK_CRC_CHK | B_AX_CCK_SIG_CHK | B_AX_LSIG_PARITY_CHK_EN | B_AX_SIGA_CRC_CHK
                 | B_AX_VHT_SU_SIGB_CRC_CHK | B_AX_VHT_MU_SIGB_CRC_CHK | B_AX_HE_SIGB_CRC_CHK)
    rtwdev.write32(R_AX_RX_FLTR_OPT, rtwdev.hal.rx_fltr)
    rtwdev.write16(R_AX_PLCP_HDR_FLTR, plcp_ftlr)
    return 0


def _patch_dis_resp_chk(rtwdev: rtw89_dev) -> None:
    b_rsp_chk_nav = B_AX_RSP_CHK_TXNAV | B_AX_RSP_CHK_INTRA_NAV | B_AX_RSP_CHK_BASIC_NAV
    b_rsp_chk_cca = (B_AX_RSP_CHK_SEC_CCA_80 | B_AX_RSP_CHK_SEC_CCA_40 | B_AX_RSP_CHK_SEC_CCA_20
                     | B_AX_RSP_CHK_BTCCA | B_AX_RSP_CHK_EDCCA | B_AX_RSP_CHK_CCA)
    rtwdev.write32_clr(R_AX_RSP_CHK_SIG, b_rsp_chk_nav)
    rtwdev.write32_clr(R_AX_TRXPTCL_RESP_0, b_rsp_chk_cca)


def cca_ctrl_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    val = rtwdev.read32(R_AX_CCA_CONTROL)
    val |= (B_AX_TB_CHK_BASIC_NAV | B_AX_TB_CHK_BTCCA | B_AX_TB_CHK_EDCCA | B_AX_TB_CHK_CCA_P20
            | B_AX_SIFS_CHK_BTCCA | B_AX_SIFS_CHK_CCA_P20 | B_AX_CTN_CHK_INTRA_NAV | B_AX_CTN_CHK_BASIC_NAV
            | B_AX_CTN_CHK_BTCCA | B_AX_CTN_CHK_EDCCA | B_AX_CTN_CHK_CCA_S80 | B_AX_CTN_CHK_CCA_S40
            | B_AX_CTN_CHK_CCA_S20 | B_AX_CTN_CHK_CCA_P20)
    val &= ~(B_AX_TB_CHK_TX_NAV | B_AX_TB_CHK_CCA_S80 | B_AX_TB_CHK_CCA_S40 | B_AX_TB_CHK_CCA_S20
             | B_AX_SIFS_CHK_CCA_S80 | B_AX_SIFS_CHK_CCA_S40 | B_AX_SIFS_CHK_CCA_S20 | B_AX_CTN_CHK_TXNAV
             | B_AX_SIFS_CHK_EDCCA)
    rtwdev.write32(R_AX_CCA_CONTROL, val)
    _patch_dis_resp_chk(rtwdev)
    return 0


def nav_ctrl_init_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.write32_set(R_AX_WMAC_NAV_CTL, B_AX_WMAC_PLCP_UP_NAV_EN | B_AX_WMAC_TF_UP_NAV_EN | B_AX_WMAC_NAV_UPPER_EN)
    rtwdev.write32_mask(R_AX_WMAC_NAV_CTL, B_AX_WMAC_NAV_UPPER_MASK, NAV_25MS)


def spatial_reuse_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    rtwdev.write8_clr(R_AX_RX_SR_CTRL, B_AX_SR_EN)
    rtwdev.write8_set(R_AX_BSSID_SRC_CTRL, B_AX_PLCP_SRC_EN)
    return 0


def tmac_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    rtwdev.write32_clr(R_AX_MAC_LOOPBACK, B_AX_MACLBK_EN)
    rtwdev.write32_mask(R_AX_TCR0, B_AX_TCR_UDF_THSD_MASK, TCR_UDF_THSD)
    rtwdev.write32_mask(R_AX_TXD_FIFO_CTRL, B_AX_TXDFIFO_HIGH_MCS_THRE_MASK, TXDFIFO_HIGH_MCS_THRE)
    rtwdev.write32_mask(R_AX_TXD_FIFO_CTRL, B_AX_TXDFIFO_LOW_MCS_THRE_MASK, TXDFIFO_LOW_MCS_THRE)
    return 0


def trxptcl_init_ax(rtwdev: rtw89_dev) -> int:
    rrsr = rtwdev.chip.rrsr_cfgs
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    val = rtwdev.read32(R_AX_TRXPTCL_RESP_0)
    val = u32_replace_bits(val, WMAC_SPEC_SIFS_CCK, B_AX_WMAC_SPEC_SIFS_CCK_MASK)
    val = u32_replace_bits(val, WMAC_SPEC_SIFS_OFDM_52A, B_AX_WMAC_SPEC_SIFS_OFDM_MASK)
    rtwdev.write32(R_AX_TRXPTCL_RESP_0, val)
    rtwdev.write32_set(R_AX_RXTRIG_TEST_USER_2, B_AX_RXTRIG_FCSCHK_EN)
    rtwdev.write32_mask(rrsr.ref_rate.addr, rrsr.ref_rate.mask, rrsr.ref_rate.data)
    rtwdev.write32_mask(rrsr.rsc.addr, rrsr.rsc.mask, rrsr.rsc.data)
    return 0


def rst_bacam(rtwdev: rtw89_dev) -> None:
    rtwdev.write32_mask(R_AX_RESPBA_CAM_CTRL, B_AX_BACAM_RST_MASK, S_AX_BACAM_RST_ALL)
    done, _val32 = read_poll_timeout_atomic(lambda: rtwdev.read32_mask(R_AX_RESPBA_CAM_CTRL, B_AX_BACAM_RST_MASK),
                                            lambda val32: val32 == 0, 1, 1000)
    if not done:
        logger.warning("failed to reset BA CAM")


def rmac_init_ax(rtwdev: rtw89_dev) -> int:
    dle_info = rtwdev.mac.dle_info
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    rst_bacam(rtwdev)
    rtwdev.write8_set(R_AX_RESPBA_CAM_CTRL, B_AX_SSN_SEL)

    val = rtwdev.read16(R_AX_DLK_PROTECT_CTL)
    val = u32_replace_bits(val, TRXCFG_RMAC_DATA_TO, B_AX_RX_DLK_DATA_TIME_MASK)
    val = u32_replace_bits(val, TRXCFG_RMAC_CCA_TO, B_AX_RX_DLK_CCA_TIME_MASK)
    rtwdev.write16(R_AX_DLK_PROTECT_CTL, val)

    rtwdev.write8_mask(R_AX_RCR, B_AX_CH_EN_MASK, 0x1)

    rx_qta = min(dle_info.c0_rx_qta, PLD_RLS_MAX_PG)
    rx_max_len = min(rx_qta * dle_info.ple_pg_size, RX_SPEC_MAX_LEN) // RX_MAX_LEN_UNIT
    rtwdev.write32_mask(R_AX_RX_FLTR_OPT, B_AX_RX_MPDU_MAX_LEN_MASK, rx_max_len)

    if rtwdev.hal.cv == CHIP_CBV:
        rtwdev.write16_mask(R_AX_DLK_PROTECT_CTL, B_AX_RX_DLK_CCA_TIME_MASK, 0)
        rtwdev.write16_set(R_AX_RCR, 1 << 12)

    rtwdev.write8_clr(R_AX_PLCP_HDR_FLTR, B_AX_VHT_SU_SIGB_CRC_CHK)
    return 0


def cmac_com_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    val = rtwdev.read32(R_AX_TX_SUB_CARRIER_VALUE)
    val = u32_replace_bits(val, 0, B_AX_TXSC_20M_MASK)
    val = u32_replace_bits(val, 0, B_AX_TXSC_40M_MASK)
    val = u32_replace_bits(val, 0, B_AX_TXSC_80M_MASK)
    rtwdev.write32(R_AX_TX_SUB_CARRIER_VALUE, val)
    rtwdev.write32_mask(R_AX_PTCL_RRSR1, B_AX_RRSR_RATE_EN_MASK, RRSR_OFDM_CCK_EN)
    return 0


def ptcl_init_ax(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    rtwdev.write8_set(R_AX_PTCL_COMMON_SETTING_0, B_AX_CMAC_TX_MODE_0 | B_AX_CMAC_TX_MODE_1)
    rtwdev.write8_clr(R_AX_PTCL_COMMON_SETTING_0,
                      B_AX_PTCL_TRIGGER_SS_EN_0 | B_AX_PTCL_TRIGGER_SS_EN_1 | B_AX_PTCL_TRIGGER_SS_EN_UL)
    rtwdev.write8_mask(R_AX_PTCLRPT_FULL_HDL, B_AX_SPE_RPT_PATH_MASK, FWD_TO_WLCPU)
    rtwdev.write32_mask(R_AX_AGG_LEN_VHT_0, B_AX_AMPDU_MAX_LEN_VHT_MASK, 0x3FF80)
    return 0


def cmac_init_ax(rtwdev: rtw89_dev) -> int:
    """CMAC0 only, as cmac_func_en_ax. No cmac_dma_init_ax: it returns at once on the 8852A (mac.c:3080)."""
    ret = scheduler_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 SCH init %d", ret)
        return ret
    ret = addr_cam_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 ADDR_CAM reset %d", ret)
        return ret
    ret = rx_fltr_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 RX filter init %d", ret)
        return ret
    ret = cca_ctrl_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 CCA CTRL init %d", ret)
        return ret
    nav_ctrl_init_ax(rtwdev)
    ret = spatial_reuse_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 Spatial Reuse init %d", ret)
        return ret
    ret = tmac_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 TMAC init %d", ret)
        return ret
    ret = trxptcl_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 TRXPTCL init %d", ret)
        return ret
    ret = rmac_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 RMAC init %d", ret)
        return ret
    ret = cmac_com_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 Com init %d", ret)
        return ret
    ret = ptcl_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 PTCL init %d", ret)
    return ret


def rtw89_wdrls_imr_enable(rtwdev: rtw89_dev) -> None:
    rtwdev.write32_clr(R_AX_WDRLS_ERR_IMR, B_AX_WDRLS_IMR_EN_CLR)
    rtwdev.write32_set(R_AX_WDRLS_ERR_IMR, rtwdev.chip.imr_info.wdrls_imr_set)


def rtw89_wsec_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_set(imr.wsec_imr_reg, imr.wsec_imr_set)


def rtw89_mpdu_trx_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(R_AX_MPDU_TX_ERR_IMR,
                       B_AX_TX_GET_ERRPKTID_INT_EN | B_AX_TX_NXT_ERRPKTID_INT_EN | B_AX_TX_MPDU_SIZE_ZERO_INT_EN
                       | B_AX_TX_OFFSET_ERR_INT_EN | B_AX_TX_HDR3_SIZE_ERR_INT_EN)
    rtwdev.write32_set(R_AX_MPDU_TX_ERR_IMR, imr.mpdu_tx_imr_set)
    rtwdev.write32_clr(R_AX_MPDU_RX_ERR_IMR,
                       B_AX_GETPKTID_ERR_INT_EN | B_AX_MHDRLEN_ERR_INT_EN | B_AX_RPT_ERR_INT_EN)
    rtwdev.write32_set(R_AX_MPDU_RX_ERR_IMR, imr.mpdu_rx_imr_set)


def rtw89_sta_sch_imr_enable(rtwdev: rtw89_dev) -> None:
    rtwdev.write32_clr(R_AX_STA_SCHEDULER_ERR_IMR,
                       B_AX_SEARCH_HANG_TIMEOUT_INT_EN | B_AX_RPT_HANG_TIMEOUT_INT_EN | B_AX_PLE_B_PKTID_ERR_INT_EN)
    rtwdev.write32_set(R_AX_STA_SCHEDULER_ERR_IMR, rtwdev.chip.imr_info.sta_sch_imr_set)


def rtw89_txpktctl_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(imr.txpktctl_imr_b0_reg, imr.txpktctl_imr_b0_clr)
    rtwdev.write32_set(imr.txpktctl_imr_b0_reg, imr.txpktctl_imr_b0_set)
    rtwdev.write32_clr(imr.txpktctl_imr_b1_reg, imr.txpktctl_imr_b1_clr)
    rtwdev.write32_set(imr.txpktctl_imr_b1_reg, imr.txpktctl_imr_b1_set)


def rtw89_wde_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(R_AX_WDE_ERR_IMR, imr.wde_imr_clr)
    rtwdev.write32_set(R_AX_WDE_ERR_IMR, imr.wde_imr_set)


def rtw89_ple_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(R_AX_PLE_ERR_IMR, imr.ple_imr_clr)
    rtwdev.write32_set(R_AX_PLE_ERR_IMR, imr.ple_imr_set)


def rtw89_pktin_imr_enable(rtwdev: rtw89_dev) -> None:
    rtwdev.write32_set(R_AX_PKTIN_ERR_IMR, B_AX_PKTIN_GETPKTID_ERR_INT_EN)


def rtw89_dispatcher_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(R_AX_HOST_DISPATCHER_ERR_IMR, imr.host_disp_imr_clr)
    rtwdev.write32_set(R_AX_HOST_DISPATCHER_ERR_IMR, imr.host_disp_imr_set)
    rtwdev.write32_clr(R_AX_CPU_DISPATCHER_ERR_IMR, imr.cpu_disp_imr_clr)
    rtwdev.write32_set(R_AX_CPU_DISPATCHER_ERR_IMR, imr.cpu_disp_imr_set)
    rtwdev.write32_clr(R_AX_OTHER_DISPATCHER_ERR_IMR, imr.other_disp_imr_clr)
    rtwdev.write32_set(R_AX_OTHER_DISPATCHER_ERR_IMR, imr.other_disp_imr_set)


def rtw89_cpuio_imr_enable(rtwdev: rtw89_dev) -> None:
    rtwdev.write32_clr(R_AX_CPUIO_ERR_IMR, B_AX_CPUIO_IMR_CLR)
    rtwdev.write32_set(R_AX_CPUIO_ERR_IMR, B_AX_CPUIO_IMR_SET)


def rtw89_bbrpt_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_set(imr.bbrpt_com_err_imr_reg, B_AX_BBRPT_COM_NULL_PLPKTID_ERR_INT_EN)
    rtwdev.write32_clr(imr.bbrpt_chinfo_err_imr_reg, B_AX_BBRPT_CHINFO_IMR_CLR)
    rtwdev.write32_set(imr.bbrpt_chinfo_err_imr_reg, imr.bbrpt_err_imr_set)
    rtwdev.write32_set(imr.bbrpt_dfs_err_imr_reg, B_AX_BBRPT_DFS_TO_ERR_INT_EN)
    rtwdev.write32_set(R_AX_LA_ERRFLAG, B_AX_LA_IMR_DATA_LOSS_ERR)


def rtw89_scheduler_imr_enable(rtwdev: rtw89_dev) -> None:
    rtwdev.write32_clr(R_AX_SCHEDULE_ERR_IMR, B_AX_SORT_NON_IDLE_ERR_INT_EN | B_AX_FSM_TIMEOUT_ERR_INT_EN)
    rtwdev.write32_set(R_AX_SCHEDULE_ERR_IMR, B_AX_FSM_TIMEOUT_ERR_INT_EN)


def rtw89_ptcl_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(R_AX_PTCL_IMR0, imr.ptcl_imr_clr)
    rtwdev.write32_set(R_AX_PTCL_IMR0, imr.ptcl_imr_set)


def rtw89_cdma_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(imr.cdma_imr_0_reg, imr.cdma_imr_0_clr)
    rtwdev.write32_set(imr.cdma_imr_0_reg, imr.cdma_imr_0_set)


def rtw89_phy_intf_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(imr.phy_intf_imr_reg, imr.phy_intf_imr_clr)
    rtwdev.write32_set(imr.phy_intf_imr_reg, imr.phy_intf_imr_set)


def rtw89_rmac_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(imr.rmac_imr_reg, imr.rmac_imr_clr)
    rtwdev.write32_set(imr.rmac_imr_reg, imr.rmac_imr_set)


def rtw89_tmac_imr_enable(rtwdev: rtw89_dev) -> None:
    imr = rtwdev.chip.imr_info
    rtwdev.write32_clr(imr.tmac_imr_reg, imr.tmac_imr_clr)
    rtwdev.write32_set(imr.tmac_imr_reg, imr.tmac_imr_set)


def enable_imr_ax(rtwdev: rtw89_dev, sel: int) -> int:
    """CMAC0 only, as cmac_func_en_ax."""
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, sel)
    if ret:
        logger.error("MAC%d mac_idx%d is not ready", sel, RTW89_MAC_0)
        return ret
    if sel == RTW89_DMAC_SEL:
        rtw89_wdrls_imr_enable(rtwdev)
        rtw89_wsec_imr_enable(rtwdev)
        rtw89_mpdu_trx_imr_enable(rtwdev)
        rtw89_sta_sch_imr_enable(rtwdev)
        rtw89_txpktctl_imr_enable(rtwdev)
        rtw89_wde_imr_enable(rtwdev)
        rtw89_ple_imr_enable(rtwdev)
        rtw89_pktin_imr_enable(rtwdev)
        rtw89_dispatcher_imr_enable(rtwdev)
        rtw89_cpuio_imr_enable(rtwdev)
        rtw89_bbrpt_imr_enable(rtwdev)
    else:
        rtw89_scheduler_imr_enable(rtwdev)
        rtw89_ptcl_imr_enable(rtwdev)
        rtw89_cdma_imr_enable(rtwdev)
        rtw89_phy_intf_imr_enable(rtwdev)
        rtw89_rmac_imr_enable(rtwdev)
        rtw89_tmac_imr_enable(rtwdev)
    return 0


def err_imr_ctrl_ax(rtwdev: rtw89_dev) -> None:
    """No en: the C only ever passes true (mac.c:4072, ser.c:452)."""
    rtwdev.write32(R_AX_DMAC_ERR_IMR, DMAC_ERR_IMR_EN)
    rtwdev.write32(R_AX_CMAC_ERR_IMR, CMAC0_ERR_IMR_EN)
    if rtwdev.mac.dle_info.c1_rx_qta:
        rtwdev.write32(R_AX_CMAC_ERR_IMR_C1, CMAC1_ERR_IMR_EN)


def set_host_rpr_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.write32_mask(R_AX_WDRLS_CFG, B_AX_WDRLS_MODE_MASK, RTW89_RPR_MODE_STF)
    rtwdev.write32_clr(R_AX_RLSRPT0_CFG0, B_AX_RLSRPT0_FLTR_MAP_MASK)
    rtwdev.write32_mask(R_AX_RLSRPT0_CFG1, B_AX_RLSRPT0_AGGNUM_MASK, 30)
    rtwdev.write32_mask(R_AX_RLSRPT0_CFG1, B_AX_RLSRPT0_TO_MASK, 255)


def trx_init_ax(rtwdev: rtw89_dev) -> int:
    ret = dmac_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]DMAC init %d", ret)
        return ret
    ret = cmac_init_ax(rtwdev)
    if ret:
        logger.error("[ERR]CMAC0 init %d", ret)
        return ret
    if rtw89_mac_is_qta_dbcc(rtwdev, rtwdev.mac.qta_mode):
        # dbcc_enable_ax (mac.c:3990) isn't ported: no 8852A USB quota has a second band.
        logger.error("[ERR]dbcc_enable init %d", -errno.EOPNOTSUPP)
        return -errno.EOPNOTSUPP
    ret = enable_imr_ax(rtwdev, RTW89_DMAC_SEL)
    if ret:
        logger.error("[ERR] enable DMAC IMR %d", ret)
        return ret
    ret = enable_imr_ax(rtwdev, RTW89_CMAC_SEL)
    if ret:
        logger.error("[ERR] to enable CMAC0 IMR %d", ret)
        return ret
    err_imr_ctrl_ax(rtwdev)
    set_host_rpr_ax(rtwdev)
    return 0


def rtw89_mac_enable_bb_rf(rtwdev: rtw89_dev) -> None:
    rtwdev.write8_set(R_AX_SYS_FUNC_EN, B_AX_FEN_BBRSTB | B_AX_FEN_BB_GLB_RSTN)
    rtwdev.write32_set(R_AX_WLRF_CTRL, B_AX_WLRF1_CTRL_7 | B_AX_WLRF1_CTRL_1 | B_AX_WLRF_CTRL_7 | B_AX_WLRF_CTRL_1)
    rtwdev.write8_set(R_AX_PHYREG_SET, PHYREG_SET_ALL_CYCLE)


def rtw89_mac_disable_bb_rf(rtwdev: rtw89_dev) -> None:
    rtwdev.write8_clr(R_AX_SYS_FUNC_EN, B_AX_FEN_BBRSTB | B_AX_FEN_BB_GLB_RSTN)
    rtwdev.write32_clr(R_AX_WLRF_CTRL, B_AX_WLRF1_CTRL_7 | B_AX_WLRF1_CTRL_1 | B_AX_WLRF_CTRL_7 | B_AX_WLRF_CTRL_1)
    rtwdev.write8_clr(R_AX_PHYREG_SET, PHYREG_SET_ALL_CYCLE)


def rtw89_chip_reset_bb_rf(rtwdev: rtw89_dev) -> None:
    rtw89_mac_disable_bb_rf(rtwdev)
    rtw89_mac_enable_bb_rf(rtwdev)


def rtw89_mac_get_txpwr_cr_ax(rtwdev: rtw89_dev, addr: int) -> Optional[int]:
    """None where the C returns false. addr is the PHY 0 register: the 8852A has no DBCC (core.c:7095)."""
    if addr < R_AX_PWR_RATE_CTRL or addr > CMAC1_END_ADDR_AX:
        logger.error("[TXPWR] addr=0x%x exceed txpwr cr", addr)
    elif addr >= CMAC1_START_ADDR_AX and rtwdev.mac.qta_mode == RTW89_QTA_SCC:
        logger.error("[TXPWR] addr=0x%x but hw not enable", addr)
    else:
        return addr
    logger.error("[TXPWR] check txpwr cr 0x%x(phy%d) fail", addr, RTW89_PHY_0)
    return None


def rtw89_mac_txpwr_read32(rtwdev: rtw89_dev, reg_base: int) -> Optional[int]:
    """None where the C returns -EINVAL."""
    cr = rtw89_mac_get_txpwr_cr_ax(rtwdev, reg_base)
    if cr is None:
        return None
    return rtwdev.read32(cr)


def rtw89_mac_txpwr_write32(rtwdev: rtw89_dev, reg_base: int, val: int) -> int:
    cr = rtw89_mac_get_txpwr_cr_ax(rtwdev, reg_base)
    if cr is None:
        return -errno.EINVAL
    rtwdev.write32(cr, val)
    return 0


def rtw89_mac_txpwr_write32_mask(rtwdev: rtw89_dev, reg_base: int, mask: int, val: int) -> int:
    cr = rtw89_mac_get_txpwr_cr_ax(rtwdev, reg_base)
    if cr is None:
        return -errno.EINVAL
    rtwdev.write32_mask(cr, mask, val)
    return 0


def rtw89_mac_dmac_tbl_init(rtwdev: rtw89_dev, macid: int) -> None:
    if rtwdev.fw.sec.secure_boot:
        return
    for i in range(4):
        rtwdev.write32(R_AX_FILTER_MODEL_ADDR, DMAC_TBL_BASE_ADDR + (macid << 4) + (i << 2))
        rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY, 0)


def rtw89_mac_cmac_tbl_init(rtwdev: rtw89_dev, macid: int) -> None:
    if rtwdev.fw.sec.secure_boot:
        return
    rtwdev.write32(R_AX_FILTER_MODEL_ADDR, CMAC_TBL_BASE_ADDR + macid * CCTL_INFO_SIZE)
    rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY, 0x4)
    rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY + 4, 0x400A0004)
    rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY + 8, 0)
    rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY + 12, 0)
    rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY + 16, 0)
    rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY + 20, 0xE43000B)
    rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY + 24, 0)
    rtwdev.write32(R_AX_INDIR_ACCESS_ENTRY + 28, 0xB8109)


def rtw89_mac_set_macid_pause(rtwdev: rtw89_dev, macid: int, pause: bool) -> int:
    """No RTW89_FLAG_CHANGING_INTERFACE: wifit3 never changes an interface's type."""
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    rtw89_fw_h2c_macid_pause(rtwdev, macid & 0x1F, macid >> 5, pause)
    return 0


def rtw89_mac_reg_by_port(base: int, port: int) -> int:
    """For RTW89_MAC_0: no DBCC."""
    return base + port * 0x40


def rtw89_mac_port_cfg_func_sw(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    """No rtw89_mac_bcn_drop: only for an AP."""
    port = rtwvif_link.port
    port_cfg = rtw89_mac_reg_by_port(rtw89_port_base_ax.port_cfg, port)
    tbtt_prohib = rtw89_mac_reg_by_port(rtw89_port_base_ax.tbtt_prohib, port)
    if not rtwdev.read32_mask(port_cfg, B_AX_PORT_FUNC_EN):
        return

    if port != RTW89_PORT_0:
        backup_val = rtwdev.read32(tbtt_prohib)

    rtwdev.write32_clr(tbtt_prohib, B_AX_TBTT_SETUP_MASK)
    rtwdev.write32_mask(tbtt_prohib, B_AX_TBTT_HOLD_MASK, 1)
    rtwdev.write16_clr(rtw89_mac_reg_by_port(rtw89_port_base_ax.tbtt_early, port), B_AX_TBTTERLY_MASK)
    rtwdev.write16_clr(rtw89_mac_reg_by_port(rtw89_port_base_ax.bcn_early, port), B_AX_BCNERLY_MASK)

    time.sleep(0.001)       # beacon_int + 1 ms: a monitor has no beacon interval
    rtwdev.write32_clr(port_cfg, B_AX_PORT_FUNC_EN | B_AX_BRK_SETUP)
    rtwdev.write32_set(port_cfg, B_AX_TSFTR_RST)
    rtwdev.write32(rtw89_mac_reg_by_port(rtw89_port_base_ax.bcn_cnt_tmr, port), 0)

    if port != RTW89_PORT_0:
        rtwdev.write32(tbtt_prohib, backup_val)


def rtw89_mac_port_cfg_tx_rpt(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link, en: bool) -> None:
    port_cfg = rtw89_mac_reg_by_port(rtw89_port_base_ax.port_cfg, rtwvif_link.port)
    if en:
        rtwdev.write32_set(port_cfg, B_AX_TXBCN_RPT_EN)
    else:
        rtwdev.write32_clr(port_cfg, B_AX_TXBCN_RPT_EN)


def rtw89_mac_port_cfg_rx_rpt(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link, en: bool) -> None:
    port_cfg = rtw89_mac_reg_by_port(rtw89_port_base_ax.port_cfg, rtwvif_link.port)
    if en:
        rtwdev.write32_set(port_cfg, B_AX_RXBCN_RPT_EN)
    else:
        rtwdev.write32_clr(port_cfg, B_AX_RXBCN_RPT_EN)


def rtw89_mac_port_cfg_net_type(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    rtwdev.write32_mask(rtw89_mac_reg_by_port(rtw89_port_base_ax.port_cfg, rtwvif_link.port), B_AX_NET_TYPE_MASK,
                        rtwvif_link.net_type)


def rtw89_mac_port_cfg_bcn_prct(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    port_cfg = rtw89_mac_reg_by_port(rtw89_port_base_ax.port_cfg, rtwvif_link.port)
    bits = B_AX_TBTT_PROHIB_EN | B_AX_BRK_SETUP
    if rtwvif_link.net_type != RTW89_NET_TYPE_NO_LINK:
        rtwdev.write32_set(port_cfg, bits)
    else:
        rtwdev.write32_clr(port_cfg, bits)


def rtw89_mac_port_cfg_rx_sw(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    port_cfg = rtw89_mac_reg_by_port(rtw89_port_base_ax.port_cfg, rtwvif_link.port)
    if rtwvif_link.net_type in (RTW89_NET_TYPE_INFRA, RTW89_NET_TYPE_AD_HOC):
        rtwdev.write32_set(port_cfg, B_AX_RX_BSSID_FIT_EN)
    else:
        rtwdev.write32_clr(port_cfg, B_AX_RX_BSSID_FIT_EN)


def rtw89_mac_port_cfg_rx_sync_by_nettype(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    """With rtw89_mac_port_cfg_rx_sync."""
    port_cfg = rtw89_mac_reg_by_port(rtw89_port_base_ax.port_cfg, rtwvif_link.port)
    if rtwvif_link.net_type in (RTW89_NET_TYPE_INFRA, RTW89_NET_TYPE_AD_HOC):
        rtwdev.write32_set(port_cfg, B_AX_TSF_UDT_EN)
    else:
        rtwdev.write32_clr(port_cfg, B_AX_TSF_UDT_EN)


def rtw89_mac_port_cfg_tx_sw_by_nettype(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    """With rtw89_mac_port_cfg_tx_sw."""
    port_cfg = rtw89_mac_reg_by_port(rtw89_port_base_ax.port_cfg, rtwvif_link.port)
    if rtwvif_link.net_type in (RTW89_NET_TYPE_AP_MODE, RTW89_NET_TYPE_AD_HOC):
        rtwdev.write32_set(port_cfg, B_AX_BCNTX_EN)
    else:
        rtwdev.write32_clr(port_cfg, B_AX_BCNTX_EN)


def rtw89_mac_port_cfg_bcn_intv(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    rtwdev.write32_mask(rtw89_mac_reg_by_port(rtw89_port_base_ax.bcn_space, rtwvif_link.port), B_AX_BCN_SPACE_MASK,
                        BCN_INTERVAL)


def rtw89_mac_port_cfg_hiq_win(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    win = 16 if rtwvif_link.net_type == RTW89_NET_TYPE_AP_MODE else 0
    rtwdev.write8(rtw89_port_base_ax.hiq_win[rtwvif_link.port], win)


def rtw89_mac_port_cfg_hiq_dtim(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    """The DTIM period is 0 without a BSS."""
    rtwdev.write8_set(rtw89_port_base_ax.md_tsft, B_AX_UPD_HGQMD | B_AX_UPD_TIMIE)
    rtwdev.write16_mask(rtw89_mac_reg_by_port(rtw89_port_base_ax.dtim_ctrl, rtwvif_link.port), B_AX_DTIM_NUM_MASK, 0)


def rtw89_mac_port_cfg_hiq_drop(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    val = rtwdev.read32(rtw89_port_base_ax.mbssid_drop)
    val &= ~u32_encode_bits(1 << rtwvif_link.port, B_AX_PORT_DROP_4_0_MASK)
    if rtwvif_link.port == RTW89_PORT_0:
        val &= ~1
    rtwdev.write32(rtw89_port_base_ax.mbssid_drop, val)


def rtw89_mac_port_cfg_bcn_setup_time(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    rtwdev.write32_mask(rtw89_mac_reg_by_port(rtw89_port_base_ax.tbtt_prohib, rtwvif_link.port), B_AX_TBTT_SETUP_MASK,
                        BCN_SETUP_DEF)


def rtw89_mac_port_cfg_bcn_hold_time(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    rtwdev.write32_mask(rtw89_mac_reg_by_port(rtw89_port_base_ax.tbtt_prohib, rtwvif_link.port), B_AX_TBTT_HOLD_MASK,
                        BCN_HOLD_DEF)


def rtw89_mac_port_cfg_bcn_mask_area(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    rtwdev.write32_mask(rtw89_mac_reg_by_port(rtw89_port_base_ax.bcn_area, rtwvif_link.port), B_AX_BCN_MSK_AREA_MASK,
                        BCN_MASK_DEF)


def rtw89_mac_port_cfg_tbtt_early(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    rtwdev.write16_mask(rtw89_mac_reg_by_port(rtw89_port_base_ax.tbtt_early, rtwvif_link.port), B_AX_TBTTERLY_MASK,
                        TBTT_ERLY_DEF)


def rtw89_mac_port_cfg_tbtt_agg(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    rtwdev.write16_mask(rtw89_mac_reg_by_port(rtw89_port_base_ax.tbtt_agg, rtwvif_link.port), B_AX_TBTT_AGG_NUM_MASK,
                        TBTT_AGG_DEF)


def rtw89_mac_port_cfg_bss_color(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    """The BSS colour is 0 without a BSS."""
    masks = (B_AX_BSS_COLOB_AX_PORT_0_MASK, B_AX_BSS_COLOB_AX_PORT_1_MASK, B_AX_BSS_COLOB_AX_PORT_2_MASK,
             B_AX_BSS_COLOB_AX_PORT_3_MASK, B_AX_BSS_COLOB_AX_PORT_4_MASK)
    port = rtwvif_link.port
    reg = rtw89_port_base_ax.bss_color + 4 if port >= 4 else rtw89_port_base_ax.bss_color
    rtwdev.write32_mask(reg, masks[port], 0)


def rtw89_mac_port_cfg_mbssid(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    if rtwvif_link.net_type == RTW89_NET_TYPE_AP_MODE:
        return
    if rtwvif_link.port == RTW89_PORT_0:
        rtwdev.write32_clr(rtw89_port_base_ax.mbssid, B_AX_P0MB_ALL_MASK)


def rtw89_mac_port_cfg_func_en(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link, enable: bool) -> None:
    port_cfg = rtw89_mac_reg_by_port(rtw89_port_base_ax.port_cfg, rtwvif_link.port)
    if enable:
        rtwdev.write32_set(port_cfg, B_AX_PORT_FUNC_EN)
    else:
        rtwdev.write32_clr(port_cfg, B_AX_PORT_FUNC_EN)


def rtw89_mac_port_cfg_bcn_early(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    rtwdev.write32_mask(rtw89_mac_reg_by_port(rtw89_port_base_ax.bcn_early, rtwvif_link.port), B_AX_BCNERLY_MASK,
                        BCN_ERLY_DEF)


def rtw89_mac_port_cfg_bcn_psr_rpt(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> None:
    """The BSSID index is 0 without a BSS."""
    rtwdev.write32_mask(rtw89_port_base_ax.bcn_psr_rpt + rtwvif_link.port * 4, B_AX_BCAID_P0_MASK, 0)


def rtw89_mac_port_update(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> int:
    """No rtw89_mac_port_tsf_resync_all: it returns when no interface is an AP. No 20 us wait after it (mac.c:5137): the
    next USB access takes longer."""
    if rtwvif_link.port >= RTW89_PORT_NUM:
        return -errno.EINVAL
    rtw89_mac_port_cfg_func_sw(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_tx_rpt(rtwdev, rtwvif_link, False)
    rtw89_mac_port_cfg_rx_rpt(rtwdev, rtwvif_link, False)
    rtw89_mac_port_cfg_net_type(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_bcn_prct(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_rx_sw(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_rx_sync_by_nettype(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_tx_sw_by_nettype(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_bcn_intv(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_hiq_win(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_hiq_dtim(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_hiq_drop(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_bcn_setup_time(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_bcn_hold_time(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_bcn_mask_area(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_tbtt_early(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_tbtt_agg(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_bss_color(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_mbssid(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_func_en(rtwdev, rtwvif_link, True)
    rtw89_mac_port_cfg_bcn_early(rtwdev, rtwvif_link)
    rtw89_mac_port_cfg_bcn_psr_rpt(rtwdev, rtwvif_link)
    return 0


def rtw89_mac_add_vif(rtwdev: rtw89_dev, rtwvif_link: rtw89_vif_link) -> int:
    """rtw89_mac_vif_init (mac.c:5051). The 8852A has no h2c_default_dmac_tbl."""
    ret = rtw89_mac_port_update(rtwdev, rtwvif_link)
    if ret:
        return ret
    rtw89_mac_dmac_tbl_init(rtwdev, rtwvif_link.mac_id)
    rtw89_mac_cmac_tbl_init(rtwdev, rtwvif_link.mac_id)
    ret = rtw89_mac_set_macid_pause(rtwdev, rtwvif_link.mac_id, False)
    if ret:
        return ret
    ret = rtw89_fw_h2c_role_maintain(rtwdev, rtwvif_link, RTW89_ROLE_CREATE)
    if ret:
        return ret
    ret = rtw89_fw_h2c_join_info(rtwdev, rtwvif_link, True)
    if ret:
        return ret
    ret = rtw89_cam_init(rtwdev, rtwvif_link)
    if ret:
        return ret
    ret = rtw89_fw_h2c_cam(rtwdev, rtwvif_link)
    if ret:
        return ret
    return rtw89_fw_h2c_default_cmac_tbl(rtwdev, rtwvif_link)


def rtw89_mac_cfg_ppdu_status_ax(rtwdev: rtw89_dev, enable: bool) -> int:
    """For RTW89_MAC_0: no DBCC."""
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    if not enable:
        rtwdev.write32_clr(R_AX_PPDU_STAT, B_AX_PPDU_STAT_RPT_EN)
        return 0
    rtwdev.write32(R_AX_PPDU_STAT, B_AX_PPDU_STAT_RPT_EN | B_AX_APP_MAC_INFO_RPT | B_AX_APP_PLCP_HDR_RPT
                   | B_AX_PPDU_STAT_RPT_CRC32)
    rtwdev.write32_mask(R_AX_HW_RPT_FWD, B_AX_FWD_PPDU_STAT_MASK, RTW89_PRPT_DEST_HOST)
    return 0


def rtw8852a_set_channel_mac(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    """RTW89_CHANNEL_WIDTH_20 only."""
    rtwdev.write8_clr(R_AX_WMAC_RFMOD, B_AX_WMAC_RFMOD_MASK)
    rtwdev.write32(R_AX_TX_SUB_CARRIER_VALUE, 0)

    if chan.channel > 14:
        rtwdev.write8_set(R_AX_TXRATE_CHK, B_AX_CHECK_CCK_EN | B_AX_RTS_LIMIT_IN_OFDM6)
    else:
        rtwdev.write8_clr(R_AX_TXRATE_CHK, B_AX_CHECK_CCK_EN | B_AX_RTS_LIMIT_IN_OFDM6)


def rtw89_mac_update_rts_threshold(rtwdev: rtw89_dev) -> None:
    """For RTW89_MAC_0: no DBCC. wiphy->rts_threshold is (u32)-1 until a user sets one."""
    time_th = min(MAC_AX_TIME_TH_DEF >> MAC_AX_TIME_TH_SH, MAC_AX_TIME_TH_MAX)
    len_th = min(MAC_AX_LEN_TH_DEF >> MAC_AX_LEN_TH_SH, MAC_AX_LEN_TH_MAX)
    rtwdev.write16_mask(R_AX_AGG_LEN_HT_0, B_AX_RTS_TXTIME_TH_MASK, time_th)
    rtwdev.write16_mask(R_AX_AGG_LEN_HT_0, B_AX_RTS_LEN_TH_MASK, len_th)


def dle_is_txq_empty(val32: int) -> bool:
    """val32: R_AX_DLE_EMPTY0, which the C reads in here."""
    msk32 = (B_AX_WDE_EMPTY_QUE_CMAC0_ALL_AC | B_AX_WDE_EMPTY_QUE_CMAC0_MBH | B_AX_WDE_EMPTY_QUE_CMAC1_MBH
             | B_AX_WDE_EMPTY_QUE_CMAC0_WMM0 | B_AX_WDE_EMPTY_QUE_CMAC0_WMM1 | B_AX_WDE_EMPTY_QUE_OTHERS
             | B_AX_PLE_EMPTY_QUE_DMAC_MPDU_TX | B_AX_PLE_EMPTY_QTA_DMAC_H2C | B_AX_PLE_EMPTY_QUE_DMAC_SEC_TX
             | B_AX_WDE_EMPTY_QUE_DMAC_PKTIN | B_AX_WDE_EMPTY_QTA_DMAC_HIF | B_AX_WDE_EMPTY_QTA_DMAC_WLAN_CPU
             | B_AX_WDE_EMPTY_QTA_DMAC_PKTIN | B_AX_WDE_EMPTY_QTA_DMAC_CPUIO | B_AX_PLE_EMPTY_QTA_DMAC_B0_TXPL
             | B_AX_PLE_EMPTY_QTA_DMAC_B1_TXPL | B_AX_PLE_EMPTY_QTA_DMAC_MPDU_TX | B_AX_PLE_EMPTY_QTA_DMAC_CPUIO
             | B_AX_WDE_EMPTY_QTA_DMAC_DATA_CPU | B_AX_PLE_EMPTY_QTA_DMAC_WLAN_CPU)
    return val32 & msk32 == msk32


def rtw89_mac_flush_txq(rtwdev: rtw89_dev) -> None:
    """For rtw89_core_stop, whose drop leaves out the timeout message. queues: the C doesn't use it."""
    if RTW89_FLAG_POWERON not in rtwdev.flags:
        return
    read_poll_timeout(lambda: rtwdev.read32(R_AX_DLE_EMPTY0), dle_is_txq_empty, 10000, 200000)


def rtw89_mac_coex_init(rtwdev: rtw89_dev) -> int:
    """pta_mode RTW89_MAC_AX_COEX_RTK_MODE and direction RTW89_MAC_AX_COEX_INNER, which rtw8852a_btc_init_cfg always
    passes (rtw8852a.c:1897)."""
    rtwdev.write8_set(R_AX_GPIO_MUXCFG, B_AX_ENBT)
    rtwdev.write8_set(R_AX_BTC_FUNC_EN, B_AX_PTA_WL_TX_EN)
    rtwdev.write8_set(R_AX_BT_COEX_CFG_2 + 1, B_AX_GNT_BT_POLARITY >> 8)
    rtwdev.write8_set(R_AX_CSR_MODE, B_AX_STATIS_BT_EN | B_AX_WL_ACT_MSK)
    rtwdev.write8_set(R_AX_CSR_MODE + 2, B_AX_BT_CNT_RST >> 16)
    rtwdev.write8_clr(R_AX_TRXPTCL_RESP_0 + 3, B_AX_RSP_CHK_BTCCA >> 24)

    val16 = rtwdev.read16(R_AX_CCA_CFG_0)
    rtwdev.write16(R_AX_CCA_CFG_0, (val16 | B_AX_BTCCA_EN) & ~B_AX_BTCCA_BRK_TXOP_EN)

    ret, val32 = rtw89_mac_read_lte(rtwdev, R_AX_LTE_SW_CFG_2)
    if ret:
        logger.error("Read R_AX_LTE_SW_CFG_2 fail!")
        return ret
    ret = rtw89_mac_write_lte(rtwdev, R_AX_LTE_SW_CFG_2, val32 & B_AX_WL_RX_CTRL)
    if ret:
        logger.error("Write R_AX_LTE_SW_CFG_2 fail!")
        return ret

    val = rtwdev.read8(R_AX_GPIO_MUXCFG)
    rtwdev.write8(R_AX_GPIO_MUXCFG, u32_replace_bits(val, MAC_AX_BT_MODE_0_3, B_AX_BTMODE_MASK))
    val = rtwdev.read8(R_AX_TDMA_MODE)
    rtwdev.write8(R_AX_TDMA_MODE, val | B_AX_RTK_BT_ENABLE)
    val = rtwdev.read8(R_AX_BT_COEX_CFG_5)
    rtwdev.write8(R_AX_BT_COEX_CFG_5, u32_replace_bits(val, MAC_AX_RTK_RATE, B_AX_BT_RPT_SAMPLE_RATE_MASK))

    val = rtwdev.read8(R_AX_GPIO_MUXCFG + 1)
    rtwdev.write8(R_AX_GPIO_MUXCFG + 1, (val & ~(1 << 2)) | 1 << 1)
    return 0


class rtw89_mac_ax_gnt(NamedTuple):
    gnt_bt_sw_en: bool
    gnt_bt: bool
    gnt_wl_sw_en: bool
    gnt_wl: bool


def rtw89_mac_cfg_gnt(rtwdev: rtw89_dev, band: tuple[rtw89_mac_ax_gnt, rtw89_mac_ax_gnt]) -> int:
    """band: that member of struct rtw89_mac_ax_coex_gnt; the 8852A doesn't use its other one, bt."""
    val = 0
    if band[0].gnt_bt:
        val |= B_AX_GNT_BT_RFC_S0_SW_VAL | B_AX_GNT_BT_BB_S0_SW_VAL
    if band[0].gnt_bt_sw_en:
        val |= B_AX_GNT_BT_RFC_S0_SW_CTRL | B_AX_GNT_BT_BB_S0_SW_CTRL
    if band[0].gnt_wl:
        val |= B_AX_GNT_WL_RFC_S0_SW_VAL | B_AX_GNT_WL_BB_S0_SW_VAL
    if band[0].gnt_wl_sw_en:
        val |= B_AX_GNT_WL_RFC_S0_SW_CTRL | B_AX_GNT_WL_BB_S0_SW_CTRL
    if band[1].gnt_bt:
        val |= B_AX_GNT_BT_RFC_S1_SW_VAL | B_AX_GNT_BT_BB_S1_SW_VAL
    if band[1].gnt_bt_sw_en:
        val |= B_AX_GNT_BT_RFC_S1_SW_CTRL | B_AX_GNT_BT_BB_S1_SW_CTRL
    if band[1].gnt_wl:
        val |= B_AX_GNT_WL_RFC_S1_SW_VAL | B_AX_GNT_WL_BB_S1_SW_VAL
    if band[1].gnt_wl_sw_en:
        val |= B_AX_GNT_WL_RFC_S1_SW_CTRL | B_AX_GNT_WL_BB_S1_SW_CTRL
    ret = rtw89_mac_write_lte(rtwdev, R_AX_LTE_SW_CFG_1, val)
    if ret:
        logger.error("Write LTE fail!")
    return ret


def rtw89_mac_cfg_plt_ax(rtwdev: rtw89_dev, tx: int, rx: int) -> int:
    """No plt->band: always RTW89_MAC_0 without DBCC."""
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_CMAC_SEL)
    if ret:
        return ret
    rtwdev.write16(R_AX_BT_PLT, (
        (B_AX_TX_PLT_GNT_LTE_RX if tx & RTW89_MAC_AX_PLT_LTE_RX else 0)
        | (B_AX_TX_PLT_GNT_BT_TX if tx & RTW89_MAC_AX_PLT_GNT_BT_TX else 0)
        | (B_AX_TX_PLT_GNT_BT_RX if tx & RTW89_MAC_AX_PLT_GNT_BT_RX else 0)
        | (B_AX_TX_PLT_GNT_WL if tx & RTW89_MAC_AX_PLT_GNT_WL else 0)
        | (B_AX_RX_PLT_GNT_LTE_RX if rx & RTW89_MAC_AX_PLT_LTE_RX else 0)
        | (B_AX_RX_PLT_GNT_BT_TX if rx & RTW89_MAC_AX_PLT_GNT_BT_TX else 0)
        | (B_AX_RX_PLT_GNT_BT_RX if rx & RTW89_MAC_AX_PLT_GNT_BT_RX else 0)
        | (B_AX_RX_PLT_GNT_WL if rx & RTW89_MAC_AX_PLT_GNT_WL else 0)
        | B_AX_PLT_EN))
    return 0


def rtw89_mac_cfg_sb(rtwdev: rtw89_dev, val: int) -> None:
    reg = rtwdev.chip.btc_sb.n[0].cfg
    fw_sb = u32_get_bits(rtwdev.read32(reg), B_MAC_AX_SB_FW_MASK) & ~B_MAC_AX_BTGS1_NOTIFY
    if RTW89_FLAG_POWERON not in rtwdev.flags:
        fw_sb |= MAC_AX_NOTIFY_PWR_MAJOR
    else:
        fw_sb |= MAC_AX_NOTIFY_TP_MAJOR
    rtwdev.write32(reg, B_AX_TOGGLE | u32_encode_bits(val, B_MAC_AX_SB_DRV_MASK)
                   | u32_encode_bits(fw_sb, B_MAC_AX_SB_FW_MASK))
    time.sleep(0.001)       # avoid BT FW loss information


def rtw89_mac_cfg_ctrl_path(rtwdev: rtw89_dev, wl: bool) -> None:
    val = rtwdev.read8(R_AX_SYS_SDIO_CTRL + 3)
    rtwdev.write8(R_AX_SYS_SDIO_CTRL + 3, val | 1 << 2 if wl else val & ~(1 << 2))


def rtw89_mac_get_ctrl_path(rtwdev: rtw89_dev) -> bool:
    return bool(rtwdev.read8_mask(R_AX_SYS_SDIO_CTRL + 3, B_AX_LTE_MUX_CTRL_PATH >> 24))


def rtw89_mac_init(rtwdev: rtw89_dev) -> int:
    """A failure up to trx_init_ax powers the MAC off; nothing after it can fail. No rtw89_mac_feat_init: it returns at
    once for the 8852A's bacam_ver (mac.c:4095). No rtw89_fw_send_all_early_h2c: only debugfs fills early_h2c_list
    (debug.c:3671)."""
    ret = rtw89_mac_partial_init(rtwdev)
    if ret:
        rtw89_mac_pwr_off(rtwdev)
        return ret
    rtw89_mac_enable_bb_rf(rtwdev)
    sys_init_ax(rtwdev)
    ret = trx_init_ax(rtwdev)
    if ret:
        rtw89_mac_pwr_off(rtwdev)
        return ret
    rtwdev.ops_mac_post_init()
    rtw89_fw_h2c_set_ofld_cfg(rtwdev)
    return 0


def rtw89_mac_c2h_log(rtwdev: rtw89_dev, c2h: bytes, attr: rtw89_fw_c2h_attr) -> None:
    rtw89_fw_log_dump(rtwdev, c2h, attr.len)


# class -> func -> handler. A dummy where the C's handler is empty, only prints, or serves what wifit3 doesn't have:
# scan and packet offload, beaconing, MCC, MLO, TX status, WoWLAN, power save. DONE_ACK only ends the waits of their
# H2Cs.
rtw89_mac_c2h_handlers: dict[int, dict[int, Callable[[rtw89_dev, bytes, rtw89_fw_c2h_attr], None]]] = {
    RTW89_MAC_C2H_CLASS_INFO: {
        RTW89_MAC_C2H_FUNC_C2H_LOG: rtw89_mac_c2h_log,
        **dict.fromkeys((
            RTW89_MAC_C2H_FUNC_REC_ACK, RTW89_MAC_C2H_FUNC_DONE_ACK, RTW89_MAC_C2H_FUNC_BCN_CNT,
            RTW89_MAC_C2H_FUNC_BCN_UPD_DONE,
        ), rtw89_fw_c2h_dummy_handler),
    },
    RTW89_MAC_C2H_CLASS_OFLD: dict.fromkeys((
        RTW89_MAC_C2H_FUNC_PKT_OFLD_RSP, RTW89_MAC_C2H_FUNC_BCN_RESEND, RTW89_MAC_C2H_FUNC_MACID_PAUSE,
        RTW89_MAC_C2H_FUNC_SCANOFLD_RSP, RTW89_MAC_C2H_FUNC_TX_DUTY_RPT, RTW89_MAC_C2H_FUNC_TSF32_TOGL_RPT,
        RTW89_MAC_C2H_FUNC_BCNFLTR_RPT,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_MCC: dict.fromkeys((
        RTW89_MAC_C2H_FUNC_MCC_RCV_ACK, RTW89_MAC_C2H_FUNC_MCC_REQ_ACK, RTW89_MAC_C2H_FUNC_MCC_TSF_RPT,
        RTW89_MAC_C2H_FUNC_MCC_STATUS_RPT,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_MISC: dict.fromkeys((RTW89_MAC_C2H_FUNC_TX_REPORT,), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_MLO: dict.fromkeys((RTW89_MAC_C2H_FUNC_MLO_LINK_CFG_STAT,), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_MRC: dict.fromkeys((
        RTW89_MAC_C2H_FUNC_MRC_TSF_RPT, RTW89_MAC_C2H_FUNC_MRC_STATUS_RPT,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_WOW: dict.fromkeys((RTW89_MAC_C2H_FUNC_AOAC_REPORT,), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_AP: dict.fromkeys((RTW89_MAC_C2H_FUNC_PWR_INT_NOTIFY,), rtw89_fw_c2h_dummy_handler),
}


def rtw89_mac_c2h_chk_atomic(class_: int, func: int) -> bool:
    """No rtw89_mac_c2h_scanofld_rsp_atomic: wifit3 has no scan offload."""
    if class_ == RTW89_MAC_C2H_CLASS_INFO:
        return func in (RTW89_MAC_C2H_FUNC_REC_ACK, RTW89_MAC_C2H_FUNC_DONE_ACK)
    if class_ == RTW89_MAC_C2H_CLASS_OFLD:
        return func == RTW89_MAC_C2H_FUNC_PKT_OFLD_RSP
    if class_ == RTW89_MAC_C2H_CLASS_AP:
        return func == RTW89_MAC_C2H_FUNC_PWR_INT_NOTIFY
    return class_ in (RTW89_MAC_C2H_CLASS_MCC, RTW89_MAC_C2H_CLASS_MISC, RTW89_MAC_C2H_CLASS_MLO,
                      RTW89_MAC_C2H_CLASS_MRC, RTW89_MAC_C2H_CLASS_WOW)


def rtw89_mac_c2h_handle(rtwdev: rtw89_dev, skb: bytes, attr: rtw89_fw_c2h_attr) -> None:
    if attr.class_ in (RTW89_MAC_C2H_CLASS_FWDBG, RTW89_MAC_C2H_CLASS_ROLE):
        return
    handler = rtw89_mac_c2h_handlers.get(attr.class_, {}).get(attr.func)
    if handler is None:
        rtw89_info_once(rtwdev, "MAC c2h class %d func %d not support", attr.class_, attr.func)
        return
    handler(rtwdev, skb, attr)
