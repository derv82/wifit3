# RTL8822BU (8822bu_dkms)

A cleanroom port of the morrownr vendor stack (`rtl88x2bu` 5.13.1). RTL8822B silicon: 2T2R,
2.4 + 5 GHz 802.11ac, HALMAC + PHYDM, Jaguar-2 phystatus, firmware-based. Its own chip-local
modules — it does NOT reuse `rtw88_base` or `rtl88xxau_base`; expect a separate HAL from the
8812au/8821au/8814au siblings.

## Status

- `verify_pcap.py` replays 5 of the 6 BT-off captures (`driver_captures/no-airmon/rtl8822bu_dkms-{t3u,t4u}-bt-off/`,
  capture-1..3) end to end: `connect()`, every `set_channel()`, `inject_frame()`, the watchdog tick and `close()`,
  plus the bulk-IN through `rx.iter_frames`. t3u capture-3 stops where the C's inject bulk-OUT lands inside a
  watchdog tick; the port's tick holds `_io_lock`, so an inject can't land there (see Deviations).
- Live on the Archer T4U v3: monitor RX on both bands, injection, hardware ACK of a spoofed MAC. 5-min A/B soaks
  against master (2026-12-12): APs 2.4/5 GHz 73/71 and 67/56 vs master's 69/66 and 65/63; ch157 beacons 9.5 and
  9.7/s vs 9.6 and 9.7/s.

## Gotchas

**2.4 GHz RX needs the wifi-only coex band notify.** `chan._wifi_only_switch_antenna`
(`hal8822b_wifi_only_switch_antenna`) sets the RX antenna mux `0xCBC[9:8]` per band (2.4 GHz = 2,
5 GHz = 1) on a band change. Without it `0xCBC[9:8]` stays 0 and every 2.4 GHz frame arrives ~15-20 dB
down; 5 GHz is unaffected.

**The first tune always switches band.** init_hw_mlme_ext starts `current_band_type` at BAND_MAX
(rtw_mlme_ext.c:1293), so `set_channel_bw` runs `switch_band` when `prev_ch` is None. `switch_band`
wires the 2.4 GHz RX path (CCK enable, RFE switch); without it the BB hears only the noise floor.

**Warm start.** `close()` powers the chip off (`rtw_dev_unload` -> `rtw_hal_deinit`), so `connect()`
normally starts cold. On a chip left powered (the app died before `close()`), `mac.power_on` finds the
power state unchanged and runs the C's off->on recovery (hal_halmac.c:2771-2779).

**No IQK in monitor mode.** IQK is FW-offloaded, and HW_VAR_DO_IQK (hal_com.c:13403-13407) is set only
from the AP/IBSS/join/CAC/TDLS paths.

**Judge RX by A/B, not by one number.** ch1 beacons/s swing 2.5-7.0 between runs of the same build;
alternate master and branch runs against a strong reference AP.

**Cleanroom.** Port only from `driver_captures/captures_rtl88x2bu/driver-source/` (HALMAC + PHYDM).
Do NOT open `chips/rtw88_base/` — reading it produces a hybrid. The shared replay engine
`scripts/porting/rtw88_pcap_replay.py` is fine (family tooling).

## Board variants (non-reference EFUSE burns)

The captured cards are the Archer T3U Plus (rfe_type 3, iFEM) and the Archer T4U v3 (rfe_type 2), both
D-cut 2T2R. The driver runs on any card matching `SUPPORTED_IDS` regardless of burn: fuse values (IDCode
validity / crystal / TX-power PG / MAC / PA-bias / thermal / regulatory / channel-plan bytes / country /
board option / BT setting / PA-LNA type bytes / USB mode switch / EFUSE VID:PID) are read at runtime. The
cut/rfe-conditional BB/AGC/RF tables are the full vendor tables resolved by the `phy_cond` walker on the
runtime `cut`/`rfe_type` (`Hal_EfuseParsePackageType` is empty on 8822B, so the package is a table
don't-care). The FEM-branched runtime functions are gated on the runtime `rfe_type`/`cut`:

- `chan._ccapar_by_rfe` — the CCA-param table (`phydm_ccapar_by_rfe_8822b`): iFEM-RFE (rfe
  3/5/12/15/16/17/19) / plain-iFEM / eFEM (rfe 1/4/6/7/11) / 2G-iFEM+5G-eFEM hybrid (rfe 2/9), + the
  eFEM 0x83c seed, the rfe-5/col-3 and cut-B 0x830 substitutions, and the rfe-16 big-jump.
- `chan._rfe_pinmux` — the per-channel RFE pin/antenna mux (`phydm_rfe_8822b`): dispatches to
  `_rfe_ifem` (rfe 0/3/5/8/10/12/13/14/16/17/19), `_rfe_efem` (rfe 1/2/6/7/9, incl. the B-cut/rfe<2
  PAPE arm), `_rfe_4_11` (rfe 4/11), `_type15_rfe` or `_type18_rfe`; any other rfe writes nothing.
- `chan._switch_band_rxhp` — the switch_band SoML RxHP arm (`config_phydm_switch_band_8822b`): the
  rfe∈{3,5,8,17} vs eFEM∈{1,6,7,9} 0x8cc/0x8d8 seed + the rfe∈{12,19} RF-0xb3 write.

`connect()` logs the detected burn once (`_log_detected_config`): rfe_type, cut, rf_type, IDCode validity,
USB mode switch, EFUSE VID:PID, raw and effective BT-coex, external PA/LNA bits, PA/LNA type nibbles and the
ODM board-type bitmap. An `rfe_type`/`cut` pair other than the two captured ones is tagged
`[untested variant]`.

`rtl8822b_read_efuse` parser checklist: `Hal_EfuseParseIDCode` (IDCode validity),
`Hal_EfuseParseEEPROMVer`, `Hal_EfuseParseTxPowerInfo`, `Hal_EfuseParseBoardType`,
`Hal_EfuseParseBTCoexistInfo`, `Hal_EfuseParseChnlPlan`, `Hal_EfuseParseXtal`,
`Hal_EfuseParseThermalMeter`, `Hal_EfuseParseAntennaDiversity` (compile-gated out in this DKMS
build), `Hal_EfuseParseCustomerID`, `Hal_DetectWoWMode` (WoWLAN-only policy, false here),
`Hal_ReadAmplifierType`, `Hal_ReadRFEType`, `Hal_EfuseParsePackageType` (empty on 8822B),
`Hal_EfuseParsePABias`, and `Hal_ReadUsbModeSwitch`. The adjacent USB VID/PID helper is decoded too.

**Untested-variant residuals** (ported, hardware-untested): rfe 1/4/6/7/9/11 CCA + pinmux, the eFEM
B-cut PAPE arm, the rfe-12/19 RF-0xb3, the rfe 15/18 pinmux and the rfe 15/16 RX AGC switch. **Not
ported**: the compile-guarded 2T3R/2T4R/smart-antenna rfe types (absent from this build). rf_type comes
from REG_SYS_CFG1 BIT_RF_TYPE_ID (`chipid.read_chip_version`), limited by the MAC-hidden report's antenna
count (`chipid.c2h_mac_hidden_rpt_hdl`) and `rtw_hal_rfpath_init`.

## Deviations from the C

The reference is morrownr/88x2bu @ fecac34 (v5.13.1-20-gbd7c7eb9d) built with `CONFIG_BT_COEXIST = n`
and loaded with `rtw_led_ctrl=0`; the verify_pcap captures are from that build.

- **Errors raise.** `set_channel` raises SetChannelError for a channel outside `SUPPORTED_CHANNELS`; the
  C returns silently (rtl8822b_phy.c:1035-1038). The C's later aborts for such a channel (RF 0xBE
  `rf_reg_be == 0xff`, phydm_hal_api8822b.c:1947-1952; `phydm_rfe_8822b` false for ch 0 / 15-35,
  :660-661) are unreachable and not ported.
- **Inject waits for the watchdog tick.** `set_channel`, `inject_frame` and the tick serialize on
  `_io_lock`; the C's `rtw_monitor_xmit_entry` (rtw_xmit.c:4871-4952) is not serialized with the cmd
  thread's `rtw_dynamic_chk_wk_hdl`, so its bulk-OUT can land mid-tick.
- **USB transfer timeouts.** Bulk-OUT waits 1000 ms and bulk-IN 200 ms; the C's async URBs have none
  (usb_ops_linux.c:567-700, 999-1075). wifit3 uses synchronous transfers, which need one.
- **RX errors.** The shared RX reader stops after 5 consecutive read errors of any kind; the C counts
  continual IO errors and sets drv_stopped or surprise_removed per URB status (usb_ops_linux.c:960-990).
- **Submit -ENODEV.** After unplug, register IO, `set_channel` and `inject_frame` raise ENODEV, and a
  failed TX submit marks the device removed; the C sets drv_stopped and later TX no-ops
  (usb_ops_linux.c:676-678).
- **FW download / H2C bulk-OUT raises** on any USB error; the C's not-xmitframe completion only logs
  (rtl8822bu_halmac.c:24-55).
- **BT-coex fuse.** `bt_coexist` is always False; the C clears `EEPROMBluetoothCoexist` only for
  hci_type 1..3 (rtl8822b_ops.c:683-689). Every reader of it is CONFIG_BT_COEXIST-gated
  (rtl8822b_halinit.c:314, rtl8822b_ops.c:737), so the BT-off build behaves the same.
- **EFUSE read / parse failure fails bring-up.** The port raises on the read_hw_efuse poll cap
  (halmac_efuse_88xx.c:1114-1121) and the eeprom_parser bound checks (:1262-1275); the C logs and
  continues with a 0xFF map (rtw_efuse.c:3243-3246).
- **Non-8822B chip IDs fail bring-up.** get_chip_info accepts the 8821C/8814B/8197F/8822C/8812F IDs as the
  C does (halmac_api.c:517-543); with only the 8822B HALMAC API built, the C then calls through a NULL api
  (halmac_init_88xx.c:386-405, halmac_api.c:179-239, hal_halmac.c:1260). `connect()` raises there instead.
- **A/B cut: 5 GHz only, starts on channel 149.** rtl8822b_init_misc (rtl8822b_halinit.c:227-246) writes
  wireless_mode 5G and channel 149 to registrypriv at ifup, after probe already read them (cur_channel
  rtw_mlme_ext.c:1353, channel set os_intfs.c:3044 -> rtw_chplan.c:416-419, wiphy bands
  ioctl_cfg80211.c:9934-9945), so the C still offers 2.4 GHz and tunes channel 1. wifit3 applies them: `connect()`
  sets `SUPPORTED_CHANNELS` to 5 GHz + DFS and ends on channel 149. The stbc_cap change has no register write.
  Both captured cards are D-cut.
- **C2H packets in RX are dropped.** The C dispatches them (rtl8822bu_recv.c:137-142 ->
  rtl8822b_c2h_handler_no_io, rtl8822b_cmd.c:518-689). Nothing the port sends asks the FW for one; unasked,
  the FW sends only debug prints. The CCX report needs SPE_RPT in the TX descriptor (see "No TX status").
- **No TX status.** `inject_frame` is fire-and-forget. The C reports a frame's TX result in the CCX C2H
  (C2H_EXTEND / C2H_SUB_CMD_ID_CCX_RPT, rtl8822b_cmd.c:583-588 -> c2h_ccx_rpt :381-395 -> rtw_ack_tx_done,
  rtw_xmit.c:6666), which dump_mgntframe_and_wait_ack_timeout waits on (rtw_mlme_ext.c:7858-7894). Porting that
  C2H path would give a blocking `inject_frame` that returns the TX result.
- **FW download guards.** The POWER_STATE_INVALID and send_general_info preconditions
  (halmac_fw_88xx.c:124-125, 1052-1067) are not ported; bring-up order makes them unreachable.
- **Cycle-1 rsvd_boundary.** `cold_bringup` takes it right after the FW download; the C sets it in
  set_trx_fifo_info inside init_mac_cfg (halmac_init_8822b.c:680). It differs only if init_mac_cfg fails.
- **TX power tracking swing index past the table.** `bb_swing_idx_ofdm` beyond the 37-entry
  `tx_scaling_table_jaguar` reads past the array in the C (halrf_8822b.c:162, 186); the port raises
  IndexError and the watchdog skips that tick.
- **STA opmode skipped** (verify_pcap waiver STA_OPMODE). `rtw_hal_init_opmode`'s station setup
  (hal_intf.c:622 -> rtl8822b_ops.c:1268-1321) runs in `mac.set_opmode_port0` except
  `rtw_iface_disable_tsf_update` and Set_MSR(STATION) (rtl8822b_ops.c:1021-1023); the monitor entry's
  BCN_CTRL write and Set_MSR(NOLINK) overwrite both. wifit3 has no station mode.
- **ACK filter** (waiver ACK_FILTER). The monitor entry writes RXFLTMAP1 = 0xFFFF without
  BIT_CTRLFLT13EN; the C writes 0xFFFF (rtl8822b_ops.c:1000). `_enable_rx_acks` / `_disable_rx_acks`
  set and clear the bit.
- **No no-link LED blink** (waiver LED_NO_LINK_BLINK). `_netdev_open`'s LED_CTL_NO_LINK
  (os_intfs.c:4063) arms a blink timer that, with `rtw_led_ctrl=0`, runs SwLedOff once
  (hal_usb_led.c:1750-1760, 917-921); the port doesn't run it. wifit3 has no timer-driven blink.
- **TX LED** (waiver TX_LED). After each `inject_frame` the port lights the LED for
  LED_BLINK_FASTER_INTERVAL_ALPHA (50 ms) with swledon/swledoff (SwLedControlMode9's LED_CTL_TX,
  hal_usb_led.c:3240-3257); `rtw_monitor_xmit_entry` lights none. `close()` waits for a pending blink.

## Orientation

RTL8822B is a 2T2R dual-band 11ac chip; register IO is the Realtek `bRequest=0x05` vendor control
xfer with a `0x4E0` page-switch mirror after every ON-section access (reproduced in `transport.py`).
`usb_dvobj_init` reads the bulk pipes from the interface descriptors; a TX frame's bulk-OUT pipe follows
its QSEL's DMA mapping (`rtw_halmac_usb_get_bulkout_id`).

Start at `driver.connect` -> `bringup.cold_bringup`: chip-ID -> EFUSE -> the MAC-hidden-report
power/FW cycle -> power/FW/MAC (RX reader starts here) -> BB/AGC/RF tables -> full `odm_dm_init`
(`cal.py`) -> the `rtl8822b_init` tail (`txbf.py` MU-MIMO seed, `coex.py` wifi-only antenna/RFE,
`mac.init_misc`). Per-channel work is `chan.set_channel_bw` (switch_band + switch_channel + PSD spur
eliminator + bandwidth + per-channel TXAGC in `txpower.py`). Monitor RX-enable is `mac.enable_monitor`.
The 2 s tick is `driver.rtw_dynamic_chk_wk_hdl` -> `dm_watchdog.rtl8822b_phy_haldm_watchdog`. RX decode
+ RSSI is `rx.py` (jgr2 phystatus). TX is `tx.build_inject_txdesc` + `transport.usb_write_port`.
`close()` is `rtw_dev_remove` -> `driver.rtw_dev_unload`. SIPI RF primitives: RF read = direct BB read
at `{0x2800,0x2c00}[path]+(addr<<2)`; RF write packs into `0xC90`/`0xE90`.

Names match the vendor C — grep `driver-source/` to cross-reference.

## Scripts

- `verify_pcap.py [<cap>]` — replays `connect()`, `set_channel()`, `inject_frame()`, the watchdog tick
  and `close()` against a BT-off capture (default t4u capture-1) and decodes its bulk-IN.
- `test_hw.py --phase open|init|beacon` — live HW smoke; `--rxstats CH` tallies rx_pkt_desc
  categories + RSSI + RF18 without the good-frame filter.
- `cck_diag.py --channel N --dwell S` — live rate-split per-AP capture% vs beacon-interval
  (`--watchdog`, `--igisweep`, `--bssid`, `--set`, `--cckpd`, `--scan`).
- `cck_capref.py` — the vendor's own bulk-IN from the BT-on `captures_rtl88x2bu/capture-1.pcap`
  15 s FIXED-CH1 window, tallied as `cck_diag` does (the A/B reference).
- `poll_probe.py` — live convergence of dc_cancellation's BB-idle poll and config_trx_mode's RF 0x33 poll.
- `driver_rx_probe.py` — one-off, safe to delete; broken (reads `Rtl8822buDkmsDriver.SUPPORTED_IDS`,
  which moved to the package `__init__`).

## Debug log
