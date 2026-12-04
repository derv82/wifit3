# RTL8821CU (8821cu_dkms)

A self-contained port of the Realtek vendor/DKMS driver (`rtl8821cu-5.12.0.4`, in the capture
bundle). RTL8821C silicon: 1T1R, 2.4 + 5 GHz 802.11ac, HALMAC + PHYDM, Jaguar-2 phystatus,
firmware-based. Its power tables and init are specific enough that it doesn't share a base with
other drivers.

## Status

Cold init, firmware boot, and monitor RX all work on hardware — both bands, fixed-channel or
hopping (fixed-ch1 7.5 and 6.5 beacons/s vs master's 6.9 and 7.3; 2 A/B runs, 1 card, 2026-12-04).
Active monitor (HW-ACK a forged MAC) works too — WPS-PBC HW-confirmed (see log). The LED lights on
TX only; ACK frames stay out of RX until `_enable_rx_acks`; `mac_address` is read from EFUSE.

The port follows the C built with `CONFIG_BT_COEXIST = n`: every card, combo or not, takes the
WiFi-only coex path (`btcwifionly.py`); the BT-coex module (`halbtc8821c1ant`) is not ported.

Not done: ZeroCD discovery (the card enumerates as a CD-ROM — see Gotchas) and warm reattach.

## Gotchas

**The card hides as a CD-ROM (ZeroCD).** It enumerates as USB mass-storage and must be mode-switched
to the Wi-Fi PID `0bda:c820` before any driver binds — so a freshly-plugged card shows a CD-ROM and
Wifit3 finds nothing until the discovery layer handles the switch (a manager-level gap that hits most
Realtek USB adapters). The offline port and gate are unaffected; the pcap was captured in Wi-Fi mode.

**DFS channels need no extra DIG path.** phydm's DFS DIG bounds (`phydm_dig_dfs_mode_en`) only engage
with DFS master on [SRC] phydm_dig.c:1328, an AP-mode feature; monitor mode never takes them.

**RX with `_dc_cancellation` needs the table delay rows.** `dm.phy_init_haldm` runs the cal as the C
(phydm.c:1818); RX works with it since the RF and BB table delay rows sleep as the C
(`rf.config_radioa`, `bb._apply_phy`, 54014512).

**No 2.4 GHz band-bounce prime.** Under `CONFIG_BT_COEXIST = n`, `hw_config` gives GNT to WL before
the first tune and `switch_antenna` runs inside the ch1 band switch; fixed-ch1 RX works without a
re-tune (see Status).

**`verify_pcap` is blind to timing and to read-modify-write correctness.** It replays the *captured*
read values, so a dropped settle delay, or an RMW that's only wrong when the real chip reads
differently, both match — how the RF/BB table delay rows and the power-seq LDO settle were missing
from byte-faithful ports.

## EFUSE variants (board burn)

The driver runs on any card matching `SUPPORTED_IDS` regardless of its EFUSE burn. The pcap-gated
reference card is **rfe_type_expand 0x22** (raw 0xCA): BTG default RF set, cut 4, 1-antenna at the
main port, phydm package-1, combo (BT fused on), crystal 0x2e. `connect()` logs the detected burn
once (`RTL8821CU board: ...`), tagging `[untested variant]` when the burn differs (only the
reference is HW-verified).

Two kinds of fuse data. **Values** (crystal, TX-power PG, MAC, thermal/kfree trim) feed computation
— any value already works (read at runtime, never hardcoded). **Branches** select code paths; each
is runtime-gated on the fuse, so a non-reference card takes its own path while the reference wire is
byte-identical:

- **rfe_type_expand** → `phy.init_hw_info_by_rfe`: default RF set (BTG/WLG), the phydm table
  discriminators (`rfe>>3`, package-1 override), the DPDT default (0xcb4) — all rfe cases ported 1:1
  [SRC] phydm_hal_api8821c.c:328.
- **rfe / cut / package** → the PHY_REG / AGC / RADIOA init tables are the full vendor arrays
  (verbatim row counts) walked by `phy_cond.walk`; a different card resolves different rows.
- **default_rf_set (BTG/WLG)** → `chan._switch_rf_set`, the BTG AGC-diff table (`bb.phy_agc_config`,
  BTG-only per [SRC] phydm_hwconfig.c:1225 — a WLG card correctly applies none), the TX-power
  RF_PATH_B lookup (`txpower`).
- **rfe module type** → `btcwifionly._decode_rfe` (module types 0-7, rest default to case 0 [SRC]
  halbtc8821cwifionly.c:93).

Generalization gaps closed (were hardcoded to the reference; now runtime-gated, reference
byte-identical):

- **A-cut RF 0xb8 LCK fix** — `chan._switch_channel` / `_switch_channel_5g` gate the RF 0xb8
  read/bit19/write on `cut == ODM_CUT_A` [SRC] phydm_hal_api8821c.c:831-950. The reference (cut 4)
  never touches RF 0xb8.
- **rfe_type-2 "1212 module" 5G-RX fix** — `mac.hal_init_misc` writes PAD_CTRL1+3 = 0x36 only for a
  raw rfe of 2 [SRC] rtl8821c_halinit.c:257. The reference (rfe 0x22) skips it.
- **phydm derivation defaults** — `phy.init_hw_info_by_rfe` leaves `phydm_package_type` 0 unless the
  rfe is a 0x2x combo arm (H4) [SRC] phydm_hal_api8821c.c:349/356; `EfuseInfo.default_rf_set`
  zero-inits to BTG(0) not WLG(1) (M2) [SRC] phydm.h:1053. Reference (rfe 0x22) sets both explicitly.
- **CCK RSSI LNA-gain table** — `rx.decode_rssi` picks the 16-entry table_1 (BTG) or 8-entry table_0
  (WLG/WLA) on `default_rf_set`, surfaced to RX via `transport.cck_agc_report_type` at dm init (H3)
  [SRC] phydm_cck_rssi_8821c :42-60 / phydm_cck_lna_bit_num_chk :178-185. Reference (BTG) → table_1.
- **BB tx-swing per band** — `chan.phy_set_bb_swing_by_band_8821c` writes 0xc1c[31:21] from EEPROM
  tx_bbswing (0xC6/0xC7, default 0 when unfused), not a hardcoded 0x200 (H2) [SRC] Hal_EfuseTxBBSwing
  / phy_get_tx_bbswing_8821c :610-668. Reference tx_bbswing = 0x00 → 0x200 (byte-identical).
- **TXAGC PG base fallback + clamp** — `txpower.parse_pg` substitutes the IC-default PG base
  (2.4G 0x2D / 5G 0x28) for any invalid (> txgi_max) EFUSE base and `set_tx_power_level` clamps the
  final index to [0,63] (H1) [SRC] hal_load_pg_txpwr_info :1004 / clamp :6126. Reference PG is fully
  fused and ≤ 63, so both are no-ops.

Residual gaps (vendor-ported but HW-untested; only the reference burn is pcap+HW gated):

- Every non-reference branch above is vendor-ported but hardware-untested — hence the connect tag.
- **IQK** (`config_phydm_set_ant_path`, `default_ant_num_8821c`) is unported for
  ALL cards (monitor mode never sets `bNeedIQK`), so its antenna-number branch is moot here.
- The A-cut `phydm_ccapar*` tables are `#if 0` in the vendor build (compiled out — not a gap).

## Deviations from the C

The reference is the C built with `CONFIG_BT_COEXIST = n` (morrownr/8821cu-20210916 @ 7f63a9d,
Makefile:87); the verify_pcap captures are from that build.

- **WiFi-only coex on every card.** The port runs `rtw_btcoex_wifionly_hw_config` and the wifi-only
  switchband notify even on a combo card; the `=y` build would run the 1-Ant/2-Ant BT-coex init,
  scoreboard writes and the coex periodical (rtl8821c_halinit.c:285-294, rtl8821c_phy.c:708-722).
- **Inject retry limit 6.** `rtw_monitor_xmit_entry` sets retry_ctrl only for a radiotap TX_FLAGS
  header without NOACK (rtw_xmit.c:4989, 5042); otherwise RTS_DATA_RTY_LMT is 0. The port always
  sends 6, so injected unicast stops on the target's ACK (docs/ACKS.md).
- **Errors raise.** An illegal channel raises SetChannelError, and set_channel on a removed card
  raises USBError(ENODEV) after the C's state rollback; the C returns silently
  (rtl8821c_phy.c:756-759, 855-858, 893-905).
- **CCK LNA index out of range.** On a non-BTG card, `phydm_cck_rssi_8821c` can index the 8-entry
  `lna_gain_table_0` with 8-15 (phydm_hal_api8821c.c:47-55); the C reads past the array, the port
  raises IndexError and drops the rest of that bulk-IN buffer.
- **Invalid EFUSE MAC kept.** `hal_config_macaddr` rejects a zero, broadcast, multicast or locally
  administered MAC and `rtw_macaddr_cfg` substitutes a random 00:e0:4c MAC (hal_com.c:14609-14662,
  rtw_ieee80211.c:1787-1802); the port uses the EFUSE bytes as read.
- **close() is not the C's deinit.** No rtw_hal_deinit / power-off / card-disable on close
  (hal_intf.c:475-490); the chip is left powered and the next connect() cold-inits it.
- **One lock for control I/O.** inject_frame, set_channel and the watchdog tick serialize on
  `_io_lock`; the C serializes control transfers per request only.
- **Active monitor rewrites REG_MACID** to the spoofed MAC so the hardware ACKs it (wifit3 feature,
  `enter_active_monitor`); `exit_active_monitor` restores the EFUSE MAC.

## Orientation

Start at `bringup.cold_bringup` — init → power seq → firmware → MAC → BB → RF, in kernel order.
Channel tuning is `chan.set_channel` (band-switch sub-step only when the band changes). RSSI is
`rx.decode_rssi` — jgr2 phystatus (decoding it as Jaguar-1 was an early mistake). Names match the
vendor C, so grep the bundle's `driver-source/` to cross-reference.

## Scripts

- `verify_pcap.py` — replays `driver_captures/captures_rtl8821cu_bt_off/`: connect + 57 tunes + 37
  watchdog ticks, then INCOMPLETE at close() (not ported). Waivers: SW LED blink, inject retry limit,
  ACK filter.
- `scripts/rx/beacon_watch.py` (+ `beacon_watch_usbcap.py`) — live beacons/s vs the kernel baseline.
- `bringup_hop.py` — continuous dual-band RX-health check, GOOD/DEAD per launch.
- `dc_ab.py` / `dc_steps.py` — one-offs for the old `_dc_cancellation` skip; safe to delete.

## Debug log

### 2026-09-14 — five per-card generalization fixes (H1-H4, M2)

Five values hardcoded to the pcap reference were generalized to their vendor derivation; each is
runtime-gated so the reference stays byte-identical. See the "Generalization gaps closed" bullets. Non-obvious findings pinned by replaying the reference EFUSE:

- **tx-swing branch (H2):** the reference's `bautoload_fail_flag` is FALSE — `rtl8821c_read_efuse`
  overwrites it from the EEPROM-ID (map-valid), NOT the AUTOLOAD_SUS bit [SRC] rtl8821c_ops.c:475/492.
  So it takes the autoload-OK branch and reads EEPROM tx_bbswing (0xC6/0xC7 = 0x00 → 0x200), not the
  registry-swing branch the old comment claimed. `info.autoload_ok` (the sus bit) is a different flag.
- **PG diffs need no fallback (H1):** an unfused 0xFF diff nibble parses to -1, which is a valid diff
  (`IS_PG_TXPWR_DIFF_INVALID` is `>7 || <-8`), so the vendor keeps it — only PG *bases* fall back.
  Reference path-B 5G bases are 0xFF but the BTG card reads 5G from path A, so the fallback is unseen.

### 2026-06-24 — active-monitor (HW-ACK forged MAC)

`FAKE_MAC` UNIMPLEMENTED → SPOOFABLE. `enter/exit_active_monitor` re-point REG_MACID (0x0610)
to the chosen MAC and back to the EFUSE MAC — MAC-only, like every Realtek sibling: the
accept-all monitor RCR (`_MONITOR_RCR` AAP) already HW-ACKs `RA==REG_MACID`, no RCR flip. Both
run under `_io_lock`, offloaded, like `set_channel` / the watchdog tick. HW-confirmed: WPS-PBC
completes against an ACK-strict AP (~25 EAPOLs).
