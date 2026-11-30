# MT76x2U / MT7612U

A port of the mt76 kernel driver, generation `mt76x02` (the older sibling of `mt76_connac`;
kernel module `mt76x2u`, vs `mt7921u` for the WiFi-6 sibling). MT7612U silicon: 2T2R, 2.4 + 5 GHz
802.11ac, two-stage firmware (ROM patch + main FW). The dev-machine card is `0e8d:7612` (Alfa
AWUS036ACM), a USB 3.0 device; 15 VID:PIDs are claimed (`constants.py::USB_IDS_MT76X2U`).

## Status

Cold init, two-stage firmware boot, and dual-band monitor RX all work on hardware. A 30-min
dual-band soak (22 channels, 0.25 s hops) ran with no frame-rate sag — active BSSIDs 147→155, 2.4
GHz ~100+ and 5 GHz ~52 steady. ARP replay works first try and handshakes auto-save (after the
L2PAD fix, below). 5 GHz frame injection is HW-confirmed (2026-07-08), TSSI active (see Gotchas).

## EEPROM / strap variants (cross-card generalization)

The driver is written to run on any card in `USB_IDS_MT76X2U`, not just the Alfa `0e8d:7612`.
MediaTek stores per-chip calibration + config in EEPROM/eFuse; nearly all of it is **values**
consumed by computation (already card-agnostic): TX-power tables (`eeprom.read_rate_power` /
`read_power_info`), RX gain fields (`read_rx_gain`, `read_rx_high_gain_2g/5g`), XTAL trim
(`mac._compute_xtal_trim` + `NIC_CONF_2.XTAL_OPTION` switch), and the RSSI/temp fields. The
EEPROM-derived **branches** are all already runtime-gated with every case ported:

- **chainmask** is fixed `0x202` (`mt76x02_init_device`, mt76x02_util.c:193; USB has no set_antenna) → `phy_set_rxpath` / `phy_set_txdac` / `mcu_set_channel`.
- **ext-PA** per band (`mt76x02_ext_pa_enabled` = `!NIC_CONF_0.pa_int`) → `driver._ext_pa_for`, both
  branches in `phy_set_txpower_regs` / `phy_configure_tx_delay` / `tssi_compensate` / TSSI-init flag.
- **ext-LNA** per band (`mt76x2_has_ext_lna` = `NIC_CONF_1.lna_ext`) → `phy_set_gain_val` /
  `update_channel_gain` (both `has_ext_lna` branches).
- **TSSI** (`NIC_CONF_1.tx_alc_en` gated by `temp_tx_alc`) → `driver._tssi_enabled`.
- **bt_rcal_valid** (`EE_BT_RCAL_RESULT` != 0xff) → gates `MCU_CAL_R`.

The one genuine reference-hardcoded discriminator was the **chip strap**
`is_mt7612 = (ASIC_VERSION >> 16) == 0x7612` — a WiFi-only die vs a WiFi+BT combo (0x7662/0x7632,
e.g. the claimed MT7662U `0e8d:7632`). Two USB-path branches key on it and are now gated on the
runtime ASIC read (`driver.is_mt7612`), defaulting to the reference so its recorded path is
byte-identical:

- `firmware.load_rom_patch` — `rom_protect = !is_mt7612`: a combo die shares `MT_MCU_SEMAPHORE_03`
  with its on-chip BT core, so the ROM-patch load must acquire it (poll, 600 ms) and release it
  (write 1). 0x7612 skips the dance. [SRC] `mt76x2/usb_mcu.c:59,65-70,138-139`
- `mac.mac_reset` — the `COEXCFG0` BT-coex clear runs only for 0x7612. [SRC] `mt76x2/usb_mac.c:84`

Connect logs the detected strap (`chip=0x7612, mt7612 (WiFi-only)` vs `combo (WiFi+BT, rom_protect)`).

**MediaTek EEPROM discriminator model (for sibling mt76x0u / mt7921au ports):** on mt76x2 the
per-card variance is overwhelmingly *values*; the only true init-gating branches are `NIC_CONF_0`
(rx/tx path, pa_int → ext-PA, board_type) + `NIC_CONF_1` (lna_ext, tx_alc_en, temp_tx_alc) + the
`is_mt7612` strap, all read live from EEPROM / the ASIC-version register. `mt76x02_eeprom_get`
grep-points are the map. Temp-compensation (`mt76x2_get_temp_comp`) is **PCI-only** — never called
on the USB `usb_phy.c` path, so it is not a gap for the USB drivers.

### Residual gaps (documented, not board-discriminators)

- **`board_type` / band capability not enforced** (`mt76x02_eeprom_parse_hw_cap`). `SUPPORTED_CHANNELS`
  statically advertises both bands. Every claimed ID is a dual-band 2T2R MT7612U/MT7662U, so no
  single-band strap exists to gate against; a hypothetical 2GHz-only board would simply get empty RX
  on 5 GHz rather than a clean skip.

## Gotchas

**Remove the L2 alignment pad BEFORE trimming to MPDU_LEN.** mt76x02 sets `MT_RXINFO_L2PAD` and
inserts 2 bytes between the 802.11 header and the body whenever the header isn't 4-byte aligned —
i.e. every QoS-Data frame (26-byte header), which is what EAPOL and WEP-ARP ride on. The kernel
de-pads *then* trims, and MPDU_LEN counts the de-padded MPDU, so `rx.py::decode_urb` must match that
order. Windowing to MPDU_LEN first drops the last 2 body bytes — it clipped EAPOL M2 `key_data`
(uncrackable handshake) and shrank WEP ARP from 70→68 B (flaky replay). Beacons/mgmt are unaffected
(24-byte header, no L2PAD), which is why scanning always looked healthy.

**TSSI follows the EEPROM** (`driver.py::_tssi_enabled` = `mt76x2_tssi_enabled`, eeprom.h:75-81, no
override, as the kernel). It was gated OFF for a while on a suspicion that the periodic
`tssi_compensate` path zeroed TX power (the flagged `tssi_slope=127` read "near max"). That was a false
alarm: the EEPROM feeds sane, kernel-faithful slopes/offsets — the 2.4 GHz slope 127 sits right in the
5 GHz 122–132 cluster, offsets are in range, `target_power` is 34/29 (non-zero) — and the `phy.py` port
of `mt76x2_phy_tssi_compensate` matches the kernel line-for-line. 5 GHz TX with TSSI active is
HW-confirmed (2026-07-08: deauth on CH149 landed, compensate loop running `tssi=True`, no errors).

**No patch-semaphore wall.** `rom_protect = !is_mt7612(dev)` is false for this silicon, so the
`MT_MCU_SEMAPHORE_03` acquisition is skipped — this is the structural reason MT7612U doesn't hit the
wall that paused MT7921AU.

**The Alfa dev card enumerates directly as the wireless device** — `0e8d:7612`, a single
vendor-specific interface (255/255/255) with the 8-EP wireless set (`0x84`/`0x85` IN, `0x04`–`0x09`
OUT); no mass-storage stage. Verified on Linux 2026-07-08 (descriptor + dmesg: it comes up as 7612
with `mt76x2u` binding immediately on every replug). The USB-mass-storage ("DISK") enumeration is a
*different*, ZeroCD-shimmed knockoff variant that first appears as Realtek `0bda:1a2b` then mode-switches
to `0e8d:7612` — on Linux it auto-detaches to the MediaTek PID immediately; on Windows the WinUSB/Zadig
bind does the switch. `transport.set_endpoints()` is the guard for *that* variant: it fails
fast without 2 bulk-IN + 6 bulk-OUT endpoints (device caught mid-switch). On the Alfa the EPs are always present,
so the mode-switch-across-power-cycles question is a non-issue for it.

**Channel switches need no settle delay.** An earlier note suspected the vendor stack's ~2 s breathing
room might be a real firmware constraint; a 30-min soak hopping all 22 channels at 0.5 s dwell
(2026-07-08) held frame rate steady with no degradation, so the driver re-tunes with no extra wait.

**`mac_start` runs before the first tune, as in the C** (`mt76x2u_start`, usb_main.c:14). An older
port ran it after the tune because `mac_start` first wedged the MCU on WinUSB (cmd=31 timeouts). The
cause was the missing `mt76x2_mac_stop(dev, false)` / `mt76x2_mac_resume` around each tune
(usb_main.c:40-45); with that ported (4f9db255) the C's order works.

**20 MHz primary only, by design.** `set_channel_20mhz` hardcodes `bw=0` / `bw_index=0` (the
kernel's `ch_group_index` is 0 at 20 MHz, so it is not ported); we
deliberately skip the kernel's 40/80 MHz path. This is the project-wide posture, not a capture gap —
everything wifit3 acts on (beacons, auth/assoc, EAPOL, WEP IVs, all legacy-rate attacks) rides the
20 MHz primary; 40/80 MHz only carries HT data payloads wifit3 never needs.

## Deviations from the C

- **No cal tick while scanning.** `_mt76x2u_phy_calibrate` returns when the last tune was
  `set_channel(scan=True)`; the C's (usb_phy.c:42-58) also runs during a scan. A tick on a freshly tuned
  channel runs a full channel calibration under `_cal_lock`, and the next hop waits behind it.
- **`close()` is the C's disconnect path** (`mt76x2u_disconnect`, mt76x2/usb.c:98-100): the device is
  marked removed first, so `mac_stop` and every vendor request after it skip the USB I/O. The MAC is not
  stopped on quit; the next `connect()` resets and cold-inits it.
- **TX power: EEPROM cap, no regulatory limit.** `phy.channel_txpower_conf` uses only the EEPROM cap;
  `mt76x2_init_txpower` (mt76x2/init.c:200) also caps at the regdomain's `max_reg_power`. On the
  reference card ch 1 gets `txpower_conf` 40, where the C under a 20 dBm regdomain gets 34.
- **RX filter ACK bit kept set.** `mt76x02_configure_filter` (mt76x02_util.c:204) clears
  `MT_RX_FILTR_CFG_ACK` under `FIF_CONTROL`; wifit3 keeps it set (ACKs dropped) until `_enable_rx_acks`
  clears it.
- **Control-frame header length 10.** `rx.ieee80211_hdrlen` returns 10 for every control frame, where
  net/wireless/util.c:463-466 gives 16 except for ACK/CTS. TX header pad and RX L2PAD both use it, so an
  injected RTS gets a 2-byte pad the C does not add.

## Orientation

Two-stage firmware lives in `firmware.py`: a ROM patch (`mt7662_rom_patch.bin` → `0x00090000`) then
main FW split into ILM (`0x00080000`) and DLM (`0x00110000`, or `0x00110800` on rev ≥ E3 — this card
is E4). Chunks upload over the bulk-OUT MCU path on EP 0x08, with the dst address split across two
no-payload control transfers per `mt76u_single_wr`. We ship the linux-firmware `mt7662.bin` and
`mt7662_rom_patch.bin` unmodified and parse their headers as `mt76x2/usb_mcu.c` does.

Register access is one vendor control transfer each, with two virtual-bus marker bits at the top of
the address selecting bRequest: none → MULTI_READ/WRITE (MAC/BB/RF), `BIT(30)` → CFG bus, `BIT(31)`
→ EEPROM read. Encoding: `wValue = addr >> 16`, `wIndex = addr & 0xFFFF`, 4-byte LE payload.

RX decode + monitor filtering: `MT_RX_FILTR_CFG` follows the C's `dev->mt76.rxfilter` (`driver.rxfilter`):
read after setaddr, written by `mac_start`, then `mt76x02_configure_filter` with mac80211's default monitor
flags and the `CONF_CHANGE_MONITOR` PROMISC clear (ACK bit: see Deviations). Endpoints are assigned positionally in descriptor
order (`transport.set_endpoints`, `mt76u_set_endpoints`): on the reference card in_ep `0x84`/`0x85`, out_ep
`0x08`, `0x04`–`0x07`, `0x09`; out_ep[MT_EP_OUT_INBAND_CMD] carries FW upload + MCU. Names match the kernel; grep `driver_sources/mt76-source-v6.18/` to
cross-reference.

## Scripts

- `extract_mt7662_fw.py` — splits the bulk-OUT FW chunks out of the cold-boot pcap (ILM, DLM, rom-patch body).
- `scripts/rx/soak.py` — multi-channel RX soak / longrun stress (used for the 30-min dual-band run).
- `verify_pcap.py` — offline replay of `captures_mt76x2u_5g-injection/capture-1.pcap`: drives `_bringup()`,
  then `set_channel()`, `_inject_frame()` and the cal / mac / TX-status work where the wire shows them,
  with named waivers (USB enumeration, RX filter ACK bit, TX power EEPROM cap); CHECK D diffs each TX descriptor.

## Debug log

### 2026-07-08 — 30-min hop soak clean; enumeration story corrected

Longrun soak (all 22 channels, 0.5 s hop, 30 min): active-BSSID trend 126→131 (flat/up, ratio 1.04),
frames steady-to-rising (~2.3k→~3.3k per 60 s bucket), 5 GHz active held ~44 throughout (no synth
loss), no death event. Kills the suspected ~2 s channel-switch settle — dropped from Gotchas. Two soak
WARNs are benign, not driver defects: 3.9% "garbage OUI" is broadcast `ff:ff:ff:ff:ff:ff` flagged by
the OUI-sanity heuristic, and 20.8% beacon-channel mismatch is adjacent-channel bleed at 0.5 s dwell.

Also corrected the enumeration Gotcha: the Alfa presents the wireless interface directly (`0e8d:7612`,
vendor-specific, 8 EPs, no MSD) — the mass-storage "DISK" front-end (Realtek `0bda:1a2b` → mode-switch)
is a separate ZeroCD knockoff, not the dev card. This retires the last mt76x2u line in `BUGS.md`; the
card is now in the clean list.

### 2026-07-08 — RX-poll (RxDrainer) re-verified dual-band

Confirmed the production `RxDrainer` bulk-IN path on hardware. `test_hw --phase rx` (ch6, 12 s): 835
URBs, 0 dropped, 559 beacons, 25 unique BSSIDs. `--phase hop` (all SUPPORTED_CHANNELS): 110 unique
BSSIDs (66× 2.4 GHz, 44× 5 GHz), frames on every populated channel, 5 GHz switches settling <300 ms.
Clears the "RX-poll unverified" line in `BUGS.md`.

### 2026-07-08 — TSSI enabled by default; the "zeroes TX power" suspicion was false

TSSI had been gated behind `WIFIT3_MT76X2U_TSSI=1` on a suspicion the periodic `tssi_compensate` loop
zeroed TX power (the read `tssi_slope=127` looked "near max"). Diagnosed on `0e8d:7612` by cold-booting
and dumping the EEPROM fields the loop feeds the MCU: they're sane and kernel-faithful — 2.4 GHz slope
127 sits inside the 5 GHz 122–132 cluster, offsets 17–30, `target_power` 34 (2G)/29 (5G). Both
target-power reads (2G `0xF6>>8`, 5G `0xF8 & 0xFF` = `MT_EE_RF_2G_RX_HIGH_GAIN`) and the whole
`mt76x2_phy_tssi_compensate` port match kernel v6.18. Flipped the default to trust the EEPROM (kernel
behavior) with `=0` as a kill switch. HW-confirmed: deauth burst on CH149 landed with the compensate
loop running `tssi=True`, no errors — TX not zeroed. Clears the last mt76x2u TSSI item in `BUGS.md`.
Since b4fea066 there is no env switch: TSSI follows the EEPROM only.

### 2026-07-08 — 5 GHz TX confirmed on HW

Live 5 GHz frame injection confirmed working on hardware (AWUS036ACM, `0e8d:7612`). Clears the last
"5 GHz inject unverified" item in `BUGS.md`. TX power is plainly not zeroed in the default TSSI-off
config; whether *re-enabling* TSSI zeroes it stays the open question (see Gotchas / the TSSI line).
Answered by the TSSI entry above: TSSI on does not zero TX power.

### 2026-07-08 — replug default flipped; opt-out now explicit

`LINUX_REPLUG_AFTER_MODPROBE` now defaults **True** (replug-required is the safe default), so this
chip sets `= False` **explicitly** — the 06-27 note's "does not set it" is superseded; the self-cold
reasoning (`force_power_cycle`) stands. In this family only mt7921au is replug-required (`True`);
mt76x0u and mt76x2u self-cold and opt out with `False`.
Since 4f9db255 there is no `force_power_cycle`: `connect()` self-colds with `dev.reset()` + the C's cold init.

### 2026-06-27 — Linux bring-up validated; no replug gate needed

First Linux (Kali VM) validation. Unlike its connac siblings (mt76x0u, mt7921au), mt76x2u does
**not** set `LINUX_REPLUG_AFTER_MODPROBE` and should not: those two can't cold-reset in userland
(replug-only), but `power.force_power_cycle` clears this chip's WLAN block to a cold-equivalent
state without a physical replug, so the device-setup no-replug path self-recovers a kernel-warmed
chip. Confirmed end-to-end: install-rules→boot, warm reboot, and unplug/replug all succeed; passive
`test_hw_mt76x2u --phase rx` (27 BSSIDs ch6) and `--phase hop` (107 BSSIDs, 65×2.4 GHz + 42×5 GHz)
both PASS. Note: `test_hw_mt76x2u`'s default/`all` phase fires live deauth — use `--phase rx|hop`
for passive validation.

### 2026-05-29 — L2PAD clipped EAPOL/WEP

RX was healthy for scanning but handshakes were uncrackable and WEP ARP replay flaky. Root cause was
the L2PAD ordering (now in Gotchas): windowing to MPDU_LEN before de-padding dropped the trailing 2
body bytes, but only on QoS-Data frames — beacons/mgmt have a 4-byte-aligned header and never set
L2PAD, so scanning masked it. Fixing the de-pad-then-trim order made ARP replay work first try and
handshakes auto-save.

### 2026-06-20 — firmware provenance

The pcap-extracted bodies are byte-identical to linux-firmware `mediatek/mt7662.bin` +
`mediatek/mt7662_rom_patch.bin` (not the `mt7662u*` variants): the ILM slice, trailing DLM, and
rom-patch body all match, and mainline `mt76x2u` requests exactly these. WHENCE files them under
driver `mt76x2e` → governed by `LICENCE.ralink_a_mediatek_company_firmware`, which ships alongside
the blobs in `assets/`. The DLM landing at `0x110800` plus an ASIC version of `0x76120044` pins the
silicon at rev E4.
