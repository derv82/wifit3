# RTL8852AU

## Captured Wireless Card
- Dual-band 2.4 + 5 GHz, 2T2R.
- Device: TP-Link Archer TX20U Plus, `2357:013f`, captured over USB 2.0 (high-speed).
- Chip info (`driver.log`): CID 0, CV 2, AID 0, ACV 0, RFE 1.
- Captures: `driver_captures/no-airmon/rtl8852au-tplink-2357-013f_noled/`.

## Linux Driver Source
- Link: https://github.com/morrownr/rtw89
- Type: DKMS.
- Version: commit `f2ce66eda6277e5505d5914a8a08454440518702`.
- Location (not vendored in-repo): `driver_captures/no-airmon/rtl8852au-tplink-2357-013f/driver-source/`.
- `rx.c` citations are mac80211's: Linux 6.19.14, the captures' kernel.

## Python Port Details
- VID/PID: 16 IDs from `rtw8852au.c:43`, listed in `__init__.py`. Only `2357:013f` has been run.
- ZeroCD: the card enumerates as `0bda:1a2b` first; `device/zerocd.py` ejects it.
- Status: 2.4 + 5 GHz RX, TX and active monitor work on hardware. `verify_pcap` replays all 3 captures to the last op.
- Related port: `rtl8922au`, also from rtw89, for a newer chip generation.
- Non-obvious in the port:
  - `connect()` transmits: it ends with a calibrated tune to channel 1, and each calibrated tune sends 20 packets (`_tssi_pre_tx`).
  - The firmware is downloaded twice per start: once to read the EFUSE and PHY capabilities, then again after a power cycle (core.c:7390, mac.c:4373).
  - The BB, RF and TX power tables come from the firmware file, not from `rtw8852a_table.c`. Another firmware file brings other tables.
  - RSSI arrives after the frame, in a PPDU status packet. Data and management frames wait in `rx_queue` for it, or for the next PPDU.
  - The hardware numbers management and null frames; the driver's sequence number only goes out on data frames.
  - Register reads whose value is only logged stay in: `rtw89_debug()` is a function, so every build of the C does them.
  - `wiphy_lock` covers tunes, `track_work` and active monitor. TX takes only `_tx_lock`, so a frame can go out between two register accesses of a tune.
  - `constants.py`, `tables.py` and `rfk_tables.py` are generated. New constant: import its C name, then run `gen_constants.py`.

## Known Problems
- Cut A chips (CV 0): bring-up fails with ENOENT. The firmware file has nothing for them (fw.c:738).
- Secure-boot chips: bring-up fails with EFAULT. The firmware file has no keys (fw.c:492).
- RFE types other than 1, 2, 3, 0x25, 0x26 and 0x32-0x36 get no RF register table, only an error in the log (phy.c:1893).
- Channel 14 with worldwide limits: 0 dBm for everything but CCK, as in the C. Injected frames are CCK on 2.4 GHz.
- The captured card has no country in its EFUSE, so the worldwide limits apply. OFDM with 1 / 2 TX paths: 7.5 / 4.5 dBm on channel 36, 7 / 4 dBm on 149-165.
- A card with a country in its EFUSE has no real TX power limit (31.5 dBm) on channels that country doesn't allow, e.g. 149-165 for Japan. The C has the same table, but Linux blocks the channels.
- Frames without a PPDU status show -100 dBm: 10-21 of about 6000 packets per capture.
- No USB 3 switch: `switch_usb_mode` is False, and the C defaults to True (usb.c:12). SuperSpeed has not been run.
- A bulk-IN read that times out (1 s) in the middle of a transfer cuts it in two, and the packet at the cut is lost.
- DFS channels: no lab has sent there. TX uses what the last calibrated tune left:
  - TX power: the TSSI gain (0x58d8 / 0x78d8) is the last calibrated band's. The TSSI offsets, thermal tables and PA settings are those of the last calibrated tune or band change. The error is not measured.
  - DPK stays on with the last calibrated channel's predistortion. The effect is not measured.
  - IQK and LOK results are the last calibrated channel's, which can be on the other band. The effect is not measured.

## Deviations from the C
- EFUSE ready poll (`rtw89_dump_physical_efuse_map_ddv`, efuse.c:126): gives up after 1 s; the C counts 1,000,000 tries, minutes over USB.
- Firmware ready poll (`rtw89_fw_check_rdy`, fw.c:113): gives up after 1 s per download try; the C counts 400,000 tries.
- Firmware download (`rtw89_h2c_tx`, core.c:1417): a chunk that times out ends the try, and the 5-try loop starts over; the C sends the rest and lets the ready poll fail.
- Firmware elements (`rtw89_fw_recognize_elements`, fw.c:1822): bring-up fails if the file lacks a table; the C falls back to `rtw8852a_table.c`. The shipped file has all ten.
- Bulk-OUT (`write_port`, usb.c:264): each transfer is waited for, up to 500 ms, and a failure is logged; the C queues the URB with no timeout.
- Regulatory domain (`regd.py`, regd.c:738): only the EFUSE's country counts, or worldwide without one; the C also takes a country from the user or an AP.
- Failed FCS (`_ieee80211_rx_napi`, core.c:4434): the frame is dropped; Linux can hand it to a monitor interface marked as bad (rx.c:417).
- Frames from another channel (`rtw8852a_fill_freq_with_ppdu`, rtw8852a.c:2176): delivered; mac80211 drops them (rx.c:931). A `Packet` has no channel.
- Bluetooth packet counters (`_parse_btc_report`, coex.c:2252): not read or reset.
- EAPOL frames (`rtw89_core_tx_update_data_info`, core.c:1165): no coex run after one. Without Bluetooth it only writes back what the registers hold.
- Calibrations (`__rtw89_set_channel`, core.c:605): none on DFS channels, because they send packets, and none with `scan=True`; the C runs them on every tune.
- BB reset after a tune without calibrations (`__rtw89_set_channel`): not in the C. Without it, RX heard nothing on 22 of 30 scan tunes to channels 36, 40 and 44.
- Periodic work (`rtw89_track_work`, core.c:5557), after a scan tune: only the temperature and EDCCA. False alarms would span several hops, and the C never lowers the threshold they raise (phy.c:7849).
- Periodic work after a DFS tune: no DPK correction, whose base values are the last calibrated channel's.
- Active monitor (`enter_active_monitor`): not in the C. The address goes in the interface's address CAM entry, as the C does for a scan's random address (core.c:7137).
- LED (`_light_tx_led`, led.c:76): on from a burst's first frame until 50 ms after its last; the C lights it while associated.
- `close()` (core.c:6800): no last tune (chan.c:3501), whose calibrations send packets, and no H2Cs to remove the interface (mac.c:5093), since the power-off wipes the firmware.
- `close()` gives up after 3 s, with the MAC still on or half off; the next start switches it off and on. The give-up has not been run on hardware.

## Driver Entry Points
Names match the C.
- Bring-up: `driver.connect` → `_bringup` → `_chip_info_setup` (probe), `core.rtw89_core_start`, `mac80211.ieee80211_do_open`, `set_channel(1)`.
- EFUSE / PHY capabilities: `efuse.rtw89_parse_efuse_map_ax`, `efuse.rtw89_parse_phycap_map_ax`, `mac.rtw89_mac_setup_phycap`.
- Firmware: `firmware.rtw89_fw_recognize` (pick), `rtw89_fw_download`, `rtw89_fw_recognize_elements` (tables).
- MAC power / init: `mac.rtw89_mac_pwr_on`, `mac.rtw89_mac_init`.
- BB / RF tables: `phy.rtw89_phy_init_bb_reg`, `phy.rtw89_phy_init_rf_reg`.
- Channel tune: `driver.set_channel` → `core.__rtw89_set_channel`.
- Calibrations: `rfk.rtw8852a_rfk_init` (once), `rfk.rtw8852a_rfk_channel` (per tune: RX DCK, IQK, TSSI, DPK).
- TX power: `phy.rtw8852a_set_txpwr`, tables in `txpwr.py`, country in `regd.py`.
- Coex: `coex._run_coex`.
- RX: `rx.rtw89_usb_rx_handler` → `rtw89_core_rx`; RSSI in `rtw89_core_rx_process_ppdu_sts`; firmware events in `rtw89_fw_c2h_irqsafe`.
- TX: `driver._inject_frame` → `mac80211.ieee80211_monitor_start_xmit` → `tx.rtw89_core_tx_write`.
- Active monitor: `driver.enter_active_monitor` → `firmware.rtw89_fw_h2c_cam`.
- Periodic work: `core.rtw89_track_work`, every 2 s.
- Shutdown: `driver.close` → `core.rtw89_core_stop`.

## Scripts
In `scripts/chips/rtl8852au/`:
- `verify_pcap.py`: replays the captures against the driver. Run it with `scripts/porting/verify_pcap.py rtl8852au`.
- `test_hw.py`: beacons/s of two reference APs after scan and calibrated tunes. It transmits calibration packets.
- `gen_constants.py`, `gen_tables.py`, `gen_rfk_tables.py`: generate the modules of the same name from the C. They ignore arguments: `--help` rewrites the file too.

## Final checklist
Hardware: the captured card on Windows, with an MT7925AU as prober and sniffer. Channels 1 and 157 unless noted.

**1. The verify gate**
- Entry points: `_bringup()`, `set_channel()`, `_inject_frame()`, `_track_work()` and `close()` are the driver's own, 2026-12-23.
- `connect()` claims the USB interface, calls `_bringup()` and starts the `track_work` timer, 2026-12-23.
- Result: 3 of 3 captures PASS, 2026-12-23. Total = claimed + waived:
  - capture-1: 397564 = 148293 + 249271.
  - capture-2: 397312 = 147794 + 249518.
  - capture-3: 397644 = 148402 + 249242.
- Waived: over 99 % is the release tune to channel 1 and the DFS calibrations. Both are still run through the driver and compared. The rest is rfkill and Bluetooth counters.
- Not compared: what `close()` writes. Linux's `rmmod` sends nothing.
- Mutations on capture-1: 3 of 3 fail the gate (table value, swapped writes, dropped read), 2026-12-23.
- Capture path is an argument; no branch on a file name, no assert on the card's values, 2026-12-23.
- Flaky bring-up: 0 failures in 10 connects, 2026-12-23.

**2. Driver vs C, beyond the captures**
- Branches on card values: not counted. Unit tests cover cut, RFE type, 1T1R, country, secure boot, external PA, crystal, a blank EFUSE and a failed autoload, 2026-12-23.
- Channel 14 writes: in all 3 captures, so the gate compares them, 2026-12-23.
- Values hard-coded to the captured card: none found in the audits against the C, 2026-12-23.
- Module-level mutable state: none found by searching the package. Two cards at once: not run, only one card.
- Restart: 10 of 10 without a replug, 5 of them closed during a tune, beacons after each start, `close()` 1.0-1.3 s; 3 of 3 in new processes, 2026-12-23.
- RX strips the FCS in `_ieee80211_rx_napi`.
- Periodic work: 37-42 ticks per capture match. A failed tick is logged and the next one runs (unit-tested), 2026-12-23.
- `FAKE_MAC` is `SPOOFABLE`, as the ACK lab shows.

**3. Hardware**
- Bring-up: plug-in from the splash screen works (1 run by the user); 10 of 10 warm connects, 1.0-1.1 s each, 2026-12-23.
- ACK lab, `rx_autoack.py`, n=100 per phase, same result on both channels, 2026-12-23:
  - Spoofed MAC, active monitor on: 99/100. Off: 0/100.
  - Own MAC without active monitor: 0/100. Bogus MAC: 0/100.
- Copies of an AP's reply, median over 30 rounds, active monitor off / on: 6 / 1 on channel 1, 7 / 1 on channel 157, 2026-12-23.
- Retries to a MAC nobody owns: median 8 copies, n=100 per channel; the C's limit is 8 (mac.h:1848). From `tx_lab.py`; `tx_retries.py` not run, 2026-12-23.
- Broadcast: 100/100 heard, 1 copy each, on both channels, 2026-12-23.
- Rate, sent one after the other for 5 s: 1024 frames/s on channel 1, 3839 on 157, over 99 % heard, 2026-12-23.
- 500 frames at once: 498 heard on channel 1, 500 on 157, none out of order, 2026-12-23.
- FakeAP beacons, 30 s: 282 of 287 heard on channel 1, 284 of 286 on 157. Probe requests answered: 50/50 on both, 2026-12-23.
- Scan tunes that hear nothing: 0 of 250 on channels 1, 6, 11, 36-48, 149 and 157; median tune 17 ms, 2026-12-23.

**4. Grade**
- Linux baseline, `baseline_diff.py`, 3 sweeps: not run, waiting for the user.
- TX attacks in wifit3, run by the user: PMKID, deauth on 157, passive M1-M4, decloak and WPS work, 2026-12-23.
- LED: lights only while sending, seen by the user, 2026-12-23.
- WEP in wifit3, run by the user on channel 6: ChopChop and ARP replay work, about 100 IVs/s, 2026-12-23.
- Soak, 20 min over 22 channels: 209-225 APs, no decline, 2026-12-23. Run before commit `506afabb`, not repeated since.
- Grade: waiting for the Linux baseline.

**5. Docs**
- Chip doc: checked against the code, the C and the lab logs, 2026-12-23.
- `SUPPORTED-HARDWARE.md` and `README.md` rows: not written, waiting for the user.

**6. Credits and licensing**
- `CREDITS.md`: not written, waiting for the user.
- Firmware: in `docs/FIRMWARE.md`, SHA-256 equal to the driver source's copy, 2026-12-23. The licence file is not in `assets/` yet.

**7. Ship**
- At `506afabb`: gate PASS on 3 captures, 7190 tests pass (13 skipped), `ruff check src/` clean, 2026-12-23.
- Real BSSIDs, MACs and SSIDs; plan wording: none found in the package, its tests, its scripts and the branch's commit messages, 2026-12-23.

## Debug log
