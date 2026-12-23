# RTL8852AU

## Captured Wireless Card
- Device: TP-Link Archer TX20U Plus, `2357:013f`, captured over USB 2.0 (high-speed).
- Chip info (`driver.log`): CID 0, CV 2, AID 0, ACV 0, RFE 1.
- Captures: `driver_captures/no-airmon/rtl8852au-tplink-2357-013f_noled/`.

## Linux Driver Source
- Link: https://github.com/morrownr/rtw89
- Type: DKMS.
- Version: commit `f2ce66eda6277e5505d5914a8a08454440518702`.
- Location (not vendored in-repo): the capture's `driver_captures/no-airmon/rtl8852au-tplink-2357-013f/driver-source/`.

## Python Port Details

## Known Problems

## Deviations from the C
- EFUSE ready poll (`efuse.py`, efuse.c:126): gives up after 1 s of wall time; the C counts 1,000,000 tries, which
  over USB takes minutes when the EFUSE never answers.
- Bulk-OUT (`transport.py` `write_port`, usb.c:264): each transfer is waited for, up to 500 ms, and a failed one is
  logged; the C queues the URB with no timeout and ignores stall and protocol errors.
- Bulk-IN (`transport.py` `read_port`, usb.c:581): one reader with one 20480-byte read at a time and a 1 s timeout,
  which cuts a transfer in two if it hits in the middle of one; the C keeps 8 URBs queued, with no timeout. A failed
  read is retried and the 5th failure in a row stops RX and register access; the C stops at the first stall, and counts
  other failures together with those of register access.
- Regulatory domain (`regd.py`, regd.c:738): the TX power limits follow the country programmed in the EFUSE, or the
  worldwide ones if there is none; the C also takes a country from the user or an AP.
- Firmware ready poll (`firmware.py` `rtw89_fw_check_rdy`, fw.c:113): gives up after 1 s of wall time per download try;
  the C counts 400,000 tries, about 93 s at the captures' 233 us per read. The slowest capture took 8.5 ms.
- Firmware download (`tx.py` `rtw89_h2c_tx`, core.c:1417): a chunk that times out or goes out short ends the download
  try, and the 5-try loop starts over; the C sends the remaining chunks and lets the ready poll fail.
- Firmware elements (`firmware.py` `rtw89_fw_recognize_elements`, fw.c:1822): bring-up fails when the firmware file
  lacks a table the 8852A needs; the C uses the older one compiled into `rtw8852a_table.c`. The shipped file has all ten.
- Failed FCS (`driver.py` `_ieee80211_rx_napi`, core.c:4434): the frame is dropped; on Linux a monitor interface gets it
  with a bad-FCS mark in its radiotap header, if the chip passes it (`fcsfail`, mac80211.c:337).
- Frames from another channel (`rx.py` `rtw8852a_fill_freq_with_ppdu`, rtw8852a.c:2176): delivered; mac80211 drops the
  ones whose frequency isn't the tuned channel's (rx.c:931). A `Packet` has no channel.
- Bluetooth packet counters (`coex.py` `_parse_btc_report`, coex.c:2252): not read or reset when the firmware's coex
  control report arrives. Only Bluetooth coexistence and debugfs use them.
- Calibrations while scan-hopping (`core.py` `__rtw89_set_channel`, core.c:605): `set_channel(scan=True)` skips them;
  the C runs them on every tune. A tune without `scan` runs them all.
- Periodic work (`core.py` `rtw89_track_work`, core.c:5557): every 2 s, as in the C. While scan-hopping it only reads
  the chip's temperature and switches EDCCA off: the C also adapts the receiver to false alarms measured across several
  hops, and `rtw89_phy_cal_igi_fa_rssi` (phy.c:7836) never takes a raise back. On DFS channels it leaves out the DPK
  correction, whose base values are the last calibrated channel's.
- No calibrations on DFS channels (`driver.py` `set_channel`): TSSI sends 20 packets on the tuned channel
  (rtw8852a_rfk.c `_tssi_pre_tx`). The C sends them on DFS channels too; the port tunes there as with `scan=True`.
- TX after a tune without calibrations (scan or DFS): the IQK and DPK results are the last calibrated channel's. The TSSI
  offsets, thermal tables and PA settings are those of the last calibrated tune or band change, and the TSSI gain setting
  (0x58d8 / 0x78d8, rtw8852a_rfk_table.c:382-392) is the last calibrated band's. Not measured: how far the TX power is off.
- Sequence numbers (`driver.py` `_stamp_tx_seq`): the driver counts them up for data frames; Linux sends an injected frame
  with the number it came with (tx.c:832). Both let the hardware number management and null frames (core.c:929).
- EAPOL frames (`tx.py` `rtw89_core_tx_update_data_info`, core.c:1165): no coex run after one. Without Bluetooth it only
  writes back what the registers hold.
- BB reset after a tune without calibrations (`core.py` `__rtw89_set_channel`): the C has none. Without it RX heard
  nothing on 22 of 30 scan tunes to channels 36, 40 and 44; with it, 0 of 150 (1 card, 2026-12-23). The reset now also
  pauses TSSI tracking (`rtw8852a_bbrst_for_rfk`); not measured since.
- Active monitor (`driver.py` `enter_active_monitor`): the C has none. The port puts the address in the interface's address
  CAM entry, as the C does with a scan's random address (core.c:7137). 100/100 ACKed with it on,
  0/100 with it off, on channels 1 and 157 (1 card, 2026-12-23).
- LED (`driver.py` `_light_tx_led`, led.c:39): on while the port sends, until 50 ms after the last frame; the C lights it
  while a station is associated. Not tested on hardware yet.
- `close()` (`driver.py`, core.c:6800): switches the MAC off, but without the C's last tune (chan.c:3501), whose
  calibrations send packets, and without the H2Cs that remove the interface (mac.c:5093): the power-off wipes the firmware.
  After 3 s, which cover the wait for a running tune and the stop itself, it gives up: the MAC is then still on, or the
  power-off is cut halfway. The next start handles both. Not tested on hardware yet.

## Driver Entry Points

## Scripts

## Final checklist

## Debug log
