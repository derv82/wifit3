# RT2500USB (Ralink RT2570)

Userland PyUSB port of the Linux `rt2500usb` kernel module (`driver_sources/rt2x00-source-v6.18/`).
RT2570 is a USB 2.0 802.11b/g hard-MAC radio (802.11a too with an RF5222) with **no firmware**: all
bring-up is register pokes over USB control transfers. This unit is a Buffalo "Nintendo Wi-Fi USB
Connector" (`0x0411:0x008b`) carrying an RF2525E synthesizer, with 512-byte bulk endpoints 0x81 IN /
0x01 OUT. Captures: `driver_captures/captures_rt2500usb_newdevice/capture-{1,2,3}` (Kali 6.19.14).

## Status

On hardware (2026-12-10, this unit): RX on channels 1-14, injection, ACK detection, active monitor.
`verify_pcap` reaches the first inject on all 3 captures: bring-up and every tune (ch1-14) match;
it stops at the inject's `stop_queue_rx` TXRX_CSR2 read (see Deviations).

## Gotchas

- **RXD trails the frame; TXD leads it.** Bulk-IN is `[802.11 frame + FCS][pad][RXD 16B]`, the
  descriptor at `buf[-16:]`. Bulk-OUT is `[TXD 20B][frame, no FCS]`, padded to an even length that
  is not a multiple of `usb_maxpacket` (rt2500usb.c:1199-1211). The chip appends the FCS; the
  sequence number is software (REQUIRE_SW_SEQNO, rt2500usb.c:1785; `_stamp_tx_seq`).
- **CSRs are 16-bit**, address in `wIndex` with `wValue=0`. BBP is indirect via PHY_CSR7/8, RF via
  PHY_CSR9/10 (write-only: `transport.rf` is the C's RF shadow). EEPROM is one 110-byte read from
  byte 0.
- **`reset_tuner` is the only AGC write.** rt2500usb has no `link_tuner`; `reset_tuner` seeds BBP
  R17/R24/R25/R61 from the EEPROM BBP-tune words on every channel change and antenna config
  (`monitor.tune_hop`).
- **The monitor filter is the C's with mac80211's default monitor flags** (CONTROL | OTHER_BSS,
  iface.c:1920-1921, plus the ALLMULTI | PSPOLL rt2x00mac_configure_filter adds): TXRX_CSR2 drops
  FCS and PLCP failures in hardware and passes control, not-to-me and ToDS frames.
- **rssi_offset is 120** whatever the EEPROM says: `rt2500usb_probe_hw` overwrites init_eeprom's
  value (rt2500usb.c:1791).
- **`_io_lock` + `_hw_lock`** serialize tune, inject and active monitor: a cancelled coroutine's
  executor thread keeps issuing control transfers, and `_hw_lock` holds the next one off EP0.

## Deviations from the C

- **Warm reattach.** C: `usb_reset_device` at probe, then `rt2x00lib_enable_radio` (init_registers,
  init_bbp, LEDs, first config) on every start (rt2x00usb.c:805; rt2x00dev.c:1274-1305). wifit3: no
  reset; `set_configuration` and kernel-driver detach at claim; with MAC_CSR1.HOST_READY set and
  bulk-IN alive, connect skips that init and only restarts RX, rewrites the filter and tunes; a wedged
  bulk-IN asks for a replug (`mac.is_chip_warm`, `RT2500USBDriver.connect`).
- **RX stopped around each inject.** C: the TX path touches no RX queue (rt2x00mac.c:89-159,
  rt2x00queue.c:614-716). wifit3: `stop_queue_rx` / `start_queue_rx` around each bulk-OUT
  (`_do_inject`), kept for the TX rate and RX on Windows (Debug log).
- **TX power 31.** C: `conf->power_level`, the channel's max_power 31 capped by the regdomain (20 in
  the captures) (rt2500usb.c:660-663, 1731; rt2x00config.c:254). wifit3: MAX_TXPOWER 31, no
  regdomain; rt2500usb has no EEPROM cap.
- **Active monitor writes the self-MAC only.** C: an active-monitor vif runs `rt2x00lib_config_intf`
  (TXRX_CSR18-20 with TSF_SYNC NONE, self-MAC to MAC_CSR2-4, zero BSSID to MAC_CSR5-7), and with
  CONFIG_MONITORING clear TXRX_CSR2 drops not-to-me and ToDS frames (rt2x00config.c:19-66;
  rt2500usb.c:417-421, 429-467; mac80211 iface.c:1428-1446). wifit3: MAC_CSR2-4 only
  (`mac.config_intf`), the monitor filter stays open, `bssid` is ignored.
- **Retry limit 0.** C: TXD_W0_RETRY_LIMIT is `rates[0].count - 1`: 15 when the injector's
  radiotap carries a rate (the captures), 0 without (rt2x00queue.c:424; mac80211 rate.c:408-410,
  tx.c:799-800). wifit3: always 0; at 6, WEP ARP replay fell from ~100 to ~15-20 IVs/s.
- **ENODEV after unplug.** C: register access, config and TX no-op once PRESENT clears
  (rt2x00usb.c:58-59; rt2x00mac.c:104-105, 316-317). wifit3: they raise USBError(ENODEV).
- **LEDs.** C: ACTIVITY only for LED_MODE TXRX_ACTIVITY / DEFAULT / ASUS, both LEDs off at
  disable_radio, blink through MAC_CSR21 (rt2500usb.c:283-297, 1482-1489; rt2x00dev.c:111-112).
  wifit3: `mac.led_enable` sets LINK and ACTIVITY at cold bring-up whatever the LED mode, never
  clears them.
- **No RX crypto fields.** C: `fill_rxdone` decodes cipher, cipher error and IV/EIV
  (rt2500usb.c:1247-1262). wifit3: not decoded; with no hardware keys the cipher is always NONE.
- **No rx_status.** C: band, freq, antenna and mactime (rt2x00dev.c:848-857). wifit3: not produced
  (no consumer); the rate_idx lookup runs only for its "unrecognized signal" warning
  (rt2x00dev.c:691-735, 811).

## Orientation

Probe and EEPROM: `driver.validate_eeprom`, `mac.read_revision`, `RT2500USBDriver.connect`. Cold
bring-up: `mac.init_registers` (with the MAC_CSR17 `set_state(AWAKE)` handshake) and `bbp.init_bbp`.
Channel tune and all six RF tables: `chan.py`; the AGC seed is `bbp.reset_tuner`. Monitor RX filter:
`mac.config_filter`. RX decode (RXD-at-end): `rx.py`; TX descriptor: `tx.py`. `monitor.py` holds the
rt2x00 call order (`enable_monitor` + `tune_hop`), shared by the driver and `verify_pcap`. Names
match the kernel C: grep `driver_sources/rt2x00-source-v6.18/rt2500usb.c`.

## Scripts

- `scripts/chips/rt2500usb/verify_pcap.py <capture dir | capture-N.pcap>`: drives connect,
  set_channel, inject_frame and close from each capture's main.log steps; byte-diffs TX URBs.
- `scripts/chips/rt2500usb/test_hw_rt2500usb.py --phase {open,macinit,bbpinit,chaninit,rx,deauth}`:
  staged bring-up on hardware; `rx` drains bulk-IN, `deauth` needs `--bssid` and `--client`.

## Debug log

### 2026-12-10: RX stop/start around inject

TX lab ch1, Windows/WinUSB, one run each: with the bracket 743 frames/s sent, responder 50/50 ACKed;
without it 189/s, and FakeAP hears 6 of 50 probe requests (5 ACKed). Kept. `verify_pcap` passes all
3 captures end to end without it. The cause on the host side (RX reader vs bulk-OUT on WinUSB) is
not found.

### 2026-12-10: close() / disable_radio not ported

No stop_queues / flush, no MAC_CSR13/14 = 0x2121 and TXRX_CSR19 = 0 (rt2500usb.c:968-976), no
`vendor_request_sw(USB_RX_CONTROL)` (rt2x00usb.c:560-564), PRESENT not cleared, neither lock taken.
close leaves RX on and HOST_READY set, which sends the next connect down the warm branch: porting
it changes warm reattach.

### 2026-12-10: active monitor ACK counts

rx_autoack spoofed-MAC ACKs 97-107/100 on ch1, 6, 8-11 (off, silicon and bogus 0); TX lab responder
50/50. A dip to 8-20 on ch8-9 cleared when an AP 3 ft from the card was turned off; earlier runs
(20-28/100, responder 0-34/50) may have had the same AP on.

### 2026-12-10: RF5222 channel 66

The C's rf_vals_5222 has a row keyed 66 between 52 and 60 and none for 56 (rt2500usb.c:1638).
`config_channel` tunes 66; SUPPORTED_CHANNELS drops it. No RF5222 unit: only RF2525E is tested on
hardware.
