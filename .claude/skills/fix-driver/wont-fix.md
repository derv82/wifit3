# Won't fix: divergences from the C for every driver

Code inside a skipped path is still ported when the path wifit3 runs uses it,
or when it sets shared state.

- LED lights on TX only, off otherwise. No timer-driven blink.
- 20 MHz only. No 40/80/160 MHz tuning.
- No station mode: bring-up goes straight to the C's monitor entry. STA opmode
  and associated-station paths are not ported. If bring-up or RX fails without
  them, port the part of the STA path it needs.
- One RX reader. No extra RX consumer threads. No libusb async URBs (not every
  libusb supports them on every platform). Don't propose either.
- No regulatory domain: TX power takes the EEPROM/EFUSE cap only.
- ACK frames stay out of RX until _enable_rx_acks.
- No calibration tick while scan-hopping; a non-scan tune gets the C's full
  calibration. Exception: if a 10-20 min soak shows degradation or the card
  going deaf, port the tick.
- close() runs only when the app quits; there's no in-app disconnect.
- Bring-up: MediaTek cold-boots on every load. Realtek and Ralink reattach
  warm where possible; follow how the existing drivers of that vendor do it.
- connect() ends tuned to channel 1; a 5 GHz-only chip ends on the C's 5 GHz start channel.
- Sub-ms waits (udelay, usleep_range < 1 ms): no sleep, re-read. A real wait
  uses time.sleep; asyncio.sleep rounds to the 15.6 ms Windows tick.
- No hardware key table use. Init-time writes that clear it are ported.
- No rate adaptation; injected frames use a fixed rate. RA init is ported.
- No per-frame no-ACK: the ACK request follows addr1's group bit.
- inject_frame stamps the sequence number and keeps the caller's Duration; mac80211's
  injected-frame Duration/seq handling is not ported.
- One tune per set_channel: mac80211's release to the default channel before a monitor
  channel change is not ported.
- No rfkill: hardware radio-switch polling is not ported.
- No TX status: inject_frame doesn't wait for or report a frame's TX result, so the C's TX status
  reads (polled registers, status events) are not ported.
- No hardware AP or beacon slots.
- No BT-coex: the port follows the C built with BT-coex off, so it runs the C's
  WiFi-only coex path on every card.
- No power save, LPS, suspend/resume or WoWLAN.
- USB only: mmio, PCIe and SDIO branches are not ported.
- After unplug, register access, set_channel and inject_frame raise ENODEV; the C no-ops.
- RX delivers the MPDU without FCS.
- inject_frame writes each frame at once: no holding a BURST entry for the next frame's kick.
- RX reader stops after 5 consecutive read errors of any kind (shared chips/rx_reader.py).
- RX backlog overflow drops on the host: the shared reader discards whole batches when 256 buffers wait.
- Active monitor writes the self-MAC only: `bssid` is ignored (no BSSID, TSF or TBTT sync).
- Never write EFUSE/EEPROM, even where the C has a write path.

Not divergences (the C does these): firmware shipped unmodified and parsed as
the C; RX fields decoded with no consumer; one bulk-OUT in flight at a time.
