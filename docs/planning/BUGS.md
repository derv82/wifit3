# Wifit3: Known Bugs & QoL

Tracked defects and design debt.

## Expand EFUSE support

Most drivers were ported against the single device they were tested on, so EFUSE derived values
(antenna count, TX power tables) sit in the code as constants. A device whose EFUSE differs then
gets wrong values with no error raised: little or no RX/TX, or wedging.

Direction: per driver, list the EFUSE fields the vendor driver reads, compare against the wifit3
driver, port what is missing. The vendor's per field parsers are uniformly named, so the field list
comes out of the vendored source directly:

    grep -rhoE 'Hal_EfuseParse[A-Za-z0-9_]+' <vendor-tree>/ | sort -u

On a tree that compiles several chips that reports more fields than the one chip uses. Narrowing it
to the chip's own efuse reader gives the exact set, e.g. for RTL8822CU:

    sed -n '/rtl8822c_read_efuse/,/^}/p' hal/rtl8822c/rtl8822c_ops.c | grep -oE 'Hal_[A-Za-z0-9_]+' | sort -u

## PSK-SHA384 and FT-PSK-SHA384 handshakes are not yet supported

**Problem.** AKM 20 (PSK-SHA384) and AKM 19 (FT-PSK-SHA384) derive the KCK and MIC with SHA-384
(24-byte MIC). `-m 22000` has no SHA-384 path in released hashcat, so wifit3 withholds these
captures as "not yet supported". Hashcat mainline added one ([hashcat#4931](https://github.com/hashcat/hashcat/issues/4931)).

**Direction.** Once a hashcat release ships it, add the hashline format and drop the withhold.

## WPA-Enterprise credentials are not yet supported

**Problem.** An Enterprise 4-way is keyed by a per-session PMK from EAP and is never crackable.
The crackable secret is the user's credential: an EAP-MD5 challenge/response (`-m 4800`) sent in
the clear, or an MSCHAPv2 response (`-m 5500`) that PEAP/TTLS hide inside TLS, so it takes a rogue
AP (an Enterprise EvilTwin). Vault, the cracker and capture storage all assume `.hc22000`.

**Direction.** A new capture type through Vault and the cracker; scope it before starting.

## Multiple drivers have no TX lock

**Problem.** Without a lock, concurrent injects reach the device out of call order. Before mt7921au
got one, the TX lab saw 42-46 of 500 flooded frames arrive out of order (rtl8822bu has a lock: 0).
No lock in: rt3572, rtl8187. rt3572 / rt5572 can also transmit in the middle of a retune.

## Focus view CPU usage

**Problem.** Focus is the most CPU-heavy screen. After the LED art and signal bar were changed to
repaint only on change, 120 s of Focus costs 27.5-30.7 s of CPU on the Windows PC (was 44.8 s),
against 24.8 s for the Scanner (1 run each). Remaining suspects are the per-tick snapshot rebuild
and Textual compositing.

## RTL8821CU never reports its silicon MAC

`rtl8821cu_dkms` reads the MAC from EFUSE and writes it to the chip during bring-up
(`bringup.py:124`, `driver.py:307`), but `self.mac_address` stays at its initial `None`
(`driver.py:75`): nothing assigns it. So `WlanInterface.mac_address` is None for every 8821CU: the
Focus card shows no MAC, and `scripts/ack/rx_autoack.py` blames a warm boot.

Fix: assign `self.mac_address` from `efuse.mac_address(self.info)` at bring-up, like the other drivers.

## MT7612U bring-up: LOAD_CR (MCU cmd 2) times out

**Problem.** `connect()` fails with `BringUpError(mcu-load-cr): LOAD_CR (BBP table) failed`
(`MCU CMD cmd=2 wait_resp failed with [Errno 10060] Operation timed out`) right after firmware and
the WCID/SKEY clears. 2026-11-30: once from the app (its log shows `setup.windows: Restore` rebinding
WinUSB 15 ms before bring-up), after e51a9756 (quit skips mac_stop); a retry without a replug worked.
Not reproduced by quit → idle 1 / 5 / 20 min → bring-up (1 run each). Earlier reports (before
4f9db255): persistent until replug, after 7-12 warm bring-ups. Unknown: how the app session before
the failure ended, and whether `Restore` runs on every launch.

## MAC filter and ACK delivery differ across drivers

**Problem.** Some drivers pass ACK frames up by default, others filter them; `enable_rx_acks`
counts only ACKs addressed to us. Whether active monitor (auto-ACK, retry-until-ACK) works per
driver may depend on the same MAC filter bits. Not surveyed.

**Direction.** Per driver: does RX deliver every ACK on the air, with and without `enable_rx_acks`.

## WEP campaigns keep sending after the device is gone

**Problem.** Once a driver reports the device gone (ENODEV), ARP replay retries a burst every
2 s until the user leaves Focus (`arp_replay.py:294` catches and logs), and Focus shows nothing.
Seen once, RTL8814AU on a loose cable, Windows: 9 failed bursts over 18 s; RX kept working.

## MT7601U drops 22% of a TX burst

**Problem.** In the TX lab, 388 of 500 flooded frames reach the sniffer, while broadcast is 100/100 and beacons 98%. Burst-only.

## (CANTFIX) RTL8822BU TP-Link Archer T4U v3 / T4U+ ambiguity

**Problem.** TP-Link manufactured multiple different models that all share
the same exact device metadata.  A USB device with VID:PID `2357:0115` could be
Archer T4U v3, v3.2, or Archer T4U+. All other descriptors appear to be identical.

Known T4U+ sample (identical to T4U "v3.6" sample):
- `idVendor:idProduct`: `2357:0115`
- `manufacturer`: `Realtek`
- `product`: `802.11ac NIC`
- `serial`: `123456`
- `bcdDevice`: `0210`
- `bcdUSB/version`: `2.10`
- `speed`: `480`
- `chipset`: `RTL8822BU` (could be RTL8812BU given online reports)

Links:
- [linux-hardware.org@`2357:0115`](https://linux-hardware.org/?id=usb:2357-0115) (RTL8822BU, RTL8812BU)
- [Wi-Cat.ru@T4Uv3.2](https://wikidevi.wi-cat.ru/TP-LINK_Archer_T4U_v3.2) *("probably rtl8812bu")*
  - [Wi-Cat.ru `2357:0115` disambiguation](https://shorturl.at/5iTC7)

**Direction.** Keep dumping device info from other models; spot the diff.
