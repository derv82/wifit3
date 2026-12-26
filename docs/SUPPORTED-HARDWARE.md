# Wifit3 Hardware Testing & Verification

The matrix below captures *how well wifit3 drives each card* right now. Every blemish is
either a documented Wifit3 bug or a hardware limitation; the deep per-card detail and history
live in each chip's `<CHIP>.md` (linked under its table).

**✅** works · **⚠️** works, with a caveat · **❌** tried, broken · **⬜** not run yet

- **RX** (receive): range, reception quality, channel tune. *Passive* captures rely on RX.
- **TX** (frame injection): Deauths, WPS, WEP, PMKID extraction, etc all rely on TX.
- **ACKs**: radio HW-ACKs a forged MAC. WPS relies heavily on Auto-ACKing, PMKID less so, Deauth/WEP not at all.
- **Port**: performance comparison to the Linux driver port (RX breadth & quality).
- **AP**: hosts a BSS of its own (EvilTwin / FakeAP): beacons on cadence and completes a
  client's auth, assoc and m2. The bands it manages that on are in brackets.
- **Stress**: 30-min channel-hopping soak, only tracks RX degradation over time.
- **Grade**: summary/rollup of the above metrics as a final letter grade.

## Matrix

| Chipset | RX | TX | ACKs | Port | AP | Stress | Grade |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| [AR9271](#ar9271) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [MT7612U](#mt7612u) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [MT7610U](#mt7610u) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [MT7921AU](#mt7921au) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [MT7925AU](#mt7925au) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [MT7601U](#mt7601u) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8188EUS](#rtl8188eus) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8192FU](#rtl8192fu) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8812AU](#rtl8812au) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8821AU](#rtl8821au) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8821CU](#rtl8821cu) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8852AU](#rtl8852au) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8922AU](#rtl8922au) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8822BU](#rtl8822bu) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8822CU](#rtl8822cu) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RT3070](#rt3070) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RT5372](#rt5372) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RT2870](#rt2870) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | A |
| [RTL8188FTV](#rtl8188ftv) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | B |
| [RT5370](#rt5370) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | B |
| [RT5572](#rt5572) | ✅ | ⚠️ | ✅ | ✅ | ✅ | ✅ | B |
| [RTL8192EU](#rtl8192eu) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | B |
| [RTL8187L](#rtl8187l) | ✅ | ✅ | ⚠️ | ✅ | ⚠️ | ✅ | C |
| [RT2500USB](#rt2500usb) | ⚠️ | ✅ | ✅ | ✅ | ✅ | ✅ | C |
| [RTL8814AU](#rtl8814au) | ❌ | ✅ | ✅ | ⚠️ | ✅ | ✅ | D |
| [RTL8192CU](#rtl8192cu) | ✅ | ✅ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |

## Atheros Chipset
### AR9271
<img align="right" width="110" src="../assets/cardart/stack-ar9271.png" alt="ALFA AWUS036NHA / TP-Link TL-WN722N / D-Link DWA-126">

*ALFA AWUS036NHA / TP-Link TL-WN722N / D-Link DWA-126 · 2.4 GHz*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **92% (A)** | 2026-07-25 | Full 2.4 GHz attack suite, kernel-parity RX (now baselined). |
| RX | ✅ | 2026-11-02 | Ref AP 7.3 vs 7.7/s (95%); 61 vs 63 APs; RSSI +0.7 dB. |
| Port | ✅ | 2026-07-25 | Matches ath9k_htc: Ref AP beacon rate + RSSI parity. |
| Handshake | ✅ | 2026-07-25 | Deauth → 4-way (M1–M4). |
| PMKID | ✅ | 2026-07-25 | Passive + active extract. |
| WEP | ✅ | 2026-07-25 | ChopChop + ARP replay ~200 IVs/s. |
| WPS | ✅ | 2026-07-25 | PIN → M7 (5/5). |
| ACKs | ✅ | 2026-07-25 | Auto-ACK forged MAC via active monitor (Addr2-keyed). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-07-29 | 30-min 13-ch soak, flat (trend 0.91). |

→ [AR9271_V2.md](../src/wifit3/chips/ar9271_v2/AR9271_V2.md)

## Realtek Chipsets
### RTL8187L
<img align="right" width="74" height="165" src="../assets/cardart/card-awus036h.png" alt="ALFA AWUS036H">

*ALFA AWUS036H · 2.4 GHz*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **71% (C)** | 2026-07-25 | Matches Linux RX + TX, limited 802.11g, hard-MAC (no auto-ACKs), 100 ivs/s WEP. |
| RX | ✅ | 2026-10-20 | ref AP 7.4 vs linux 7.9/s (94%); breadth 53 vs 63; RSSI −0.5 dB; 11/11 channels heard their own beacons. |
| TX | ✅ | 2026-07-25 | Deauth + WEP inject; live-confirmed. |
| ACKs | ⚠️ | 2026-07-25 | Hard-MAC = fixed-MAC (can't ACK spoofed MACs). |
| Port | ✅ | 2026-10-20 | Matches rtl8187: beacon rate 94% (7.4 vs 7.9/s), RSSI −0.5 dB over 48 shared APs; breadth 53 vs 63 APs. |
| Handshake | ✅ | 2026-07-25 | Deauth → 4-way. |
| PMKID | ✅ | 2026-07-25 | Passive + active. |
| WEP | ✅ | 2026-07-25 | FakeAuth + ARP replay + ChopChop; ~100 IVs/s. |
| WPS | ✅ | 2026-07-25 | PIN → M7 (4/5, via the silicon-MAC path). |
| AP | ⚠️ | 2026-11-29 | hosts only at its own MAC (fixed MAC); completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-07-29 | 30-min 13-ch soak, flat (trend 1.06). |

→ [RTL8187L.md](../src/wifit3/chips/rtl8187/RTL8187L.md)

### RTL8188EUS
<img align="right" width="96" height="165" src="../assets/cardart/card-tpwn722nv23.png" alt="TP-Link TL-WN722N v2/v3">
<img align="right" width="72" src="../assets/cardart/card-mercusys-mw150us.png" alt="Mercusys MW150US">

*TP-Link TL-WN722N v2/v3 / Mercusys MW150US · 2.4 GHz*

> Mercusys MW150US (`2c4e:0102`) is stable in current use.

> Ported from the [aircrack-ng/rtl8188eus](https://github.com/aircrack-ng/rtl8188eus) vendor/DKMS
> port.

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **88% (A)** | 2026-10-27 | Linux-parity RX + full 2.4 attack suite. |
| RX | ✅ | 2026-10-27 | 7.1 bcn/s = linux; breadth 94 vs 95; RSSI 0.0 dB. |
| Port | ✅ | 2026-10-27 | Byte-exact vs 4 vendor cold boots (A- and I-cut). |
| Handshake | ✅ | 2026-10-27 | Deauth → 4-way. |
| PMKID | ✅ | 2026-10-27 | Passive + active. |
| WEP | ✅ | 2026-10-27 | ChopChop + ARP replay ~150 IVs/s. |
| WPS | ✅ | 2026-10-27 | PIN; PBC. |
| ACKs | ✅ | 2026-10-27 | Auto-ACK forged MAC via active monitor (Addr2-keyed). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-10-27 | 30-min soak, flat (trend 1.00). |

→ [RTL8188EUS_DKMS.md](../src/wifit3/chips/rtl8188eus_dkms/RTL8188EUS_DKMS.md)

### RTL8188FTV
*No-name 0bda:f179 dongle · 2.4 GHz · 1T1R*

> Ported from the [kelebek333/rtl8188fu](https://github.com/kelebek333/rtl8188fu) vendor/DKMS driver. Channels 1-14.

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **B** | 2026-11-02 | B: weak RF (short TX range), otherwise Linux-parity RX + full 2.4 attack suite. |
| RX | ✅ | 2026-11-02 | Ref AP 6.1 vs 6.9/s (88%); breadth 76 vs 75; RSSI +0.7 dB (1 sweep; ±2/s run to run). |
| TX | ✅ | 2026-11-02 | 100/100 deauths on air; unACKed frames retry to the limit (13 copies). |
| ACKs | ✅ | 2026-11-02 | Auto-ACK forged MAC via active monitor (REG_MACID): 98/100 spoofed, 99/100 own. |
| Port | ✅ | 2026-11-02 | Byte-exact vs 3 vendor cold boots; PR#62 driver 5.1/s in the same session. |
| Handshake | ✅ | 2026-09-25 | Deauth → 4-way. |
| PMKID | ✅ | 2026-11-02 | Active: 3/3. |
| WEP | ✅ | 2026-11-02 | ARP replay + ChopChop ~28-90 IVs/s; PTW key recovered. |
| WPS | ✅ | 2026-11-02 | PIN → M7: hostapd 3/3, AirLink 1/1. |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-11-02 | 20-min 13-ch soak, OK (trend 1.20), 0 USB errors. |

→ [RTL8188FTV_DKMS.md](../src/wifit3/chips/rtl8188ftv_dkms/RTL8188FTV_DKMS.md)

### RTL8192CU

*TP-Link TL-WN823N v1 (`0bda:8178`) · 2.4 GHz*

> Ported from the mainline Linux `rtlwifi` driver (`rtl8192cu/`, `rtl8192c/`, `usb.c`), Linux v6.12.107.
> **No card in hand.** RX and TX are user-reported; nothing below is measured.

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **ungraded** | 2026-11-11 | No card in hand: no RX, TX, ACK or soak measurement to score. |
| RX | ✅ | 2026-11-08 | User-reported on both VID:PIDs ([#71](https://github.com/derv82/wifit3/issues/71), [#127](https://github.com/derv82/wifit3/issues/127)). |
| Port | ⬜ | | No Linux baseline; register-level fidelity only (verify_pcap). |
| TX | ✅ | 2026-11-11 | User-reported: deauth → `.hc22000` ([#127](https://github.com/derv82/wifit3/issues/127)). |
| Handshake / PMKID / WEP / WPS | ⬜ | | |
| ACKs | ⬜ | | Active monitor (MSR infra + REG_MACID) ported; untried. |
| AP | ⬜ | | |
| Stress | ⬜ | | |

### RTL8192EU
<img align="right" width="110" src="../assets/cardart/stack-rtl8192eu.png" alt="TP-Link TL-WN823N / TL-WN821N / TL-WN822N">

*TP-Link TL-WN823N v2/v3 (`2357:0109`) / TL-WN821N v5/v6 (`2357:0107`) / TL-WN822N v4 (`2357:0108`, untested) · 2.4 GHz*

> Ported from the mainline Linux `rtl8xxxu` driver (`8192e.c` / `core.c`), Linux v6.19.14.

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **87% (B)** | 2026-11-20 | Kernel-parity RX and the full 2.4 GHz attack suite; WEP ~125 IVs/s. |
| RX | ✅ | 2026-11-20 | Ref AP 6.4–7.3 vs 7.2–7.3/s (89–100%); breadth 68–73, same as Linux; 11/11 channels. |
| Port | ✅ | 2026-11-20 | Matches rtl8xxxu v6.19.14 (replugged A/B/A/B); RSSI median ≤0.6 dB; `verify_pcap` 6/6, 99.92%. |
| TX | ✅ | 2026-11-20 | tx_lab: broadcast 100/100, unicast 7 copies (HW retry limit), FakeAP beacons 265/283 heard. |
| Handshake | ✅ | 2026-11-20 | Deauth → 4-way. |
| PMKID | ✅ | 2026-11-20 | Active extract (M1). |
| WEP | ✅ | 2026-11-20 | ARP replay ~125 IVs/s; ChopChop. |
| WPS | ✅ | 2026-11-20 | PIN (PixieDust); PBC untested. |
| ACKs | ✅ | 2026-11-20 | Auto-ACK spoofed MAC via active monitor (on: ACKed, off: 0/100) & silicon. |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-11-20 | 30-min 14-ch soak, flat (trend 1.16). |

→ [RTL8192EU.md](../src/wifit3/chips/rtl8192eu/RTL8192EU.md)

### RTL8192FU
<img align="right" width="140" src="../assets/cardart/card-dlink-an3u-n300.png" alt="D-Link AN3U rev. A1">

*D-Link AN3U rev. A1 · 2.4 GHz*

> Ported from the mainline Linux `rtl8xxxu` driver (`8192f.c` / `core.c`), Linux v6.19.14.

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **92% (A)** | 2026-10-23 | Kernel-parity RX + full 2.4 attack suite. |
| RX | ✅ | 2026-10-23 | Ref AP 7.0 vs 7.6/s (92%); breadth 101 vs 102; RSSI −0.6 dB; 11/11 channels. |
| Port | ✅ | 2026-10-23 | Matches rtl8xxxu: Ref AP beacon rate + RSSI parity. |
| TX | ✅ | 2026-10-23 | Deauth + WEP inject; live-confirmed. Deauth ACKs: AP 10/10, client 0/10. |
| Handshake | ✅ | 2026-10-23 | Deauth → 4-way (M1–M4). |
| PMKID | ✅ | 2026-10-23 | Active extract (M1). |
| WEP | ✅ | 2026-10-23 | ChopChop + ARP replay ~150–200 IVs/s. |
| WPS | ✅ | 2026-10-23 | PIN, 2–3 s per PIN; PBC untested. |
| ACKs | ✅ | 2026-10-23 | Auto-ACK forged MAC via active monitor (Addr2-keyed) & silicon (102/100). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-10-23 | 30-min 14-ch soak, flat (trend 1.01). |

→ [RTL8192FU.md](../src/wifit3/chips/rtl8192fu/RTL8192FU.md)

### RTL8812AU
<img align="right" width="109" height="165" src="../assets/cardart/card-awus036ach.png" alt="ALFA AWUS036ACH">

*ALFA AWUS036ACH · 2.4 / 5 GHz*

> DKMS hops 2.4↔5 GHz clean. *(The DKMS driver won't compile on kernel 6.19, so the
> same-driver Port baseline couldn't be re-run fresh. Port ✅ is vs the prior linux-DKMS + a clean
> live dual-band hop.)*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **91% (A)** | 2026-07-25 | Clean dual-band DKMS port, full attack suite. |
| RX | ✅ | 2026-07-07 | DKMS ref2g 6.4/s, ref5g 9.2/s, breadth 91/40; no wedge on the dual-band hop. |
| Port | ✅ | 2026-07-07 | Clean dual-band hop; same-driver baseline stale (6.19 build fails). See note. |
| TX | ✅ | 2026-07-25 | Client drop + reconnect caught. |
| Handshake | ✅ | 2026-07-25 | M2/M4 (ToDS): crackable. |
| PMKID | ✅ | 2026-07-25 | Capture + active extract. |
| WEP | ✅ | 2026-07-25 | Replay + ChopChop. |
| WPS | ✅ | 2026-07-25 | PIN + PBC. |
| ACKs | ✅ | 2026-07-25 | HW-ACK forged MAC (WPS/PMKID). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-07-29 | 30-min 22-ch dual-band soak, flat (trend 1.08). |

→ [RTL8812AU_DKMS.md](../src/wifit3/chips/rtl8812au_dkms/RTL8812AU_DKMS.md)

### RTL8814AU
<img align="right" width="140" src="../assets/cardart/stack-rtl8814au.png" alt="ALFA AWUS1900 (top) / ASUS USB-AC68 (bottom)">

*ALFA AWUS1900 · 2.4 / 5 GHz · 4T4R*

> The maintainer of the DKMS driver says Realtek's support for this driver is subpar, that the
> driver itself is not good, and advises not using cards that rely on this driver
> ([morrownr/8814au#37](https://github.com/morrownr/8814au/issues/37#issuecomment-900581613)).

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **60% (D)** | 2026-07-25 | Sometimes wedges after hopping; WEP severely limited (~10-20 IVs/s). Rest of the suite fine. |
| RX | ❌ | 2026-07-25 | Matches Linux when unwedged (6.1/5.8 beacon/s, ref5g 9.8/9.0, RSSI −0.3 dB). |
| Port | ⚠️ | 2026-07-25 | Not a faithful port; Linux does not have the wedge-after-hopping bug. |
| Handshake | ✅ | 2026-06-05 | Deauth → 4-way. |
| PMKID | ✅ | 2026-07-25 | Passive + active (2.4 + 5 GHz). |
| WEP | ⚠️ | 2026-07-25 | Replay + ChopChop, but RX-limited to ~10-20 IVs/s. |
| WPS | ✅ | 2026-07-25 | PIN → M7 (5/5). |
| ACKs | ✅ | 2026-07-25 | Auto-ACK forged MAC via active monitor (Addr2-keyed). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-07-29 | 30-min 22-ch flat (trend 1.04). Continuous hopping avoids wedge. |

→ [RTL8814AU_DKMS.md](../src/wifit3/chips/rtl8814au_dkms/RTL8814AU_DKMS.md)

### RTL8821AU
<img align="right" width="110" src="../assets/cardart/stack-rtl8821au.png" alt="ALFA AWUS036ACS (top) / Archer T2U+ (middle) / Archer T2U (bottom)">

*ALFA AWUS036ACS / Archer T2U+ / Archer T2U · 2.4 / 5 GHz*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **91% (A)** | 2026-07-25 | Clean dual-band on both variants, full attack suite, no wedge. |
| RX | ✅ | 2026-07-07 | DKMS ref2g 7.0/7.8 (90%), ref5g 9.3/9.6 (97%), breadth 66/31. |
| Port | ✅ | 2026-07-07 | Matches linux both bands. |
| Handshake | ✅ | 2026-07-25 | Deauth → 4-way. |
| PMKID | ✅ | 2026-07-25 | Passive + active. |
| WEP | ✅ | 2026-07-25 | Replay + ChopChop. |
| WPS | ✅ | 2026-07-25 | PIN + PBC. |
| ACKs | ✅ | 2026-07-25 | HW-ACK forged MAC (WPS/PMKID). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-12-02 | T2U+, 10-min 39-ch soak: median 124 APs, was 101.5 the day before the December fixes. 30-min 22-ch soak on 2026-07-30: flat (trend 1.03). |

→ [RTL8821AU_DKMS.md](../src/wifit3/chips/rtl8821au_dkms/RTL8821AU_DKMS.md)

### RTL8821CU

*Auscoumer 600 Mbps / Mercusys MU6H v1.0, v1.3 · 2.4 / 5 GHz*

> Mercusys MU6H v1.3 (`2c4e:0105`) reported working (#210); grades are from the Auscoumer.

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **90% (A)** | 2026-12-04 | 5→2.4 silence fixed; dual-band RX at/above the previous port, full attack suite, WEP ~160 IVs/s. |
| RX | ✅ | 2026-12-04 | 5→2.4 switch: ch1 heard 495/453/524 frames in 10 s (3/3 runs). 5-min soaks ×2: ref2g 7.5/6.5, ref5g 9.7/9.7 bcn/s, 92/96 APs (previous port: 6.9/7.3, 9.6/9.6, 84/85). |
| Port | ✅ | 2026-12-04 | `verify_pcap` reproduces connect + 57 tunes + 37 watchdog ticks on 3 captures (`close()` not ported); remaining deviations in the chip doc. Bring-up 10/10 in ~15 loops. |
| TX | ✅ | 2026-12-04 | Deauth works. tx_lab: flood 500/500 (ch1), 497/500 (ch149); FakeAP beacons 282/282, 275/281; responder 50/50 ACKed + answered (2G+5G). |
| Handshake | ✅ | 2026-06-24 | 4-way captured. |
| PMKID | ✅ | 2026-12-04 | Works. |
| WEP | ✅ | 2026-12-04 | ChopChop + ARP replay ~160 IVs/s (no 5 GHz WEP target). |
| WPS | ✅ | 2026-12-04 | PIN + PBC; WPS probe. |
| ACKs | ✅ | 2026-12-04 | Auto-ACK spoofed MAC via active monitor (on: 100/100 ch1, off: 0) & silicon (101/100, 2G). Stop-on-ACK: median 1 copy (live target), 7 (dead). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-12-04 | 20-min 39-ch soak, flat (trend 1.06, no death-detect). |

→ [RTL8821CU_DKMS.md](../src/wifit3/chips/rtl8821cu_dkms/RTL8821CU_DKMS.md)

### RTL8822BU
<img align="right" width="140" src="../assets/cardart/stack-rtl8822au.png" alt="TP-Link Archer T3U Plus (top) / TP-Link Archer T4U Plus (bottom)">

*TP-Link Archer T3U Plus v1 / Archer T4U v3 / T4U+ · 2.4 / 5 GHz*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **95% (A)** | 2026-12-12 | Matches linux RX, full attack suite, best 5G range. |
| RX | ✅ | 2026-12-12 | Matches linux 88x2bu (T4U + T3U, ch1–11 + 5G non-DFS): ref2g 5.5–5.9 vs 4.6–6.9/s, ref5g 9.1–9.5 vs 9.5–9.6/s; breadth 70–82/52–78 vs 69–77/49–75; RSSI 0.0/−0.2 dB. |
| Port | ✅ | 2026-12-12 | Audited against 88x2bu C (BT-coex off); verify_pcap replays 5/6 captures end to end. |
| TX | ✅ | 2026-12-12 | tx_lab: flood 488/500 (ch1), 499/500 (ch157); FakeAP beacons 277/283, 279/280; responder 50/50 ACKed + answered (2G+5G). |
| Handshake | ✅ | 2026-12-12 | Deauth → full M1–M4. |
| PMKID | ✅ | 2026-12-12 | Passive capture + extract. |
| WEP | ✅ | 2026-12-12 | ChopChop + ARP replay ~160 IVs/s. |
| WPS | ✅ | 2026-12-12 | PIN + PBC + WPS probe (2G+5G). |
| ACKs | ✅ | 2026-12-12 | Auto-ACK forged MAC via active monitor (spoofed + silicon). |
| AP | ✅ | 2026-12-12 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-12-12 | 30-min 39-ch soak, flat (trend 1.12). |

→ [RTL8822BU_DKMS.md](../src/wifit3/chips/rtl8822bu_dkms/RTL8822BU_DKMS.md)

### RTL8822CU
<img align="right" width="140" src="../assets/cardart/card-dlink-ac13u.png" alt="D-Link AC13U rev. A1">

*D-Link AC13U (rev A1) · 2.4 / 5 GHz*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **A** | 2026-09-02 | Dual-band kernel-parity RX + full attack suite; spoofable ACKs. |
| RX | ✅ | 2026-11-05 | 2G: 5.0 vs 3.5/s, 5G: 9.7 vs 9.7/s; RSSI +0.5 dB. |
| Port | ✅ | 2026-09-02 | Matches linux-DKMS (rtl88x2cu) both bands. |
| TX | ✅ | 2026-11-06 | Deauth + PMKID, 2.4 + 5 GHz; TX Lab flood 499/500 in order. |
| Handshake | ✅ | 2026-11-05 | Deauth → M1–M4; evil twin capture. |
| PMKID | ✅ | 2026-11-06 | Passive + active, 2.4 + 5 GHz. |
| WEP | ✅ | 2026-09-02 | ChopChop + ARP replay ~220 IVs/s. |
| WPS | ✅ | 2026-11-05 | PIN → M7; Pixie Dust cracked. |
| ACKs | ✅ | 2026-09-02 | Auto-ACK forged MAC in active monitor; TX stops on ACK. |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-11-04 | 30-min 23-ch dual-band soak (trend 0.88). |

→ [RTL8822CU.md](../src/wifit3/chips/rtl8822cu/RTL8822CU.md)

### RTL8852AU
<img align="right" width="140" src="../assets/cardart/card-archertx20uplus.png" alt="TP-Link Archer TX20U Plus">

*TP-Link Archer TX20U Plus · 2.4 / 5 GHz · Wi-Fi 6 (rtw89 8852A)*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **A** | 2026-12-23 | Hears the most APs of any card so far on both bands; full attack suite. |
| RX | ✅ | 2026-12-23 | Matches linux: 2G 7.3 vs 7.0/s, 5G 9.3 vs 9.1/s; 141/94 vs 142/87 APs. |
| Port | ✅ | 2026-12-23 | Replays 100% of 3 linux captures (waived: linux's extra ch1 tunes, DFS calibration). |
| TX | ✅ | 2026-12-23 | Deauth works; TX Lab flood 500/500 (2G+5G). |
| Handshake | ✅ | 2026-12-23 | Deauth → M1–M4; passive. |
| PMKID | ✅ | 2026-12-23 | Works (2G+5G). |
| WEP | ✅ | 2026-12-23 | ChopChop + ARP replay ~125 IVs/s. |
| WPS | ✅ | 2026-12-23 | PIN (2G), PBC (5G), WPS probe. |
| ACKs | ✅ | 2026-12-23 | Auto-ACK spoofed MAC via active monitor; TX stops on ACK. |
| AP | ✅ | 2026-12-23 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-12-23 | 30-min 23-ch dual-band soak (trend 0.92). |

→ [RTL8852AU.md](../src/wifit3/chips/rtl8852au/RTL8852AU.md)

### RTL8922AU
<img align="right" width="140" src="../assets/cardart/stack-rtl8922au.png" alt="ASUS USB-BE93 (top) / TP-Link TL-7DN9200 (bottom)">

*ASUS USB-BE93 / TP-Link TL-7DN9200 · 2.4 / 5 GHz · Wi-Fi 7 (rtw89 8922A)*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **A** | 2026-07-30 | Accurate rtw89 port (verify_pcap PASS ×3); full attack suite works on USB-A. USB-3 starves RX (see RX). |
| RX | ✅ | 2026-07-30 | Dual-band monitor RX; yield tracks USB speed (USB-A ~70-90 APs, USB-3 ~16, 2.4 GHz worst). |
| TX | ✅ | 2026-07-30 | Deauth + WPS + PMKID inject, 2.4 + 5 GHz (probe-req drew 38 responses). |
| ACKs | ✅ | 2026-07-30 | Auto-ACKs a forged MAC via active monitor (SPOOFABLE); WPS-PIN + PMKID confirm it. |
| Port | ✅ | N/A | verify_pcap PASS on all 3 cold-boot captures (register + bulk-OUT byte-for-byte), both bands. |
| Handshake | ✅ | 2026-07-30 | Deauth → 4-way, 2.4 + 5 GHz. |
| PMKID | ✅ | 2026-07-30 | Passive + active, 2.4 + 5 GHz. |
| WEP | ✅ | 2026-07-30 | USB-A: ChopChop 32B/15s, ARP ~180 IVs/s. USB-3: ~1min/32B, ~8 IVs/s (RX-starved). |
| WPS | ✅ | 2026-07-30 | PIN works. |
| AP | ✅ | 2026-11-29 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-07-29 | 30-min USB-A soak, flat (93→102 active, trend ~1.0). USB-3 drops RX to ~15 (2.4 GHz hit hardest). |

→ [RTL8922AU.md](../src/wifit3/chips/rtl8922au/RTL8922AU.md)

## Mediatek Chipsets
### MT7601U

*Two generic nano dongles · 2.4 GHz*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **94% (A)** | 2026-10-06 | Linux-parity RX, the fleet's fastest WEP, full campaign suite. |
| RX | ✅ | 2026-10-06 | ref2g 7.8 and 7.9 b/s across two units; breadth 86 / 69 APs (2.4 only); 11/11 channels heard their own beacons, 0 silent. |
| Port | ✅ | 2026-10-06 | Matches mt7601u on both units: RSSI −1.2 / −1.0 dB over 68 / 58 shared APs, beacon rate at parity, breadth gaps run both ways. |
| Handshake | ✅ | 2026-10-06 | Deauth → 4-way capture. |
| PMKID | ✅ | 2026-10-06 | Harvest + passive capture. |
| WEP | ✅ | 2026-10-06 | ChopChop + ARP replay ~500 IVs/s sustained; 17k IVs cracked in 1m40s. |
| WPS | ✅ | 2026-10-06 | PIN → 10 consecutive attempts, 3–8 s each, none timed out. |
| ACKs | ✅ | 2026-10-06 | Auto-ACKs a spoofed MAC 100/100 via active monitor; 0/100 with it off and 0/100 to an unowned MAC. |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-10-06 | 24-min sustained hop, flat (73–88 APs, ~2.3k frames/min, trend ratio 0.80). |

→ [MT7601U.md](../src/wifit3/chips/mt7601u/MT7601U.md)

### MT7610U
<img align="right" width="124" height="165" src="../assets/cardart/card-awus036achm.png" alt="ALFA AWUS036ACHM">

*ALFA AWUS036ACHM · 2.4 / 5 GHz*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **93% (A)** | 2026-07-25 | Faithful dual-band port, linux-parity RX, full suite. |
| RX | ✅ | 2026-07-07 | ref2g 7.1/7.3 (97%), ref5g 9.3/9.7 (96%); breadth 132/34 (best 2.4, matches). |
| Port | ✅ | 2026-07-07 | Matches mt76x0u both bands. |
| Handshake | ✅ | 2026-07-25 | Deauth → 4-way capture. |
| PMKID | ✅ | 2026-07-25 | Passive + active (2.4 + 5 GHz). |
| WEP | ✅ | 2026-07-25 | ChopChop + ARP replay ~190 IVs/s. |
| WPS | ✅ | 2026-07-25 | PIN → M7 (5/5). |
| ACKs | ✅ | 2026-07-25 | Auto-ACK forged MAC via active monitor (spoofed + silicon). |
| AP | ✅ | 2026-11-29 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-07-29 | 30-min 22-ch dual-band soak, flat (trend 1.01). |

→ [MT76X0U.md](../src/wifit3/chips/mt76x0u/MT76X0U.md)

### MT7612U
<img align="right" width="129" height="165" src="../assets/cardart/card-awus036acm.png" alt="ALFA AWUS036ACM">

*ALFA AWUS036ACM · 2.4 / 5 GHz*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **93% (A)** | 2026-07-25 | Faithful dual-band port, linux-parity RX, full suite. |
| RX | ✅ | 2026-11-30 | 2G: 5.9–8.7/8.3 b/s (drifts by hour), 5G: 9.7/9.7 (100%); breadth 109/43 (matches), RSSI −1.5 dB. |
| Port | ✅ | 2026-07-06 | Matches mt76x2u both bands. |
| Handshake | ✅ | 2026-07-25 | Deauth → 4-way (M1–M4). |
| PMKID | ✅ | 2026-07-25 | Passive + active (2.4 + 5 GHz). |
| WEP | ✅ | 2026-07-25 | Replay + ChopChop ~160 IVs/s. |
| WPS | ✅ | 2026-07-25 | PIN → M7 (4/5). |
| ACKs | ✅ | 2026-07-25 | Auto-ACK forged MAC via active monitor (spoofed + silicon). |
| AP | ✅ | 2026-11-29 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-11-30 | 20-min dual-band soak, flat (trend 1.07). |

→ [MT76X2U.md](../src/wifit3/chips/mt76x2u/MT76X2U.md)

### MT7921AU
<img align="right" width="140" src="../assets/cardart/stack-mt7921au.png" alt="ALFA AWUS036AXML (top) / Panda PAU0F (bottom)">

*ALFA AWUS036AXML / Panda PAU0F · 2.4 / 5 GHz*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **A** | 2026-07-25 | Best-in-batch RX + faithful dual-band port, full attack suite. |
| RX | ✅ | 2026-07-06 | 2G: 8.6/8.9 b/s (97%), 5G: 9.3/9.6 (97%); breadth 112/52 APs (matches); RSSI −1.4 dB. |
| Port | ✅ | 2026-07-06 | Matches mt76 both bands. |
| TX | ✅ | 2026-07-25 | Inject 2.4 + 5 GHz. |
| Handshake | ✅ | 2026-07-25 | Deauth → 4-way (M1–M4). |
| PMKID | ✅ | 2026-07-25 | Passive capture + active extract. |
| WEP | ✅ | 2026-07-25 | ChopChop + ARP replay ~220 IVs/s. |
| WPS | ✅ | 2026-07-25 | PIN → M7 (5/5, auto-ACK). |
| ACKs | ✅ | 2026-07-25 | Auto-ACK forged MAC via active monitor (spoofed MAC). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-07-29 | 30-min 22-ch dual-band soak, flat (trend 1.08). |

→ [MT7921AU.md](../src/wifit3/chips/mt7921au/MT7921AU.md)

### MT7925AU
<img align="right" width="127" height="165" src="../assets/cardart/card-netgeara9000.png" alt="Netgear A9000">

*Netgear A9000 · 2.4 / 5 GHz · Wi-Fi 7 (connac3)*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **A** | 2026-07-27 | Kernel-parity dual-band RX and full attack suite; flat 20-min soak. |
| RX | ✅ | 2026-07-27 | 2G: 8.9/8.71 (match), 5G: 9.8/9.79 (match); breadth = Linux; RSSI +0.1 dB. |
| Port | ✅ | 2026-07-27 | Matches mt7925u both bands; accurate RSSI. |
| TX | ✅ | 2026-07-26 | Inject 2.4 + 5 GHz; TXWI byte-exact vs 2 TX pcaps. |
| Handshake | ✅ | 2026-07-26 | Deauth → 4-way. |
| PMKID | ✅ | 2026-07-26 | Captured. |
| ACKs | ✅ | 2026-07-27 | Auto-ACKs forged MACs (via Active Monitor); HW ACK-retries. |
| WPS | ✅ | 2026-07-27 | PIN → M7, 5/5 (active monitor). |
| WEP | ✅ | 2026-07-26 | 2.4 GHz ChopChop + ARP replay ~300 IVs/s. |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-07-29 | 30-min 22-ch soak, flat (trend 1.01, no death-detect). |

→ [MT7925AU.md](../src/wifit3/chips/mt7925au/MT7925AU.md)

## Ralink Chipsets
### RT2500USB
<img align="right" width="71" height="165" src="../assets/cardart/card-buffalonintendo.png" alt="Buffalo Nintendo Wi-Fi">

*Buffalo Nintendo Wi-Fi / RT2570 · 2.4 GHz*

> My first wireless card: It gets an "A" in my book simply for still working after 20 years!

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **78% (C)** | 2026-12-10 | Weakest range of all devices so far; functional with nearby APs. |
| RX | ⚠️ | 2026-12-10 | Weak range: 51 vs 49 APs; ref AP 7.5 vs linux 5.1/s; RSSI +0.8 dB. |
| TX | ✅ | 2026-12-10 | 743/742 frames/s sent/heard, flood 500/500; one copy per frame (retry limit 0). |
| ACKs | ✅ | 2026-12-10 | Auto-ACKs a spoofed MAC via active monitor: 97-107/100 on ch1, 6, 8-11; 50/50 probes ACKed. |
| Port | ✅ | 2026-12-10 | RX parity with linux; verify_pcap 2048/2086 ops; RF2525E tested, 5 other RF types (incl. RF5222 5 GHz) untested. |
| Handshake | ✅ | 2026-12-10 | Deauth → handshake. |
| PMKID | ✅ | 2026-12-10 | Passive + active extract. |
| WEP | ⚠️ | 2026-12-10 | ARP replay <100 IVs/s; ChopChop fails. |
| WPS | ✅ | 2026-12-10 | PIN + PBC. |
| AP | ✅ | 2026-12-10 | beacons 9.3/s and completes auth/assoc/m2 (2G); phone connects |
| Stress | ✅ | 2026-12-10 | 20-min 14-ch soak: flat (trend 0.98). |

→ [RT2500USB.md](../src/wifit3/chips/rt2500usb/RT2500USB.md)

### RT2870
<img align="right" width="75" height="165" src="../assets/cardart/card-awus051nh.png" alt="ALFA AWUS051NH v1">

*ALFA AWUS051NH v1 · 2.4 / 5 GHz · 1T2R (RT2872 + RF2750)*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **A** | 2026-12-10 | Dual-band kernel-parity RX + full attack suite. |
| RX | ✅ | 2026-12-04 | 2G: 9.2 vs 9.2/s, 5G: 9.7 vs 9.7/s; RSSI +0.0 dB. |
| TX | ✅ | 2026-12-10 | tx_lab: broadcast 96/100, unicast 8 copies (HW retry limit), FakeAP beacons 274/289 heard. |
| ACKs | ✅ | 2026-12-10 | Auto-ACK forged MAC via active monitor. |
| Port | ✅ | 2026-12-04 | Matches rt2800usb: beacon rate + RSSI parity. |
| Handshake | ✅ | 2026-12-07 | Deauth → 4-way (M1–M4) on 2G and 5G |
| PMKID | ✅ | 2026-12-04 | Active extract (2G). |
| WEP | ⬜ | - | Not run |
| WPS | ⬜ | - | Not run |
| AP | ✅ | 2026-12-05 | Beacons + auth/assoc/M2 (2G+5G). |
| Stress | ✅ | 2026-12-04 | 20-min soak, flat. |

→ [RT2870.md](../src/wifit3/chips/rt2870/RT2870.md)

### RT3070
<img align="right" width="70" height="330" src="../assets/cardart/stack-rt3070.png" alt="ALFA AWUS036NH / D-Link DWA-140">

*ALFA AWUS036NH · 2.4 GHz · 1T1R*

*D-Link DWA-140 · 2.4 GHz · 2T2R (RT3072)*

Excellent 2.4 GHz front-end (external LNA): strong range, signal, and TX rate.

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **A** | 2026-07-25 | Full 2.4 GHz attack suite; now with a Linux baseline (kernel-parity RX). |
| RX | ✅ | 2026-07-25 | Ref AP 6.9 vs 6.6/s (matches); RSSI accurate. |
| TX | ✅ | 2026-07-25 | Deauth byte-match w/ aireplay-ng. |
| ACKs | ✅ | 2026-07-25 | Auto-ACK forged MAC via active monitor (needs it for stop-on-ACK). |
| Port | ✅ | 2026-07-25 | Matches rt2800usb: Ref AP beacon rate + RSSI parity. |
| Handshake | ✅ | 2026-07-25 | Deauth → 4-way. |
| PMKID | ✅ | 2026-07-25 | Passive + active extract. |
| WEP | ✅ | 2026-07-25 | ChopChop + ARP replay ~136 IVs/s. |
| WPS | ✅ | 2026-07-25 | PIN → M7 (5/5). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-12-07 | 30-min 14-ch soak, flat (trend 1.03; RT3072 1.13). |

→ [RT3070.md](../src/wifit3/chips/rt3070/RT3070.md)

### RT5370

*LOTEKOO 150 Mbps · 2.4 GHz · 1T1R*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **80% (B)** | 2026-07-25 | Kernel-parity RX, nano 1T1R front-end is limited (1/2 good card); WPS flaky. |
| RX | ✅ | 2026-07-08 | ref AP 8.6 vs 9.1/s (95%); breadth 50 vs 57; RSSI +0.8 dB (accurate). |
| Port | ✅ | 2026-07-08 | Matches rt2800usb: beacon rate + RSSI parity; accurate RSSI (+0.8 dB). |
| Handshake | ✅ | 2026-07-25 | Deauth → 4-way. |
| PMKID | ✅ | 2026-07-25 | Capture + active extract. |
| WEP | ✅ | 2026-12-07 | 2.4 GHz ARP replay ~125 IVs/s. ChopChop. |
| WPS | ⚠️ | 2026-07-25 | PIN → M7 but flaky (3-4/5, ~7.6 s median), imperfect stop-on-ACK. |
| ACKs | ✅ | 2026-07-25 | Auto-ACK forged MAC via active monitor (stop-on-ACK imperfect). |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-12-07 | 30-min 14-ch soak, flat (trend 1.09, no death-detect). |

→ [RT5370.md](../src/wifit3/chips/rt5370/RT5370.md)

### RT5372
<img align="right" width="128" height="165" src="../assets/cardart/card-pau06.png" alt="Panda PAU06">

*Panda PAU05 + PAU06 · 2.4 GHz · 2T2R*

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **92% (A)** | 2026-07-25 | Faithful port, linux-parity RX, full attack suite, flat soak. |
| RX | ✅ | 2026-07-06 | 2G 6.6 vs 7.1/s (93%); breadth 75/79; RSSI +0.7 dB. |
| Port | ✅ | 2026-07-06 | Matches linux (rt2800usb); accurate RSSI (+0.7 dB). |
| TX | ✅ | 2026-07-25 | Live → reconnect; byte-match w/ aireplay-ng. |
| Handshake | ✅ | 2026-07-25 | Deauth → 4-way (~27 EAPOL/30 s). |
| PMKID | ✅ | 2026-07-25 | Capture + active extract. |
| WEP | ✅ | 2026-12-07 | ARP replay ~141 IVs/s. ChopChop. |
| WPS | ✅ | 2026-07-25 | PIN + PBC. |
| ACKs | ✅ | 2026-07-25 | WPS PIN/PBC → auto-ACK. |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G) |
| Stress | ✅ | 2026-12-07 | 30-min 14-ch soak, flat (PAU05 1.17, PAU06 1.01). |

→ [RT5372.md](../src/wifit3/chips/rt5372/RT5372.md) 

### RT5572
<img align="right" width="140" height="160" src="../assets/cardart/card-pau09n600.png" alt="Panda PAU09 N600">

*Panda PAU09 N600 · 2.4 / 5 GHz · 2T2R*

> **5 GHz injection is flaky on nearby APs**: deauth / PMKID / WPS can drop on a strong nearby
> 5 GHz AP. Distant 5 GHz and all of 2.4 GHz are unaffected.

| Capability | Status | Date | Notes |
|---|:--:|---|---|
| **Grade** | **85% (B)** | 2026-07-25 | Matches Linux RX/TX, auto-ACK; 2GHz TX is fine but 5 GHz TX is flaky on *nearby* APs. |
| RX | ✅ | 2026-07-09 | 2G: 7.7/7.7 (100%), 5G: 8.6/9.7 (89%); breadth 103/109 2G, 38/38 5G; RSSI +0.3 dB. |
| TX | ⚠️ | 2026-07-25 | 2G TX good, 5G TX unreliable on nearby strong APs (TX's to distant APs fine). |
| Port | ✅ | 2026-07-25 | Matches linux (rt2800usb) both bands; accurate RSSI. |
| Handshake | ✅ | 2026-07-25 | 2.4 deauth → 4-way. |
| PMKID | ✅ | 2026-07-25 | Passive + active 2.4; 5 GHz nearby harvest limited by weak TX (a few retries). |
| WEP | ✅ | 2026-07-25 | 2.4 ChopChop + ARP replay ~200 IVs/s. |
| WPS | ✅ | 2026-07-25 | PIN → M7 (5/5); 5 GHz nearby assoc limited by TX. |
| ACKs | ✅ | 2026-07-25 | Auto-ACK forged MAC via active monitor. |
| AP | ✅ | 2026-11-28 | beacons and completes auth/assoc/m2 (2G+5G) |
| Stress | ✅ | 2026-12-07 | 30-min 38-ch dual-band soak, flat (trend 1.12). |

→ [RT5572.md](../src/wifit3/chips/rt5572/RT5572.md)

## Unsupported

### RT3572 (ALFA AWUS051NH v2): untested

Our only unit (bought 2015) has a blank EFUSE (no factory RF calibration), so it can't
validate the chip.

→ [RT3572.md](../src/wifit3/chips/rt3572/RT3572.md)

## Stress soak

A **30-minute** sustained-hop soak: `scripts/rx/soak.py --skip-baseline --longrun-min 30`,
hopping all channels. ✅ = no degradation trend across the 60 s buckets *and* post-soak attacks pass.

*Why 30 min, not an hour:* across a dozen cards a 1-hour bar is a full day of hands-on
scanning, and 30 min already resolves the degradation curve.

## Hardware queue

*"Will you support card X?"* Maybe. A chipset gets added when we have the adapter in
hand **and** a clean cold-boot USB capture to port against (the process is
`docs/porting/METHODOLOGY.md`). Good candidates are the USB adapters morrownr recommends for
Kali: <https://github.com/morrownr/USB-WiFi/blob/main/home/Recommended_Adapters_for_Kali_Linux.md>

**Wishlist (not yet bought):**

- **TP-Link TL-WN823N v1**:  RTL8192CU [Issue#71](https://github.com/derv82/wifit3/issues/71) (new port)
- **Asus USB-AC68**: RTL8814AU [Issue#86](https://github.com/derv82/wifit3/issues/86) ("for the art")
