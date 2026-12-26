# Driver bugs and follow-ups

Open items for the drivers in `src/wifit3/chips/`. Everything else is in [`planning/BUGS.md`](planning/BUGS.md).

## Bugs

| Driver | Problem | Where |
|---|---|---|
| mt76x0u | Cards with TSSI enabled in the EEPROM get no periodic TX power correction: `mt76x0_phy_tssi_calibrate` isn't ported. Both cards tested have TSSI off. | `driver.py`, `calibration_work` |
| mt7925au | The replies to the TX power tables aren't checked, so a rejected table goes unnoticed. | `init.py`, `rate_txpower_all` |
| rtl8821cu_dkms | `close()` cancels the watchdog but doesn't wait for a tick that is already running, so USB can be released under it. No failure seen. | `driver.py`, `close` |
| rtl8821cu_dkms | `close()` leaves the chip powered on with its firmware running. | `driver.py`, `close` |
| rtl8821cu_dkms | A blank MAC in the EFUSE is used as it is. The C picks a random one. | `efuse.py`, `mac_address` |
| rtl8821cu_dkms | On boards without a shared Bluetooth antenna, a CCK frame with an LNA index of 8 or more raises `IndexError`, and the rest of that USB buffer is lost. Not seen on hardware. | `rx.py`, `_cck_rssi` |

## Unexplained

| Driver | What was seen |
|---|---|
| mt7601u | The code says RX is dead after the Linux driver has used the card, so setup asks for a replug. With one card on Kali, RX worked without a replug in 6 of 6 runs. |
| rtl8822bu_dkms | The Archer T3U heard less than Linux on 2.4 GHz in one sweep: 70 APs against 77, 5.5 beacons/s against 6.9. Never run again. |
| rtl8852au | Weak 2.4 GHz APs (-75 dBm and below): 26 to 37 % fewer beacons than Linux in 3 pairs of sweeps. The RF environment may have changed between sweeps. |

## Never tested or checked

| Driver | What |
|---|---|
| mt7601u | Never audited against the C. |
| mt76x0u | TX power per channel on the Panda PAU0B. Only the AWUS036ACHM was tested. |
| rtl8821au_dkms | Bluetooth combo cards (`0bda:0820`, `0821`, `0823`). The C's Bluetooth antenna setup and firmware are left out on purpose, and nobody has tried one of these cards. |
| rtl8822bu_dkms | Injected unicast data frames go out at VHT MCS9, as in the C. Not tested on a weak link. |
| rtl8822bu_dkms | The audit of the other board variants (chip cut, RFE type, antenna count) was never finished. |
