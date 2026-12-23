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

## Driver Entry Points

## Scripts

## Final checklist

## Debug log
