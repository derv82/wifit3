# RTL8852AU firmware blob

`assets/rtw8852a_fw-1.bin` is the WLAN CPU firmware for the RTL8852A. It is a proprietary Realtek
blob, not GPL, redistributed with the driver.

- **File**: `rtw8852a_fw-1.bin` (Realtek multi-firmware container, `RTW89_MFW_SIG` 0xFF,
  `RTW8852A_FW_FORMAT_MAX` 1: rtw8852a.c:15-18).
- **Size**: 1958648 bytes.
- **SHA-256**: `fdb5513cf7372440d7980a61aa4b753b192b056734a978458ae4a4ef7f4b2c1e`.
- **Version**: 0.13.36.2 (commit `52acc807`); four sub-firmwares: cv 1 and cv 2, each
  `RTW89_FW_NORMAL` and `RTW89_FW_WOWLAN`.
- **Provenance**: taken from the capture bundle's `driver-source/firmware/`
  (`driver_captures/no-airmon/rtl8852au-tplink-2357-013f/`). The capture's `driver.log` records
  `loaded firmware rtw89/rtw8852a_fw-1.bin` and `Firmware version 0.13.36.2 (52acc807)`.
- **Licence**: Realtek's binary redistribution licence, `LICENCE.rtlwifi_firmware.txt` in the same
  `driver-source/firmware/` directory.
