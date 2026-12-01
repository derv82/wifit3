"""MT76x0U / MT7610U driver — Driver Protocol implementation (M1).

Ported from Linux mt76 (kernel v6.18) for wifit3, 2026.

M1 scope: claim USB interface, upload mt7610e.bin firmware, ack FW_READY.
PHY init / RX / TX land in M2..M4.

Per [[feedback_prefer_fork_over_base]] this is a fresh sibling of
chips/mt76x2u/driver.py — same family, no shared imports.
"""
from __future__ import annotations

import asyncio
import logging
import threading
from pathlib import Path
from typing import Callable, Optional

import usb.core

from wifit3.chips.driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from wifit3.chips.products import Panda
from wifit3.dot11.chan import is_dfs_channel
from wifit3.errors import BringUpError, SetChannelError

from .constants import (
    FIF_CONTROL,
    FIF_OTHER_BSS,
    FIF_PSPOLL,
    MT_ASIC_VERSION,
    MT_CALIBRATE_INTERVAL_S,
    MT_CH_BUSY,
    MT_EE_NIC_CONF_1_TX_ALC_EN,
    MT_EFUSE_CTRL,
    MT_EFUSE_CTRL_SEL,
    MT_EP_IN_PKT_RX,
    MT_MAC_CSR0,
    MT_MAC_SYS_CTRL,
    MT_MAC_SYS_CTRL_ENABLE_RX,
    MT_MAC_SYS_CTRL_ENABLE_TX,
    MT_MAC_WORK_INTERVAL_S,
    MT_RX_FILTR_CFG,
    MT_RX_FILTR_CFG_ACK,
    MT_RX_FILTR_CFG_PROMISC,
)
from .eeprom import EEPROMError, EFUSEFullInfo, MT76x02RxFreqCal, read_efuse_full
from .firmware import FirmwareError, FirmwareUploader
from .mac import (
    MACInitError,
    clear_shared_keys,
    clear_wcids,
    init_mac_registers,
    mac_setaddr,
    mt76x02_configure_filter,
    mt76x02_edcca_init,
    mt76x02_init_beacon_config,
    mt76x02_mac_cc_reset,
    mt76x02_mac_reset_counters,
    mt76x02_mac_work,
    wait_for_txrx_idle,
    wait_for_wpdma,
)
from .mcu import MCUChannel
from .phy import (
    MT76x02Calibration,
    PHYInitError,
    init_bbp,
    mt76x0_chan_max_power,
    mt76x0_phy_set_txpower,
    mt76x0_phy_temp_sensor,
    mt76x0_phy_update_channel_gain,
    phy_init,
    set_channel_20mhz,
)
from . import rx as rx_mod
from .transport import MT76x0UTransport
from .wire_log import WIRE_LOG

logger = logging.getLogger(__name__)

# FW lives next to this module in assets/.
ASSETS_DIR = Path(__file__).parent / "assets"
FW_FILE_PRIMARY = ASSETS_DIR / "mt7610e_linux-firmware.bin"
FW_FILE_FALLBACK = ASSETS_DIR / "mt7610u_linux-firmware.bin"


class MT76x0UDriver(Driver):
    """Driver for MT7610U-family USB cards (e.g. Alfa AWUS036ACHM). WIRE-verified on 0e8d:7610."""

    SUPPORTED_CHANNELS = Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS
    FAKE_MAC = FakeMacSupport.SPOOFABLE
    LINUX_REPLUG_AFTER_MODPROBE = False   # self-colds: modprobe -r cold-re-enumerates the card

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device,
                        id_entry: DeviceID) -> "MT76x0UDriver":
        return cls(dev, id_entry)

    def __init__(self, dev: usb.core.Device, id_entry: DeviceID):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.dev = dev
        self.id_entry = id_entry
        self.transport = MT76x0UTransport(dev)
        self.mcu = MCUChannel(self.transport)
        self._uploader = FirmwareUploader(self.transport)
        # dev->mt76.mutex: config, mac_work, filter (mt76x0/main.c:67, mt76x02_mac.c:1190, mt76x02_util.c:217)
        self._hw_lock = threading.Lock()
        self.mac_address: Optional[str] = None
        self.is_warm: bool = False
        # mt76_chip = ASIC_VERSION >> 16 (0x7610 / 0x7630 combo 2.4G+BT / 0x7650), read in _connect_probe.
        self.chip_id: Optional[int] = None
        self.is_mt7630: bool = False
        # Archer T1U USB `driver_info = 1` quirk → mask out 2 GHz. Keyed on the
        # matched USB id, not EEPROM. [SRC] mt76x0/usb.c:245-246 + usb.c:35.
        self.no_2ghz: bool = (id_entry.vid, id_entry.pid) == (0x2357, 0x0105)
        self._rx_callback: Optional[Callable[[dict], None]] = None
        # M1 + M2 + M3a + M3b + M3c + M3d results, populated by connect().
        self.fw_info: Optional[dict] = None
        self.efuse_full: Optional[EFUSEFullInfo] = None
        self.bbp_version: Optional[int] = None
        self.rxfilter: int = 0   # dev->mt76.rxfilter
        self.cal_rx = MT76x02RxFreqCal()   # dev->cal.rx
        self.cal = MT76x02Calibration()   # dev->cal
        self.current_channel: Optional[int] = None
        self._scanning: bool = False   # last tune was set_channel(scan=True)
        # M6 — WlanInterface RX hook + background drainer (set in connect()).
        self._rx_callback: Optional[Callable[[dict], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._rx_drainer = None   # rx.RxDrainer or None (typed late to dodge circulars)
        self._mac_work_task: Optional[asyncio.Task] = None
        self._cal_task: Optional[asyncio.Task] = None
        # Incrementing 802.11 seq software-stamped per inject via _stamp_tx_seq (build_txwi sets
        # no NSEQ, so the chip transmits the MPDU's seq_ctrl as-is). The base owns the ACK tally.
        self._tx_seqno: int = 0
        self._tx_lock: asyncio.Lock = asyncio.Lock()   # one bulk-OUT at a time, FIFO: mt76_tx's tx_pending (tx.c:370)
        self._stat_work: Optional[asyncio.Task] = None   # dev->usb.stat_work; running = MT76_READING_STATS

    # ---- Hooks --------------------------------------------------------
    def register_rx_callback(self, cb: Callable[[dict], None]) -> None:
        """WlanInterface hook (Protocol). Stored and used by the RxDrainer
        background task started in `connect()`."""
        self._rx_callback = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        """Sink for a terminal RX-reader failure (unplug). Forwarded to the RxDrainer's
        RxReaderThread on_fatal; resolved at call time so registration order can't strand it."""
        self._on_lost = cb

    def _on_decoded_rx(self, parsed: dict) -> None:
        """Bridge: each parsed frame from the RxDrainer → the WlanInterface
        callback (if any)."""
        cb = self._rx_callback
        if cb is not None:
            cb(parsed)

    def _on_raw_rx(self, data: bytes) -> None:
        """Pre-parse tap for TX-ACK detection (RxDrainer raw_callback). ``ack_ra`` confirms the
        bulk-IN buffer carries a 10-byte 0xD4 ACK and returns its RA; the base ``record_ack``
        tallies it when the tally is armed and the RA is a MAC we inject as (record_ack reads the
        RA at frame[4:10], so the 4 leading bytes are immaterial). The parser drops control
        frames later, so this tap is the only place they are seen."""
        ra = rx_mod.ack_ra(data)
        if ra is not None:
            self.record_ack(b"\x00\x00\x00\x00" + ra)

    # ---- Lifecycle ----------------------------------------------------
    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        """M1: USB reset + claim + FW upload to FW_READY, then post-FW MAC/PHY bring-up.

        Each blocking phase runs in a worker thread (``asyncio.to_thread``) so the bring-up
        never freezes the Textual event loop; progress is reported on the loop thread at the
        chunk boundaries. The RX drainer wires into the loop, so it stays here (not offloaded).
        """
        WIRE_LOG.marker("begin connect")
        line = "mt76x0u: Resetting & Claiming device…"
        if progress_cb:
            progress_cb(0.02, line)
        logger.info(line)
        fw_file = await asyncio.to_thread(self._connect_reset_claim)
        if fw_file is None:
            raise BringUpError("reset/claim", "USB reset/claim failed, or the firmware blob is missing")
        return await self._bringup(fw_file, progress_cb)

    async def _bringup(self, fw_file: Path, progress_cb: Optional[ProgressCallback] = None) -> bool:
        def _p(pct: float, msg: str) -> None:
            line = f"mt76x0u: {msg}"
            if progress_cb:
                progress_cb(pct, line)
            logger.info(line)

        _p(0.04, "Probing chip…")
        try:
            await asyncio.to_thread(self._connect_probe)
        except Exception:
            self.transport.dispose()   # usb_put_dev [SRC] mt76x0/usb.c:285-286
            raise

        try:
            # mt76u_alloc_queues posts the RX URBs before init_hardware. [SRC] mt76x0/usb.c:190-194
            if self._rx_drainer is not None:
                await self._rx_drainer.stop()
            from .rx import RxDrainer
            self._rx_drainer = RxDrainer(
                self.transport, self.cal_rx, lambda: self.current_channel,
                frame_callback=self._on_decoded_rx,
                raw_callback=self._on_raw_rx,
                on_fatal=lambda e: self._on_lost and self._on_lost(e),
            )
            await self._rx_drainer.start()

            _p(0.06, "Uploading Firmware…")
            if not await asyncio.to_thread(self._connect_upload_fw, fw_file):
                raise BringUpError("firmware", "firmware upload failed")

            _p(0.45, "Initializing MAC…")
            if not await asyncio.to_thread(self._connect_init_mac):
                raise BringUpError("mac", "MAC init failed")

            _p(0.66, "Clearing tables")
            if not await asyncio.to_thread(self._connect_clear_tables):
                raise BringUpError("tables", "per-station table clear failed")

            _p(0.84, "Initing & Calibrating PHY…")
            if not await asyncio.to_thread(self._connect_init_phy):
                raise BringUpError("phy", "PHY init/calibration failed")
            self._mac_work_task = asyncio.create_task(self._periodic_mac_work())   # [SRC] mt76x0/usb.c:112
            self._cal_task = asyncio.create_task(self._periodic_calibrate())   # [SRC] mt76x0/usb.c:114

            try:
                await self.set_channel(1)
            except SetChannelError as e:
                raise BringUpError("channel-tune", str(e)) from e
        except Exception:
            if self._cal_task is not None:   # cancel_delayed_work_sync(&dev->cal_work) [SRC] mt76x0/usb.c:85
                self._cal_task.cancel()
                await asyncio.wait({self._cal_task})
                self._cal_task = None
            # mt76x0u_cleanup [SRC] mt76x0/usb.c:208-209 -> :76-77
            try:
                await asyncio.to_thread(self._uploader.chip_onoff, False, False)
            except usb.core.USBError as e:
                logger.debug("MT7610U: chip off after a failed bring-up: %s", e)
            if self._rx_drainer is not None:
                await self._rx_drainer.stop()
                self._rx_drainer = None
            self.transport.dispose()   # usb_put_dev [SRC] mt76x0/usb.c:285-286
            raise

        WIRE_LOG.marker("end connect")
        return True

    def _connect_reset_claim(self):
        """Chunk 1: USB reset + claim + locate FW file. Returns the FW path, or None."""
        # ---- usb_reset_device equivalent. [SRC] mt76x0/usb.c:249
        # The kernel probe path does this BEFORE any chip access. On Linux
        # the implicit usb open often triggers a similar reset; on Windows +
        # WinUSB it doesn't, so we must call it explicitly. Without this the
        # first vendor write after mt76x02u_mcu_fw_reset stalls — the chip's
        # MCU enters a state it never properly recovers from.
        try:
            self.dev.reset()
            logger.info("MT7610U: dev.reset() OK")
        except usb.core.USBError as e:
            # On some platforms / kernels the reset returns ENODEV briefly as
            # the device re-enumerates. Log and continue — if the chip is
            # truly gone, the next claim will fail loudly.
            logger.warning("MT7610U: dev.reset() raised %s (continuing)", e)

        try:
            self.transport.claim()
        except RuntimeError as e:
            # The transport wraps the libusb claim error (EACCES/EBUSY on Linux, etc.) in this
            # RuntimeError; keep it on the cause chain so WlanInterface.connect can classify a fixable
            # permission failure instead of dropping it to a bare "reset/claim failed".
            logger.error("MT7610U: %s", e)
            raise BringUpError("reset/claim", str(e)) from e
        try:
            self.transport.set_endpoints()   # mt76u_init [SRC] usb.c:1099
        except RuntimeError as e:
            raise BringUpError("endpoints", str(e)) from e

        # Locate FW file. Prefer mt7610e (WIRE-verified); fall back to mt7610u
        # only if mt7610e is missing. Refuse to start without either.
        fw_file = FW_FILE_PRIMARY
        if not fw_file.exists():
            if FW_FILE_FALLBACK.exists():
                logger.warning(
                    "MT7610U: %s missing, falling back to %s "
                    "(WIRE-verified blob is the mt7610e variant — verify before relying)",
                    fw_file.name, FW_FILE_FALLBACK.name,
                )
                fw_file = FW_FILE_FALLBACK
            else:
                logger.error("MT7610U: no FW file in %s", ASSETS_DIR)
                return None
        return fw_file

    def _connect_probe(self) -> None:
        """`mt76x0u_probe` after mt76u_init. [SRC] mt76x0/usb.c:258-277"""
        self._uploader.chip_onoff(enable=False, reset=False)
        try:
            self._uploader.wait_for_mac()
        except FirmwareError as e:
            raise BringUpError("probe", str(e)) from e

        asic_version = self.transport.read32(MT_ASIC_VERSION)
        mac_rev = self.transport.read32(MT_MAC_CSR0)
        logger.info("MT7610U: ASIC revision: %08x MAC revision: %08x", asic_version, mac_rev)
        self.chip_id = asic_version >> 16
        if self.chip_id not in (0x7610, 0x7630, 0x7650):   # is_mt76x0 [SRC] mt76x02.h:227-232
            raise BringUpError("asic-version", f"ASIC 0x{asic_version:08x} is not mt76x0")
        self.is_mt7630 = self.chip_id == 0x7630

        if not self.transport.read32(MT_EFUSE_CTRL) & MT_EFUSE_CTRL_SEL:
            logger.warning("MT7610U: eFUSE not present")

    def _connect_upload_fw(self, fw_file):
        """`mt76x0u_init_hardware` through mt76x0u_mcu_init. [SRC] mt76x0/usb.c:155-162"""
        try:
            self._uploader.chip_onoff(enable=True, reset=True)
            self._uploader.wait_for_mac()
            result = self._uploader.load_firmware(fw_file)
        except FirmwareError as e:
            logger.error("MT7610U FW upload failed: %s", e)
            return False
        except usb.core.USBError as e:
            logger.error("MT7610U: USB error during FW upload: %s", e)
            return False

        self.fw_info = result
        self.is_warm = result["skipped"]
        if self.is_warm:
            logger.info("MT7610U: firmware already running, upload skipped")
        else:
            h = result["header"]
            logger.info(
                "MT7610U: FW v%s build 0x%04x (%s) — ready after %d poll(s)",
                h["fw_ver_str"], h["build_ver"], h["build_time"], result["polls"],
            )
        return True

    def _connect_init_mac(self):
        """Chunk 3: post-FW MAC/BBP init (init_usb_dma .. init_bbp + RX_FILTR cache)."""
        # Post-FW driver flow mirrors mt76x0u_init_hardware (mt76x0/usb.c:151)
        # which after mcu_init does:
        #   init_usb_dma → wait_for_wpdma → wait_for_mac → reset_csr_bbp →
        #   Q_SELECT → init_mac_registers → wait_for_txrx_idle → init_bbp → ...
        # M1 covered through mcu_init. M2 added init_usb_dma + reset_csr_bbp +
        # Q_SELECT (out of strict kernel order; works because USB chip has no
        # WPDMA busy state to wait on). M3a inserts the missing waits + the
        # MAC reg init + wait_for_txrx_idle.

        # ---- Post-FW step 6: init_usb_dma (kernel mt76x0_init_usb_dma).
        try:
            self._uploader.init_usb_dma()
        except usb.core.USBError as e:
            logger.error("MT7610U: init_usb_dma failed: %s", e)
            return False

        # ---- M3a step 7: wait_for_wpdma [SRC] mt76x0/init.c:175.
        if not wait_for_wpdma(self.transport, timeout_us=1000):
            logger.error("MT7610U: wait_for_wpdma timed out")
            return False

        # ---- M3a step 8: wait_for_mac (second time, post-FW upload).
        # Kernel does this in init_hardware:179. Already done once during M1
        # (after chip_onoff), but the kernel re-checks here too — ported as-is.
        try:
            self._uploader.wait_for_mac()
        except FirmwareError as e:
            logger.error("MT7610U: wait_for_mac (post-FW) failed: %s", e)
            return False

        # ---- Post-FW step 9: reset_csr_bbp [SRC] mt76x0/init.c:182.
        try:
            self._uploader.reset_csr_bbp()
        except usb.core.USBError as e:
            logger.error("MT7610U: reset_csr_bbp failed: %s", e)
            return False

        # ---- Post-FW step 10: Q_SELECT [SRC] mt76x0/init.c:183 —
        # `mt76x02_mcu_function_select(dev, Q_SELECT, 1)`.
        # [WIRE] capture-2.pcap:423 payload `01000000 01000000`.
        try:
            from .constants import Q_SELECT
            if not self.mcu.function_select(Q_SELECT, 1):
                return False
        except usb.core.USBError as e:
            logger.error("MT7610U: MCU Q_SELECT failed: %s", e)
            return False

        # ---- M3a step 11: init_mac_registers [SRC] mt76x0/init.c:187.
        # Uploads common_mac_reg_table + mt76x0_mac_reg_table via MCU, then
        # 4 direct register tweaks (release MAC reset, EXT_CCA_CFG, FCE_L2_STUFF,
        # WMM_CTRL).
        try:
            init_mac_registers(self.transport, self.mcu)
        except (MACInitError, usb.core.USBError) as e:
            logger.error("MT7610U: init_mac_registers failed: %s", e)
            return False

        # ---- M3a step 12: wait_for_txrx_idle [SRC] mt76x0/init.c:189.
        if not wait_for_txrx_idle(self.transport):
            logger.error("MT7610U: wait_for_txrx_idle timed out")
            return False

        # ---- M3b: init_bbp [SRC] mt76x0/init.c:192.
        # phy_wait_bbp_ready, then bbp_init_tab (58 pairs MCU), then 20
        # filtered switch_tab entries direct-write, then dcoc_tab (9 pairs MCU).
        try:
            self.bbp_version = init_bbp(self.transport, self.mcu)
        except (PHYInitError, usb.core.USBError) as e:
            logger.error("MT7610U: init_bbp failed: %s", e)
            return False
        logger.debug("MT7610U: BBP version = 0x%08x", self.bbp_version)

        # ---- M3c step 13: cache RX_FILTR_CFG. [SRC] mt76x0/init.c:196 —
        # `dev->mt76.rxfilter = mt76_rr(dev, MT_RX_FILTR_CFG);`
        try:
            self.rxfilter = self.transport.read32(MT_RX_FILTR_CFG)
            logger.debug("MT7610U: RX_FILTR_CFG default = 0x%08x", self.rxfilter)
        except usb.core.USBError as e:
            logger.error("MT7610U: RX_FILTR_CFG read failed: %s", e)
            return False
        return True

    def _connect_clear_tables(self):
        """Chunk 4: clear shared keys + WCIDs, read EEPROM, set MAC address."""
        # ---- M3c step 14: clear all 16x4 shared keys.
        # [SRC] mt76x0/init.c:198-200.
        try:
            clear_shared_keys(self.transport)
        except usb.core.USBError as e:
            logger.error("MT7610U: clear_shared_keys failed: %s", e)
            return False

        # ---- M3c step 15: clear all 256 WCIDs.
        # [SRC] mt76x0/init.c:202-203.
        try:
            clear_wcids(self.transport)
        except usb.core.USBError as e:
            logger.error("MT7610U: clear_wcids failed: %s", e)
            return False

        # ---- M3c step 16: full eeprom_init.
        # [SRC] mt76x0/init.c:205 + mt76x0/eeprom.c:312-353.
        try:
            self.efuse_full = read_efuse_full(
                self.transport, is_mt7630=self.is_mt7630, no_2ghz=self.no_2ghz,
            )
        except (EEPROMError, usb.core.USBError) as e:
            logger.error("MT7610U: eeprom_init failed: %s", e)
            return False
        self.mac_address = self.efuse_full.mac_address
        if self.mac_address[:8].lower() == "9c:ef:d5":
            self.product_name = Panda.PAU0B
        logger.info(
            "MT7610U EFUSE: ver=0x%02x fae=0x%02x  MAC=%s  "
            "tx=%d rx=%d  bands=%s%s  freq_off=%d  temp_off=%d  "
            "nic0=0x%04x nic1=0x%04x",
            self.efuse_full.version,
            self.efuse_full.fae, self.efuse_full.mac_address,
            self.efuse_full.tx_path, self.efuse_full.rx_path,
            "2.4 " if self.efuse_full.has_2ghz else "",
            "5 " if self.efuse_full.has_5ghz else "",
            self.efuse_full.freq_offset, self.efuse_full.temp_offset,
            self.efuse_full.nic_conf_0, self.efuse_full.nic_conf_1,
        )

        # ---- M3c step 17: mt76x02_mac_setaddr.
        # [SRC] mt76x02_mac.c:727-758. Writes MAC + BSSID regs and clears
        # 16 per-vif BSSID slots.
        try:
            mac_setaddr(self.transport, self.efuse_full.mac_bytes)
        except (MACInitError, usb.core.USBError) as e:
            logger.error("MT7610U: mac_setaddr failed: %s", e)
            return False
        return True

    def _connect_init_phy(self):
        """phy_init, the end of mt76x0u_init_hardware, then mt76x0u_start's mac_start and power-on cal."""
        # ---- M3d: mt76x0_phy_init.
        # [SRC] mt76x0/phy.c:1207-1215. Wraps:
        #   phy_ant_select → phy_rf_init (RF tables + cal) → set_rxpath → set_txdac.
        try:
            phy_init(self.transport, self.mcu, self.efuse_full,
                     is_mt7630=self.is_mt7630)
        except (PHYInitError, usb.core.USBError) as e:
            logger.error("MT7610U: phy_init failed: %s", e)
            return False

        # End of mt76x0u_init_hardware, then mt76x0u_start. [SRC] mt76x0/usb.c:169-174, :102-111
        from .constants import (
            MT_TXOP_CTRL_CFG,
            MT_TXOP_EXT_CCA_DLY_DEFAULT,
            MT_TXOP_EXT_CCA_DLY_SHIFT,
            MT_TXOP_TRUN_EN_DEFAULT,
            MT_TXOP_TRUN_EN_SHIFT,
            MT_US_CYC_CFG,
            MT_US_CYC_CNT_DEFAULT,
            MT_US_CYC_CNT_MASK,
        )
        try:
            mt76x02_init_beacon_config(self.transport)   # mt76x02u_init_beacon_config [SRC] mt76x0/usb.c:169
            self.transport.rmw32(MT_US_CYC_CFG, MT_US_CYC_CNT_MASK, MT_US_CYC_CNT_DEFAULT)
            # MT_TXOP_CTRL_CFG: full overwrite (kernel uses mt76_wr, not rmw).
            self.transport.write32(
                MT_TXOP_CTRL_CFG,
                (MT_TXOP_TRUN_EN_DEFAULT << MT_TXOP_TRUN_EN_SHIFT)
                | (MT_TXOP_EXT_CCA_DLY_DEFAULT << MT_TXOP_EXT_CCA_DLY_SHIFT),
            )
            logger.debug("MT7610U: TXOP_CTRL_CFG + US_CYC_CFG written "
                        "(EDCA TXOP grants now possible)")
        except usb.core.USBError as e:
            logger.error("MT7610U: TXOP/US_CYC write failed: %s", e)
            return False

        # mt76x02u_mac_start [SRC] mt76x02_usb_core.c:25-43
        try:
            mt76x02_mac_reset_counters(self.transport)
            self.transport.write32(MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX)
            if not wait_for_wpdma(self.transport, timeout_us=200_000):
                logger.error("MT7610U: mac_start: WPDMA busy after ENABLE_TX")
                return False
            self.transport.write32(MT_RX_FILTR_CFG, self.rxfilter)
            self.transport.write32(
                MT_MAC_SYS_CTRL,
                MT_MAC_SYS_CTRL_ENABLE_TX | MT_MAC_SYS_CTRL_ENABLE_RX,
            )
            if not wait_for_wpdma(self.transport, timeout_us=50):
                logger.error("MT7610U: mac_start: WPDMA busy after ENABLE_TX | ENABLE_RX")
                return False
        except usb.core.USBError as e:
            logger.error("MT7610U: mac_start failed: %s", e)
            return False

        # mt76x0_phy_calibrate(dev, true) on mphy->chandef: the last registered band's channels[0].
        # [SRC] mt76x0/usb.c:111, phy.c:863, mac80211.c:414, :776-777
        mphy_chandef_chan = 36 if self.efuse_full.has_5ghz else 1
        try:
            from .phy import phy_calibrate
            phy_calibrate(self.transport, self.mcu, self.cal, channel=mphy_chandef_chan,
                          power_on=True, is_mt7630=self.is_mt7630,
                          tssi_enabled=bool(self.efuse_full.nic_conf_1 & MT_EE_NIC_CONF_1_TX_ALC_EN))
            logger.debug("MT7610U: initial phy_calibrate(power_on=True) OK")
        except usb.core.USBError as e:
            logger.error("MT7610U: initial phy_calibrate failed: %s", e)
            return False

        try:
            # ieee80211_configure_filter, monitor default CONTROL | OTHER_BSS. [SRC] mac80211 iface.c:1420, :1886
            self.rxfilter = mt76x02_configure_filter(
                self.transport, self.rxfilter, FIF_CONTROL | FIF_PSPOLL | FIF_OTHER_BSS)
            # mt76x0_config from ieee80211_hw_conf_init: POWER, then MONITOR; no CHANNEL, hw->conf.chandef is
            # dflt_chandef, the first band's channels[0]. [SRC] mt76x0/main.c:69-87, mac80211 main.c:253-273, :1249-1270
            dflt_chandef_chan = 1 if self.efuse_full.has_2ghz else 36
            mt76x0_phy_set_txpower(
                self.transport, self.efuse_full.cache, mphy_chandef_chan,
                mt76x0_chan_max_power(self.efuse_full.cache, dflt_chandef_chan) * 2)
            self.rxfilter &= ~MT_RX_FILTR_CFG_PROMISC
            self.transport.write32(MT_RX_FILTR_CFG, self.rxfilter)
            # dev_open's ndo_set_rx_mode queues reconfig_filter: ieee80211_configure_filter again. [SRC] mac80211 iface.c:856
            self.rxfilter = mt76x02_configure_filter(
                self.transport, self.rxfilter, FIF_CONTROL | FIF_PSPOLL | FIF_OTHER_BSS)
        except usb.core.USBError as e:
            logger.error("MT7610U: RX filter / first config failed: %s", e)
            return False
        return True

    def _set_channel_sync(self, channel: int, scan: bool) -> None:
        """Sync core of `set_channel`; mac80211 skips an unchanged chandef and scan state (main.c:151-152)."""
        if channel == self.current_channel and scan == self._scanning:
            return
        # Block until any in-flight (incl. cancelled-but-draining) tune on
        # another executor thread finishes, so the two never interleave their
        # register batches on the USB control endpoint. See _hw_lock in __init__.
        with self._hw_lock:
            WIRE_LOG.marker(f"begin set_channel({channel})")
            try:
                self.transport.read32(MT_CH_BUSY)   # mt76_update_survey -> mt76x02_update_channel [SRC] mac80211.c:1042
                self.current_channel = channel   # phy->chandef = *chandef [SRC] mac80211.c:1048
                self._scanning = scan
                set_channel_20mhz(self.transport, self.mcu, channel, self.cal_rx, cal=self.cal, scan=scan,
                                  efuse_full=self.efuse_full, is_mt7630=self.is_mt7630)
                mt76x02_mac_cc_reset(self.transport)   # [SRC] mt76x0/main.c:21-22
                mt76x02_edcca_init(self.transport)
            except (PHYInitError, usb.core.USBError) as e:
                WIRE_LOG.marker(f"end set_channel({channel}) FAIL: {e!r}")
                raise
            logger.debug("MT7610U: set_channel(%d) OK", channel)
            WIRE_LOG.marker(f"end set_channel({channel}) OK")

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        """`mt76x0_phy_set_channel` for 20 MHz monitor mode, in an executor thread."""
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"MT7610U: channel {channel} not supported")
        if self._mac_work_task is not None:   # cancel_delayed_work_sync(&phy->mac_work) [SRC] mac80211.c:1073
            self._mac_work_task.cancel()
            await asyncio.wait({self._mac_work_task})
            self._mac_work_task = None
        loop = asyncio.get_running_loop()
        async with self._tx_lock:   # tx_worker off, tx_pending drained until the tune ends [SRC] mac80211.c:1037-1041, :1061
            tune = loop.run_in_executor(None, self._set_channel_sync, channel, scan)
            try:
                await asyncio.wait({tune})
            except asyncio.CancelledError:
                await asyncio.wait({tune})   # the tune thread runs on; TX waits for it
                tune.exception()   # retrieved: a failed tune after cancel is dropped
                raise
        try:
            tune.result()
        except PHYInitError as e:
            raise SetChannelError(f"MT7610U: {e}") from e

    async def _periodic_mac_work(self) -> None:
        """mt76x02_mac_work every MT_MAC_WORK_INTERVAL, under mt76.mutex. [SRC] mt76x02_mac.c:1184-1211"""
        def mac_work():
            with self._hw_lock:
                mt76x02_mac_work(self.transport)

        while True:
            await asyncio.sleep(MT_MAC_WORK_INTERVAL_S)
            try:
                await asyncio.to_thread(mac_work)
            except usb.core.USBError as e:
                logger.debug("MT7610U: mac_work tick: %s", e)

    async def _periodic_calibrate(self) -> None:
        """cal_work: first tick 1 s after start, then every 4 s; a tune does not re-arm it. [SRC] mt76x0/phy.c:1112-1113"""
        def calibration_work():
            with self._hw_lock:   # deviation: the mt76x0 tick takes no mt76.mutex (phy.c:1101-1114)
                if self._scanning or self.current_channel is None:   # deviation: phy.c:1101-1114 also ticks while scanning
                    return
                mt76x0_phy_update_channel_gain(self.transport, self.cal, is_dfs_channel(self.current_channel),
                                               self.is_mt7630)
                if self.efuse_full.nic_conf_1 & MT_EE_NIC_CONF_1_TX_ALC_EN:   # mt76x0_tssi_enabled
                    pass   # TODO: mt76x0_phy_tssi_calibrate (phy.c:1107-1108) is unported
                else:
                    mt76x0_phy_temp_sensor(self.transport, self.mcu, self.cal, self.efuse_full.temp_offset,
                                           self.current_channel, self.is_mt7630)

        await asyncio.sleep(MT_CALIBRATE_INTERVAL_S)
        while True:
            try:
                await asyncio.to_thread(calibration_work)
            except usb.core.USBError as e:
                logger.debug("MT7610U: cal_work tick: %s", e)
            await asyncio.sleep(4 * MT_CALIBRATE_INTERVAL_S)

    def enable_trx(self) -> None:
        """M4b — enable MAC TX+RX engines. [SRC] mt76x02_mac.c:1071-1072.

        The kernel always writes ENABLE_TX | ENABLE_RX together (the chip
        misbehaves if only one is set). RX filter stays at the cached
        default (0x00017f97 — drop CRC/PHY/VER errors, accept everything
        else; OTHER_BSS bit is already 0 in the default, so we'll see
        frames from any BSS).
        """
        self.transport.write32(
            MT_MAC_SYS_CTRL,
            MT_MAC_SYS_CTRL_ENABLE_TX | MT_MAC_SYS_CTRL_ENABLE_RX,
        )
        logger.debug("MT7610U: MAC TRX enabled "
                    "(MAC_SYS_CTRL = ENABLE_TX | ENABLE_RX = 0x0C)")

    def _drain_bulk_in_to_empty(self, max_iters: int = 32,
                                bufsize: int = 2048) -> int:
        """Drain EP 0x84 with a tight 20ms timeout until empty. Returns the
        number of bytes drained. Used between channel changes to keep the
        chip's RX-DMA from backing up while we're issuing MCU commands."""
        bytes_drained = 0
        for _ in range(max_iters):
            try:
                chunk = self.transport.bulk_in(
                    self.transport.in_ep[MT_EP_IN_PKT_RX], bufsize, timeout_ms=20,
                )
            except usb.core.USBError as e:
                if (getattr(e, "backend_error_code", None) == -7
                        or getattr(e, "errno", None) == 110):
                    break
                logger.warning("_drain_bulk_in_to_empty: USBError: %s", e)
                break
            if not chunk:
                break
            bytes_drained += len(chunk)
        return bytes_drained

    def scan_channels(
        self, channels: list[int], dwell_ms: int = 400, bufsize: int = 2048,
    ) -> dict:
        """M5 — synchronously hop through `channels`, drain + parse on each
        for `dwell_ms` ms, return per-channel + per-BSSID summary.

        Returns a dict with `per_channel` + `bssids` (per-BSSID aggregate
        across all channels). Caller decides whether to print BSSIDs/SSIDs
        ([[no-ssids-in-commits]] applies to GIT artifacts, not interactive
        test output).

        Robustness:
          - Disables RX (clears MAC_SYS_CTRL ENABLE_RX) before each
            `set_channel`, re-enables after. Necessary because the chip
            wedges if MCU commands run while RX-DMA is backed up — observed
            on hops past ch 6 with TRX always-on.
          - Drains EP 0x84 to empty before set_channel as belt-and-suspenders.
        """
        import time as _time

        from wifit3.dot11.parser import WlanFrameParser
        from wifit3.dot11.packet import BeaconPacket

        from .constants import (
            MT_MAC_SYS_CTRL,
            MT_MAC_SYS_CTRL_ENABLE_RX,
            MT_MAC_SYS_CTRL_ENABLE_TX,
        )
        from .rx import decode_rx_packet

        # Per-BSSID aggregate across all channels.
        # bssid -> {ssid, channel_seen, encryption, beacons, rssi_dbm_max, last_ch}
        bssids_seen: dict[str, dict] = {}

        per_channel: dict[int, dict] = {}
        total_beacons = 0
        dwell_seconds = dwell_ms / 1000.0

        # Start with TRX disabled. We'll toggle around set_channel.
        self.transport.write32(MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX)

        for ch in channels:
            # Pause RX before channel change. TX stays on (kernel pattern).
            self.transport.write32(MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX)
            # Drain anything the chip already pushed before we paused.
            self._drain_bulk_in_to_empty()

            t0 = _time.monotonic()
            tune_failed = False
            try:
                self._set_channel_sync(ch, scan=True)
            except Exception as e:
                logger.warning("scan_channels: ch %d set_channel exception: %s", ch, e)
                tune_failed = True
            tune_ms = (_time.monotonic() - t0) * 1000.0

            if tune_failed:
                per_channel[ch] = {
                    "beacons": 0, "bssids": 0, "bytes": 0,
                    "rssi_dbm_max": None, "tune_ms": tune_ms,
                    "set_channel_failed": True,
                }
                continue

            # Re-enable RX for the dwell.
            self.transport.write32(
                MT_MAC_SYS_CTRL,
                MT_MAC_SYS_CTRL_ENABLE_TX | MT_MAC_SYS_CTRL_ENABLE_RX,
            )

            ch_bssids: set[str] = set()
            ch_beacons = 0
            ch_bytes = 0
            ch_rssi_max: Optional[int] = None
            deadline = _time.monotonic() + dwell_seconds
            while _time.monotonic() < deadline:
                try:
                    chunk = self.transport.bulk_in(
                        self.transport.in_ep[MT_EP_IN_PKT_RX], bufsize, timeout_ms=100,
                    )
                except usb.core.USBError as e:
                    if (getattr(e, "backend_error_code", None) == -7
                            or getattr(e, "errno", None) == 110):
                        continue
                    logger.warning("scan_channels: ch %d USBError: %s", ch, e)
                    continue
                if not chunk:
                    continue
                ch_bytes += len(chunk)
                rx = decode_rx_packet(bytes(chunk), self.cal_rx, ch)
                if rx is None:
                    continue
                if ch_rssi_max is None or rx.rssi_dbm > ch_rssi_max:
                    ch_rssi_max = rx.rssi_dbm
                parsed = WlanFrameParser.parse_80211_frame(rx.frame, rx.rssi_dbm)
                if parsed is None:
                    continue
                if isinstance(parsed, BeaconPacket) and parsed.type == "beacon":
                    ch_beacons += 1
                    bssid = parsed.bssid
                    if not bssid:
                        continue
                    ch_bssids.add(bssid)
                    entry = bssids_seen.setdefault(bssid, {
                        "ssid": parsed.ssid,
                        "encryption": parsed.elements.encryption,
                        "channel_seen_on": ch,
                        "beacons": 0,
                        "rssi_dbm_max": rx.rssi_dbm,
                        "channels": set(),
                    })
                    entry["beacons"] += 1
                    if rx.rssi_dbm > entry["rssi_dbm_max"]:
                        entry["rssi_dbm_max"] = rx.rssi_dbm
                    entry["channels"].add(ch)
                    # Track the first non-empty SSID we get.
                    if not entry["ssid"] and parsed.ssid:
                        entry["ssid"] = parsed.ssid

            per_channel[ch] = {
                "beacons":      ch_beacons,
                "bssids":       len(ch_bssids),
                "bytes":        ch_bytes,
                "rssi_dbm_max": ch_rssi_max,
                "tune_ms":      tune_ms,
            }
            total_beacons += ch_beacons

        # Park with RX disabled (caller can re-enable if it wants more).
        self.transport.write32(MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX)

        return {
            "per_channel":     per_channel,
            "bssids":          bssids_seen,
            "total_bssids":    len(bssids_seen),
            "total_beacons":   total_beacons,
            "channels_dwelt":  len(channels),
        }

    def drain_bulk_in_parsed(
        self, duration_seconds: float, bufsize: int = 2048,
        timeout_ms: int = 200,
    ) -> dict:
        """M4c — drain EP 0x84, decode each packet via `rx.decode_rx_packet`,
        feed the 802.11 frame to `WlanFrameParser`. Returns aggregated stats
        WITHOUT leaking SSIDs/BSSIDs (per [[no-ssids-in-commits]]):
          - total bytes / xfers / timeouts / errors / decode_failures
          - count by frame type/subtype (beacon / probe_req / probe_resp /
            data / other_mgmt / ctrl)
          - unique BSSID count (set size, not the values)
          - parsed RSSI min/max/mean
        """
        import time as _time

        from wifit3.dot11.parser import WlanFrameParser

        from .rx import decode_rx_packet

        counters = {
            "bytes": 0, "xfers": 0, "timeouts": 0, "errors": 0,
            "decoded": 0, "decode_failures": 0,
            "beacon": 0, "probe_req": 0, "probe_resp": 0,
            "deauth_disassoc": 0,
            "other_mgmt": 0, "data": 0, "ctrl": 0,
            "parse_failures": 0,
        }
        bssids: set[str] = set()
        rssi_values: list[int] = []

        deadline = _time.monotonic() + duration_seconds
        while _time.monotonic() < deadline:
            try:
                chunk = self.transport.bulk_in(
                    self.transport.in_ep[MT_EP_IN_PKT_RX], bufsize, timeout_ms=timeout_ms,
                )
            except usb.core.USBError as e:
                if (getattr(e, "backend_error_code", None) == -7
                        or getattr(e, "errno", None) == 110):
                    counters["timeouts"] += 1
                    continue
                counters["errors"] += 1
                logger.warning("drain_bulk_in_parsed: USBError: %s", e)
                continue

            if not chunk:
                continue
            counters["bytes"] += len(chunk)
            counters["xfers"] += 1

            rx = decode_rx_packet(bytes(chunk), self.cal_rx, self.current_channel)
            if rx is None:
                counters["decode_failures"] += 1
                continue
            counters["decoded"] += 1

            parsed = WlanFrameParser.parse_80211_frame(rx.frame, rx.rssi_dbm)
            if parsed is None:
                counters["parse_failures"] += 1
                continue

            ftype = parsed.type_id
            subtype = parsed.subtype_id
            if ftype == WlanFrameParser.TYPE_MGMT:
                if subtype == WlanFrameParser.SUBTYPE_BEACON:
                    counters["beacon"] += 1
                elif subtype == WlanFrameParser.SUBTYPE_PROBE_REQ:
                    counters["probe_req"] += 1
                elif subtype == WlanFrameParser.SUBTYPE_PROBE_RESP:
                    counters["probe_resp"] += 1
                elif subtype in (0x0A, 0x0C):    # disassoc, deauth
                    counters["deauth_disassoc"] += 1
                else:
                    counters["other_mgmt"] += 1
            elif ftype == WlanFrameParser.TYPE_DATA:
                counters["data"] += 1
            elif ftype == WlanFrameParser.TYPE_CTRL:
                counters["ctrl"] += 1

            bssid = parsed.bssid
            if bssid:
                bssids.add(bssid)

            rssi_values.append(rx.rssi_dbm)

        if rssi_values:
            counters["rssi_min"] = min(rssi_values)
            counters["rssi_max"] = max(rssi_values)
            counters["rssi_mean"] = sum(rssi_values) // len(rssi_values)
        counters["unique_bssids"] = len(bssids)
        return counters

    def drain_bulk_in(
        self, duration_seconds: float, bufsize: int = 2048,
        timeout_ms: int = 200,
    ) -> dict:
        """M4b — drain EP 0x84 bulk-IN for N seconds. Returns stats dict
        with `bytes`, `xfers`, `timeouts`, `errors`.

        Each bulk-IN response is a `[mt76 RX desc][802.11 frame][padding]`
        blob; we don't decode it here (M4c will). Goal is to confirm raw
        bytes are flowing — i.e., the chip is actually receiving on the
        configured channel.
        """
        import time as _time
        stats = {"bytes": 0, "xfers": 0, "timeouts": 0, "errors": 0,
                 "first_chunk": None}
        deadline = _time.monotonic() + duration_seconds
        while _time.monotonic() < deadline:
            try:
                data = self.transport.bulk_in(
                    self.transport.in_ep[MT_EP_IN_PKT_RX], bufsize, timeout_ms=timeout_ms,
                )
                if data:
                    stats["bytes"] += len(data)
                    stats["xfers"] += 1
                    if stats["first_chunk"] is None:
                        stats["first_chunk"] = bytes(data[:32])
            except usb.core.USBError as e:
                # libusb backend ETIMEDOUT (-7) or PyUSB errno.ETIMEDOUT.
                if (getattr(e, "backend_error_code", None) == -7
                        or getattr(e, "errno", None) == 110):
                    stats["timeouts"] += 1
                    continue
                stats["errors"] += 1
                logger.warning("drain_bulk_in: USBError: %s", e)
        return stats

    def _set_ack_admit(self, admit: bool) -> None:
        """Clear MT_RX_FILTR_CFG_ACK to admit link-layer ACKs into monitor RX; set it to drop them."""
        with self._hw_lock:
            if admit:
                self.rxfilter &= ~MT_RX_FILTR_CFG_ACK
            else:
                self.rxfilter |= MT_RX_FILTR_CFG_ACK
            self.transport.write32(MT_RX_FILTR_CFG, self.rxfilter)

    async def _enable_rx_acks(self) -> None:
        """Admit link-layer ACKs into monitor RX for the base's ACK tally."""
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._set_ack_admit, True)
        logger.debug("MT7610U RX-ACK admit ON (RX_FILTR_CFG=0x%08x, ACK bit clear)", self.rxfilter)

    async def _disable_rx_acks(self) -> None:
        """Restore the default monitor RX filter (re-set MT_RX_FILTR_CFG_ACK), matching
        ``_enable_rx_acks``."""
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._set_ack_admit, False)

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """Bulk-OUT ``frame_bytes`` once; a unicast addr1 requests ACK (HW retry limit in MT_TX_RETRY_CFG)."""
        from .tx import TXWI_RATE_CCK_1MBPS, TXWI_RATE_OFDM_6MBPS, TXError, inject_80211_frame
        loop = asyncio.get_running_loop()
        async with self._tx_lock:   # mt76_tx queues on tx_pending; one tx_worker sends in order [SRC] tx.c:344, usb.c:853
            if self.current_channel <= 14:
                rate = TXWI_RATE_CCK_1MBPS
            else:
                rate = TXWI_RATE_OFDM_6MBPS
            send = loop.run_in_executor(
                None, lambda: inject_80211_frame(self.transport, frame_bytes,
                                                 request_ack=not frame_bytes[4] & 0x01,
                                                 wcid=0xFF, rate=rate))
            try:
                await asyncio.wait({send})
            except asyncio.CancelledError:
                await asyncio.wait({send})   # no release under a live URB [SRC] usb.c:994
                send.exception()   # retrieved: a failed write after cancel is dropped
                raise
            finally:
                # mt76u_complete_tx -> mt76u_status_worker queues stat_work [SRC] usb.c:791-793, :830
                if self._stat_work is None or self._stat_work.done():
                    self._stat_work = asyncio.create_task(self._mt76u_tx_status_data())
        try:
            n = send.result()
        except TXError as e:
            logger.error("MT7610U: inject_frame failed: %s", e)
            return
        logger.debug("MT7610U: _inject_frame(%d bytes) -> %d bulk-OUT bytes",
                     len(frame_bytes), n)

    async def _mt76u_tx_status_data(self) -> None:
        """Drain MT_TX_STAT_FIFO off the loop; requeue while a pass read an entry. [SRC] usb.c:796-819"""
        from .tx import mt76u_tx_status_data_pass
        loop = asyncio.get_running_loop()
        try:
            while True:
                tx_status_pass = loop.run_in_executor(None, mt76u_tx_status_data_pass, self.transport)
                try:
                    await asyncio.wait({tx_status_pass})
                except asyncio.CancelledError:
                    await asyncio.wait({tx_status_pass})   # cancel_work_sync waits for it [SRC] usb.c:1038
                    tx_status_pass.exception()   # retrieved: a failed pass after cancel is dropped
                    raise
                if not tx_status_pass.result():
                    return
        except Exception as e:
            logger.debug("MT7610U: tx_status_data: %s", e)

    def _stamp_tx_seq(self, frame_bytes: bytes) -> bytes:
        """Software-stamp an incrementing 802.11 sequence number into seq_ctrl. build_txwi sets
        no NSEQ, so the mt76x02 chip transmits the MPDU's seq_ctrl as-is; without this every
        inject reuses seq 0 and the AP dedups a multi-frame run as retransmissions. The base
        calls this once before ``_inject_frame`` (a resend transmits the identical frame)."""
        from .tx import stamp_seq_ctrl
        buf = bytearray(frame_bytes)
        self._tx_seqno = stamp_seq_ctrl(buf, self._tx_seqno)
        return bytes(buf)

    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """Re-point the self-MAC to ``mac`` so the autoresponder HW-ACKs frames to it (mac_setaddr's U2ME_MASK=0xff)."""
        await self._write_self_mac(bytes(mac))
        return bytes(mac)

    async def exit_active_monitor(self) -> None:
        """Restore the card's real MAC."""
        if not self.mac_address:
            return
        await self._write_self_mac(bytes(int(b, 16) for b in self.mac_address.split(":")))

    async def _write_self_mac(self, mac: bytes) -> None:
        def _write():
            with self._hw_lock:
                mac_setaddr(self.transport, mac)
        await asyncio.get_running_loop().run_in_executor(None, _write)

    async def close(self) -> None:
        WIRE_LOG.marker("close")
        # deviation: mt76x0_disconnect runs mt76x0u_stop + cleanup (mt76x0/usb.c:294-309); close leaves the
        # chip as it is and refuses every later vendor request, as mt76x2u_disconnect (mt76x2/usb.c:98)
        self.transport.removed = True
        for work in (self._cal_task, self._mac_work_task):   # cancel_delayed_work_sync [SRC] mt76x0/usb.c:85-86
            if work is not None:
                work.cancel()
                await asyncio.wait({work})
        self._cal_task = None
        self._mac_work_task = None
        async with self._tx_lock:   # mt76u_stop_tx; a tune holds it too [SRC] mt76x0/usb.c:87, usb.c:994
            if self._stat_work is not None:   # cancel_work_sync(&dev->usb.stat_work) [SRC] usb.c:1038
                self._stat_work.cancel()
                await asyncio.wait({self._stat_work})
                self._stat_work = None

        def wait_for_hw_lock():
            with self._hw_lock:   # a cal tick, mac_work, ACK filter or self-MAC thread still running
                pass
        await asyncio.to_thread(wait_for_hw_lock)
        if self._rx_drainer is not None:   # mt76u_queues_deinit -> mt76u_stop_rx [SRC] mt76x0/usb.c:77, usb.c:1049
            try:
                await self._rx_drainer.stop()
            except Exception as e:
                logger.debug("MT7610U: rx_drainer.stop ignored: %s", e)
            self._rx_drainer = None
        self.transport.dispose()
        WIRE_LOG.close()
