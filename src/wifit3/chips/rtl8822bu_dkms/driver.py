"""RTL8822BU / 2T2R driver — vendor (HALMAC/PHYDM) cleanroom port.

`connect()` runs the deterministic cold bring-up the byte-for-byte gate verifies
(`scripts/chips/rtl8822bu_dkms/verify_pcap.py` → `bringup.cold_bringup`): the entire vendor `rtl8822b_init`
— chip-ID/USB-PHY → EFUSE → two-cycle power/FW/MAC → BB/AGC/crystal/RF tables → full `odm_dm_init`
(RX seed + RF-cal tail) → `phy_bf_init`/wifi-only-coex/`init_misc`. It then tunes to the default
channel (`chan.set_channel_bw`, byte-verified against the capture's airodump hops), starts the bulk-IN
RX reader, and runs the airmon monitor RX-enable (`mac.enable_monitor`, gate-verified against
the capture's monitor switch: MSR no-link, RCR=AAP|APP_PHYSTS|APP_FCS, DRVINFO sniffer-mode,
RXFLTMAP0/1/2=0xFFFF but the RXFLTMAP1 ACK bit). RX frames decode via `rx.iter_frames` (24-byte
rx_pkt_desc + jaguar2 phy-status RSSI, FCS-stripped).

`scripts/chips/rtl8822bu_dkms/test_hw.py` exercises it standalone. `inject_frame` sends one frame
(`tx.build_inject_txdesc` + `usb_write_port`); the agent never fires live TX.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Callable, ClassVar, List, Optional

import usb.core
import usb.util

from wifit3.chips.driver import DeviceID, Driver, FakeMacSupport, ProgressCallback
from wifit3.errors import BringUpError, SetChannelError
from wifit3.dot11.parser import WlanFrameParser

from ..rx_reader import RxReaderThread
from . import bringup, chan, dm_watchdog, efuse, mac, sipi, tx, txpower
from .constants import (
    BIT_CTRLFLT13EN, DESC_RATE1M, DESC_RATE6M, RATEID_IDX_B, RATEID_IDX_G, REG_RXFLTMAP1, Ant_x2,
)
from .rx import iter_frames
from .transport import Rtl8822buTransport, rtl8822bu_interface_configure, rtw_halmac_usb_get_bulkout_id

logger = logging.getLogger(__name__)

USB_VID_REALTEK = 0x2357
USB_PID_T3U_PLUS = 0x0138
_DEFAULT_CHANNEL = 1
CHANNELS_2G = list(range(1, 15))
CHANNELS_5G = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124,
               128, 132, 136, 140, 144, 149, 153, 157, 161, 165]

# The pcap-gated reference card is rfe_type 3 / cut 3; rfe_type 2 / cut 3 is live-hardware
# verified on a TP-Link Archer T4U v3. Other burns run vendor-ported but hardware-untested RFE arms.
_REF_RFE_TYPE = 3
_REF_CUT = 3
_HARDWARE_VERIFIED_RFE_CUTS = frozenset({(2, 3), (_REF_RFE_TYPE, _REF_CUT)})
# rfe types whose per-channel RFE PINMUX is NOT ported (OEM-only phydm_8822b_type15/18_rfe); the
# dispatch runs the iFEM pinmux as a give-it-a-shot fallback, and connect() escalates the warning.
_RFE_PINMUX_UNPORTED = frozenset({15, 18})


class Rtl8822buDkmsDriver(Driver):
    SUPPORTED_CHANNELS: ClassVar[List[int]] = Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS
    FAKE_MAC = FakeMacSupport.SPOOFABLE

    def __init__(self, transport: Rtl8822buTransport):
        super().__init__()          # base owns the ACK tally (_ack_detect_on / _our_tx_macs / _ack_counts)
        self.transport = transport
        self.mac_address: Optional[str] = None
        self._chip = None                       # (info, efuse) from cold_bringup
        # Runtime EFUSE/chip-cut discriminators (set after cold_bringup). Default = the pcap-gated
        # reference card (rfe_type 3 iFEM, D-cut); a non-reference burn re-selects the FEM CCA
        # table + RFE pinmux + SoML RxHP arm in chan.set_channel_bw.
        self._rfe_type: int = _REF_RFE_TYPE
        self._cut: int = _REF_CUT
        self._txpwr_pg = None                   # decoded PG TX-power block (per-channel TXAGC)
        self._channel: Optional[int] = None
        self._rx_cb: Optional[Callable[[dict], None]] = None
        self._on_lost: Optional[Callable[[Exception], None]] = None
        self._reader: Optional[RxReaderThread] = None
        self._io_lock = asyncio.Lock()
        self._dig_st: Optional[dm_watchdog.DigState] = None
        self._watchdog_task: Optional[asyncio.Task] = None
        self._dbg_frames = 0
        self._dbg_beacons = 0

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "Rtl8822buDkmsDriver":
        return cls(Rtl8822buTransport(dev))

    def register_rx_callback(self, cb: Callable[[dict], None]) -> None:
        self._rx_cb = cb

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        """Sink for a terminal RX-reader failure (unplug). Forwarded to the RxReaderThread's
        on_fatal; resolved at call time so registration order vs connect() can't strand it."""
        self._on_lost = cb

    def _claim(self) -> None:
        """Detach kernel driver / configure / claim interface 0 (OS-level USB plumbing —
        outside the vendor op stream the gate reproduces)."""
        dev = self.transport.dev
        try:
            if dev.is_kernel_driver_active(0):
                dev.detach_kernel_driver(0)
        except (NotImplementedError, usb.core.USBError) as e:
            logger.debug("kernel-driver detach skipped: %s", e)
        try:
            dev.set_configuration()
        except usb.core.USBError as e:
            raise IOError(f"set_configuration failed: {e}") from e
        usb.util.claim_interface(dev, 0)

    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(None, self._claim)
            self.transport.usb_dvobj_init()
            rtl8822bu_interface_configure(self.transport)

            if progress_cb:
                progress_cb(0.1, "Cold bring-up: chip-ID / EFUSE / FW / MAC / BB / RF")
            info, e = await loop.run_in_executor(None, bringup.cold_bringup, self.transport)
            self._chip = (info, e)
            self._rfe_type, self._cut = e.rfe_type, info.chip_ver
            self._txpwr_pg = txpower.parse_pg(e.log_map)
            self.mac_address = efuse.rtw_macaddr_cfg(e.mac_address).hex(":")    # usb_intf.c:1192
            self._log_detected_config(info, e)
            # rtw_hal_init after hal_init (hal_intf.c:607-616)
            await loop.run_in_executor(None, mac.set_mac_addr, self.transport, self.mac_address)
            await loop.run_in_executor(None, mac.rtw_restore_hw_port_cfg, self.transport)

            if progress_cb:
                progress_cb(0.8, f"Tuning to channel {_DEFAULT_CHANNEL} @ 20 MHz")

            def init_hw_mlme_ext(t):
                """rtw_mlme_ext.c:1299-1300: HW_VAR_ENABLE_RX_BAR (hal_com.c:13618-13624), set_channel_bwmode."""
                val16 = t.read16(REG_RXFLTMAP1)
                val16 |= 1 << 8
                t.write16(REG_RXFLTMAP1, val16)
                chan.set_channel_bw(t, _DEFAULT_CHANNEL, txpwr_pg=self._txpwr_pg,
                                    rfe_type=self._rfe_type, cut=self._cut)

            await loop.run_in_executor(None, init_hw_mlme_ext, self.transport)
            await loop.run_in_executor(None, mac.set_opmode_port0, self.transport)   # rtw_hal_init_opmode
            self._channel = _DEFAULT_CHANNEL

            # Start the bulk-IN reader before opening the RX gate (an undrained pipe wedges RX FIFO).
            self._reader = RxReaderThread(
                loop, self._read_once, self._dispatch, name="8822bu-dkms-rx",
                on_fatal=lambda e: self._on_lost and self._on_lost(e))
            self._reader.start()
            # The airmon monitor RX-enable (gate-verified vs the capture's monitor switch):
            # MSR no-link, RCR=AAP|APP_PHYSTS|APP_FCS, DRVINFO sniffer-mode, RXFLTMAP0/1/2=0xFFFF but the ACK bit.
            await loop.run_in_executor(None, mac.enable_monitor, self.transport)

            # Seed the DIG state from the chip and start the runtime PHYDM watchdog (~2 s cadence): the
            # dig_init IGI is only a seed, so without this loop the RX gain never tracks the channel's
            # false-alarm rate. Reads FA counters, adapts IGI (0xC50/0xE50), resets the counters.
            def _seed_dig(tr):
                return dm_watchdog.DigState(
                    cur_ig_value=sipi.get_bb_reg(tr, 0x0C50, 0x7F),
                    big_jump_step1=sipi.get_bb_reg(tr, 0x08C8, 0xE),
                    cck_new_agc=bool(sipi.get_bb_reg(tr, 0x0A9C, 1 << 17)))

            self._dig_st = await loop.run_in_executor(None, _seed_dig, self.transport)
            self._watchdog_task = loop.create_task(self._watchdog_loop())

            if progress_cb:
                progress_cb(1.0, f"Tuned to channel {_DEFAULT_CHANNEL} @ 20 MHz (monitor)")
            return True
        except (IOError, usb.core.USBError, RuntimeError, ValueError) as e:
            raise BringUpError("bring-up", str(e)) from e

    def _log_detected_config(self, info, e) -> None:
        """One-line log of the EFUSE/chip-cut burn at connect. rfe/cut burns not in the
        hardware-verified set are tagged; rfe 15/18 also warns because their OEM pinmux is not ported."""
        untested = (e.rfe_type, info.chip_ver) not in _HARDWARE_VERIFIED_RFE_CUTS
        logger.info(
            "RTL8822BU board: rfe_type=%d cut=%d rf=2T2R crystal_cap=0x%02x thermal=0x%02x "
            "id_valid=%d usb_switch=%d eeprom_vidpid=%04x:%04x regulatory=%d interface=%d "
            "bt_raw=%d bt_coexist=%d bt_ant=%d bt_path=%s board_type=0x%02x "
            "pa_lna=2g:%d/%d 5g:%d/%d type=gpa%d/apa%d/glna%d/alna%d mac=%s%s",
            e.rfe_type, info.chip_ver, e.crystal_cap, e.thermal_meter, int(e.eeprom_id_valid),
            int(e.usb_mode_switch), e.eeprom_vid, e.eeprom_pid, e.regulatory,
            e.interface_sel, int(e.bt_coexist_raw), int(e.bt_coexist), 2 if e.bt_ant_num == Ant_x2 else 1,
            "B" if e.bt_ant_path else "A", e.board_type, int(e.external_pa_2g),
            int(e.external_lna_2g), int(e.external_pa_5g), int(e.external_lna_5g), e.type_gpa,
            e.type_apa, e.type_glna, e.type_alna, e.mac_address.hex(":"),
            "  [untested variant]" if untested else "")
        if e.rfe_type in _RFE_PINMUX_UNPORTED:
            logger.warning("RTL8822BU: untested variant: rfe_type=%d RFE pinmux "
                           "(phydm_8822b_type%d_rfe) is not ported — running the iFEM fallback; "
                           "antenna routing may be wrong.", e.rfe_type, e.rfe_type)

    async def _watchdog_loop(self) -> None:
        """Run `phydm_watchdog` every ~2 s (the vendor cadence) — read the FA counters, adapt the RX
        IGI, reset the counters. Serialized with `set_channel` via `_io_lock`; control I/O only, never
        802.11 TX. A transient USB hiccup skips the tick rather than killing the loop."""
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(2.0)
            if self._io_lock.locked():
                continue
            try:
                async with self._io_lock:
                    fa = await loop.run_in_executor(
                        None, dm_watchdog.phydm_watchdog, self.transport, self._dig_st)
                if logger.isEnabledFor(logging.DEBUG) and self._dig_st is not None:
                    logger.debug(
                        "[WATCHDOG] fa=%d cca=%d cck=%d ofdm=%d igi=0x%02x cckpd=%d cck_ma=%s",
                        fa.cnt_all, fa.cnt_cca_all, fa.cck_fail, fa.ofdm_fail,
                        self._dig_st.cur_ig_value, self._dig_st.cck_pd_lv,
                        "reset" if self._dig_st.cck_fa_ma == dm_watchdog.CCK_FA_MA_RESET
                        else self._dig_st.cck_fa_ma)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.debug("8822bu watchdog tick skipped: %s", e)

    # --- RX path -----------------------------------------------------------
    def _read_once(self) -> Optional[bytes]:
        return self.transport.bulk_in()

    def _dispatch(self, buf: bytes) -> None:
        cb = self._rx_cb
        if cb is None and not self._ack_detect_on:
            return
        for frame, rssi in iter_frames(buf):
            # A 10-byte 0xD4 frame is an ACK (the parser drops control frames); the base tallies it
            # iff the ACK tap is armed and RA=frame[4:10] is a MAC we inject as.
            if len(frame) == 10 and frame[0] == 0xD4:
                self.record_ack(frame)
                continue
            if cb is None:
                continue
            parsed = WlanFrameParser.parse_80211_frame(frame, rssi)
            if parsed is not None:
                self._dbg_frames += 1                       # per-dwell tally (see set_channel)
                if parsed.type == "beacon":
                    self._dbg_beacons += 1
                cb(parsed)

    def _reset_rx_debug_stats(self) -> None:
        self._dbg_frames = 0
        self._dbg_beacons = 0

    async def _set_rx_acks(self, enabled: bool) -> None:
        """RXFLTMAP1 BIT_CTRLFLT13EN (ACK subtype) on or off; enable_monitor leaves it off."""
        def _update() -> None:
            value = self.transport.read16(REG_RXFLTMAP1)
            if enabled:
                value |= BIT_CTRLFLT13EN
            else:
                value &= ~BIT_CTRLFLT13EN
            self.transport.write16(REG_RXFLTMAP1, value)
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, _update)

    async def _enable_rx_acks(self) -> None:
        await self._set_rx_acks(True)

    async def _disable_rx_acks(self) -> None:
        await self._set_rx_acks(False)

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        if channel not in self.SUPPORTED_CHANNELS:
            raise SetChannelError(f"RTL8822BU: channel {channel} not supported")
        if channel == self._channel:                # same channel and BW: nothing to set (rtl8822b_phy.c:1056)
            return
        loop = asyncio.get_running_loop()
        prev = self._channel
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug("[HOP] ch%s->%d | ch%s dwell: frames=%d beacons=%d",
                         prev, channel, prev, self._dbg_frames, self._dbg_beacons)
        self._reset_rx_debug_stats()

        def _tune(t):
            chan.set_channel_bw(t, channel, prev_ch=prev, txpwr_pg=self._txpwr_pg,
                                rfe_type=self._rfe_type, cut=self._cut)

        async with self._io_lock:
            await loop.run_in_executor(None, _tune, self.transport)
        self._channel = channel

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        """Build the fill_fake_txdesc descriptor (`tx.build_inject_txdesc`, HW ACK-retry limit
        12) and bulk-OUT the frame once. Live TX is the user's explicit
        action — the agent never calls this; the descriptor build is unit-tested in test_tx.py (no
        TX in the passive capture to pcap-diff)."""
        hw_rate, rate_id = ((DESC_RATE6M, RATEID_IDX_G) if self._channel is not None and self._channel > 14
                            else (DESC_RATE1M, RATEID_IDX_B))
        payload = tx.build_inject_txdesc(bytes(frame_bytes), hw_rate=hw_rate, rate_id=rate_id)
        bulkout_id = rtw_halmac_usb_get_bulkout_id(self.transport, payload)    # rtl8822bu_xmit.c:428
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, self.transport.usb_write_port, bulkout_id, payload)

    def _stamp_tx_seq(self, frame_bytes: bytes) -> bytes:
        """Realtek HW assigns the 802.11 sequence number (the txdesc sets EN_HWSEQ), so the
        frame goes out unchanged."""
        return frame_bytes

    async def enter_active_monitor(self, mac: bytes, bssid: Optional[bytes] = None) -> bytes:
        """Re-point REG_MACID to ``mac`` so the hardware HW-ACKs frames to it.
        Reversed by exit_active_monitor."""
        await self._set_self_mac(":".join(f"{b:02x}" for b in mac))
        return bytes(mac)

    async def exit_active_monitor(self) -> None:
        """Restore the card's real MAC in REG_MACID."""
        if self.mac_address:
            await self._set_self_mac(self.mac_address)

    async def _set_self_mac(self, mac_str: str) -> None:
        loop = asyncio.get_running_loop()
        async with self._io_lock:
            await loop.run_in_executor(None, mac.set_mac_addr, self.transport, mac_str)

    async def close(self) -> None:
        if self._watchdog_task is not None:
            self._watchdog_task.cancel()
            self._watchdog_task = None
        if self._reader is not None:
            await self._reader.stop()
            self._reader = None
        try:
            usb.util.release_interface(self.transport.dev, 0)
        except usb.core.USBError as e:
            logger.debug("release_interface(0): %s", e)
        self.transport.close()
