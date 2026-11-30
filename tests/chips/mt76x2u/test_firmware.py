import errno
import struct
from unittest.mock import MagicMock

import pytest
import usb.core

from wifit3.chips.mt76x2u import constants as C
from wifit3.chips.mt76x2u import firmware
from wifit3.chips.mt76x2u.transport import MT76x2UTransport


class FakeTransport:
    def __init__(self):
        self.fce_writes: list[tuple[int, int]] = []
        self.bulk_frames: list[bytes] = []
        self.vendor_requests: list[tuple] = []
        self.writes: list[tuple[int, int]] = []
        self.out_ep = [0x08] * C.MT_EP_OUT_MAX

    def read32(self, addr: int) -> int:
        return 0

    def write32(self, addr: int, value: int) -> None:
        self.writes.append((addr, value))

    def rmw32(self, addr: int, mask: int, val: int) -> None:
        pass

    def single_wr_fce(self, addr: int, val: int) -> None:
        self.fce_writes.append((addr, val))

    async def async_write_bulk(self, ep: int, data: bytes, timeout_ms: int = 0) -> int:
        self.bulk_frames.append(data)
        return len(data)

    def mt76u_vendor_request(self, req, req_type, val, offset, buf):
        self.vendor_requests.append((req, req_type, val, offset, buf))


def _no_sleep(monkeypatch):
    async def _sleep(_):
        return None
    monkeypatch.setattr(firmware.asyncio, "sleep", _sleep)


async def test_chunk_bulk_len_is_4_plus_roundup_len_plus_4(monkeypatch):
    """mt76x02_usb_mcu.c:233-237: data_len = MT_CMD_HDR_LEN + roundup(len, 4) + sizeof(info)."""
    _no_sleep(monkeypatch)
    t = FakeTransport()
    assert await firmware._send_fw_chunks(t, b"\x11" * 6, 0x90000, 2048, "test")
    assert len(t.bulk_frames[0]) == 4 + 8 + 4
    assert struct.unpack_from("<I", t.bulk_frames[0])[0] & 0xFFFF == 6
    assert t.bulk_frames[0][4:14] == b"\x11" * 6 + bytes(4)
    assert (C.MT_FCE_DMA_LEN, 8 << 16) in t.fce_writes


async def test_load_firmware_splits_ilm_and_dlm_by_the_header(monkeypatch):
    sent: list[tuple[int, int]] = []

    async def _send(transport, body, dst_base, max_payload, label):
        sent.append((len(body), dst_base))
        return True

    async def _poll(*a, **k):
        return True

    monkeypatch.setattr(firmware, "_send_fw_chunks", _send)
    monkeypatch.setattr(firmware, "_poll_reg32_msec", _poll)
    _no_sleep(monkeypatch)
    fw = (firmware._ASSETS / C.MT7662_FIRMWARE).read_bytes()
    ilm_len, dlm_len = struct.unpack_from("<II", fw)
    assert await firmware.load_main_firmware(FakeTransport(), C.MT76XX_REV_E3)
    assert sent == [(ilm_len, C.MT76U_MCU_ILM_OFFSET), (dlm_len, C.MT76U_MCU_DLM_OFFSET + 0x800)]


def _fw_with_header(ilm_len: int, dlm_len: int, body_len: int) -> bytes:
    return firmware.mt76x02_fw_header.pack(ilm_len, dlm_len, 0, 0, bytes(4), bytes(16)) + bytes(body_len)


async def test_load_firmware_rejects_a_size_that_disagrees_with_the_header(monkeypatch):
    """usb_mcu.c:160-167: fw->size != sizeof(*hdr) + ilm_len + dlm_len is -EINVAL before any USB op."""
    for blob in (_fw_with_header(8, 8, 15), _fw_with_header(8, 8, 17), bytes(31)):
        monkeypatch.setattr(firmware, "_load_asset", lambda name, blob=blob: blob)
        t = FakeTransport()
        assert await firmware.load_main_firmware(t, C.MT76XX_REV_E3) is False
        assert t.vendor_requests == [] and t.writes == []


async def test_rom_patch_rejects_a_file_no_longer_than_its_header(monkeypatch):
    """usb_mcu.c:89-93: fw->size <= sizeof(*hdr) is -EIO; the combo still releases the semaphore."""
    async def _poll(*a, **k):
        return True

    monkeypatch.setattr(firmware, "_poll_reg32_msec", _poll)
    monkeypatch.setattr(firmware, "_load_asset", lambda name: bytes(30))
    t = FakeTransport()
    assert await firmware.load_rom_patch(t, C.MT76XX_REV_E3, is_mt7612=False) is False
    assert t.writes == [(C.MT_MCU_SEMAPHORE_03, 1)]
    assert t.vendor_requests == []


async def test_rom_patch_sends_the_file_after_its_header(monkeypatch):
    sent: list[bytes] = []

    async def _send(transport, body, dst_base, max_payload, label):
        sent.append(body)
        return True

    async def _poll(*a, **k):
        return True

    monkeypatch.setattr(firmware, "_send_fw_chunks", _send)
    monkeypatch.setattr(firmware, "_poll_reg32_msec", _poll)
    _no_sleep(monkeypatch)
    fw = (firmware._ASSETS / C.MT7662_ROM_PATCH).read_bytes()
    assert await firmware.load_rom_patch(FakeTransport(), C.MT76XX_REV_E3)
    assert sent == [fw[30:]]


def test_fw_reset_and_load_ivb_failures_do_not_abort(monkeypatch):
    """mt76x02_usb_mcu.c:207-212, usb_mcu.c:21-26: the vendor request's return is ignored."""
    monkeypatch.setattr("wifit3.chips.mt76x2u.transport.time.sleep", lambda s: None)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    transport = MT76x2UTransport(dev)
    firmware._fw_reset(transport)
    firmware._load_ivb(transport)
    assert dev.ctrl_transfer.call_count == 20


def test_enable_patch_and_reset_wmt_retry_a_failed_transfer(monkeypatch):
    """usb_mcu.c:38-40, :52-54: mt76u_vendor_request, USB_DIR_OUT | USB_TYPE_CLASS."""
    monkeypatch.setattr("wifit3.chips.mt76x2u.transport.time.sleep", lambda s: None)
    for helper, payload in ((firmware._enable_patch, firmware._ENABLE_PATCH_PAYLOAD),
                            (firmware._reset_wmt, firmware._RESET_WMT_PAYLOAD)):
        dev = MagicMock()
        dev.ctrl_transfer.side_effect = [usb.core.USBError("pipe", errno=errno.EPIPE), len(payload)]
        helper(MT76x2UTransport(dev))
        assert dev.ctrl_transfer.call_count == 2
        kwargs = dev.ctrl_transfer.call_args.kwargs
        assert (kwargs["bmRequestType"], kwargs["bRequest"], kwargs["wValue"], kwargs["wIndex"],
                kwargs["data_or_wLength"]) == (0x20, C.MT_VEND_DEV_MODE, 0x12, 0, payload)


def test_enable_patch_on_a_removed_device_sends_nothing():
    dev = MagicMock()
    transport = MT76x2UTransport(dev)
    transport.removed = True
    with pytest.raises(usb.core.USBError):
        firmware._enable_patch(transport)
    assert dev.ctrl_transfer.call_count == 0
