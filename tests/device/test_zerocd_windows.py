"""The Windows disk-stub eject, with PowerShell's output mocked: which disk it picks, and what it
does when the lookup or the eject fails."""
import subprocess
from types import SimpleNamespace

import pytest

from wifit3.device import zerocd, zerocd_windows

_STUB = (0x0BDA, 0x1A2B)
_STUB_DISK = r"USBSTOR\DISK&VEN_RTK&PROD_DRIVER_STORAGE&REV_2.00\6&11111111&0"
_STUB_LINE = _STUB_DISK + "\t" + r"USB\VID_0BDA&PID_1A2B\5&22222222&0&8"
_SECOND_STUB_DISK = r"USBSTOR\DISK&VEN_RTK&PROD_DRIVER_STORAGE&REV_2.00\6&33333333&0"
_SECOND_STUB_LINE = _SECOND_STUB_DISK + "\t" + r"USB\VID_0bda&PID_1a2b\5&22222222&0&10"
_FLASH_DRIVE_LINE = (r"USBSTOR\DISK&VEN_MASS&PROD_STORAGE_DEVICE&REV_1.00\1234&0" "\t"
                     r"USB\VID_14CD&PID_1212\1234")


class _PowerShell:
    """Stands in for subprocess.run: answers the disk list, records each disk it is told to eject."""
    def __init__(self, *lines, list_exit=0, stuck_disks=(), empty_lookups=0):
        self.lines = lines
        self.empty_lookups = empty_lookups
        self.list_exit = list_exit
        self.stuck_disks = stuck_disks
        self.ejected = []
        self.calls = []

    def __call__(self, command, **options):
        self.calls.append((command, options))
        if command[-1] == zerocd_windows._LIST_USB_DISKS:
            if self.empty_lookups > 0:
                self.empty_lookups -= 1
                return subprocess.CompletedProcess(command, 0, "", "")
            return subprocess.CompletedProcess(command, self.list_exit, "\n".join(self.lines), "")
        assert command[-1] == zerocd_windows._EJECT_DISK
        disk_id = options["env"][zerocd_windows._DISK_VARIABLE]
        self.ejected.append(disk_id)
        if disk_id in self.stuck_disks:
            return subprocess.CompletedProcess(command, 1, "E: is still there after the eject", "")
        return subprocess.CompletedProcess(command, 0, "", "")


class _Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    fake_clock = _Clock()
    monkeypatch.setattr(zerocd_windows, "time", fake_clock)
    return fake_clock


@pytest.fixture
def run_powershell(monkeypatch):
    monkeypatch.setattr(subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)

    def install(powershell):
        monkeypatch.setattr(subprocess, "run", powershell)
        return powershell
    return install


def test_ejects_the_stub_and_not_the_flash_drive(run_powershell):
    powershell = run_powershell(_PowerShell(_FLASH_DRIVE_LINE, _STUB_LINE))
    assert zerocd_windows.eject(*_STUB) is True
    assert powershell.ejected == [_STUB_DISK]


def test_ejects_nothing_when_the_stub_is_absent(run_powershell, caplog):
    powershell = run_powershell(_PowerShell(_FLASH_DRIVE_LINE))
    with caplog.at_level("INFO"):
        assert zerocd_windows.eject(*_STUB) is False
    assert powershell.ejected == []
    assert "nothing ejected" in caplog.text


def test_waits_for_a_disk_that_appears_later(run_powershell):
    powershell = run_powershell(_PowerShell(_STUB_LINE, empty_lookups=3))
    assert zerocd_windows.eject(*_STUB) is True
    assert powershell.ejected == [_STUB_DISK]


def test_stops_waiting_for_a_disk_that_never_appears(run_powershell, clock):
    powershell = run_powershell(_PowerShell())
    assert zerocd_windows.eject(*_STUB) is False
    assert powershell.ejected == []
    assert len(powershell.calls) > 1
    assert clock.now == zerocd_windows._DISK_WAIT_S


def test_ejects_both_stubs(run_powershell):
    powershell = run_powershell(_PowerShell(_STUB_LINE, _SECOND_STUB_LINE))
    assert zerocd_windows.eject(*_STUB) is True
    assert powershell.ejected == [_STUB_DISK, _SECOND_STUB_DISK]


def test_one_stuck_stub_does_not_stop_the_other(run_powershell):
    powershell = run_powershell(
        _PowerShell(_STUB_LINE, _SECOND_STUB_LINE, stuck_disks=[_STUB_DISK]))
    assert zerocd_windows.eject(*_STUB) is True
    assert powershell.ejected == [_STUB_DISK, _SECOND_STUB_DISK]


def test_failed_eject_is_false_and_logged(run_powershell, caplog):
    run_powershell(_PowerShell(_STUB_LINE, stuck_disks=[_STUB_DISK]))
    with caplog.at_level("INFO"):
        assert zerocd_windows.eject(*_STUB) is False
    assert "still there after the eject" in caplog.text


def test_failed_lookup_ejects_nothing(run_powershell):
    powershell = run_powershell(_PowerShell(_STUB_LINE, list_exit=1))
    assert zerocd_windows.eject(*_STUB) is False
    assert powershell.ejected == []


@pytest.mark.parametrize("line", [
    "",
    _STUB_DISK,
    _STUB_DISK + "\t",
    "\t" + r"USB\VID_0BDA&PID_1A2B\1",
    _STUB_DISK + "\t" + r"USB\VID_0BDA&PID_1A2B&MI_00\1",
    _STUB_DISK + "\t" + r"USB\VID_0BDA&PID_1A2",
    r"USBSTOR\DISK&VEN_USB\VID_0BDA&PID_1A2B\1" "\t" r"USB\VID_14CD&PID_1212\1",
])
def test_uncertain_match_ejects_nothing(run_powershell, line):
    powershell = run_powershell(_PowerShell(line))
    assert zerocd_windows.eject(*_STUB) is False
    assert powershell.ejected == []


@pytest.mark.parametrize("error", [
    subprocess.TimeoutExpired("powershell", 1), FileNotFoundError("powershell")])
def test_powershell_that_cannot_finish_is_false(run_powershell, error):
    def fail(command, **options):
        raise error
    run_powershell(fail)
    assert zerocd_windows.eject(*_STUB) is False


def test_every_call_is_bounded_hidden_and_free_of_device_values(run_powershell, monkeypatch):
    monkeypatch.setenv("PSModulePath", "powershell-7-modules")
    powershell = run_powershell(_PowerShell(_STUB_LINE))
    zerocd_windows.eject(*_STUB)
    assert len(powershell.calls) == 2
    for command, options in powershell.calls:
        assert options["timeout"] > 0
        assert options["creationflags"] == subprocess.CREATE_NO_WINDOW
        assert _STUB_DISK not in " ".join(command)
        assert "PSMODULEPATH" not in {name.upper() for name in options["env"]}


@pytest.mark.parametrize("cdrom_ejected, disk_ejects", [(True, []), (False, [_STUB])])
def test_zerocd_tries_the_disk_eject_only_after_the_existing_one(
        monkeypatch, cdrom_ejected, disk_ejects):
    calls = []
    monkeypatch.setattr(zerocd.sys, "platform", "win32")
    monkeypatch.setattr(zerocd, "_eject_windows", lambda vid, pid: cdrom_ejected)
    monkeypatch.setattr(zerocd_windows, "eject", lambda vid, pid: calls.append((vid, pid)) or True)
    assert zerocd.eject(SimpleNamespace(idVendor=_STUB[0], idProduct=_STUB[1])) is True
    assert calls == disk_ejects
