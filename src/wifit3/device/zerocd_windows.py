"""Windows eject for a ZeroCD stub that shows up as a removable disk: Explorer's own Eject, which
needs no admin. The disk is matched to the stub's VID:PID through the Windows device tree."""
from __future__ import annotations

import logging
import os
import re
import subprocess
import time
from pathlib import Path

logger = logging.getLogger(__name__)

_DISK_WAIT_S = 5.0
_LIST_TIMEOUT_S = 15.0
_EJECT_TIMEOUT_S = 25.0
_DISK_VARIABLE = "WIFIT3_ZEROCD_DISK"

_LIST_USB_DISKS = r"""
$ErrorActionPreference = 'Stop'
Get-CimInstance Win32_DiskDrive | Where-Object PNPDeviceID -like 'USBSTOR\DISK*' | ForEach-Object {
    $parent = Get-PnpDeviceProperty -InstanceId $_.PNPDeviceID -KeyName DEVPKEY_Device_Parent
    "$($_.PNPDeviceID)`t$($parent.Data)"
}
"""

# InvokeVerb returns before the eject is done and reports nothing, so wait for the disk to go away.
# The drive letter is checked again right before the eject: letters get reassigned.
_EJECT_DISK = r"""
$ErrorActionPreference = 'Stop'
function Get-StubDisk {
    Get-CimInstance Win32_DiskDrive | Where-Object PNPDeviceID -eq $env:WIFIT3_ZEROCD_DISK
}
function Get-StubDrive {
    Get-StubDisk | Get-CimAssociatedInstance -ResultClassName Win32_DiskPartition |
        Get-CimAssociatedInstance -ResultClassName Win32_LogicalDisk
}
$deadline = (Get-Date).AddSeconds(5)
$drives = @(Get-StubDrive)
while ($drives.Count -eq 0 -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
    $drives = @(Get-StubDrive)
}
if ($drives.Count -ne 1) { "expected 1 drive letter, found $($drives.Count)"; exit 1 }
$letter = $drives[0].DeviceID
$drive = (New-Object -ComObject Shell.Application).Namespace(17).ParseName($letter)
if ($null -eq $drive) { "Explorer has no drive $letter"; exit 1 }
$drives = @(Get-StubDrive)
if ($drives.Count -ne 1 -or $drives[0].DeviceID -ne $letter) { "$letter changed"; exit 1 }
$drive.InvokeVerb('Eject')
$deadline = (Get-Date).AddSeconds(8)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
    if ($null -eq (Get-StubDisk)) { exit 0 }
}
"$letter is still there after the eject"
exit 1
"""


def eject(vid: int, pid: int) -> bool:
    """Eject the disk of every present USB device with this VID:PID. True if any disk went away.
    Blocks for up to 21 s, plus 25 s per matching disk: never call it on the event loop."""
    deadline = time.monotonic() + _DISK_WAIT_S
    while True:
        usb_disks = _run_powershell(_LIST_USB_DISKS, timeout=_LIST_TIMEOUT_S)
        if usb_disks is None:
            return False
        disk_ids = _disks_of(usb_disks, vid, pid)
        if disk_ids or time.monotonic() >= deadline:
            break
        time.sleep(0.5)
    if not disk_ids:
        logger.info("ZeroCD: no disk belongs to %04x:%04x, nothing ejected", vid, pid)
    ejected = False
    for disk_id in disk_ids:
        if _run_powershell(_EJECT_DISK, timeout=_EJECT_TIMEOUT_S, disk_id=disk_id) is not None:
            ejected = True
    return ejected


def _disks_of(usb_disks: str, vid: int, pid: int) -> list[str]:
    stub = re.compile(rf"USB\\VID_{vid:04X}&PID_{pid:04X}\\[^\\]+", re.IGNORECASE)
    disk_ids = []
    for line in usb_disks.splitlines():
        disk_id, _, parent_id = line.strip().partition("\t")
        if disk_id and stub.fullmatch(parent_id):
            disk_ids.append(disk_id)
    return disk_ids


def _run_powershell(script: str, *, timeout: float, disk_id: str = "") -> str | None:
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    powershell = Path(system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    # PowerShell 7 sets PSModulePath to its own modules, which Windows PowerShell can't load.
    environment = {name: value for name, value in os.environ.items()
                   if name.upper() != "PSMODULEPATH"}
    # PowerShell parses everything after -Command as code, so the disk ID goes in as a variable.
    environment[_DISK_VARIABLE] = disk_id
    try:
        result = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
            env=environment, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as error:
        logger.info("ZeroCD: PowerShell did not finish: %s", type(error).__name__)
        return None
    if result.returncode != 0:
        logger.info("ZeroCD: PowerShell failed (exit %d): %s", result.returncode,
                    (result.stdout + result.stderr).strip())
        return None
    return result.stdout
