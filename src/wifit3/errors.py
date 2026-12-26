"""Error types wifit3 surfaces to the user (in the TUI), not via bare exceptions or logs."""
from __future__ import annotations

import os
import re
import sys
import traceback
from typing import Iterator

import usb.core

# LIBUSB_ERROR_NO_DEVICE (-4) is the unambiguous "adapter was unplugged" code; the libusb1
# backend maps it to errno ENODEV (19). On Windows+WinUSB it's the *first* error an unplug
# raises, after which the pipe streams LIBUSB_ERROR_IO (errno 5), too broad to key on, so
# we match only NO_DEVICE here and let the RX reader's consecutive-error give-up absorb the
# messier IO streak. (backend_error_code is already read this way in mt76x0u/driver.py.)
_LIBUSB_NO_DEVICE = -4
_ERRNO_ENODEV = 19


def is_device_gone(exc: BaseException) -> bool:
    """True if ``exc`` is a USBError that means the adapter was physically removed."""
    if not isinstance(exc, usb.core.USBError):
        return False
    return (getattr(exc, "backend_error_code", None) == _LIBUSB_NO_DEVICE
            or getattr(exc, "errno", None) == _ERRNO_ENODEV)


# libusb/errno codes that mean "the card is present but we can't open it for a FIXABLE access
# reason": Windows not-WinUSB-bound (NotImplementedError, no backend), or Linux EACCES (no udev
# rule) / EBUSY (a kernel driver holds it). Distinct from NO_DEVICE (unplug) and from a genuine
# bring-up fault (firmware/init).
_LIBUSB_ERROR_ACCESS = -3
_LIBUSB_ERROR_BUSY = -6
_ERRNO_EACCES = 13
_ERRNO_EBUSY = 16


def _usberror_is_permission(exc: usb.core.USBError) -> bool:
    if getattr(exc, "backend_error_code", None) in (_LIBUSB_ERROR_ACCESS, _LIBUSB_ERROR_BUSY):
        return True
    return getattr(exc, "errno", None) in (_ERRNO_EACCES, _ERRNO_EBUSY)


def is_permission_error(exc: BaseException) -> bool:
    """True if ``exc`` (or anything in its cause/context chain) is the card being unopenable for a
    reason the setup flow can fix: Windows not bound to WinUSB, or Linux EACCES/EBUSY. Drivers wrap
    the libusb error in BringUpError (sometimes through an IOError at claim), so we walk the chain."""
    for error in _error_chain(exc):
        if isinstance(error, NotImplementedError) and _raised_inside_pyusb(error):
            return True
        if isinstance(error, usb.core.USBError) and _usberror_is_permission(error):
            return True
    return False


def is_in_use_error(exc: BaseException) -> bool:
    """True if another program has the card open: access denied on Windows, busy on Linux."""
    if sys.platform == "win32":
        in_use_errno = _ERRNO_EACCES
    elif sys.platform.startswith("linux"):
        in_use_errno = _ERRNO_EBUSY
    else:
        return False
    for error in _error_chain(exc):
        if isinstance(error, usb.core.USBError) and error.errno == in_use_errno:
            return True
    return False


def _error_chain(exc: BaseException | None) -> Iterator[BaseException]:
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        yield exc
        exc = exc.__cause__ or exc.__context__


def _raised_inside_pyusb(exc: BaseException) -> bool:
    tb = exc.__traceback__
    if tb is None:
        return False
    while tb.tb_next is not None:
        tb = tb.tb_next
    module = tb.tb_frame.f_globals.get("__name__", "")
    return module == "usb" or module.startswith("usb.")


def _scrub_paths(text: str) -> str:
    """Strip user-identifying absolute paths out of a formatted traceback."""
    text = re.sub(r'(File ")[^"]*?(wifit3[\\/])', r"\1\2", text)
    home = os.path.expanduser("~")
    if home and len(home) > 3 and home != "~":
        text = text.replace(home, "~")
    return text


class BringUpError(Exception):
    """A recoverable failure while bringing up one card's driver (claim, firmware, init, …)."""

    def __init__(self, stage: str, detail: str = "") -> None:
        self.stage = stage
        self.detail = detail
        super().__init__(f"{stage}: {detail}" if detail else stage)


class BringUpPermissionsError(BringUpError):
    """A bring-up failure caused by missing device-access permissions, recoverable via the
    one-time install."""


class BringUpInUseError(BringUpError):
    """Another program has the card open."""


class SetChannelError(Exception):
    """A tune the driver's C source fails; the message is the C's error text."""


class WifiteError(Exception):
    """Base for wifit3's user-facing errors: a ``.title`` / ``.message`` pair the TUI renders
    instead of a bare traceback. (Bring-up faults use the separate ``BringUpError`` hierarchy,
    which carries a stage/detail pair rather than title/message.)"""

    def __init__(self, title: str, message: str) -> None:
        self.title = title
        self.message = message
        super().__init__(f"{title}: {message}")


class WifiteFatalError(WifiteError):
    """An unrecoverable condition the user must fix before wifit3 can run (e.g. no USB backend)."""

    @property
    def trace(self) -> str:
        raw = "".join(traceback.format_exception(type(self), self, self.__traceback__))
        return _scrub_paths(raw)


class WifiteDeviceLostError(WifiteError):
    """The active adapter vanished mid-run (unplug / USB pipe wedged past recovery)."""

    def __init__(self, name: str = "the wireless adapter") -> None:
        super().__init__(
            "Adapter disconnected",
            f"Lost contact with {name}: it was unplugged or the USB link dropped.\n"
            "Replug the card, then press Back to Splash to reconnect.",
        )
