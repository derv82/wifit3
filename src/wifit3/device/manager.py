"""The device layer: the VID:PID map (read without importing any driver), the stateless bus-scan
queries over it, and ``DeviceManager`` (bring-up + setup + interface construction).

The map is built by a ``pkgutil`` walk over ``chips/*`` that imports only each package's light
``__init__`` (``SUPPORTED_IDS`` + ``import_driver``), never the driver itself. ``import_driver`` runs
only on a match (``driver_for`` / bring-up).
"""
from __future__ import annotations

import errno
import functools
import importlib
import logging
import pkgutil
import sys
from dataclasses import dataclass, replace
from enum import Enum, auto
from typing import TYPE_CHECKING, Callable, List, NamedTuple, NoReturn, Optional, Tuple

import usb.core

from wifit3.device.backend import UsbBackend, usb_backend
from wifit3.device.zerocd import ZeroCdEjector
from wifit3.errors import (
    BringUpError, BringUpInUseError, BringUpPermissionsError, WifiteFatalError, is_device_gone,
)
from wifit3.models.device_id import DeviceID
from wifit3.setup.base import Setup, SetupResult
from wifit3.wlan.array import WlanArray
from wifit3.wlan.interface import WlanInterface

if TYPE_CHECKING:
    from wifit3.chips.driver import Driver

logger = logging.getLogger(__name__)


class Status(Enum):
    READY = auto()
    CANCELLED = auto()
    FAILED = auto()


@dataclass
class BringupResult:
    """The terminal outcome of a bring-up. The live interface lives in the WlanArray, not here."""
    status: Status
    message: str = ""
    new_mac: Optional[str] = None

    @classmethod
    def ready(cls, new_mac: Optional[str] = None) -> "BringupResult":
        return cls(Status.READY, new_mac=new_mac)

    @classmethod
    def cancelled(cls, message: str = "") -> "BringupResult":
        return cls(Status.CANCELLED, message)

    @classmethod
    def failed(cls, message: str) -> "BringupResult":
        return cls(Status.FAILED, message)


VidPid = tuple[int, int]


class Claim(NamedTuple):
    """``(entry, key, import_driver)`` for one supported vid:pid."""
    entry: DeviceID
    key: str
    import_driver: Callable[[], type["Driver"]]


@dataclass(frozen=True)
class VidPidFamily:
    """Distinct chips on one vid:pid; ``resolve(dev)`` routes by live device."""
    default: str
    resolve: Callable[[usb.core.Device], str]


def _resolve_2357_0137(dev: usb.core.Device) -> str:
    try:
        cfg = dev.get_active_configuration()
    except Exception:
        return "mt76x2u"  # default
    for intf in cfg:
        if any(ep.bEndpointAddress == 0x85 for ep in intf):
            return "mt76x2u"  # bulk-IN 0x85 = Mediatek
    return "rtl8822cu"


# Driver dirs whose setup key is not the dir name.
_SETUP_KEY_BY_DIR: dict[str, str] = {
    "ar9271_v2":       "ar9271",
    "rtl8821cu_dkms":  "rtl8821cu",
    "rtl8188eus_dkms": "rtl8188eus",
    "rtl8188ftv_dkms": "rtl8188ftv",
    "rtl8812au_dkms":  "rtl8812au",
    "rtl8821au_dkms":  "rtl8821au",
    "rtl8814au_dkms":  "rtl8814au",
    "rtl8822bu_dkms":  "rtl8822bu",
}

def _read_asic_version(dev: usb.core.Device) -> Optional[int]:
    """MT_ASIC_VERSION (register 0) by one vendor MULTI_READ, or None if the read fails."""
    try:
        data = dev.ctrl_transfer(
            bmRequestType=0xC0, bRequest=0x07, wValue=0, wIndex=0x0000,
            data_or_wLength=4, timeout=300)
    except Exception:
        return None
    return int.from_bytes(bytes(data), "little") if data else 0


def _resolve_148f_760a(dev: usb.core.Device) -> str:
    """148f:760a is claimed by both mt7601u and mt76x0's tables upstream, so the
    two kernels drivers both match it; only the silicon ID tells them apart.

    mt7601u reads MT_ASIC_VERSION (regs.h:12) and requires (asic_rev >> 16) == 0x7601
    (usb.c:298); mt76x0 reads MT_ASIC_VERSION for 0x7610. One vendor IN read is
    therefore the same discriminator each driver itself applies, and it needs no
    interrupt endpoint heuristic.
    """
    asic_rev = _read_asic_version(dev)
    if asic_rev is None:
        return "mt7601u"  # default
    return "mt7601u" if (asic_rev >> 16) == 0x7601 else "mt76x0u"


def _resolve_7392_b711(dev: usb.core.Device) -> str:
    """7392:b711 is in both the mt76x0 and mt76x2 tables; each probe rejects the other's ASIC_VERSION >> 16."""
    asic_rev = _read_asic_version(dev)
    if asic_rev is not None and (asic_rev >> 16) in (0x7610, 0x7630, 0x7650):   # is_mt76x0
        return "mt76x0u"
    return "mt76x2u"  # default


# Distinct chips behind one vid:pid, keyed by (vid, pid).
_VIDPID_FAMILIES: dict[VidPid, VidPidFamily] = {
    (0x2357, 0x0137): VidPidFamily(default="mt76x2u", resolve=_resolve_2357_0137),
    (0x148F, 0x760A): VidPidFamily(default="mt7601u", resolve=_resolve_148f_760a),
    (0x7392, 0xB711): VidPidFamily(default="mt76x2u", resolve=_resolve_7392_b711),
}


@functools.cache
def supported_ids() -> dict[VidPid, Claim]:
    """``{(vid, pid): Claim}`` for every supported vid:pid."""
    from wifit3 import chips as chips_pkg

    mapping: dict[VidPid, Claim] = {}
    for mod_info in pkgutil.iter_modules(chips_pkg.__path__, chips_pkg.__name__ + "."):
        if not mod_info.ispkg:
            continue
        dir_name = mod_info.name.rsplit(".", 1)[-1]
        key = _SETUP_KEY_BY_DIR.get(dir_name, dir_name)
        mod = importlib.import_module(mod_info.name)
        for entry in getattr(mod, "SUPPORTED_IDS", None) or ():
            slot = (entry.vid, entry.pid)
            shared = _VIDPID_FAMILIES.get(slot)
            if shared is not None and dir_name != shared.default:
                continue  # a shared vid:pid's non-default chip
            assert slot not in mapping, (
                f"VID:PID {slot[0]:#06x}:{slot[1]:#06x} claimed by two packages; "
                f"add a VidPidFamily to disambiguate")
            mapping[slot] = Claim(entry, key, mod.import_driver)
    return mapping


@functools.cache
def zerocd_ids() -> frozenset[VidPid]:
    """Every ZeroCD (mass-storage stub) VID:PID any driver opts into, merged across all packages."""
    from wifit3 import chips as chips_pkg

    ids: set[VidPid] = set()
    for mod_info in pkgutil.iter_modules(chips_pkg.__path__, chips_pkg.__name__ + "."):
        if not mod_info.ispkg:
            continue
        mod = importlib.import_module(mod_info.name)
        for entry in getattr(mod, "ZEROCD_IDS", None) or ():
            ids.add((entry[0], entry[1]))
    return frozenset(ids)


def driver_for(vid: int, pid: int) -> Optional[Tuple[type["Driver"], str]]:
    """``(driver class, setup key)`` claiming ``vid:pid``, or None."""
    claim = supported_ids().get((vid, pid))
    if claim is None:
        return None
    return claim.import_driver(), claim.key


def _package_claim(dir_name: str, slot: VidPid) -> Optional[Claim]:
    """The ``Claim`` a package dir contributes for ``slot``, or None."""
    try:
        mod = importlib.import_module(f"wifit3.chips.{dir_name}")
    except ImportError:
        return None
    for entry in getattr(mod, "SUPPORTED_IDS", ()) or ():
        if (entry.vid, entry.pid) == slot:
            return Claim(entry, dir_name, mod.import_driver)
    return None


def resolve_driver(vid: int, pid: int, dev: usb.core.Device) -> Optional[Tuple[type["Driver"], str]]:
    """``(driver class, setup key)`` for the live ``dev``."""
    shared = _VIDPID_FAMILIES.get((vid, pid))
    if shared is not None:
        claim = _package_claim(shared.resolve(dev), (vid, pid))
        if claim is not None:
            return claim.import_driver(), claim.key
    return driver_for(vid, pid)


def _raise_usblib_fatal(cause: Exception) -> NoReturn:
    # pyusb's NoBackendError is opaque.
    if sys.platform.startswith("linux"):
        message = (
            "The bundled libusb could not be loaded. A system dependency is missing.\n\n"
            "Install it for your architecture and replug the card:\n"
            "  Debian / Ubuntu / Kali:   sudo apt install libudev1\n"
            "  Fedora / RHEL:            sudo dnf install systemd-libs\n"
            "  Arch:                     sudo pacman -S systemd-libs")
    elif sys.platform == "darwin":
        message = (
            "The bundled libusb failed to load. Reinstall wifit3: the install is likely corrupt. "
            "If it persists, check that the Mac's architecture (Apple Silicon / Intel) matches "
            "the installed package.")
    else:
        message = (
            "The bundled libusb failed to initialize. Reinstall wifit3: the install is likely "
            "corrupt or being blocked by security software.")
    raise WifiteFatalError("USB backend unavailable", message) from cause


def _bus_devices(backend: UsbBackend) -> List[usb.core.Device]:
    # The raw bus enumeration, turning pyusb's opaque NoBackendError into a WifiteFatalError.
    try:
        return list(backend.enumerate())
    except usb.core.NoBackendError as exc:
        _raise_usblib_fatal(exc)


def _require_backend() -> UsbBackend:
    try:
        return usb_backend()
    except usb.core.NoBackendError as exc:
        _raise_usblib_fatal(exc)


def raw_devices() -> List[usb.core.Device]:
    """Every ``usb.core.Device`` on the bus right now, unfiltered (the ZeroCD ejector's view)."""
    return _bus_devices(_require_backend())


def devices() -> List[DeviceID]:
    """Every supported device present on the USB bus right now."""
    backend = _require_backend()
    smap = supported_ids()
    out: List[DeviceID] = []
    seen: set[VidPid] = set()
    for dev in _bus_devices(backend):
        slot = (dev.idVendor, dev.idProduct)
        claim = smap.get(slot)
        if claim is None:
            continue
        entry = claim.entry
        shared = _VIDPID_FAMILIES.get(slot)
        if shared is not None:
            resolved = _package_claim(shared.resolve(dev), slot)
            if resolved is not None:
                entry = resolved.entry
        out.append(replace(entry, bus=dev.bus, address=dev.address))
        seen.add(slot)
    out.extend(_pnp_only_devices(smap, seen))
    return out


def _pnp_only_devices(smap: dict[VidPid, Claim], seen: set[VidPid]) -> List[DeviceID]:
    """Present supported cards libusb can't see because no WinUSB/libusb driver is bound yet (Windows
    only). Tagged bus/address None: present but not openable until WinUSB is installed. Empty
    elsewhere, where libusb enumerates a driverless device on its own."""
    if sys.platform != "win32":
        return []
    from wifit3.device.windows_pnp import present_usb_ids
    out: List[DeviceID] = []
    for slot in present_usb_ids():
        if slot in seen:
            continue
        claim = smap.get(slot)
        if claim is not None:
            out.append(replace(claim.entry))
            seen.add(slot)
    return out


def device(device_id: DeviceID) -> Optional[DeviceID]:
    """The live device with ``device_id``'s VID:PID, tagged with its current (bus, address), or None."""
    for d in devices():
        if (d.vid, d.pid) == (device_id.vid, device_id.pid):
            return d
    return None


def linux_node_path(device_id: DeviceID) -> Optional[str]:
    """The usbfs node ``/dev/bus/usb/BBB/DDD`` of the present card matching ``device_id`` (desktop
    Linux), or None when the platform has no usbfs node or the card isn't on the bus. Honors the
    (bus, address) instance when set, so identical siblings resolve to the right node."""
    backend = _require_backend()
    dev = backend.find(device_id.vid, device_id.pid,
                       bus=device_id.bus, address=device_id.address)
    return backend.node_path(dev) if dev is not None else None


def _live_dev(device_id: DeviceID) -> Optional[usb.core.Device]:
    backend = _require_backend()
    return backend.find(device_id.vid, device_id.pid,
                        bus=device_id.bus, address=device_id.address)


def wlan_iface(device_id: DeviceID, name: str = "wlan0") -> Optional[WlanInterface]:
    """The (unconnected) WlanInterface for the present card matching ``device_id``, or None if it
    isn't on the bus or its driver can't be constructed. With an instance address (bus + address, as
    ``devices()`` tags them) the exact physical card is opened via a targeted ``usb.core.find``; a
    bare catalog DeviceID (bus/address None) falls back to the first VID:PID match. ``connect()``
    opens it, not this."""
    if supported_ids().get((device_id.vid, device_id.pid)) is None:
        return None
    dev = _live_dev(device_id)
    if dev is None:
        logger.debug("wlan_iface: no live %04x:%04x instance (bus=%s addr=%s)",
                     device_id.vid, device_id.pid, device_id.bus, device_id.address)
        return None
    got = resolve_driver(device_id.vid, device_id.pid, dev)
    if got is None:
        return None
    driver_cls, _key = got
    try:
        driver = driver_cls.from_usb_device(dev, device_id)
    except Exception as e:
        logger.debug("wlan_iface: %04x:%04x (%s): %s",
                     device_id.vid, device_id.pid, driver_cls.__name__, e)
        return None
    return WlanInterface(driver, name, device_id.description,
                         vid=device_id.vid, pid=device_id.pid, dev=dev,
                         chipset=device_id.chipset, products=device_id.products,
                         bus=dev.bus, address=dev.address)


def wlan_ifaces() -> List[WlanInterface]:
    """Every present supported card as an (unconnected) WlanInterface, named wlan0..N. A one-shot
    convenience for the dev scripts; the app builds one card at a time through bring-up."""
    out: List[WlanInterface] = []
    for dev_id in devices():
        iface = wlan_iface(dev_id, name=f"wlan{len(out)}")
        if iface is not None:
            out.append(iface)
    return out


async def wlan_close(ifaces) -> None:
    """Close every interface from ``wlan_ifaces()``, tolerating a per-card close fault."""
    for iface in ifaces:
        try:
            await iface.close()
        except Exception:
            logger.debug("wlan_close: %s close failed", getattr(iface, "name", "?"))


class DeviceManager:
    """Owns bring-up + setup (connect, attach, permissions). One per app. The stateless bus queries
    and the interface builders (``wlan_iface``/``wlan_ifaces``/``wlan_close``) are module-level
    functions; ``devices``/``device`` are re-exposed as thin delegating methods so the app and
    ``DeviceWatch`` can call ``dm.devices()``."""

    def __init__(self, app, *, setup: Setup | None = None, prompter=None,
                 randomize_mac: bool = False) -> None:
        self.app = app
        self.setup = setup or Setup.for_platform()
        if prompter is None:
            from wifit3.ui.bringup_prompter import BringupPrompter
            prompter = BringupPrompter(app)
        self.prompter = prompter
        self.randomize_mac = randomize_mac
        self._name_counter = 0
        self._ejector = ZeroCdEjector(zerocd_ids, raw_devices)

    def devices(self) -> List[DeviceID]:
        return devices()

    def eject_zerocd_devices(self) -> None:
        """Eject any present ZeroCD stub so it re-enumerates as its Wi-Fi device (rate-limited)."""
        self._ejector.eject_present()

    def device(self, device_id: DeviceID) -> Optional[DeviceID]:
        return device(device_id)

    async def bringup(self, device_id, *, bail_at_permissions: bool = False) -> BringupResult:
        """Bring ``device_id`` up (installing setup if the card can't be opened yet) and attach it. Brings
        up exactly this one card: the caller decides the set (Splash loops over the checked cards). Shows
        the progress modal for the whole flow. ``bail_at_permissions`` returns a FAILED result instead of
        running setup when the card needs it (mid-session Windows, where a WinUSB install is disruptive)."""
        await self.prompter.open(f"Bringing up {device_id.description}…")
        try:
            return await self._bringup(device_id, bail_at_permissions=bail_at_permissions)
        finally:
            self.prompter.close()

    async def _bringup(self, device_id, *, bail_at_permissions: bool) -> BringupResult:
        if self.setup.in_use(device_id):
            return BringupResult.failed(f"{device_id.chipset}: already in use by another program")
        if self.setup.requires_setup(device_id):
            if bail_at_permissions:
                return BringupResult.failed("Installation required. START it from the main menu.")
            device_id = await self.setup.install(device_id, self.prompter)
            if device_id is None:
                return BringupResult.cancelled()
        try:
            new_mac = await self._connect_and_attach(device_id)
            return BringupResult.ready(new_mac)
        except BringUpPermissionsError as e:
            logger.warning("%s: bring-up needs setup (%s): %s", device_id.chipset, e.stage, e.detail)
            if bail_at_permissions:
                return BringupResult.failed("Installation required. START it from the main menu.")
            # else fixable: fall through to setup
        except BringUpError as e:
            logger.warning("%s: bring-up failed (%s): %s", device_id.chipset, e.stage, e.detail)
            return BringupResult.failed(self._fault_message(device_id, e))
        except OSError as e:
            logger.exception("%s: USB error during bring-up", device_id.chipset)
            return BringupResult.failed(self._usb_fault_message(device_id, e))
        except Exception as e:
            logger.exception("%s: bring-up failed", device_id.chipset)
            return BringupResult.failed(f"{device_id.chipset}: bring-up failed: {e}")

        device_id = await self.setup.install(device_id, self.prompter)
        if device_id is None:
            return BringupResult.cancelled()              # declined or failed (setup already reported)

        try:
            new_mac = await self._connect_and_attach(device_id)
            return BringupResult.ready(new_mac)
        except BringUpError as e:
            logger.warning("%s: bring-up failed (%s): %s", device_id.chipset, e.stage, e.detail)
            return BringupResult.failed(self._fault_message(device_id, e))
        except OSError as e:
            logger.exception("%s: USB error during bring-up", device_id.chipset)
            return BringupResult.failed(self._usb_fault_message(device_id, e))
        except Exception as e:
            logger.exception("%s: bring-up failed", device_id.chipset)
            return BringupResult.failed(f"{device_id.chipset}: bring-up failed: {e}")

    async def uninstall(self, device_id) -> SetupResult:
        """Reverse a prior setup for ``device_id`` (the splash's ✕ button). Shows the progress modal
        so the setup's status lines (removing rules, revoking access) are visible."""
        await self.prompter.open(f"Uninstalling {device_id.description}…")
        try:
            return await self.setup.uninstall(device_id, self.prompter)
        finally:
            self.prompter.close()

    async def _connect_and_attach(self, device_id) -> Optional[str]:
        iface = wlan_iface(device_id, name=self._next_name())
        if iface is None:
            raise BringUpError("discover", "card not present")
        try:
            if not await iface.connect(progress_cb=self.prompter.status_progress):
                # A few drivers return False (rather than raise) on a genuine bring-up fault; don't
                # attach a dead card.
                raise BringUpError("init", "the driver reported bring-up failure")
        except Exception:
            # Drop any partial USB claim so a following setup / retry isn't blocked by us holding it.
            try:
                await iface.close()
            except Exception:
                pass
            raise
        new_mac: Optional[str] = None
        if self.randomize_mac:
            try:
                new_mac = await iface.randomize_mac()
            except Exception:
                logger.exception("MAC randomization failed on %s", device_id.chipset)
        self._ensure_array().attach(iface)
        return new_mac

    def _ensure_array(self) -> WlanArray:
        if self.app.array is None:
            array = WlanArray()
            array.register_disconnect_callback(self.app.notify_device_lost)
            self.app.array = array
        return self.app.array

    def _next_name(self) -> str:
        name = f"wlan{self._name_counter}"
        self._name_counter += 1
        return name

    @staticmethod
    def _fault_message(device_id, e: BringUpError) -> str:
        chip = device_id.chipset
        if isinstance(e, BringUpInUseError):
            return f"{chip}: already in use by another program"
        return f"{chip}: {e.stage} failed" + (f": {e.detail}" if e.detail else "")

    @staticmethod
    def _usb_fault_message(device_id, e: OSError) -> str:
        chip = device_id.chipset
        if is_device_gone(e) or e.errno in (errno.EIO, errno.ENODEV):
            return f"{chip}: adapter disconnected during bring-up; replug it and try again"
        # claim_interface raises ENOENT when the device enumerates but never bound its
        # interface -- a dead or half-reset dongle, not transient I/O. Measured on an
        # MT7601U left authorized but unconfigured: without this it surfaces as
        # "USB I/O failed: [Errno 2] Entity not found" and names no remedy.
        if e.errno == errno.ENOENT:
            return (f"{chip}: the dongle is present but not answering -- it enumerates "
                    "without an interface. Unplug it, wait a few seconds, and replug it.")
        return f"{chip}: USB I/O failed during bring-up: {e}"
