"""Unit tests for the pure + classification helpers in wifit3.setup.linux.

The live path (graphical pkexec → files written → kernel module unloaded → replug → cold card)
can't be exercised without a real Linux box + hardware, so it's left to the Kali smoke. The
deterministic logic (the rule/blacklist text, the privileged argv, and the install/remove
classification) is covered here on any OS by forcing the platform/euid via monkeypatch.

The live module-discovery tests are the exception: they stand up a *real* sysfs tree (colon-named
interface dirs like ``2-1:1.0`` + a ``driver`` symlink), which Windows' filesystem can't represent
(``:`` is illegal in a path component; symlinks need privilege). The production glob/readlink leans
on those exact Linux semantics, so faking them faithfully off-Linux isn't possible. ``_fake_sysfs``
skips on Windows, and these run on the Linux CI leg instead.
"""
import sys
from pathlib import Path

import pytest

import wifit3.setup.linux as lin
from wifit3.models import DeviceID
from wifit3.setup import SetupTarget
from wifit3.setup.base import SetupResult
from wifit3.setup.linux import (
    Escalation,
    _choose_escalation,
    blacklist_path,
    discover_kernel_modules,
    emit_blacklist_text,
    emit_udev_text,
    install_rule,
    kernel_driver_bound,
    remove_rule,
    rule_path,
    run_privileged,
)

AR9271 = (0x0cf3, 0x9271)
PKEXEC = Escalation(argv=("/usr/bin/pkexec",), needs_terminal=False)
SUDO_TERMINAL = Escalation(argv=("/usr/bin/sudo",), needs_terminal=True)


def _no_terminal(run):
    raise AssertionError("the terminal must not be handed over")


def _target(key="ar9271", ids=(AR9271,), hints=("ath9k_htc",)):
    return SetupTarget(key=key, chipsets=("AR9271",),
                       ids=tuple(ids), module_hints=tuple(hints))


# --- fake sysfs for live module discovery ------------------------------------------------------

def _fake_sysfs(tmp_path, monkeypatch, *, sub="sys", vid=0x0cf3, pid=0x9271, bound="ath9k_htc",
                module=None,
                modalias="usb:v0CF3p9271d0108dc00dsc00dp00icFFiscFFipFFin00"):
    """Build a minimal /sys/bus/usb/devices tree for one card and point the module at it. ``sub``
    lets one test stand up several distinct trees under the same tmp_path."""
    if sys.platform == "win32":
        pytest.skip("fake sysfs needs colon-named interface dirs + a driver symlink: Linux-only "
                    "filesystem semantics (covered on the Linux CI leg)")
    base = tmp_path / sub
    dev = base / "2-1"
    dev.mkdir(parents=True)
    (dev / "idVendor").write_text(f"{vid:04x}\n")
    (dev / "idProduct").write_text(f"{pid:04x}\n")
    if modalias:
        (dev / "modalias").write_text(modalias + "\n")
    intf = dev / "2-1:1.0"
    intf.mkdir()
    if bound:
        drivers = base / "drivers" / bound
        drivers.mkdir(parents=True)
        (intf / "driver").symlink_to(drivers)
        if module:  # out-of-tree drivers expose driver/module -> /sys/module/<ko>
            moddir = base / "module" / module
            moddir.mkdir(parents=True)
            (drivers / "module").symlink_to(moddir)
    monkeypatch.setattr(lin, "SYSFS_USB", str(base))
    return base


def test_bound_modules_reads_the_interface_driver_symlink(tmp_path, monkeypatch):
    _fake_sysfs(tmp_path, monkeypatch, bound="ath9k_htc")
    assert lin._bound_modules([AR9271]) == {"ath9k_htc"}


def test_bound_modules_resolves_driver_to_module_name(tmp_path, monkeypatch):
    # Out-of-tree Realtek: the sysfs *driver* is ``rtl8814au`` but the *module* is ``8814au``:
    # modprobe blacklists the module, so both names must surface (over-listing is harmless).
    _fake_sysfs(tmp_path, monkeypatch, bound="rtl8814au", module="8814au")
    assert lin._bound_modules([AR9271]) == {"rtl8814au", "8814au"}


def test_kernel_driver_bound_true_for_real_driver_false_for_usbfs(tmp_path, monkeypatch):
    _fake_sysfs(tmp_path, monkeypatch, sub="a", bound="ath9k_htc")
    assert kernel_driver_bound([AR9271]) is True
    # libusb-claimed (usbfs) or nothing bound is NOT a taint.
    _fake_sysfs(tmp_path, monkeypatch, sub="b", bound="usbfs")
    assert kernel_driver_bound([AR9271]) is False
    _fake_sysfs(tmp_path, monkeypatch, sub="c", bound=None)
    assert kernel_driver_bound([AR9271]) is False


def test_kernel_driver_bound_ignores_other_vidpid(tmp_path, monkeypatch):
    _fake_sysfs(tmp_path, monkeypatch, bound="ath9k_htc")
    assert kernel_driver_bound([(0x1234, 0x5678)]) is False


def test_resolve_via_modalias_runs_modprobe_R_on_the_cards_modalias(tmp_path, monkeypatch):
    _fake_sysfs(tmp_path, monkeypatch, bound=None,
                modalias="usb:v0CF3p9271d0108dc00")
    monkeypatch.setattr(lin.shutil, "which", lambda n: "/sbin/modprobe")
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"] = argv
        class R:  # noqa: D401
            stdout = "ath9k_htc\n"
        return R()

    monkeypatch.setattr(lin.subprocess, "run", fake_run)
    assert lin._resolve_via_modalias([AR9271]) == {"ath9k_htc"}
    assert seen["argv"][:2] == ["modprobe", "-R"]
    assert seen["argv"][2].startswith("usb:v0CF3p9271")


def test_card_modaliases_reads_interface_level_when_device_level_absent(tmp_path, monkeypatch):
    # Real PAU09 (rt2800usb) behaviour: no device-level modalias, only the interface one, which is
    # what the interface-bound driver matches. Reading the device level alone found nothing.
    base = _fake_sysfs(tmp_path, monkeypatch, vid=0x148f, pid=0x5572, bound=None, modalias=None)
    (base / "2-1" / "2-1:1.0" / "modalias").write_text(
        "usb:v148Fp5572d0101dc00dsc00dp00icFFiscFFipFFin00\n")
    assert set(lin._card_modaliases([(0x148f, 0x5572)])) == {
        "usb:v148Fp5572d0101dc00dsc00dp00icFFiscFFipFFin00"}


def test_discover_unions_bound_modalias_and_hint_and_drops_the_stack(tmp_path, monkeypatch):
    _fake_sysfs(tmp_path, monkeypatch, bound="rtw_8821au")
    monkeypatch.setattr(lin.shutil, "which", lambda n: "/sbin/modprobe")
    monkeypatch.setattr(lin.subprocess, "run",
                        lambda argv, **kw: type("R", (), {"stdout": "88XXau\nmac80211\n"})())
    target = _target(key="rtl8821au", ids=(AR9271,), hints=("rtw_8821au",))
    mods = discover_kernel_modules(target)
    # bound ∪ modalias-resolved ∪ hint, with the shared stack (mac80211) removed.
    assert mods == ["88XXau", "rtw_8821au"]
    assert "mac80211" not in mods


def test_discover_never_blacklists_the_bluetooth_stack(tmp_path, monkeypatch):
    # A combo Wi-Fi+BT card (RTL8821CU) binds btusb on its BT interface; blacklisting it would kill
    # all system Bluetooth. discover must drop btusb (and the BT stack) and keep only the Wi-Fi leaf.
    monkeypatch.setattr(lin, "SYSFS_USB", str(tmp_path / "empty"))
    monkeypatch.setattr(lin, "_resolve_via_modalias", lambda ids: set())
    t = _target(key="rtl8821cu", hints=("rtl8821cu", "btusb", "bluetooth"))
    assert discover_kernel_modules(t) == ["rtl8821cu"]


def test_discover_falls_back_to_hint_when_card_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(lin, "SYSFS_USB", str(tmp_path / "nonexistent"))
    monkeypatch.setattr(lin.shutil, "which", lambda n: None)  # no modprobe
    assert discover_kernel_modules(_target(hints=("ath9k_htc",))) == ["ath9k_htc"]


@pytest.mark.skipif(sys.platform == "win32", reason="colon-named interface dirs + symlinks")
def test_in_use_tells_identical_cards_apart(tmp_path, monkeypatch):
    for port, address, driver_name in (("2-1", 5, "usbfs"), ("2-2", 6, "ath9k_htc"), ("2-3", 7, None)):
        usb_dir = tmp_path / "devices" / port
        interface_dir = usb_dir / f"{port}:1.0"
        interface_dir.mkdir(parents=True)
        for name, value in (("idVendor", "0cf3"), ("idProduct", "9271"), ("busnum", "2"),
                            ("devnum", str(address))):
            (usb_dir / name).write_text(value + "\n")
        if driver_name is not None:
            driver_dir = tmp_path / "drivers" / driver_name
            driver_dir.mkdir(parents=True)
            (interface_dir / "driver").symlink_to(driver_dir)
    monkeypatch.setattr(lin, "SYSFS_USB", str(tmp_path / "devices"))
    in_use = {address: lin.SetupLinux().in_use(DeviceID(*AR9271, "AR9271", bus=2, address=address))
              for address in (5, 6, 7, 8)}
    assert in_use == {5: True, 6: False, 7: False, 8: False}


# --- file naming + text emitters ---------------------------------------------------------------

def test_paths_are_per_chipset_with_sort_safe_prefixes():
    assert rule_path("ar9271") == "/etc/udev/rules.d/60-wifit3-ar9271.rules"
    assert blacklist_path("ar9271") == "/etc/modprobe.d/wifit3-ar9271.conf"
    # key is sanitized before it lands in a privileged path.
    assert blacklist_path("../evil") == "/etc/modprobe.d/wifit3----evil.conf"


def test_emit_udev_text_is_per_chipset_grouped_and_inline_comment_free():
    text = emit_udev_text(_target(ids=(AR9271,)), group="sudo", user=None)
    assert text.count('SUBSYSTEM=="usb"') == 1            # just this chipset, not the fleet
    assert 'ATTR{idVendor}=="0cf3"' in text and 'ATTR{idProduct}=="9271"' in text
    assert 'GROUP="sudo", MODE="0660"' in text
    for line in text.splitlines():
        if line.startswith("SUBSYSTEM"):
            assert "#" not in line                        # inline # makes udev drop the rule


def test_emit_udev_text_grants_user_when_no_group():
    text = emit_udev_text(_target(ids=(AR9271,)), group=None, user="tester")
    assert 'OWNER="tester", MODE="0600"' in text
    assert "GROUP=" not in text


def test_emit_blacklist_text_blacklists_and_neutralizes_each_module():
    text = emit_blacklist_text(_target(), ["ath9k_htc"])
    assert "blacklist ath9k_htc" in text
    assert "install ath9k_htc /bin/true" in text          # closes by-name / dependency loads


# --- privileged shell builders -----------------------------------------------------------------

def test_install_cmd_writes_both_files_unloads_module_and_grants_node():
    cmd = lin._install_cmd(tmp_rule="/t/r.rules", key="ar9271", tmp_blacklist="/t/b.conf",
                           modules=["ath9k_htc"], group="sudo", user=None,
                           node="/dev/bus/usb/003/053")
    assert f"install -m 0644 /t/r.rules {rule_path('ar9271')}" in cmd
    assert f"install -m 0644 /t/b.conf {blacklist_path('ar9271')}" in cmd
    assert "udevadm control --reload-rules" in cmd
    assert "modprobe -r ath9k_htc" in cmd
    assert "(chgrp sudo /dev/bus/usb/003/053 || true) && (chmod 0660 /dev/bus/usb/003/053 || true)" in cmd


def test_install_cmd_chowns_node_to_user_when_no_group():
    cmd = lin._install_cmd(tmp_rule="/t/r.rules", key="ar9271", tmp_blacklist="/t/b.conf",
                           modules=["ath9k_htc"], group=None, user="tester",
                           node="/dev/bus/usb/003/053")
    assert "(chown tester /dev/bus/usb/003/053 || true) && (chmod 0600 /dev/bus/usb/003/053 || true)" in cmd
    assert "chgrp" not in cmd


def test_install_cmd_root_skips_udev_rule_and_chgrp():
    # group=None, user=None (root): no access rule, no chgrp/chown, only the blacklist matters to root.
    cmd = lin._install_cmd(tmp_rule=None, key="ar9271", tmp_blacklist="/t/b.conf",
                           modules=["ath9k_htc"], group=None, user=None, node="/dev/bus/usb/003/053")
    assert ".rules" not in cmd and "chgrp" not in cmd and "chown" not in cmd
    assert f"install -m 0644 /t/b.conf {blacklist_path('ar9271')}" in cmd


def test_remove_cmd_deletes_both_files_and_chowns_node_back():
    cmd = lin._remove_cmd(["ar9271"], "/dev/bus/usb/003/053")
    assert f"rm -f {rule_path('ar9271')} {blacklist_path('ar9271')}" in cmd
    assert "udevadm control --reload-rules" in cmd
    assert "chown root:root /dev/bus/usb/003/053" in cmd


def test_remove_cmd_wide_removes_every_key_but_chowns_only_the_selected_node():
    cmd = lin._remove_cmd(["rt5372", "rt2800usb"], "/dev/bus/usb/003/053")
    for k in ("rt5372", "rt2800usb"):
        assert rule_path(k) in cmd and blacklist_path(k) in cmd
    assert cmd.count("chown root:root") == 1                  # only the one live node


def test_remove_cmd_shell_quotes_paths_with_spaces(monkeypatch):
    # A repointed dir (or a temp dir) with a space must not word-split under `sh -c`.
    monkeypatch.setattr(lin, "RULE_DIR", "/etc/My Rules")
    monkeypatch.setattr(lin, "BLACKLIST_DIR", "/etc/My Blocklist")
    cmd = lin._remove_cmd(["ar9271"], "/dev/bus/usb/003/053")
    assert "'/etc/My Rules/60-wifit3-ar9271.rules'" in cmd
    assert "'/etc/My Blocklist/wifit3-ar9271.conf'" in cmd


def test_install_cmd_shell_quotes_staged_path_with_spaces():
    cmd = lin._install_cmd(tmp_rule=None, key="ar9271", tmp_blacklist="/tmp/a b/x.conf",
                           modules=["ath9k_htc"], group=None, user=None, node=None)
    assert "'/tmp/a b/x.conf'" in cmd


# --- run_privileged / _choose_escalation ---------------------------------------------------------

def test_run_privileged_builds_pkexec_argv(monkeypatch):
    monkeypatch.setattr(lin.shutil, "which", lambda n: f"/usr/bin/{n}")
    captured = {}
    monkeypatch.setattr(lin.subprocess, "run",
                        lambda argv, **kw: captured.update(argv=argv) or lin.subprocess.CompletedProcess(argv, 0))
    assert run_privileged("echo hi", PKEXEC) == 0
    assert captured["argv"] == ["/usr/bin/pkexec", "/usr/bin/sh", "-c", "echo hi"]


def test_run_privileged_missing_runner_returns_127(monkeypatch):
    def _missing(argv, **kw):
        raise FileNotFoundError(argv[0])
    monkeypatch.setattr(lin.subprocess, "run", _missing)
    assert run_privileged("x", PKEXEC) == 127


def _escalation_host(monkeypatch, *, which, sudo_n_rc=1, env=None):
    monkeypatch.setattr(lin.shutil, "which", lambda n: f"/usr/bin/{n}" if n in which else None)
    monkeypatch.setattr(lin.subprocess, "run",
                        lambda argv, **kw: lin.subprocess.CompletedProcess(argv, sudo_n_rc))
    for name in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    for name, value in (env or {}).items():
        monkeypatch.setenv(name, value)


def test_choose_escalation_sudo_n_first(monkeypatch):
    _escalation_host(monkeypatch, which=("pkexec", "sudo"), sudo_n_rc=0, env={"DISPLAY": ":0"})
    assert _choose_escalation() == Escalation(argv=("/usr/bin/sudo", "-n"), needs_terminal=False)


def test_choose_escalation_headless_prefers_terminal_sudo(monkeypatch):
    _escalation_host(monkeypatch, which=("pkexec", "sudo"))
    assert _choose_escalation() == Escalation(argv=("/usr/bin/sudo",), needs_terminal=True)


def test_choose_escalation_headless_without_sudo_uses_terminal_pkexec(monkeypatch):
    _escalation_host(monkeypatch, which=("pkexec",))
    assert _choose_escalation() == Escalation(argv=("/usr/bin/pkexec",), needs_terminal=True)


@pytest.mark.parametrize("display", ["DISPLAY", "WAYLAND_DISPLAY"])
def test_choose_escalation_graphical_uses_pkexec(monkeypatch, display):
    _escalation_host(monkeypatch, which=("pkexec", "sudo"), env={display: ":0"})
    assert _choose_escalation() == PKEXEC


def test_choose_escalation_graphical_without_pkexec_uses_terminal_sudo(monkeypatch):
    _escalation_host(monkeypatch, which=("sudo",), env={"DISPLAY": ":0"})
    assert _choose_escalation() == Escalation(argv=("/usr/bin/sudo",), needs_terminal=True)


def test_choose_escalation_none(monkeypatch):
    _escalation_host(monkeypatch, which=())
    assert _choose_escalation() is None


# --- install_rule classification ---------------------------------------------------------------

def _force_linux_nonroot(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    monkeypatch.setattr(lin.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(lin.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(lin, "_access_group", lambda: "sudo")  # deterministic; CI may lack sudo
    monkeypatch.setattr(lin, "discover_kernel_modules", lambda t: ["ath9k_htc"])


def test_install_rule_success_stages_pair_and_elevates(monkeypatch, tmp_path):
    _force_linux_nonroot(monkeypatch, tmp_path)
    monkeypatch.setattr(lin, "_choose_escalation", lambda: PKEXEC)
    seen = {}
    def _run(cmd, method):                                # staged files still exist until the finally
        seen["cmd"] = cmd
        seen["rule"] = next(tmp_path.glob("*wifit3-ar9271.rules")).read_text()
        seen["conf"] = next(tmp_path.glob("*wifit3-ar9271.conf")).read_text()
        return 0
    monkeypatch.setattr(lin, "run_privileged", _run)
    r = install_rule(_target(), run_with_terminal=_no_terminal, node="/dev/bus/usb/003/053")
    assert r.ok and not r.cancelled
    assert "replug" in r.message.lower()
    assert r.detail == blacklist_path("ar9271")
    assert seen["rule"].count('SUBSYSTEM=="usb"') == 1    # per-chipset, not the fleet
    assert "blacklist ath9k_htc" in seen["conf"]
    assert "60-wifit3-ar9271.rules" in seen["cmd"] and "wifit3-ar9271.conf" in seen["cmd"]
    assert "chgrp sudo /dev/bus/usb/003/053" in seen["cmd"]
    assert not list(tmp_path.glob("*wifit3-ar9271.*"))    # staged pair cleaned up after install


def test_install_rule_root_writes_blacklist_without_elevation(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    monkeypatch.setattr(lin.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(lin.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(lin, "discover_kernel_modules", lambda t: ["ath9k_htc"])
    seen = {}
    monkeypatch.setattr(lin, "_run_as_root", lambda cmd: seen.update(cmd=cmd) or 0)
    elevated = []
    monkeypatch.setattr(lin, "run_privileged", lambda c, m: elevated.append(c) or 0)
    r = install_rule(_target(), run_with_terminal=_no_terminal)
    assert r.ok and not elevated                          # root never elevates
    assert "wifit3-ar9271.conf" in seen["cmd"]            # blacklist still written as root
    assert ".rules" not in seen["cmd"]                    # but no access rule (root opens directly)
    assert not list(tmp_path.glob("*wifit3-ar9271.rules"))


def test_install_rule_grants_user_when_in_no_admin_group(monkeypatch, tmp_path):
    _force_linux_nonroot(monkeypatch, tmp_path)
    monkeypatch.setattr(lin, "_access_group", lambda: None)
    monkeypatch.setattr(lin, "current_user", lambda: "tester")
    monkeypatch.setattr(lin, "_choose_escalation", lambda: PKEXEC)
    seen = {}
    def _run(cmd, method):
        seen["cmd"] = cmd
        seen["rule"] = next(tmp_path.glob("*wifit3-ar9271.rules")).read_text()
        return 0
    monkeypatch.setattr(lin, "run_privileged", _run)
    r = install_rule(_target(), run_with_terminal=_no_terminal, node="/dev/bus/usb/003/053")
    assert r.ok
    assert 'OWNER="tester", MODE="0600"' in seen["rule"]
    assert "chown tester /dev/bus/usb/003/053" in seen["cmd"]


def test_install_rule_declined_is_cancelled(monkeypatch, tmp_path):
    _force_linux_nonroot(monkeypatch, tmp_path)
    monkeypatch.setattr(lin, "_choose_escalation", lambda: PKEXEC)
    monkeypatch.setattr(lin, "run_privileged", lambda cmd, method: 126)
    r = install_rule(_target(), run_with_terminal=_no_terminal)
    assert not r.ok and r.cancelled


def test_install_rule_no_elevator_offers_manual_path(monkeypatch, tmp_path):
    _force_linux_nonroot(monkeypatch, tmp_path)
    monkeypatch.setattr(lin, "_choose_escalation", lambda: None)
    r = install_rule(_target(), run_with_terminal=_no_terminal)
    assert not r.ok and not r.cancelled
    assert "manually" in r.detail


def _headless_sudo_host(monkeypatch, *, sudo_n_rc, elevated_rc=0):
    """sudo on PATH, no graphical session; ``sudo -n true`` exits ``sudo_n_rc``."""
    monkeypatch.setattr(lin.shutil, "which", lambda n: f"/usr/bin/{n}" if n in ("sudo", "sh") else None)
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    elevated = []

    def _run(argv, **kw):
        if argv[1:] == ["-n", "true"]:
            return lin.subprocess.CompletedProcess(argv, sudo_n_rc)
        elevated.append(argv)
        return lin.subprocess.CompletedProcess(argv, elevated_rc)

    monkeypatch.setattr(lin.subprocess, "run", _run)
    return elevated


def test_install_rule_sudo_n_success_never_hands_over_terminal(monkeypatch, tmp_path):
    _force_linux_nonroot(monkeypatch, tmp_path)
    elevated = _headless_sudo_host(monkeypatch, sudo_n_rc=0)
    r = install_rule(_target(), run_with_terminal=_no_terminal)
    assert r.ok
    assert elevated[0][:3] == ["/usr/bin/sudo", "-n", "/usr/bin/sh"]


def test_install_rule_headless_password_sudo_runs_with_terminal(monkeypatch, tmp_path, capsys):
    _force_linux_nonroot(monkeypatch, tmp_path)
    elevated = _headless_sudo_host(monkeypatch, sudo_n_rc=1)
    handed_over = []
    r = install_rule(_target(), run_with_terminal=lambda run: handed_over.append(1) or run())
    assert r.ok and handed_over
    assert elevated[0][:2] == ["/usr/bin/sudo", "/usr/bin/sh"]
    out = capsys.readouterr().out
    assert "AR9271" in out and "sudo is asking for your password" in out


def test_install_rule_terminal_unavailable_offers_manual_path(monkeypatch, tmp_path):
    _force_linux_nonroot(monkeypatch, tmp_path)
    elevated = _headless_sudo_host(monkeypatch, sudo_n_rc=1)
    r = install_rule(_target(), run_with_terminal=lambda run: None)
    assert not r.ok and not r.cancelled and not elevated
    assert "manually" in r.detail


def test_install_rule_wrong_password_is_failure(monkeypatch, tmp_path):
    _force_linux_nonroot(monkeypatch, tmp_path)
    _headless_sudo_host(monkeypatch, sudo_n_rc=1, elevated_rc=1)
    r = install_rule(_target(), run_with_terminal=lambda run: run())
    assert not r.ok and not r.cancelled and "exit 1" in r.message


def test_install_rule_ctrl_c_is_cancelled(monkeypatch, tmp_path):
    _force_linux_nonroot(monkeypatch, tmp_path)
    monkeypatch.setattr(lin, "_choose_escalation", lambda: SUDO_TERMINAL)
    monkeypatch.setattr(lin, "run_privileged", lambda cmd, escalation: 130)
    r = install_rule(_target(), run_with_terminal=lambda run: run())
    assert not r.ok and r.cancelled


def test_install_rule_non_linux_raises(monkeypatch):
    monkeypatch.setattr(lin.sys, "platform", "win32")
    with pytest.raises(RuntimeError):
        install_rule(_target(), run_with_terminal=_no_terminal)


# --- remove_rule classification ----------------------------------------------------------------

def _point_paths_at_tmp(monkeypatch, tmp_path):
    rdir, bdir = tmp_path / "udev", tmp_path / "modprobe"
    rdir.mkdir()
    bdir.mkdir()
    monkeypatch.setattr(lin, "RULE_DIR", str(rdir))
    monkeypatch.setattr(lin, "BLACKLIST_DIR", str(bdir))
    return rdir, bdir


def test_remove_rule_absent_is_benign_noop(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    _point_paths_at_tmp(monkeypatch, tmp_path)
    r = remove_rule(_target(), run_with_terminal=_no_terminal)
    assert r.ok and "nothing to remove" in r.message.lower()


def test_remove_rule_success_tells_user_to_replug(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    monkeypatch.setattr(lin.os, "geteuid", lambda: 1000, raising=False)
    _point_paths_at_tmp(monkeypatch, tmp_path)
    Path(rule_path("ar9271")).write_text("x")             # one of the pair present is enough
    monkeypatch.setattr(lin, "_choose_escalation", lambda: PKEXEC)
    seen = {}
    monkeypatch.setattr(lin, "run_privileged", lambda cmd, method: seen.update(cmd=cmd) or 0)
    r = remove_rule(_target(), run_with_terminal=_no_terminal, node="/dev/bus/usb/003/053")
    assert r.ok and "replug" in r.message.lower()
    assert "60-wifit3-ar9271.rules" in seen["cmd"] and "wifit3-ar9271.conf" in seen["cmd"]
    assert "chown root:root /dev/bus/usb/003/053" in seen["cmd"]


def test_remove_rule_declined_is_cancelled(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    monkeypatch.setattr(lin.os, "geteuid", lambda: 1000, raising=False)
    _point_paths_at_tmp(monkeypatch, tmp_path)
    Path(blacklist_path("ar9271")).write_text("x")
    monkeypatch.setattr(lin, "_choose_escalation", lambda: PKEXEC)
    monkeypatch.setattr(lin, "run_privileged", lambda cmd, method: 126)
    r = remove_rule(_target(), run_with_terminal=_no_terminal)
    assert not r.ok and r.cancelled


def test_remove_rule_headless_password_sudo_runs_with_terminal(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    monkeypatch.setattr(lin.os, "geteuid", lambda: 1000, raising=False)
    _point_paths_at_tmp(monkeypatch, tmp_path)
    Path(blacklist_path("ar9271")).write_text("x")
    elevated = _headless_sudo_host(monkeypatch, sudo_n_rc=1)
    handed_over = []
    r = remove_rule(_target(), run_with_terminal=lambda run: handed_over.append(1) or run())
    assert r.ok and handed_over
    assert elevated[0][:2] == ["/usr/bin/sudo", "/usr/bin/sh"]


def test_remove_rule_sudo_n_success_never_hands_over_terminal(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    monkeypatch.setattr(lin.os, "geteuid", lambda: 1000, raising=False)
    _point_paths_at_tmp(monkeypatch, tmp_path)
    Path(blacklist_path("ar9271")).write_text("x")
    elevated = _headless_sudo_host(monkeypatch, sudo_n_rc=0)
    r = remove_rule(_target(), run_with_terminal=_no_terminal)
    assert r.ok and elevated[0][:2] == ["/usr/bin/sudo", "-n"]


def test_remove_rule_terminal_unavailable_is_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    monkeypatch.setattr(lin.os, "geteuid", lambda: 1000, raising=False)
    _point_paths_at_tmp(monkeypatch, tmp_path)
    Path(blacklist_path("ar9271")).write_text("x")
    elevated = _headless_sudo_host(monkeypatch, sudo_n_rc=1)
    r = remove_rule(_target(), run_with_terminal=lambda run: None)
    assert not r.ok and not r.cancelled and not elevated


def test_remove_rule_non_linux_raises(monkeypatch):
    monkeypatch.setattr(lin.sys, "platform", "win32")
    with pytest.raises(RuntimeError):
        remove_rule(_target(), run_with_terminal=_no_terminal)


# --- shared-module reference counting (plan_uninstall + narrow/wide remove) ---------------------

def _write_blacklist(key, *modules):
    """Write a wifit3 blacklist conf the way emit_blacklist_text would (header + blacklist lines),
    so modules_in_conf reads it back. Needs BLACKLIST_DIR pointed at tmp."""
    lines = [f"# wifit3 modprobe rules for {key.upper()}", ""]
    for m in modules:
        lines += [f"blacklist {m}", f"install {m} /bin/true"]
    Path(blacklist_path(key)).write_text("\n".join(lines) + "\n")


def test_modules_in_conf_parses_blacklist_lines(monkeypatch, tmp_path):
    _point_paths_at_tmp(monkeypatch, tmp_path)
    _write_blacklist("rt5372", "rt2800usb", "rt2800lib")
    assert lin.modules_in_conf(blacklist_path("rt5372")) == {"rt2800usb", "rt2800lib"}


def test_plan_uninstall_no_siblings(monkeypatch, tmp_path):
    _point_paths_at_tmp(monkeypatch, tmp_path)
    _write_blacklist("ar9271", "ath9k_htc")
    plan = lin.plan_uninstall(_target(key="ar9271"))
    assert plan.siblings == () and plan.has_own_files and plan.removable


def test_plan_uninstall_finds_direct_sibling(monkeypatch, tmp_path):
    _point_paths_at_tmp(monkeypatch, tmp_path)
    _write_blacklist("rt5372", "rt2800usb")
    _write_blacklist("rt2800usb", "rt2800usb")
    plan = lin.plan_uninstall(_target(key="rt5372"))
    assert plan.has_own_files
    assert plan.siblings == ("rt2800usb",)


def test_plan_uninstall_false_negative_card_with_no_conf_of_its_own(monkeypatch, tmp_path):
    # PAU09 (rt2800usb) was never explicitly installed: only rt5372's blacklist displaced it. Its
    # module comes from live discovery (mocked), and rt5372 surfaces as the blocker to remove.
    _point_paths_at_tmp(monkeypatch, tmp_path)
    _write_blacklist("rt5372", "rt2800usb")
    monkeypatch.setattr(lin, "discover_kernel_modules", lambda t: ["rt2800usb"])
    plan = lin.plan_uninstall(_target(key="rt2800usb"))
    assert not plan.has_own_files                       # no rt2800usb files installed
    assert plan.siblings == ("rt5372",) and plan.removable


def _stub_elevation(monkeypatch):
    monkeypatch.setattr(lin.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(lin, "_choose_escalation", lambda: PKEXEC)
    seen = {}
    monkeypatch.setattr(lin, "run_privileged", lambda cmd, method: seen.update(cmd=cmd) or 0)
    return seen


def test_remove_rule_narrow_leaves_sibling_blocked(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    _point_paths_at_tmp(monkeypatch, tmp_path)
    _write_blacklist("rt5372", "rt2800usb")
    _write_blacklist("rt2800usb", "rt2800usb")
    seen = _stub_elevation(monkeypatch)
    r = remove_rule(_target(key="rt5372"), run_with_terminal=_no_terminal,
                    node="/dev/bus/usb/003/053")
    assert r.ok
    assert "rt2800usb is still blacklisted" in r.message   # names the residual module
    assert "60-wifit3-rt5372.rules" in seen["cmd"] and "wifit3-rt2800usb.conf" not in seen["cmd"]


def test_remove_rule_wide_clears_the_family(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    _point_paths_at_tmp(monkeypatch, tmp_path)
    _write_blacklist("rt5372", "rt2800usb")
    _write_blacklist("rt2800usb", "rt2800usb")
    seen = _stub_elevation(monkeypatch)
    r = remove_rule(_target(key="rt5372"), run_with_terminal=_no_terminal, node="/dev/bus/usb/003/053",
                    also_keys=("rt2800usb",))
    assert r.ok and "replug" in r.message.lower() and "still blacklisted" not in r.message
    assert "wifit3-rt5372.conf" in seen["cmd"] and "wifit3-rt2800usb.conf" in seen["cmd"]


_RT5372_DEVICE = DeviceID(0x148F, 0x5372, "RT5372")
_AR9271_DEVICE = DeviceID(*AR9271, "AR9271")


def _rules_installed_on_exit(monkeypatch, tmp_path):
    """rt5372 and rt3070 share a kernel module, ar9271 has its own; mt7601u isn't used this session."""
    monkeypatch.setattr(lin.sys, "platform", "linux")
    monkeypatch.setattr(lin.os, "geteuid", lambda: 1000, raising=False)
    _point_paths_at_tmp(monkeypatch, tmp_path)
    _write_blacklist("rt5372", "rt2800usb")
    _write_blacklist("rt3070", "rt2800usb")
    _write_blacklist("ar9271", "ath9k_htc")
    _write_blacklist("mt7601u", "mt7601u")


def test_remove_rules_on_exit_asks_once_for_every_used_chipset(monkeypatch, tmp_path, capsys):
    _rules_installed_on_exit(monkeypatch, tmp_path)
    elevated = _headless_sudo_host(monkeypatch, sudo_n_rc=1)
    monkeypatch.setattr(lin.sys.stdin, "isatty", lambda: True, raising=False)
    r = lin.SetupLinux().remove_rules_on_exit([_RT5372_DEVICE, _AR9271_DEVICE, _RT5372_DEVICE])
    assert r.ok and "still blacklisted" not in r.message
    assert len(elevated) == 1
    removed = elevated[0][-1]
    assert all(f"wifit3-{key}.conf" in removed for key in ("rt5372", "rt3070", "ar9271"))
    assert "mt7601u" not in removed
    assert "removing wifit3's rules for RT5372, RT3070, AR9271." in capsys.readouterr().out


def test_remove_rules_on_exit_keeps_the_rules_when_the_terminal_is_closed(monkeypatch, tmp_path):
    _rules_installed_on_exit(monkeypatch, tmp_path)
    elevated = _headless_sudo_host(monkeypatch, sudo_n_rc=1)
    monkeypatch.setattr(lin.sys.stdin, "isatty", lambda: False, raising=False)
    r = lin.SetupLinux().remove_rules_on_exit([_RT5372_DEVICE])
    assert not r.ok and not elevated


def test_remove_rules_on_exit_does_nothing_without_installed_rules(monkeypatch, tmp_path):
    monkeypatch.setattr(lin.sys, "platform", "linux")
    _point_paths_at_tmp(monkeypatch, tmp_path)
    elevated = _headless_sudo_host(monkeypatch, sudo_n_rc=1)
    assert lin.SetupLinux().remove_rules_on_exit([_RT5372_DEVICE]) is None
    assert lin.SetupLinux().remove_rules_on_exit([]) is None
    assert not elevated


def test_linux_setup_result_defaults():
    r = SetupResult(ok=True, message="x")
    assert r.ok and not r.cancelled and r.detail is None
