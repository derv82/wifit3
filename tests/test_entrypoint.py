"""main(): a TUI without a terminal must fail fast, not spin on stdin EOF (100% CPU); rules are
removed on exit when the setting is on."""

from multiprocessing import resource_tracker

import pytest

import wifit3.ui.app
from wifit3.__main__ import main
from wifit3.models import DeviceID
from wifit3.persist.config import Config
from wifit3.setup.base import SetupResult

_DEVICE = DeviceID(0x0CF3, 0x9271, "AR9271")


class _Stdin:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


class _BrokenStdin:
    def isatty(self) -> bool:
        raise OSError("bad file descriptor")


class _FakeSetup:
    removed_for: list[list[DeviceID]] = []

    def remove_rules_on_exit(self, device_ids: list[DeviceID]) -> SetupResult:
        self.removed_for.append(device_ids)
        return SetupResult(ok=True, message="Removed the rules")


class _FakeDeviceManager:
    setup = _FakeSetup()
    used_devices = [_DEVICE]


class _FakeApp:
    runs = 0

    def __init__(self, cli_log_level: str | None) -> None:
        self.device_manager = _FakeDeviceManager()

    def run(self) -> None:
        _FakeApp.runs += 1


@pytest.fixture(autouse=True)
def _no_app(monkeypatch):
    _FakeApp.runs = 0
    monkeypatch.setattr(_FakeSetup, "removed_for", [])
    monkeypatch.setattr("sys.argv", ["wifit3"])
    monkeypatch.delenv("TEXTUAL_DRIVER", raising=False)
    monkeypatch.setattr(wifit3.ui.app, "WifiteApp", _FakeApp)
    monkeypatch.setattr(resource_tracker, "ensure_running", lambda: None)


def test_refuses_piped_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", _Stdin(False))

    with pytest.raises(SystemExit) as excinfo:
        main()

    assert excinfo.value.code == 2
    assert "not a terminal" in capsys.readouterr().err
    assert _FakeApp.runs == 0


def test_refuses_when_isatty_fails(monkeypatch):
    monkeypatch.setattr("sys.stdin", _BrokenStdin())

    with pytest.raises(SystemExit) as excinfo:
        main()

    assert excinfo.value.code == 2
    assert _FakeApp.runs == 0


def test_runs_app_on_tty(monkeypatch):
    monkeypatch.setattr("sys.stdin", _Stdin(True))

    main()

    assert _FakeApp.runs == 1


def test_runs_app_on_piped_stdin_under_textual_serve(monkeypatch):
    monkeypatch.setattr("sys.stdin", _Stdin(False))
    monkeypatch.setenv("TEXTUAL_DRIVER", "textual.drivers.web_driver:WebDriver")
    monkeypatch.setattr("os._exit", lambda status: None)

    main()

    assert _FakeApp.runs == 1


@pytest.mark.parametrize("enabled", [True, False])
def test_removes_rules_on_exit_only_when_enabled(monkeypatch, capsys, enabled):
    monkeypatch.setattr("sys.stdin", _Stdin(True))
    monkeypatch.setattr(Config, "remove_rules_on_exit", enabled)

    main()

    assert _FakeSetup.removed_for == ([[_DEVICE]] if enabled else [])
    assert ("Removed the rules" in capsys.readouterr().out) is enabled
