"""A TUI without a terminal must fail fast, not spin on stdin EOF (100% CPU)."""

from multiprocessing import resource_tracker

import pytest

import wifit3.ui.app
from wifit3.__main__ import main


class _Stdin:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


class _BrokenStdin:
    def isatty(self) -> bool:
        raise OSError("bad file descriptor")


class _FakeApp:
    runs = 0

    def __init__(self, cli_log_level: str | None) -> None:
        pass

    def run(self) -> None:
        _FakeApp.runs += 1


@pytest.fixture(autouse=True)
def _no_app(monkeypatch):
    _FakeApp.runs = 0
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
