"""A TUI without a terminal must fail fast, not spin on stdin EOF (100% CPU)."""

import pytest

from wifit3.__main__ import _require_interactive_terminal


class _Stdin:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_refuses_piped_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", _Stdin(False))

    with pytest.raises(SystemExit) as excinfo:
        _require_interactive_terminal()

    assert excinfo.value.code == 2
    assert "not a terminal" in capsys.readouterr().err


def test_refuses_when_isatty_fails(monkeypatch):
    class Broken(_Stdin):
        def isatty(self) -> bool:
            raise OSError("bad file descriptor")

    monkeypatch.setattr("sys.stdin", Broken(False))

    with pytest.raises(SystemExit) as excinfo:
        _require_interactive_terminal()

    assert excinfo.value.code == 2


def test_allows_tty(monkeypatch):
    monkeypatch.setattr("sys.stdin", _Stdin(True))

    assert _require_interactive_terminal() is None
