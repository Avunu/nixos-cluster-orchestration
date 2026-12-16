"""ui.multiline: a multi-line value from a file or a paste, with how much arrived."""

from __future__ import annotations

import io
from typing import TYPE_CHECKING

from avc import ui

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _interactive(monkeypatch: pytest.MonkeyPatch, answers: dict[str, object]) -> list[str]:
    """Prompts answered by the end of their question, and the lines said back."""
    said: list[str] = []
    monkeypatch.setattr(ui.sys.stdin, "isatty", lambda: True, raising=False)

    def answer(question: str, *_a: object, **_k: object) -> object:
        for end, value in answers.items():
            if question.endswith(end):
                return value.pop(0) if isinstance(value, list) else value
        raise AssertionError(f"unexpected prompt: {question}")

    monkeypatch.setattr(ui, "choose", answer)
    monkeypatch.setattr(ui, "text", answer)
    monkeypatch.setattr(ui, "say", said.append)
    monkeypatch.setattr(ui, "warn", said.append)
    return said


def test_a_file_is_read(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    creds = tmp_path / "tunnel.json"
    creds.write_text('{"AccountTag": "a",\n"TunnelSecret": "s"}\n')
    said = _interactive(monkeypatch, {"value from": "file", "path": str(creds)})
    assert ui.multiline("x/cloudflared", hidden=True) == creds.read_text()
    assert said == [f"read 2 lines, {len(creds.read_bytes())} bytes from {creds}"]


def test_a_missing_file_is_asked_for_again(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    good = tmp_path / "good.json"
    good.write_text("{}")
    said = _interactive(monkeypatch, {"value from": "file", "path": [str(tmp_path / "nope.json"), str(good)]})
    assert ui.multiline("x/cloudflared", hidden=True) == "{}"
    assert said[0].startswith(f"{tmp_path / 'nope.json'}: ")
    assert said[1] == f"read 1 line, 2 bytes from {good}"


def test_a_paste_says_how_much_arrived_not_what(monkeypatch: pytest.MonkeyPatch) -> None:
    said = _interactive(monkeypatch, {"value from": "paste"})
    monkeypatch.setattr(ui, "_read_stdin", lambda hidden: "line one\nline two\n")
    assert ui.multiline("x/cloudflared", hidden=True) == "line one\nline two\n"
    assert said == ["received 2 lines, 18 bytes"]
    assert "line" not in said[0].replace("lines", "")


def test_read_stdin_is_canonical_and_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    import termios

    modes: list[int] = []
    monkeypatch.setattr(ui.sys, "stdin", io.StringIO("abc"))
    monkeypatch.setattr(ui.sys.stdin, "fileno", lambda: 0, raising=False)
    monkeypatch.setattr(termios, "tcgetattr", lambda fd: [0, 0, 0, termios.ECHO, 0, 0, []])
    monkeypatch.setattr(termios, "tcsetattr", lambda fd, when, mode: modes.append(mode[3]))
    assert ui._read_stdin(hidden=True) == "abc"
    assert modes[0] & termios.ICANON
    assert not modes[0] & termios.ECHO
    assert modes[1] == termios.ECHO  # restored


def test_scripted_answers_skip_the_choice() -> None:
    with ui.scripted(["pasted"]):
        assert ui.multiline("x/cloudflared", hidden=True) == "pasted"
