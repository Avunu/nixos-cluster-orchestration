"""Every prompt and every line of output goes through here.

Flows never import questionary or rich directly, so the interaction style can
change in one place, and tests can script the answers (`scripted`).
"""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Iterator, Sequence
from typing import Any

from rich.console import Console
from rich.table import Table

from avc.errors import Aborted, AvcError

console = Console(stderr=True, highlight=False)

# Set by --yes: confirmations are taken as given; anything that needs a real
# answer (a choice, a value) must then come from the command line.
assume_yes = False

_script: list[Any] | None = None


@contextlib.contextmanager
def scripted(answers: Sequence[Any]) -> Iterator[None]:
    """Answer the next prompts from `answers`, in order (tests)."""
    global _script
    saved, _script = _script, list(answers)
    try:
        yield
        if _script:
            raise AssertionError(f"unused scripted answers: {_script}")
    finally:
        _script = saved


def is_scripted() -> bool:
    return _script is not None


def _scripted_answer(question: str) -> Any:
    assert _script is not None
    if not _script:
        raise AssertionError(f"no scripted answer for: {question}")
    return _script.pop(0)


def _interactive(question: str) -> None:
    if not sys.stdin.isatty():
        raise AvcError(f"needs an answer but there is no terminal: {question}")


def _ask(q: Any) -> Any:
    answer = q.ask()
    if answer is None:
        raise Aborted
    return answer


# ── output ───────────────────────────────────────────────────────────────────


def header(text: str) -> None:
    console.rule(f"[bold]{text}")


def info(text: str) -> None:
    console.print(f"[cyan]→[/] {text}")


def ok(text: str) -> None:
    console.print(f"[green]✓[/] {text}")


def warn(text: str) -> None:
    console.print(f"[yellow]![/] {text}")


def err(text: str) -> None:
    console.print(f"[red]✗[/] {text}")


def say(text: str) -> None:
    console.print(f"  [dim]{text}[/]")


def out(text: str) -> None:
    """Command output proper (stdout, unstyled), e.g. a log tail."""
    print(text)


def table(title: str | None, columns: Sequence[str], rows: Sequence[Sequence[str]]) -> None:
    t = Table(title=title, title_justify="left", show_edge=False, pad_edge=False)
    for c in columns:
        t.add_column(c)
    for r in rows:
        t.add_row(*r)
    console.print(t)


@contextlib.contextmanager
def spin(text: str) -> Iterator[None]:
    if _script is not None or not console.is_terminal:
        info(text)
        yield
        return
    with console.status(text):
        yield


# ── input ────────────────────────────────────────────────────────────────────


def confirm(question: str, default: bool = False) -> bool:
    if _script is not None:
        return bool(_scripted_answer(question))
    if assume_yes:
        return True
    _interactive(question)
    import questionary

    return bool(_ask(questionary.confirm(question, default=default)))


def can_ask() -> bool:
    return _script is not None or sys.stdin.isatty()


def attest(question: str) -> bool:
    """A confirmation --yes does not give: the operator has compared something on the
    screen with something that is not, and only a person at a terminal can say so."""
    if _script is not None:
        return bool(_scripted_answer(question))
    _interactive(question)
    import questionary

    return bool(_ask(questionary.confirm(question, default=False)))


def choose(question: str, choices: Sequence[str | tuple[str, Any]], default: Any = None) -> Any:
    """Pick one. A choice is a label, or (label, value)."""
    if _script is not None:
        return _scripted_answer(question)
    _interactive(question)
    import questionary

    opts = [questionary.Choice(c[0], value=c[1]) if isinstance(c, tuple) else c for c in choices]
    return _ask(questionary.select(question, choices=opts, default=default, use_shortcuts=len(opts) <= 9))


def checkbox(question: str, choices: Sequence[tuple[str, Any, bool]]) -> list[Any]:
    """Pick several. A choice is (label, value, checked)."""
    if _script is not None:
        return list(_scripted_answer(question))
    _interactive(question)
    import questionary

    opts = [questionary.Choice(label, value=value, checked=checked) for label, value, checked in choices]
    return list(_ask(questionary.checkbox(question, choices=opts)))


def text(question: str, default: str = "", validate: Any = None) -> str:
    if _script is not None:
        return str(_scripted_answer(question))
    _interactive(question)
    import questionary

    return str(_ask(questionary.text(question, default=default, validate=validate)))


def secret(question: str) -> str:
    """Hidden input, asked twice."""
    if _script is not None:
        return str(_scripted_answer(question))
    _interactive(question)
    import questionary

    while True:
        first = str(_ask(questionary.password(question)))
        if first == str(_ask(questionary.password("Again, to confirm"))):
            return first
        warn("the two entries differ; try again")


def multiline(question: str, hidden: bool = False) -> str:
    """Several lines: read from a file the operator names, or pasted and read to end of
    input (Ctrl-D on a line of its own). Hidden: a paste is not echoed. Either way the
    answer says how much it received, never what: a hidden paste otherwise shows nothing
    at all, and looks like a prompt that does not take input."""
    if _script is not None:
        return str(_scripted_answer(question))
    _interactive(question)
    if choose(f"{question}: value from", [("A file", "file"), ("Paste it", "paste")]) == "file":
        return _read_file(question)
    console.print(f"[bold]?[/] {question} [dim](paste, then Enter and Ctrl-D on the empty line{'; not echoed' if hidden else ''})[/]")
    value = _read_stdin(hidden)
    say(f"received {_size(value)}")
    return value


def _read_file(question: str) -> str:
    """A file's contents, asked for again until the path names a readable file."""
    from pathlib import Path

    while True:
        path = Path(text(f"{question}: path")).expanduser()
        try:
            value = path.read_text()
        except OSError as e:
            warn(f"{path}: {e.strerror or e}")
            continue
        say(f"read {_size(value)} from {path}")
        return value


def _read_stdin(hidden: bool) -> str:
    """Standard input to its end. In canonical mode always, so that Ctrl-D ends it even
    when the prompt before left the terminal otherwise; not echoed when hidden."""
    import termios

    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    mode = termios.tcgetattr(fd)
    mode[3] |= termios.ICANON
    if hidden:
        mode[3] &= ~termios.ECHO
    try:
        termios.tcsetattr(fd, termios.TCSADRAIN, mode)
        return sys.stdin.read()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
        if hidden:
            console.print()


def _size(value: str) -> str:
    lines = value.count("\n") + (0 if value.endswith("\n") or not value else 1)
    return f"{lines} line{'s' if lines != 1 else ''}, {len(value.encode())} bytes"


def type_to_confirm(what: str, word: str) -> None:
    """Destructive actions: the operator types the name back."""
    if _script is not None:
        answer = _scripted_answer(what)
    elif assume_yes:
        return
    else:
        _interactive(what)
        import questionary

        answer = _ask(questionary.text(f"{what} — type '{word}' to continue"))
    if answer != word:
        raise Aborted
