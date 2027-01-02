"""Where an app runs is Nomad's answer, not the index's."""

import io
import shlex
import subprocess

import pytest

from avc import actions, cli, ui
from avc.core.node import Node
from avc.errors import CommandFailed
from avc.flows.apps import running_nodes


def test_running_nodes_are_those_with_a_running_allocation() -> None:
    allocs = """[
      {"NodeName": "node2", "ClientStatus": "running"},
      {"NodeName": "node1", "ClientStatus": "complete"},
      {"NodeName": "node3", "ClientStatus": "pending"}
    ]"""
    assert running_nodes(allocs) == ["node2"]


def test_no_allocations_and_no_answer_are_nowhere() -> None:
    assert running_nodes("[]") == []
    assert running_nodes("null") == []
    assert running_nodes("") == []
    assert running_nodes("Error querying job: 403") == []


@pytest.fixture
def sent(ctx, monkeypatch):
    """`avc` with these words: what reached the node, its exit status decided by `sent.rc`."""

    class Sent(list):
        rc = 0

        def avc(self, *words: str) -> None:
            cli.main(list(words))

        @property
        def argv(self) -> list[str]:
            """The command in the container, out of the node's shell line."""
            words = shlex.split(self[0][0])
            return words[words.index("bash", words.index("-c")) + 1 :]

    s = Sent()
    monkeypatch.setattr(cli, "find_root", lambda: None)
    monkeypatch.setattr(cli, "Ctx", lambda root: ctx)
    monkeypatch.setattr(
        Node, "nomad", lambda self, args, timeout=None: subprocess.CompletedProcess([], 0, '[{"NodeName": "node1", "ClientStatus": "running"}]', "")
    )
    monkeypatch.setattr(Node, "attach", lambda self, command, tty: s.append((command, tty)) or s.rc)
    monkeypatch.setattr("sys.stdin", io.StringIO())
    return s


@pytest.mark.parametrize(
    ("words", "argv"),
    [
        (["bench", "--site", "x", "list-apps"], ["bench", "--site", "x", "list-apps"]),
        (["--", "bench", "--help"], ["bench", "--help"]),
        (["bench", "--help"], ["bench", "--help"]),
        (["git", "log", "--", "a b"], ["git", "log", "--", "a b"]),
        (["--", "x", "--", "-y"], ["x", "--", "-y"]),
    ],
)
def test_exec_sends_the_command_as_typed(sent, words, argv) -> None:
    sent.avc("app", "exec", "demo-erp", *words)
    assert sent.argv == argv
    assert "--machine=demo-erp" in sent[0][0] and "--pipe" in sent[0][0] and sent[0][1] is False


def test_exec_with_no_command_is_a_shell_and_asks_nothing(sent) -> None:
    with ui.scripted([]):
        sent.avc("app", "exec", "demo-erp")
    assert sent.argv == ["/run/current-system/sw/bin/bash"]


def test_exec_exits_with_the_commands_status(sent, capsys) -> None:
    sent.rc = 7
    with pytest.raises(SystemExit) as e:
        sent.avc("app", "exec", "demo-erp", "false")
    assert e.value.code == 7
    assert capsys.readouterr().out == ""


def test_exec_in_the_menu_asks_for_the_command(ctx, sent) -> None:
    a = actions.find("app", "exec")
    with ui.scripted(["demo-erp", "bench execute 'a b'"]):
        a.run(ctx)
    assert sent.argv == ["bench", "execute", "a b"]
    sent.rc = 1
    with ui.scripted(["demo-erp", ""]), pytest.raises(CommandFailed):
        a.run(ctx)
