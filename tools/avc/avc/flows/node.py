"""The operator's SSH connections to the nodes (avc/core/connect.py)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from avc import ui
from avc.actions import Arg, action
from avc.core import connect as conn
from avc.core.node import hybrid_pin
from avc.errors import AvcError

if TYPE_CHECKING:
    from avc.context import Ctx


def _nodes(ctx: Ctx) -> list[str]:
    return ctx.installed


def _connections(ctx: Ctx, node: str | None) -> list[conn.Connection]:
    nodes = [ctx.node(node)] if node else ctx.installed_nodes()
    return [conn.Connection(n.name, n.host, n.info.get("sshKeys", [])) for n in nodes]


NODE = Arg("node", "Node (every node if left out)", choices=_nodes, optional=True)


@action("node", "connect", "Open a shared SSH connection to the nodes with your YubiKey", NODE)
def connect(ctx: Ctx, node: str | None) -> None:
    failed = []
    for c in _connections(ctx, node):
        if c.is_open():
            ui.ok(f"{c.name} ({c.host}): already open")
            continue
        ui.info(f"{c.name} ({c.host}): connecting; enter the YubiKey's PIN and touch it when asked")
        try:
            c.open(hybrid_pin(c.target))
        except AvcError as e:
            ui.err(str(e))
            failed.append(c.name)
            continue
        ui.ok(f"{c.name} ({c.host}): open, until it has been idle for {conn.PERSIST}")
        if c.socket == conn.own_socket(c.host):
            ui.say(f"avc uses it by itself; any other ssh with `ssh -S {c.socket} {c.target}`")
    if failed:
        raise AvcError(f"not connected: {', '.join(failed)}")


@action("node", "check", "Which nodes have a shared connection open", NODE)
def check(ctx: Ctx, node: str | None) -> None:
    closed = []
    for c in _connections(ctx, node):
        if c.is_open():
            ui.ok(f"{c.name} ({c.host}): open")
        else:
            ui.warn(f"{c.name} ({c.host}): closed")
            closed.append(c.name)
    if closed:
        raise AvcError(f"not connected: {', '.join(closed)} (`avc node connect`)")


@action("node", "disconnect", "Close the shared connections", NODE)
def disconnect(ctx: Ctx, node: str | None) -> None:
    for c in _connections(ctx, node):
        ui.ok(f"{c.name} ({c.host}): {'closed' if c.close() else 'was not open'}")
