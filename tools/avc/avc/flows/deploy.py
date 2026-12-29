"""Deploy: ship pending changes, force a pull, holds, and break-glass push."""

from __future__ import annotations

import os
import shlex
from pathlib import Path
from typing import TYPE_CHECKING

from avc import ui
from avc.actions import Arg, action
from avc.core import node as node_mod
from avc.core import connect, proc, repo, ship
from avc.flows import secrets
from avc.errors import AvcError

if TYPE_CHECKING:
    from avc.context import Ctx


def _nodes(ctx: Ctx) -> list[str]:
    return ctx.installed


def _secrets_ready(ctx: Ctx, nodes: list[str]) -> None:
    """A node switches to a system whose secrets were never generated or never rekeyed,
    and runs short of them (modules/secrets.nix). So this tree is not deployed like that."""
    problems = secrets.readiness_problems(ctx, nodes, strict=True)
    for p in problems:
        ui.err(p)
    if problems:
        raise AvcError(f"{len(problems)} secret(s) would not reach their node: `avc secrets check`")


@action("deploy", "ship", "Ship changes (commit → pull request → merge → deploy → post-actions)")
def ship_changes(ctx: Ctx) -> None:
    _secrets_ready(ctx, ctx.installed)
    ship.ship(ctx, "chore: update cluster configuration", post=ship.pending(ctx))


@action("deploy", "now", "Deploy origin/main now (trigger pull-deploy, wait, verify)")
def now(ctx: Ctx) -> None:
    if ship.deploy(ctx):
        ui.ok("every node runs origin/main")


@action("deploy", "pending", "Run pending post-actions")
def pending(ctx: Ctx) -> None:
    ship.run_pending(ctx)


@action("deploy", "watch", "Follow a node's pull-deploy log", Arg("node", "Node", choices=_nodes))
def watch(ctx: Ctx, node: str) -> None:
    ui.say("Ctrl-C to stop")
    ctx.node(node).stream("journalctl -fu cluster-upgrade.service")


@action("deploy", "hold", "Hold pull-deploys on a node", Arg("node", "Node", choices=_nodes))
def hold(ctx: Ctx, node: str) -> None:
    ctx.node(node).hold()
    ui.ok(f"{node}: held — clears on reboot, or `avc deploy release {node}`")


@action("deploy", "release", "Release a node's manual hold", Arg("node", "Node", choices=_nodes))
def release(ctx: Ctx, node: str) -> None:
    ctx.node(node).release()
    ui.ok(f"{node}: released")


@action("deploy", "retry", "Clear a node's failed attempts so the next pull-deploy tries again", Arg("node", "Node", choices=_nodes))
def retry(ctx: Ctx, node: str) -> None:
    ctx.node(node).deploy_retry()
    ui.ok(f"{node}: attempts cleared — the next tick tries again, or `avc deploy now`")


def push_argv(root: Path, node: str, host: str) -> list[str]:
    """Build `node` from the working tree on this machine and switch it over SSH: under the
    node's hybrid host key alone once the operator's known_hosts has it (node.hybrid_pin),
    through NIX_SSHOPTS, which is how nixos-rebuild takes ssh options; over the
    connection `avc node connect` opened, if there is one."""
    argv = ["nixos-rebuild", "switch", "--flake", f"{root}#{node}", "--target-host", f"root@{host}"]
    pin = (*node_mod.hybrid_pin(f"root@{host}"), *connect.shared(host))
    if not pin:
        return argv
    opts = " ".join(w for w in (os.environ.get("NIX_SSHOPTS", ""), shlex.join(pin)) if w)
    return ["env", f"NIX_SSHOPTS={opts}", *argv]


@action("deploy", "break-glass", "Break-glass push from this working tree", Arg("node", "Node", choices=_nodes))
def break_glass(ctx: Ctx, node: str) -> None:
    """docs/operations/deploying.md, "break-glass": hold → nixos-rebuild switch --target-host → pull request → release.

    The push builds this working tree here and activates it on the node over SSH. The node
    needs nothing from this machine but the closure: its secrets are the rekeyed files in
    that closure, which its own TPM decrypts.

    The hold stops the timer from reverting the pushed build to what the deploy
    branch has; it is only released once the same change has merged there, so
    the next pull builds the same thing."""
    ui.header(f"Break-glass deploy to {node}")
    ui.warn("this builds the WORKING TREE (uncommitted edits included) and activates it directly")
    n = ctx.node(node)
    _secrets_ready(ctx, [node])
    if not ui.confirm(f"Hold {node}, then `{' '.join(push_argv(ctx.root, node, n.host))}`?"):
        return
    n.hold()
    ui.ok(f"{node}: held")
    rc = proc.run(push_argv(ctx.root, node, n.host), cwd=ctx.root, check=False, capture=False).returncode
    if rc != 0:
        ui.err(f"nixos-rebuild failed ({rc}); {node} stays HELD so the timer cannot revert a partial state")
        ui.say(f"fix and re-run, or `avc deploy release {node}` to go back to pull-deploy")
        return
    ui.ok(f"{node}: updated")
    ui.info("now get the same change merged, so the timer builds what is running")
    try:
        shipped = ship.ship(ctx, "fix: break-glass change", paths=None)
    except AvcError:
        # The pull request was closed, say: the timer would revert the build until main
        # has the change, so the hold stays.
        ui.warn(f"{node}: still held; release it once main has the change (`avc deploy release {node}`)")
        raise
    if shipped or (repo.branch(ctx.root) == repo.DEPLOY_BRANCH and repo.ahead_behind(ctx.root)[0] == 0):
        n.release()
        ui.ok(f"{node}: hold released — pull-deploy resumes")
    else:
        ui.warn(
            f"{node}: still held, so the timer cannot revert it while the pull request is open. `avc deploy ship` once it "
            f"has merged, then `avc deploy release {node}`. A hold does not survive a reboot."
        )
