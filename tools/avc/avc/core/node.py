"""One cluster node, over `ssh root@<deployHost>`.

Everything here is a thin, named wrapper around what the docs have the
operator type by hand: the pull-deploy hold files and unit
(modules/pull-deploy.nix), nomad with the node's scoped `avc` token, and the
cluster-backup / cluster-restore commands (modules/backup-core.nix).
"""

from __future__ import annotations

import functools
import os
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from avc.core import connect, deploy_state, proc
from avc.errors import AvcError

HOLD = "/run/cluster-upgrade.hold"
HOLD_DIR = "/run/cluster-upgrade.hold.d"


# The nodes' main sshd has a hybrid ML-DSA-44 + Ed25519 host key (made by NixOS, lib/ssh.nix).
HYBRID_KEY_TYPE = "ssh-mldsa44-ed25519"
BASE_OPTS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=10")


def _known_hybrid(lines: str) -> bool:
    """Whether `ssh-keygen -F` output holds a hybrid host key that is not revoked."""
    for line in lines.splitlines():
        words = line.split()
        if not words or words[0].startswith("#") or words[0] == "@revoked":
            continue
        if words[0].startswith("@"):  # @cert-authority: a CA, not this host's own key
            continue
        if len(words) >= 2 and words[1] == HYBRID_KEY_TYPE:
            return True
    return False


@functools.cache
def hybrid_pin(target: str) -> tuple[str, ...]:
    """`-o HostKeyAlgorithms=ssh-mldsa44-ed25519` once the operator's known_hosts holds a
    hybrid key for `target` (`user@host`, or an ssh_config alias), and nothing before. With
    ed25519 still on offer, someone able to forge Ed25519 would only have to offer that one;
    with the hybrid key known and asked for alone, a host that does not present it is refused.
    OpenSSH learns the key from the node after an authenticated connection (UpdateHostKeys,
    on by default), so this takes effect from the connection after the first. Where the
    known_hosts are, and under what name and port, is ssh's own resolved configuration
    (`ssh -G`), so an alias or a HostKeyAlias is read as ssh reads it."""
    try:
        p = subprocess.run(["ssh", "-G", target], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ()
    if p.returncode != 0:
        return ()
    cfg: dict[str, str] = {}
    for line in p.stdout.splitlines():
        key, _, value = line.partition(" ")
        cfg.setdefault(key.lower(), value)
    host = cfg.get("hostkeyalias") or cfg.get("hostname", "")
    port = cfg.get("port", "22")
    if not host:
        return ()
    name = host if port == "22" else f"[{host}]:{port}"
    for f in cfg.get("userknownhostsfile", "").split():
        path = Path(os.path.expanduser(f))
        if not path.is_file():
            continue
        try:
            found = subprocess.run(["ssh-keygen", "-F", name, "-f", str(path)], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if found.returncode == 0 and _known_hybrid(found.stdout):
            return ("-o", f"HostKeyAlgorithms={HYBRID_KEY_TYPE}")
    return ()


class NothingAfter(AvcError):
    """A rollback found no generation after the running one, so it refused nothing."""


@dataclass(frozen=True)
class Health:
    reachable: bool
    current_system: str = ""
    manual_hold: bool = False
    automated_holds: tuple[str, ...] = ()
    upgrade_result: str = ""  # cluster-upgrade's last Result= (success, exit-code, …)
    upgrade_finished: str = ""
    upgrade_active: bool = False
    failed_units: tuple[str, ...] = ()
    error: str = ""


class Node:
    def __init__(self, name: str, info: dict[str, Any]) -> None:
        self.name = name
        self.info = info
        # An explicit override, for a node reached through a bastion or an
        # ssh_config alias.
        self.host = os.environ.get("AVC_NODE_SSH") or info["deployHost"]

    @property
    def ssh_opts(self) -> list[str]:
        """Every ssh to this node's main sshd: no prompts, and its hybrid host key alone once
        the operator's known_hosts has it (hybrid_pin). Over the connection `avc node
        connect` opened, if there is one."""
        return [*BASE_OPTS, *hybrid_pin(f"root@{self.host}"), *connect.shared(self.host)]

    def _argv(self, command: str, tty: bool = False) -> list[str]:
        return ["ssh", *self.ssh_opts, "-t" if tty else "-n", f"root@{self.host}", command]

    def run(
        self, command: str, check: bool = True, timeout: float | None = 60
    ) -> subprocess.CompletedProcess[str]:
        return proc.run(self._argv(command), check=check, timeout=timeout)

    def pipe(
        self, command: str, data: str, check: bool = True, timeout: float | None = 120
    ) -> subprocess.CompletedProcess[str]:
        """Run with `data` on the remote command's stdin, never on its command line, so that a
        secret is not in any argv on either side or in a shell's history."""
        return proc.run(["ssh", *self.ssh_opts, f"root@{self.host}", command], check=check, input=data, timeout=timeout)

    def out(self, command: str, timeout: float | None = 60) -> str:
        return self.run(command, timeout=timeout).stdout.strip()

    def stream(self, command: str) -> int:
        """Run with the operator's terminal attached (logs, long jobs)."""
        return subprocess.run(self._argv(command, tty=True)).returncode

    def attach(self, command: str, tty: bool) -> int:
        """Run with `avc`'s own stdin, stdout and stderr: a terminal, or a pipe or file."""
        return subprocess.run(["ssh", *self.ssh_opts, "-t" if tty else "-T", f"root@{self.host}", command]).returncode

    # ── deploy ──────────────────────────────────────────────────────────────

    def health(self) -> Health:
        # One round trip: the overview polls every node in parallel.
        script = f"""
            readlink -f /run/current-system
            test -e {HOLD} && echo hold || echo nohold
            ls -1 {HOLD_DIR} 2>/dev/null | tr '\\n' ' '; echo
            systemctl show -p Result -p ExecMainExitTimestamp -p ActiveState cluster-upgrade.service \
              | tr '\\n' '|'; echo
            systemctl --failed --no-legend --plain | awk '{{print $1}}' | tr '\\n' ' '; echo
        """
        try:
            p = self.run(script, check=False, timeout=20)
        except AvcError as e:
            return Health(reachable=False, error=str(e))
        if p.returncode != 0:
            msg = (p.stderr or "").strip().splitlines()
            return Health(reachable=False, error=msg[-1] if msg else f"ssh exited {p.returncode}")
        lines = (p.stdout.splitlines() + [""] * 5)[:5]
        props = dict(kv.split("=", 1) for kv in lines[3].split("|") if "=" in kv)
        return Health(
            reachable=True,
            current_system=lines[0].strip(),
            manual_hold=lines[1].strip() == "hold",
            automated_holds=tuple(lines[2].split()),
            upgrade_result=props.get("Result", ""),
            upgrade_finished=props.get("ExecMainExitTimestamp", ""),
            upgrade_active=props.get("ActiveState") == "activating",
            failed_units=tuple(lines[4].split()),
        )

    def current_system(self) -> str:
        return self.out("readlink -f /run/current-system")

    def hold(self) -> None:
        self.run(f"touch {HOLD}")

    def release(self) -> None:
        self.run(f"rm -f {HOLD}")

    def deploy_retry(self) -> None:
        """Forget the failed attempts, so that the next tick tries the closure again."""
        self.run(deploy_state.RETRY)

    def refuse_later(self) -> list[str]:
        """Put every generation after the running one on the rollback denylist, and
        return their basenames. The denylist outlasts a reboot; a hold does not."""
        p = self.run(deploy_state.REFUSE_LATER, check=False)
        detail = (p.stderr or "").strip() or f"exit status {p.returncode}"
        if p.returncode == deploy_state.NOTHING_AFTER:
            raise NothingAfter(detail)
        refused = p.stdout.split()
        if p.returncode != 0 or not refused:
            raise AvcError(detail)
        return refused

    def unrefuse(self, basename: str) -> None:
        self.run(deploy_state.unrefuse_script(basename))

    def upgrade(self) -> subprocess.CompletedProcess[str]:
        """Run one pull-deploy now and wait for it: build from the pushed flake,
        switch if the closure changed. A held node skips (unit condition)."""
        return self.run("systemctl start cluster-upgrade.service", check=False, timeout=None)

    def journal(self, unit: str, lines: int = 40) -> str:
        return self.run(f"journalctl -u {shlex.quote(unit)} -n {lines} --no-pager -o cat", check=False).stdout

    # ── nomad ───────────────────────────────────────────────────────────────

    def nomad_cmd(self, args: str) -> str:
        """The CLI on the node, with its address, its client certificate (the API
        refuses a handshake without one), the apps namespace (every app's job is
        there, and `default` runs nothing) and the node's `avc` token: status, logs
        and restarts, never a submit, never management (modules/nomad-acl.nix)."""
        n = self.info["nomad"]
        return (
            f"NOMAD_ADDR={shlex.quote(n['addr'])} "
            f"NOMAD_CACERT={shlex.quote(n['caCert'])} "
            f"NOMAD_CLIENT_CERT={shlex.quote(n['clientCert'])} "
            f"NOMAD_CLIENT_KEY={shlex.quote(n['clientKey'])} "
            f"NOMAD_NAMESPACE={shlex.quote(n.get('namespace', 'apps'))} "
            f'NOMAD_TOKEN="$(cat {shlex.quote(n["tokenPath"])})" '
            f"nomad {args}"
        )

    def nomad(self, args: str, timeout: float | None = 120) -> subprocess.CompletedProcess[str]:
        return self.run(self.nomad_cmd(args), check=False, timeout=timeout)
