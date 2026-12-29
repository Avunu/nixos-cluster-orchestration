"""What every action receives: where the repository is, and lazy, memoized
access to the things that cost an eval or a round trip."""

from __future__ import annotations

import functools
import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from pathlib import Path

from avc.core import secretstore
from avc.core.index import Index, load_index
from avc.core.node import Node
from avc.errors import AvcError


def find_root(start: Path | None = None) -> Path:
    env = os.environ.get("AVC_REPO")
    if env:
        return Path(env).resolve()
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=start or Path.cwd(),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        raise AvcError("not inside a cluster repository (or set AVC_REPO)") from e
    root = Path(out)
    if not (root / "flake.nix").exists():
        raise AvcError(f"{root} is not a cluster repository (no flake.nix)")
    return root


@dataclass
class Ctx:
    root: Path
    _memo: dict[str, Any] = field(default_factory=dict, repr=False)

    def memo(self, key: str, compute: Callable[[], Any]) -> Any:
        """Compute once per run (per menu visit: the menu loop forgets)."""
        if key not in self._memo:
            self._memo[key] = compute()
        return self._memo[key]

    def forget(self) -> None:
        """Drop everything derived from the repository; a flow may have changed it."""
        self._memo.clear()
        secretstore.forget()
        for cached in ("index", "installed"):
            self.__dict__.pop(cached, None)

    @functools.cached_property
    def index(self) -> Index:
        return load_index(self.root)

    def node(self, name: str) -> Node:
        if name not in self.index.nodes:
            raise AvcError(f"unknown node {name!r} (known: {', '.join(self.index.nodes)})")
        return Node(name, self.index.nodes[name])

    @functools.cached_property
    def installed(self) -> list[str]:
        """Nodes that actually exist: an install makes the node's age identity on its TPM
        and commits the recipient, secrets/recipients/<node>.pub (lib/secrets-layout.nix),
        without which the node could decrypt nothing. topology.nix also carries
        placeholders (node2, node3) that must never be ssh'd into or waited on."""
        recipients = self.root / "secrets" / "recipients"
        return [n for n in self.index.nodes if (recipients / f"{n}.pub").exists()]

    def contact(self) -> Node:
        """A node to ask Nomad through: any node will do, so the first that answers.
        Asked once per run. With one candidate there is nothing to choose, and its own
        error says more than a probe's would. A run in which none answers is told so
        once too: a ship with several deferred restarts would otherwise probe every
        node again for each of them, ten seconds and more a node."""
        found = self.memo("contact", self._contact_or_error)
        if isinstance(found, AvcError):
            raise found
        return found

    def _contact_or_error(self) -> Node | AvcError:
        try:
            return self._contact()
        except AvcError as e:
            return e

    def _contact(self) -> Node:
        names = self.installed or [self.index.reference]
        if len(names) == 1:
            return self.node(names[0])
        for name in names:
            node = self.node(name)
            try:
                if node.run("true", check=False, timeout=15).returncode == 0:
                    return node
            except (AvcError, subprocess.TimeoutExpired, OSError):
                continue
        raise AvcError(f"no node answers over SSH ({', '.join(names)}). `avc node connect` opens a connection to each with your YubiKey")

    def installed_nodes(self) -> list[Node]:
        return [self.node(n) for n in self.installed]

    @property
    def state_dir(self) -> Path:
        d = self.root / ".avc"
        d.mkdir(exist_ok=True)
        ignore = d / ".gitignore"
        if not ignore.exists():
            # Local state, never part of a commit, whatever the site's own .gitignore says.
            ignore.write_text("*\n")
        return d
