"""The flake's `opsIndex` output (lib/ops-index.nix): nodes, apps, and which
vars generators each app consumes. One eval; nix's own eval cache makes the
repeat cheap."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from avc.core import proc


@dataclass(frozen=True)
class Card:
    """One user's YubiKey, in a sambaDc app with pkinit (modules/kinds/samba-dc.nix)."""

    login: str
    serial: int
    upn: str
    generator: str


@dataclass(frozen=True)
class Pkinit:
    realm: str
    cards: dict[str, Card]


@dataclass(frozen=True)
class App:
    name: str
    kind: str | None
    job: str
    tunnel: str
    hostnames: list[str]
    generators: list[str]
    pkinit: Pkinit | None = None


@dataclass(frozen=True)
class Index:
    # A machine to read and write shared vars through. Not where anything runs.
    reference: str
    flake_url: str
    nodes: dict[str, dict[str, Any]]
    apps: dict[str, App]
    # What the site fetches from GitHub that its flake.lock does not name
    # (lib/github-repos.nix): what github-repos.json must say.
    github_repos: tuple[str, ...] = ()
    # The binary caches (lib/ops-index.nix `caches`): None when no app serves them.
    caches: dict[str, Any] | None = None

    def apps_using(self, generator: str) -> list[App]:
        return [a for a in self.apps.values() if generator in a.generators]


def _pkinit(data: dict[str, Any] | None) -> Pkinit | None:
    if not data:
        return None
    return Pkinit(
        realm=data["realm"],
        cards={
            login: Card(login=login, serial=int(c["serial"]), upn=c["upn"], generator=c["generator"])
            for login, c in data["cards"].items()
        },
    )


def parse_index(data: dict[str, Any]) -> Index:
    apps = {
        name: App(
            name=name,
            kind=a.get("kind"),
            job=a["job"],
            tunnel=a.get("tunnel", ""),
            hostnames=a.get("hostnames", []),
            generators=a.get("generators", []),
            pkinit=_pkinit(a.get("pkinit")),
        )
        for name, a in data["apps"].items()
    }
    return Index(
        reference=data["reference"],
        flake_url=data["flakeUrl"],
        nodes=data["nodes"],
        apps=apps,
        github_repos=tuple(data.get("githubRepos", [])),
        caches=data.get("caches"),
    )


def load_index(root: Path) -> Index:
    return parse_index(json.loads(proc.out(["nix", "eval", "--json", f"{root}#opsIndex"], cwd=root)))
