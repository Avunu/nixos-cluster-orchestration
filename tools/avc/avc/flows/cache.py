"""Binary caches (modules/kinds/niks3.nix): one per project, served by one app at one
hostname, each under a random path that is its read credential, and a public one under
its name too.

`avc cache new` adds a cache to the serving app's JSON file (which merges with its
.nix) and makes its secrets; `avc cache show` prints what a project commits in its
flake; `avc cache rotate-path` gives a cache a new URL; `avc cache rm` takes one out.
A cache's bucket and S3 key pair are `avc cloud apply`'s, as every bucket is."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from avc import ui
from avc.actions import Arg, action
from avc.core import secretstore, ship
from avc.errors import AvcError

if TYPE_CHECKING:
    from avc.context import Ctx

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
GENERATED = ("signing", "admin", "path")


def generators(cache: str) -> list[str]:
    """What `avc secrets provision` makes for a cache; `cache-<c>-s3` is the cloud's."""
    return [f"cache-{cache}-{w}" for w in GENERATED]


def _served(ctx: Ctx) -> dict[str, Any]:
    c = ctx.index.caches
    if not c:
        raise AvcError("no app serves binary caches: add one of kind `niks3` (docs, \"Project caches\")")
    return c


def cache_names(ctx: Ctx) -> list[str]:
    c = ctx.index.caches or {}
    return sorted((c.get("caches") or {}).keys())


def cache_url(hostname: str, path: str) -> str:
    return f"https://{hostname}/{path.strip()}"


def is_public(served: dict[str, Any], cache: str) -> bool:
    return bool(served["caches"][cache].get("public"))


def nix_config(entries: list[tuple[str, str]]) -> str:
    """The nixConfig a project's flake commits: each cache's URL and key, in order."""
    subs = "\n".join(f'    "{u}"' for u, _ in entries)
    keys = " ".join(f'"{k.strip()}"' for _, k in entries)
    return f"nixConfig = {{\n  extra-substituters = [\n{subs}\n  ];\n  extra-trusted-public-keys = [ {keys} ];\n}};"


def push_rule(repositories: list[str], owner_id: int | None, schedule: bool) -> dict[str, Any]:
    if bool(repositories) == (owner_id is not None):
        raise AvcError("give the repositories that may push, or the owner's numeric id: one of them")
    for r in repositories:
        if not REPOSITORY.match(r):
            raise AvcError(f"{r!r} is not owner/name")
    rule: dict[str, Any] = {"repositories": repositories} if repositories else {"ownerId": owner_id}
    if schedule:
        rule["events"] = ["push", "schedule"]
    return rule


def add_cache(data: dict[str, Any], cache: str, rule: dict[str, Any], *, public: bool = False) -> dict[str, Any]:
    """The app's JSON with the cache added. Refuses one already there."""
    caches = data.setdefault("niks3", {}).setdefault("caches", {})
    if cache in caches:
        raise AvcError(f"cache {cache} is already in the app's JSON")
    caches[cache] = {"push": rule, **({"public": True} if public else {})}
    return data


def remove_cache(data: dict[str, Any], cache: str) -> bool:
    caches = data.get("niks3", {}).get("caches", {})
    if cache not in caches:
        return False
    del caches[cache]
    return True


def _json(ctx: Ctx, app: str) -> tuple[Path, dict[str, Any]]:
    path = ctx.root / "apps" / f"{app}.json"
    return path, (json.loads(path.read_text()) if path.exists() else {})


def _value(ctx: Ctx, var_id: str) -> str:
    return secretstore.get_value(ctx.root, ctx.index.reference, var_id)


@action("cache", "list", "The caches: buckets, and who may push")
def list_caches(ctx: Ctx) -> None:
    s = _served(ctx)
    rows = []
    for name, c in sorted(s["caches"].items()):
        p = c["push"]
        who = ", ".join(p["repositories"]) if p["repositories"] else (f"owner id {p['ownerId']}" if p["ownerId"] else "-")
        rows.append([name, c["bucket"], who, ", ".join(p["events"]) if who != "-" else "-", "nodes" if name == s.get("nodeCache") else "public" if is_public(s, name) else ""])
    ui.table(f"caches of {s['app']} at {s['hostname'] or '(the mesh only)'}", ["cache", "bucket", "push from", "on", ""], rows)


@action(
    "cache",
    "show",
    "What a project's flake commits: the cache's URL and key, and its layers'",
    Arg("cache", "Cache", choices=cache_names),
    Arg("layers", "Layer caches it builds on, comma-separated", option=True),
)
def show(ctx: Ctx, cache: str, layers: str | None) -> None:
    s = _served(ctx)
    if not s["hostname"]:
        raise AvcError(f"{s['app']} has no niks3.hostname: the caches are on the mesh only")
    names = [cache, *[x.strip() for x in (layers or "").split(",") if x.strip()]]
    for n in names:
        if n not in s["caches"]:
            raise AvcError(f"no cache {n!r}")
    # The URL is a credential: asked only of a terminal, as `avc secrets reveal` asks.
    # A public cache's is its name, and no secret is read for it.
    private = [n for n in names if not is_public(s, n)]
    if private and sys.stdout.isatty() and not ui.confirm(f"Print the URL of {', '.join(private)} (the read credential) on this terminal?"):
        return
    entries = [(cache_url(s["hostname"], n if is_public(s, n) else _value(ctx, f"cache-{n}-path/path")), _value(ctx, f"cache-{n}-signing/public")) for n in names]
    ui.out(nix_config(entries))
    ui.say(f"CI pushes to {entries[0][0]} with an OIDC token for the audience {s['caches'][cache]['push']['audience']}")


@action(
    "cache",
    "new",
    "Add a cache, and make its key and path",
    Arg("cache", "Name (a client's, or a layer repository's)"),
    Arg("repository", "Repositories that may push: owner/name, comma-separated", option=True),
    Arg("owner_id", "Or: every repository of the GitHub owner with this numeric id", option=True),
    Arg("schedule", "Scheduled runs may push too: a layer's populate job", flag=True),
    Arg("public", "A public repository's: served under its name, a URL anyone can guess", flag=True),
)
def new(ctx: Ctx, cache: str, repository: str | None, owner_id: str | None, schedule: bool, public: bool) -> None:
    s = _served(ctx)
    if not NAME.match(cache):
        raise AvcError(f"{cache!r}: lower case letters, digits and hyphens, up to 41")
    if cache in s["caches"]:
        raise AvcError(f"cache {cache} exists")
    repos = [r.strip() for r in (repository or "").split(",") if r.strip()]
    if not repos and owner_id is None:
        repos = [r.strip() for r in ui.text("Repositories that may push (owner/name, comma-separated)").split(",") if r.strip()]
    try:
        oid = int(owner_id) if owner_id is not None else None
    except ValueError as e:
        raise AvcError(f"--owner-id {owner_id!r} is not a number") from e
    rule = push_rule(repos, oid, schedule)
    path, data = _json(ctx, s["app"])
    path.write_text(json.dumps(add_cache(data, cache, rule, public=public), indent=2) + "\n")
    ui.ok(f"cache {cache} in apps/{s['app']}.json")
    secretstore.store(ctx.root).reload()
    secretstore.generate(ctx.root, [(ctx.index.reference, g) for g in generators(cache)], reference=ctx.index.reference)
    ui.ok(f"made {', '.join(generators(cache))}")
    ui.say(f"next: `avc cloud apply` for its bucket and key pair (cache-{cache}-s3), then `avc cache show {cache}` for the project's flake")
    ship.ship(ctx, f"feat(cache): {cache}", paths=["apps/", "secrets/"])


@action("cache", "rotate-path", "Give a cache a new URL (the old one answers 404)", Arg("cache", "Cache", choices=cache_names))
def rotate_path(ctx: Ctx, cache: str) -> None:
    from avc.flows import secrets

    if is_public(_served(ctx), cache):
        raise AvcError(f"{cache} is public: its URL is its name, which stays. Take `public` out of the app's file first")
    ui.warn(f"every flake that names {cache}'s URL must commit the new one: `avc cache show {cache}` once this is deployed")
    secrets.rotate(ctx, f"cache-{cache}-path")


@action("cache", "rm", "Take a cache out (its bucket stays)", Arg("cache", "Cache", choices=cache_names))
def rm(ctx: Ctx, cache: str) -> None:
    s = _served(ctx)
    if cache == s.get("nodeCache"):
        raise AvcError(f"{cache} is the nodes' cache: set niks3.nodeCache to another, or null, first")
    path, data = _json(ctx, s["app"])
    if not remove_cache(data, cache):
        raise AvcError(f"{cache} is not in apps/{s['app']}.json: take it out of apps/{s['app']}.nix by hand")
    ui.type_to_confirm(f"Stop serving {cache}; flakes that use it fall back to building", cache)
    path.write_text(json.dumps(data, indent=2) + "\n")
    ui.ok(f"{cache} is out of apps/{s['app']}.json")
    ui.say(
        f"its bucket {s['caches'][cache]['bucket']} stays (prevent_destroy): `avc cloud tofu` to remove it from the state "
        f"once nothing needs it; its secrets stay under secrets/shared/cache-{cache}-*, the signing key with them"
    )
    ship.ship(ctx, f"feat(cache): remove {cache}", paths=["apps/"])
