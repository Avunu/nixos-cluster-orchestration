"""Workers: the email relay and the sign-in service, deployed with what the apps say of them.

The flake's `cloud.workers` (lib/workers.nix) has each Worker's wrangler configuration and its
list: a row for each app with `mail.from` or `signIn`, and the topology's own rows. The code
is the library's `cluster-workers` package, and so is the wrangler that deploys it.

    avc workers plan      what would change, and nothing done
    avc workers deploy    the same, then done

`topology.cloud.workers.accounts` puts Workers in other Cloudflare accounts as well, each with
its own token; `--account` keeps to one of them (`default` is the topology's own).

A Worker that is there is used, and one that is not is made. Before one is made, the account
is asked whether the same Worker is there under another name, and before one is taken over,
whether it keeps its data where the topology says. Either one stops the deploy and says what to
write in the topology: a second Worker, or an empty database, would look like a good deploy.

A deploy makes the bucket or the database if it is not there, switches on sending for the
domains the apps send from, migrates the database, and uploads the code with the list and the
apps' relay secrets, the same values the apps read.

What a live Worker has and this site does not is never lost quietly. Its other secrets are
left as they are. A relay tenant the site no longer names is refused until it is named
with --drop, and then its secret goes as well. `AUTH_SECRET` and the like are sent only to a
Worker that has none.

Each deploy carries a tag made from everything in it, so a Worker is deployed again only when
something differs, and a deploy by anyone else shows.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets as random
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from avc import ui
from avc.actions import Arg, action
from avc.core import proc, secretstore
from avc.errors import AvcError

if TYPE_CHECKING:
    from collections.abc import Iterator

    from avc.context import Ctx

TENANT = "TENANT_"
DEFAULT = "default"


@dataclass
class Worker:
    key: str
    spec: dict[str, Any]
    values: dict[str, str]  # secret name -> value, from this site's secrets
    wr: Wrangler
    account: str = DEFAULT
    tag: str = ""
    # What Cloudflare has, None for a Worker that is not there yet.
    live: list[str] | None = None
    live_tag: str | None = None
    enable: list[str] = field(default_factory=list)  # domains to switch sending on for

    @property
    def name(self) -> str:
        return self.spec["config"]["name"]

    @property
    def label(self) -> str:
        return self.name if self.account == DEFAULT else f"{self.name} ({self.account})"

    @property
    def hostname(self) -> str:
        return self.spec["config"]["routes"][0]["pattern"]

    @property
    def tenants(self) -> list[str]:
        return [t[self.spec["key"]] for t in self.spec["tenants"]]

    @property
    def changed(self) -> bool:
        return self.tag != self.live_tag or bool(self.enable) or bool(self.missing)

    @property
    def missing(self) -> dict[str, str]:
        """The secrets avc does not manage and the Worker cannot run without."""
        return {n: how for n, how in self.spec["held"].items() if n not in (self.live or [])}


def secret_name(slug: str) -> str:
    return TENANT + slug.upper().replace("-", "_")


def gone(w: Worker) -> list[str]:
    """Relay tenants Cloudflare has a secret for and this site has no row for."""
    if w.spec["key"] != "slug":
        return []
    wanted = {secret_name(s) for s in w.tenants}
    return sorted(s for s in w.live or [] if s.startswith(TENANT) and s not in wanted)


def drop_name(w: Worker, secret: str) -> str:
    """How --drop names it: two accounts may each have a tenant of one name."""
    return secret if w.account == DEFAULT else f"{w.account}/{secret}"


def unset(w: Worker) -> list[str]:
    """Rows of the topology's own whose secret is set by hand, and is not."""
    if w.spec["key"] != "slug":
        return []
    have = {*(w.live or []), *w.values}
    return sorted(s for s in w.tenants if secret_name(s) not in have)


def fingerprint(key: str, code: str, spec: dict[str, Any], values: dict[str, str]) -> str:
    """Everything a deploy carries, as a tag. Keyed: a tag can be read by whoever can read the
    Worker's versions, and the secrets are in it."""
    whole = json.dumps([code, spec["config"], spec["tenants"], values], sort_keys=True)
    return "avc-" + hmac.new(key.encode(), whole.encode(), hashlib.sha256).hexdigest()[:16]


def config_for(spec: dict[str, Any], code: Path, tenants: Path, database_id: str | None) -> dict[str, Any]:
    source = code / spec["source"]
    config = dict(spec["config"], main=str(source / "index.js"), alias={"cluster:tenants": str(tenants)})
    if "d1_databases" in config:
        config["d1_databases"] = [
            dict(
                db,
                migrations_dir=str(source / "node_modules/@avunu/jwt-auth-worker/migrations"),
                **({"database_id": database_id} if database_id else {}),
            )
            for db in config["d1_databases"]
        ]
    return config


class Wrangler:
    """One account: wrangler, and the API for what wrangler does not tell."""

    def __init__(self, binary: Path, account: str, token: str) -> None:
        self.binary = binary
        self.account, self.token = account, token
        self.env = dict(
            os.environ,
            CLOUDFLARE_ACCOUNT_ID=account,
            CLOUDFLARE_API_TOKEN=token,
            WRANGLER_SEND_METRICS="false",
            # Never a question: every one is asked here, before.
            CI="1",
        )

    def run(self, *args: str, cwd: Path | None = None, capture: bool = True, absent: str | None = None) -> str | None:
        """wrangler's output. None when it failed saying `absent`: the thing is not there."""
        p = subprocess.run([str(self.binary), *args], cwd=cwd or Path("/"), env=self.env, text=True, capture_output=capture, stdin=subprocess.DEVNULL)
        if p.returncode != 0:
            said = f"{p.stderr or ''}\n{p.stdout or ''}".strip()
            if absent and absent in said:
                return None
            raise AvcError(f"wrangler {args[0]} {args[1] if len(args) > 1 else ''} failed ({p.returncode})" + (f":\n{said}" if said else ""))
        return p.stdout or ""

    def json(self, *args: str, absent: str | None = None) -> Any:
        said = self.run(*args, absent=absent)
        if said is None:
            return None
        # A notice can come first.
        start = min((i for i in (said.find("["), said.find("{")) if i >= 0), default=-1)
        if start < 0:
            raise AvcError(f"wrangler {' '.join(args)} gave no JSON:\n{said}")
        return json.JSONDecoder().raw_decode(said[start:])[0]

    def api(self, path: str) -> list[dict[str, Any]]:
        """All of a list of the account's, over its pages."""
        got: list[dict[str, Any]] = []
        page = 1
        while True:
            req = urllib.request.Request(
                f"https://api.cloudflare.com/client/v4/accounts/{self.account}/{path}?per_page=100&page={page}",
                headers={"Authorization": f"Bearer {self.token}", "User-Agent": "avc"},
            )
            try:
                with urllib.request.urlopen(req, timeout=30) as res:
                    body = json.load(res)
            except urllib.error.HTTPError as e:
                raise AvcError(f"Cloudflare GET {path}: HTTP {e.code} {e.read(300).decode(errors='replace')}") from e
            except OSError as e:
                raise AvcError(f"Cloudflare GET {path}: {e}") from e
            new = [x for x in body.get("result") or [] if x not in got]
            got += new
            # A list that has no pages gives the same one again, or says so.
            if not new or page >= ((body.get("result_info") or {}).get("total_pages") or 1):
                return got
            page += 1


# What wrangler says of a Worker, and a bucket, that does not exist.
NO_WORKER = '" not found.'
NO_BUCKET = "code: 10006"


def serving(wr: Wrangler, name: str) -> tuple[str | None, list[dict[str, Any]]]:
    """The tag and the bindings of what serves now. Asked only of a Worker that is there."""
    status = wr.json("deployments", "status", "--name", name, "--json")
    versions = status.get("versions") or []
    if not versions:
        return None, []
    version = wr.json("versions", "view", versions[0]["version_id"], "--name", name, "--json")
    bindings = (version.get("resources") or {}).get("bindings") or []
    if len(versions) > 1:
        return None, bindings  # split between two versions: not what a deploy leaves
    return (version.get("annotations") or {}).get("workers/tag"), bindings


def storage(wr: Wrangler, bindings: list[dict[str, Any]]) -> dict[str, str]:
    """Where a live Worker keeps its data, in the topology's words."""
    found = {}
    for b in bindings:
        if b.get("type") == "r2_bucket" and b.get("name") == "INBOX":
            found["bucket"] = b["bucket_name"]
        if b.get("type") == "d1" and b.get("name") == "DB":
            uuid = b.get("database_id") or b.get("id")
            found["database"] = next((d["name"] for d in wr.json("d1", "list", "--json") if d["uuid"] == uuid), uuid)
    return found


def refusals(w: Worker, bindings: list[dict[str, Any]]) -> list[str]:
    """Why this Worker must not be deployed as the topology has it."""
    at = "topology.cloud.workers" + (f".accounts.{w.account}" if w.account != DEFAULT else "") + f".{w.key}"

    def lines(name: str, kept: dict[str, str]) -> str:
        return "".join(f'\n    {at}.{k} = "{v}";' for k, v in {"name": name, **kept}.items())

    holder = next((d["service"] for d in w.wr.api("workers/domains") if d["hostname"] == w.hostname and d["service"] != w.name), None)
    if w.live is None:
        twins = {n["script"] for n in w.wr.api("workers/durable_objects/namespaces") if n.get("class") in w.spec["classes"] and n.get("script")}
        if holder and holder not in twins:
            return [f"{w.hostname} leads to another Worker, {holder}: give {at} another hostname, or take it from that one first"]
        if twins:
            # The one at the hostname first: it is the one meant.
            several = sorted(twins, key=lambda n: (n != holder, n))
            said = [lines(n, storage(w.wr, serving(w.wr, n)[1])) for n in several]
            return [f"{w.label} is not there, and the account has the same Worker under another name. To use it:" + "\n  or".join(said)]
        return []
    if holder:
        return [f"{w.hostname} leads to another Worker, {holder}: give {at} another hostname, or take it from that one first"]
    config = w.spec["config"]
    wanted = {
        "bucket": next((b["bucket_name"] for b in config.get("r2_buckets", [])), None),
        "database": next((d["database_name"] for d in config.get("d1_databases", [])), None),
    }
    kept = {k: v for k, v in storage(w.wr, bindings).items() if v != wanted[k]}
    return [f"{w.label} keeps its data elsewhere than the topology says, and would leave it behind:{lines(w.name, kept)}"] if kept else []


def sending(wr: Wrangler) -> set[str]:
    """The account's domains that may send, from wrangler's table (it has no JSON for it):
    zone, name, enabled, tag."""
    rows = [[c.strip() for c in line.split("│")[1:-1]] for line in (wr.run("email", "sending", "list") or "").splitlines()]
    heads = next((r for r in rows if "name" in r and "enabled" in r), None)
    if heads is None:
        return set()
    name, enabled = heads.index("name"), heads.index("enabled")
    cells = [[c.strip("'") for c in r] for r in rows if len(r) == len(heads)]
    return {r[name].lower() for r in cells if r[enabled] == "yes"}


def load(ctx: Ctx) -> dict[str, Any]:
    """`workers`: account -> its token's secret, its id and its Workers (lib/workers.nix)."""
    cloud = json.loads(proc.out(["nix", "eval", "--json", f"{ctx.root}#cloud", "--apply", "c: { workers = c.workers or { }; machine = c.writeback.machine; }"], cwd=ctx.root))
    if not cloud["workers"]:
        raise AvcError("topology.cloud.workers names neither an emailRelay nor a signIn, so there is no Worker to deploy")
    return cloud


def package(ctx: Ctx) -> Path:
    with ui.spin("building the Workers' code"):
        return Path(proc.out(["nix", "build", "--no-link", "--print-out-paths", f"{ctx.root}#cluster-workers"], cwd=ctx.root).strip())


def survey(ctx: Ctx, only: str | None = None) -> tuple[Path, list[Worker]]:
    cloud = load(ctx)
    if only and only not in cloud["workers"]:
        raise AvcError(f"no Workers in an account named {only}: there are {', '.join(sorted(cloud['workers']))}")
    code = package(ctx)

    def var(var_id: str) -> str:
        value = secretstore.get_value(ctx.root, cloud["machine"], var_id).strip()
        if not value:
            raise AvcError(f"{var_id} has no value; `avc secrets provision` makes it")
        return value

    key = var("cloud-state/passphrase")
    found: list[Worker] = []
    refused: list[str] = []
    # The topology's own account first.
    for account, a in sorted(cloud["workers"].items(), key=lambda kv: (kv[0] != DEFAULT, kv[0])):
        if only and account != only:
            continue
        wr = Wrangler(code / "bin/wrangler", a["accountId"], var(a["token"]))
        on = sending(wr)
        for k, spec in sorted(a["workers"].items()):
            w = Worker(k, spec, {name: var(v) for name, v in sorted(spec["secrets"].items())}, wr, account)
            # A relay secret is the JSON the Worker reads, not the bare value.
            w.values = {n: json.dumps({"secret": v}) for n, v in w.values.items()}
            w.tag = fingerprint(key, str(code / spec["source"]), spec, w.values)
            listed = wr.json("secret", "list", "--name", w.name, "--format", "json", absent=NO_WORKER)
            w.live = None if listed is None else sorted(s["name"] for s in listed)
            bindings: list[dict[str, Any]] = []
            if w.live is not None:
                w.live_tag, bindings = serving(wr, w.name)
            w.enable = [d for d in spec["sendDomains"] if d.lower() not in on]
            refused += refusals(w, bindings)
            found.append(w)
    if refused:
        raise AvcError("nothing was deployed:\n  " + "\n  ".join(refused))
    return code, found


def show(found: list[Worker]) -> None:
    for w in found:
        if not w.changed and not gone(w):
            ui.ok(f"{w.label}: as it should be, with {len(w.tenants)} in its list")
            continue
        rows = []
        if w.live is None:
            rows.append(["create", f"the Worker, at {w.hostname}"])
        elif w.live_tag is None or not w.live_tag.startswith("avc-"):
            rows.append(["take over", "a Worker avc has not deployed before"])
        elif w.tag != w.live_tag:
            rows.append(["update", "its code, settings, list or secrets"])
        rows += [["switch on sending", d] for d in w.enable]
        rows += [["set", n] for n in w.missing]
        rows += [["drop", drop_name(w, n)] for n in gone(w)]
        rows.append(["list", ", ".join(w.tenants) or "nobody"])
        ui.table(w.label, ["", ""], rows)
        for s in unset(w):
            ui.warn(f"{s} is in the relay's list and has no secret there: it can neither send nor receive until you set {secret_name(s)}")


@contextmanager
def private_dir() -> Iterator[Path]:
    """In memory, and gone afterwards: the secrets are in a file there for one upload."""
    d = Path(tempfile.mkdtemp(prefix="avc-workers-", dir=secretstore.runtime_dir()))
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def database(wr: Wrangler, name: str) -> str:
    def found() -> str | None:
        return next((db["uuid"] for db in wr.json("d1", "list", "--json") if db["name"] == name), None)

    have = found()
    if have is None:
        wr.run("d1", "create", name)
        have = found()
    if have is None:
        raise AvcError(f"the database {name} was made and is not listed; run this again")
    return have


def deploy_one(code: Path, w: Worker) -> None:
    wr = w.wr
    new = {}
    for name, how in w.missing.items():
        # Kept nowhere else, like a secret set with `wrangler secret put`.
        new[name] = random.token_hex(32) if how == "random" else ui.secret(f"{name} for {w.label}")
    for domain in w.enable:
        wr.run("email", "sending", "enable", domain)
        ui.info(f"{domain} may send now. Cloudflare's records for it, which must be in its DNS before its mail is trusted:")
        ui.out(wr.run("email", "sending", "dns", "get", domain) or "")
    for b in w.spec["config"].get("r2_buckets", []):
        if wr.run("r2", "bucket", "info", b["bucket_name"], absent=NO_BUCKET) is None:
            wr.run("r2", "bucket", "create", b["bucket_name"])
    dbs = w.spec["config"].get("d1_databases", [])
    database_id = database(wr, dbs[0]["database_name"]) if dbs else None
    with private_dir() as d:
        (d / "tenants.json").write_text(json.dumps(w.spec["tenants"]))
        (d / "wrangler.json").write_text(json.dumps(config_for(w.spec, code, d / "tenants.json", database_id)))
        # Before the code that needs it.
        if dbs:
            wr.run("d1", "migrations", "apply", dbs[0]["binding"], "--remote", "-c", "wrangler.json", cwd=d, capture=False)
        (d / "secrets.json").touch(mode=0o600)
        (d / "secrets.json").write_text(json.dumps({**w.values, **new}))
        wr.run("deploy", "-c", "wrangler.json", "--tag", w.tag, "--message", "avc", "--secrets-file", "secrets.json", cwd=d, capture=False)
    for name in gone(w):
        wr.run("secret", "delete", name, "--name", w.name)
    ui.ok(f"{w.label}: deployed, with {len(w.tenants)} in its list")


def apply(ctx: Ctx, drop: list[str], only: str | None = None) -> None:
    code, found = survey(ctx, only)
    show(found)
    doomed = [f"{drop_name(w, n)} of {w.label}" for w in found for n in gone(w) if drop_name(w, n) not in drop]
    if doomed:
        raise AvcError(
            "the relay serves tenants this site does not name, and a deploy would cut them off:\n  "
            + "\n  ".join(doomed)
            + "\nAdd each to that relay's tenants in topology.cloud.workers, or name it with --drop if it is meant."
        )
    todo = [w for w in found if w.changed or gone(w)]
    if not todo:
        return
    if not ui.confirm(f"Deploy {' and '.join(w.label for w in todo)}?"):
        return
    for w in todo:
        deploy_one(code, w)


ACCOUNT = Arg("account", "Only this account's: a name in topology.cloud.workers.accounts, or default", option=True)


@action("workers", "plan", "What a deploy of the email relay and the sign-in service would change", ACCOUNT)
def plan(ctx: Ctx, account: str | None = None) -> None:
    _code, found = survey(ctx, account)
    show(found)


@action(
    "workers",
    "deploy",
    "Deploy the email relay and the sign-in service, with the apps' rows and secrets",
    Arg("drop", "Secrets of relay tenants to cut off (TENANT_…), comma-separated; in another account, <account>/TENANT_…", option=True),
    ACCOUNT,
)
def deploy(ctx: Ctx, drop: str | None, account: str | None = None) -> None:
    apply(ctx, [d.strip() for d in (drop or "").split(",") if d.strip()], account)
