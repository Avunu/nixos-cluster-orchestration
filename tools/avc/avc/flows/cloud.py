"""Cloud: the buckets, keys, tunnels and DNS records the site needs from its providers,
made by OpenTofu from the flake's `cloud` output (lib/cloud.nix).

It runs here, on the operator's machine, and nowhere else: the providers' API
credentials are secrets no node is given (`cloud-ovh`, `cloud-minio`,
`cloudflare/provision-token`), and they reach OpenTofu in its environment for the
length of one command. Its state is
`cloud/terraform.tfstate` in the repository, encrypted with `cloud-state/passphrase`,
because it holds every key the providers issued; it is committed like any other change.

    avc cloud plan      what would change, and nothing done
    avc cloud apply     the same, then done, and what the providers handed back put
                        where the site reads it: S3 key pairs into their secrets, a new
                        tunnel's id into apps/<app>.json and its credentials into the
                        app's secret, each rekeyed for the nodes that read it. Then
                        shipped, like every change. Then the shared Workers, where the
                        topology has any (`avc workers deploy`, flows/workers.py).
    avc cloud tofu "…"  OpenTofu itself, with the same configuration, state and
                        credentials: `import`, `state list`, `output`.

A plan that deletes anything is refused unless asked for by name (`--destroy`):
a bucket that left the topology is client data, not garbage. So is one that makes a
bucket anew where the state held it under the provider's legacy type: the move to the
new type is an import, and a bucket made instead would be another bucket, or none.
"""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from typing import TYPE_CHECKING, Any

from avc import ui
from avc.actions import Arg, action
from avc.core import proc, secretstore, ship
from avc.errors import AvcError
from avc.flows import workers

if TYPE_CHECKING:
    from avc.context import Ctx

DIR = "cloud"
STATE = "terraform.tfstate"
PLAN = "plan.bin"
LOCK = ".terraform.lock.hcl"
# Everything OpenTofu leaves beside the state is rebuilt from the flake: only the state
# is the site's.
GITIGNORE = "*\n!.gitignore\n!terraform.tfstate\n"


def load(ctx: Ctx) -> dict[str, Any]:
    cloud = json.loads(proc.out(["nix", "eval", "--json", f"{ctx.root}#cloud"], cwd=ctx.root))
    if not cloud.get("enabled"):
        raise AvcError("topology.cloud names no provider, so there is nothing for OpenTofu to make")
    return cloud


def issued(ctx: Ctx) -> set[str]:
    """The generators whose values `avc cloud apply` writes: the S3 key pairs of the
    buckets it makes. Nobody has those to type before the first apply, so `avc secrets
    provision` leaves them to it. Empty when the topology names no provider."""
    expr = "c: if c.enabled or false then builtins.attrValues c.writeback.vars else [ ]"
    try:
        raw = proc.out(["nix", "eval", "--json", f"{ctx.root}#cloud", "--apply", expr], cwd=ctx.root)
    except AvcError as e:
        # A site with no `cloud` output, or one that does not evaluate: then every value
        # is asked for, which is what happened before this was read at all.
        ui.warn(f"the flake's `cloud` output could not be read, so nothing is left to `avc cloud apply`: {e}")
        return set()
    return {var_id.split("/")[0] for var_id in json.loads(raw)}


def encryption(passphrase: str) -> str:
    """OpenTofu's state and plan encryption, as it reads it from TF_ENCRYPTION. Enforced:
    with the passphrase missing or wrong it stops, and never writes a state in the clear."""
    if len(passphrase) < 16 or '"' in passphrase or "\\" in passphrase or "\n" in passphrase:
        raise AvcError("cloud-state/passphrase is not what its generator makes; refusing to use it")
    return (
        f'key_provider "pbkdf2" "site" {{\n  passphrase = "{passphrase}"\n}}\n'
        'method "aes_gcm" "site" {\n  keys = key_provider.pbkdf2.site\n}\n'
        "state {\n  method   = method.aes_gcm.site\n  enforced = true\n}\n"
        "plan {\n  method   = method.aes_gcm.site\n  enforced = true\n}\n"
    )


def environment(ctx: Ctx, cloud: dict[str, Any]) -> dict[str, str]:
    """The process environment for OpenTofu: this one's, and the secrets, which are
    decrypted in memory (once per run each) and written nowhere."""
    machine = cloud["writeback"]["machine"]

    def var(var_id: str) -> str:
        value = secretstore.get_value(ctx.root, machine, var_id).strip()
        if not value:
            raise AvcError(f"{var_id} has no value; `avc secrets provision` asks for it")
        return value

    env = dict(os.environ)
    env.update(TF_IN_AUTOMATION="1", TF_INPUT="0", TF_ENCRYPTION=encryption(var("cloud-state/passphrase")))
    providers = cloud["config"]["terraform"]["required_providers"]
    if "ovh" in providers:
        env.update(
            OVH_APPLICATION_KEY=var("cloud-ovh/application-key"),
            OVH_APPLICATION_SECRET=var("cloud-ovh/application-secret"),
            OVH_CONSUMER_KEY=var("cloud-ovh/consumer-key"),
        )
    if "minio" in providers:
        # The server's address is in the configuration; the account is not.
        env.update(MINIO_USER=var("cloud-minio/access-key"), MINIO_PASSWORD=var("cloud-minio/secret-key"))
    if "cloudflare" in providers:
        env["CLOUDFLARE_API_TOKEN"] = var("cloudflare/provision-token")
    return env


def workdir(ctx: Ctx, cloud: dict[str, Any]) -> Path:
    d = ctx.root / DIR
    d.mkdir(exist_ok=True)
    (d / ".gitignore").write_text(GITIGNORE)
    (d / "main.tf.json").write_text(json.dumps(cloud["config"], indent=2, sort_keys=True) + "\n")
    return d


def tofu(d: Path, env: dict[str, str], *args: str, capture: bool = False) -> str:
    import subprocess

    try:
        p = subprocess.run(["tofu", *args], cwd=d, env=env, text=True, capture_output=capture)
    except FileNotFoundError as e:
        raise AvcError("tofu: not found on PATH; run avc from `nix run .#avc` or the devShell") from e
    if p.returncode != 0:
        detail = (p.stderr or p.stdout or "").strip() if capture else ""
        raise AvcError(f"tofu {args[0]} failed ({p.returncode})" + (f":\n{detail}" if detail else ""))
    return p.stdout or ""


def init(d: Path, env: dict[str, str]) -> None:
    """`tofu init`, with the providers Nix put beside it and no others.

    avc's tofu is `opentofu.withPlugins`: its wrapper names a directory in the store as
    the only place init may find a provider, so nothing is ever downloaded and the
    versions are the ones the library's nixpkgs built. A dependency lock beside the
    configuration can only disagree with that. It is never committed (GITIGNORE), so it
    is whatever an earlier run left: once nixpkgs moves, its version is "no longer
    available" and init fails, and a provider rebuilt at the same version fails its
    checksum. `init -upgrade` mends the first and not the second, so the lock is removed
    and init writes it again from what the store holds."""
    (d / LOCK).unlink(missing_ok=True)
    tofu(d, env, "init", "-input=false", capture=True)


def changes(plan: dict[str, Any]) -> dict[str, list[str]]:
    """Resource addresses by what the plan does to them, from `tofu show -json`.

    `forget` is a `removed` block's: the state lets go of the address and the provider
    is not asked to do anything (lib/cloud.nix, the move off ovh_cloud_project_storage)."""
    out: dict[str, list[str]] = {"create": [], "update": [], "delete": [], "replace": [], "import": [], "forget": []}
    for rc in plan.get("resource_changes", []):
        change = rc.get("change", {})
        actions = change.get("actions", [])
        if "delete" in actions and "create" in actions:
            out["replace"].append(rc["address"])
        elif "delete" in actions:
            out["delete"].append(rc["address"])
        elif "create" in actions:
            out["create"].append(rc["address"])
        elif "update" in actions:
            out["update"].append(rc["address"])
        elif "forget" in actions:
            out["forget"].append(rc["address"])
        if change.get("importing"):
            out["import"].append(rc["address"])
    return {k: sorted(v) for k, v in out.items()}


def refused(ch: dict[str, list[str]], allowed: list[str]) -> list[str]:
    """What the plan would destroy that nobody asked for by name."""
    return sorted(a for a in [*ch["delete"], *ch["replace"]] if a not in allowed)


# The provider's legacy resource for a bucket, and the one it moved to: lib/cloud.nix
# imports the bucket under the new address and forgets the old one.
SUCCESSORS = {"ovh_cloud_project_storage": "ovh_cloud_storage_object_bucket"}


def remade(ch: dict[str, list[str]]) -> list[str]:
    """Buckets the state holds under a legacy type that the plan would make anew rather
    than import: the provider did not list the bucket (its region, its name or the API
    key's rights are not what the configuration says), so OpenTofu would forget the
    bucket it has and ask for a new one of the same name. Refused whatever is named:
    nothing is to be made there until the plan imports it."""
    out = []
    for address in ch["forget"]:
        type_, _, name = address.partition(".")
        successor = f"{SUCCESSORS[type_]}.{name}" if type_ in SUCCESSORS else None
        if successor in ch["create"]:
            out.append(successor)
    return sorted(out)


def make_plan(ctx: Ctx, cloud: dict[str, Any]) -> tuple[Path, dict[str, str], dict[str, list[str]]]:
    env = environment(ctx, cloud)
    d = workdir(ctx, cloud)
    for host in cloud["writeback"]["unmanagedHosts"]:
        ui.warn(f"{host} is in no zone of topology.cloud.cloudflare.zones: its DNS record is not made here")
    init(d, env)
    try:
        tofu(d, env, "plan", "-input=false", f"-out={PLAN}")
    except AvcError as e:
        providers = cloud["config"]["terraform"]["required_providers"]
        hints = []
        if "ovh" in providers:
            hints.append(
                "If OVH answered `This call has not been granted`, `cloud-ovh/consumer-key` lacks the API v2 "
                "routes the buckets are managed with: it needs GET, POST, PUT and DELETE on "
                "/publicCloud/project/<project>/* as well as /cloud/project/<project>/*. For an address's "
                "reverse name (ovh_ip_reverse) it needs them on /ip/* too."
            )
        if "minio" in providers:
            hints.append(
                "If it failed at data.minio_iam_users.admin_rights (Access Denied), `cloud-minio` is "
                "not an admin of the MinIO server: it needs the consoleAdmin policy, or one as wide."
            )
        if hints:
            raise AvcError("\n".join([str(e), *hints])) from e
        raise
    ch = changes(json.loads(tofu(d, env, "show", "-json", PLAN, capture=True)))
    return d, env, ch


def credentials_file(account: str, tunnel_id: str, secret: str) -> str:
    """What `cloudflared tunnel create` writes, and what the connector reads."""
    return json.dumps({"AccountTag": account, "TunnelID": tunnel_id, "TunnelSecret": secret})


def set_tunnel_id(root: Path, app: str, tunnel_id: str) -> Path:
    """Into apps/<app>.json, which merges with the app's .nix: the place tooling writes."""
    path = root / "apps" / f"{app}.json"
    data = json.loads(path.read_text()) if path.exists() else {}
    data.setdefault("tunnel", {})["id"] = tunnel_id
    path.write_text(json.dumps(data, indent=2) + "\n")
    return path


def write_back(ctx: Ctx, cloud: dict[str, Any], outputs: dict[str, Any]) -> list[str]:
    """Put what the providers issued where the site reads it. Returns what changed."""
    wb = cloud["writeback"]
    machine = wb["machine"]
    done: list[str] = []
    # Tunnels first: an app's credentials generator exists once the app has an id.
    for app, t in sorted(wb["tunnels"].items()):
        if t["known"]:
            continue  # adopted: its id and its secret are the ones it already had
        made = outputs[t["output"]]["value"]
        path = set_tunnel_id(ctx.root, app, made["id"])
        # The app's credentials generator exists once the flake, as git has it, has the id.
        proc.run(["git", "add", "--", str(path.relative_to(ctx.root))], cwd=ctx.root)
        secretstore.set_value(ctx.root, machine, t["credentials"], credentials_file(t["accountId"], made["id"], made["secret"]))
        done.append(f"{app}: tunnel {made['id']}, in apps/{app}.json and {t['credentials']}")
    for output, var_id in sorted(wb["vars"].items()):
        value = outputs[output]["value"]
        if not value:
            # A key the state does not hold, such as a MinIO user's secret after
            # `tofu import`: writing it would leave the nodes no key at all.
            ui.warn(f"{output} is empty in OpenTofu's state, so {var_id} is left as it is")
            continue
        try:
            current = secretstore.get_value(ctx.root, machine, var_id)
        except AvcError:
            current = ""  # not stored yet
        if current.strip() != value:
            secretstore.set_value(ctx.root, machine, var_id, value)
            done.append(f"{var_id}: the key the provider issued")
    if done:
        secretstore.rekey(ctx.root)
    return done


VERBS = ("import", "create", "update", "forget", "replace", "delete")


def show(ch: dict[str, list[str]]) -> None:
    rows = [[verb, a] for verb in VERBS for a in ch[verb]]
    if rows:
        ui.table("OpenTofu's plan", ["", "resource"], rows)
        ui.info(", ".join(f"{len(ch[verb])} to {verb}" for verb in VERBS))
        if ch["forget"]:
            ui.info("to forget: let go of in the state only; nothing at the provider is touched")
    else:
        ui.ok("the providers have everything the topology and the apps call for")


@action("cloud", "plan", "What would change at the providers")
def plan(ctx: Ctx) -> None:
    cloud = load(ctx)
    _d, _env, ch = make_plan(ctx, cloud)
    show(ch)
    for address in refused(ch, []):
        ui.warn(f"{address} would be destroyed: `avc cloud apply` refuses that unless it is named with --destroy")
    for address in remade(ch):
        ui.warn(f"{address} would be made anew, not imported: `avc cloud apply` refuses that")
    if cloud.get("workers"):
        workers.plan(ctx)


@action(
    "cloud",
    "apply",
    "Make the providers match, and ship what they issue",
    Arg("destroy", "Resource addresses that may be destroyed, comma-separated", option=True),
)
def apply(ctx: Ctx, destroy: str | None) -> None:
    cloud = load(ctx)
    d, env, ch = make_plan(ctx, cloud)
    show(ch)
    again = remade(ch)
    if again:
        raise AvcError(
            "the plan forgets a bucket the state holds and makes a new one in its place:\n  "
            + "\n  ".join(again)
            + "\nThe provider did not list it in topology.cloud.ovh's project and region, so it is not imported. "
            "Check that the bucket is there, in that region, and that `cloud-ovh/consumer-key` may read "
            "/publicCloud/project/<project>/*."
        )
    allowed = [a.strip() for a in (destroy or "").split(",") if a.strip()]
    doomed = refused(ch, allowed)
    if doomed:
        raise AvcError(
            "the plan destroys what nobody named:\n  " + "\n  ".join(doomed) + "\n"
            "A bucket or a tunnel that left the topology still holds or carries client data. "
            "If it is meant, name each with --destroy."
        )
    if not any(ch.values()):
        ui.info("nothing to apply")
    elif not ui.confirm("Apply this at the providers?"):
        return
    else:
        tofu(d, env, "apply", "-input=false", PLAN)
    (d / PLAN).unlink(missing_ok=True)
    outputs = json.loads(tofu(d, env, "output", "-json", capture=True) or "{}")
    for line in write_back(ctx, cloud, outputs):
        ui.ok(line)
    ship.ship(ctx, "chore(cloud): what the providers hold, and what they issued", paths=[f"{DIR}/", "apps/", "secrets/"])
    if cloud.get("workers"):
        workers.apply(ctx, [])


@action("cloud", "tofu", "Run OpenTofu itself (import, state, output)", Arg("args", 'Arguments, as one string: "state list"'))
def passthrough(ctx: Ctx, args: str) -> None:
    cloud = load(ctx)
    env = environment(ctx, cloud)
    d = workdir(ctx, cloud)
    init(d, env)
    tofu(d, env, *shlex.split(args))
