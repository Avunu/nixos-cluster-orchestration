"""`avc workers`: what a deploy carries, and what it refuses to take away."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from avc import ui
from avc.core import secretstore
from avc.errors import AvcError
from avc.flows import workers

RELAY = {
    "source": "email-relay",
    "key": "slug",
    "config": {
        "name": "email-relay",
        "account_id": "acct",
        "routes": [{"pattern": "relay.example.com", "custom_domain": True}],
        "r2_buckets": [{"binding": "INBOX", "bucket_name": "inbox"}],
    },
    "tenants": [{"slug": "elsewhere", "platform": "frappe"}, {"slug": "my-shop", "platform": "wordpress"}],
    "secrets": {"TENANT_MY_SHOP": "my-shop-email-relay/secret"},
    "held": {},
    "sendDomains": ["example.com"],
}
SIGN_IN = {
    "source": "jwt-auth",
    "key": "clientId",
    "config": {
        "name": "sign-in",
        "account_id": "acct",
        "routes": [{"pattern": "auth.example.com", "custom_domain": True}],
        "d1_databases": [{"binding": "DB", "database_name": "sign-in"}],
    },
    "tenants": [{"clientId": "my-shop"}],
    "secrets": {},
    "held": {"AUTH_SECRET": "random"},
    "sendDomains": ["example.com"],
}
VALUES = {"cloud-state/passphrase": "p" * 32, "cloudflare/provision-token": "token", "my-shop-email-relay/secret": "the shop"}
TABLE = """
┌─────────────┬─────────────┬─────────┬─────┐
│ zone        │ name        │ enabled │ tag │
├─────────────┼─────────────┼─────────┼─────┤
│ example.com │ example.com │ yes     │ a   │
├─────────────┼─────────────┼─────────┼─────┤
│ example.net │ example.net │ no      │ b   │
└─────────────┴─────────────┴─────────┴─────┘
"""


class Cloudflare(workers.Wrangler):
    """What the account holds, answering as wrangler does."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.secrets: dict[str, dict[str, str]] = {}
        self.tags: dict[str, str] = {}
        self.buckets: set[str] = set()
        self.databases: dict[str, str] = {}
        self.configs: dict[str, dict] = {}
        self.table = TABLE

    def run(self, *args, cwd=None, capture=True, absent=None):
        self.calls.append(args)
        match args:
            case ("email", "sending", "list"):
                return self.table
            case ("secret", "list", "--name", name, *_):
                if name not in self.secrets:
                    assert absent == workers.NO_WORKER
                    return None
                return json.dumps([{"name": n, "type": "secret_text"} for n in self.secrets[name]])
            case ("deployments", "status", "--name", name, *_):
                return "a notice\n" + json.dumps({"versions": [{"version_id": name, "percentage": 100}]})
            case ("versions", "view", name, *_):
                return json.dumps({"annotations": {"workers/tag": self.tags[name]} if self.tags.get(name) else {}})
            case ("r2", "bucket", "info", b):
                return "{}" if b in self.buckets else None
            case ("r2", "bucket", "create", b):
                self.buckets.add(b)
            case ("d1", "list", "--json"):
                return json.dumps([{"name": n, "uuid": u} for n, u in self.databases.items()])
            case ("d1", "create", n):
                self.databases[n] = f"id-of-{n}"
            case ("secret", "delete", s, "--name", name):
                del self.secrets[name][s]
            case ("deploy", *_):
                config = json.loads((cwd / "wrangler.json").read_text())
                name = config["name"]
                assert (cwd / "secrets.json").stat().st_mode & 0o077 == 0
                config["list"] = json.loads(Path(config["alias"]["cluster:tenants"]).read_text())
                self.configs[name] = config
                # Additive, as Cloudflare's: what the file leaves out stays.
                self.secrets.setdefault(name, {}).update(json.loads((cwd / "secrets.json").read_text()))
                self.tags[name] = args[args.index("--tag") + 1]
        return ""


@pytest.fixture
def cf(ctx, monkeypatch, tmp_path):
    cloud = Cloudflare()
    spec = {"emailRelay": json.loads(json.dumps(RELAY)), "signIn": json.loads(json.dumps(SIGN_IN))}
    cloud.spec = spec
    monkeypatch.setattr(workers, "load", lambda _ctx: {"workers": spec, "machine": "node1"})
    monkeypatch.setattr(workers, "package", lambda _ctx: Path("/nix/store/x-cluster-workers"))
    monkeypatch.setattr(workers, "Wrangler", lambda *_a: cloud)
    monkeypatch.setattr(secretstore, "get_value", lambda _root, _machine, var_id: VALUES[var_id])
    monkeypatch.setattr(secretstore, "runtime_dir", lambda: tmp_path)
    return cloud



def test_a_first_deploy_makes_everything_and_the_second_nothing(ctx, cf):
    with ui.scripted([True]):
        workers.apply(ctx, [])
    assert cf.buckets == {"inbox"} and cf.databases == {"sign-in": "id-of-sign-in"}
    # The value the app reads, in the form the relay reads.
    assert json.loads(cf.secrets["email-relay"]["TENANT_MY_SHOP"]) == {"secret": "the shop"}
    assert len(cf.secrets["sign-in"]["AUTH_SECRET"]) == 64
    assert cf.configs["sign-in"]["d1_databases"][0]["database_id"] == "id-of-sign-in"
    assert [t["slug"] for t in cf.configs["email-relay"]["list"]] == ["elsewhere", "my-shop"]
    order = [a[0:3] for a in cf.calls]
    assert order.index(("d1", "migrations", "apply")) < max(i for i, a in enumerate(order) if a[0] == "deploy")
    cf.calls.clear()
    workers.apply(ctx, [])  # asks nothing: there is nothing to do
    assert not [a for a in cf.calls if a[0] in ("deploy", "d1", "r2")]


def test_a_live_secret_is_never_replaced(ctx, cf):
    cf.secrets = {"sign-in": {"AUTH_SECRET": "live", "GOOGLE_CLIENT_SECRET": "live"}, "email-relay": {"TENANT_ELSEWHERE": "live", "OPS_TOKEN": "live"}}
    with ui.scripted([True]):
        workers.apply(ctx, [])
    assert cf.secrets["sign-in"] == {"AUTH_SECRET": "live", "GOOGLE_CLIENT_SECRET": "live"}
    assert cf.secrets["email-relay"]["TENANT_ELSEWHERE"] == "live" and cf.secrets["email-relay"]["OPS_TOKEN"] == "live"


def test_a_tenant_nobody_names_stops_the_deploy_until_it_is_dropped(ctx, cf):
    cf.secrets = {"email-relay": {"TENANT_ELSEWHERE": "live", "TENANT_OLD_ERP": "live"}}
    with pytest.raises(AvcError, match="TENANT_OLD_ERP"):
        workers.apply(ctx, [])
    assert not cf.configs
    with ui.scripted([True]):
        workers.apply(ctx, ["TENANT_OLD_ERP"])
    assert set(cf.secrets["email-relay"]) == {"TENANT_ELSEWHERE", "TENANT_MY_SHOP"}


def test_an_app_that_stops_sending_loses_its_access(ctx, cf):
    with ui.scripted([True]):
        workers.apply(ctx, [])
    cf.spec["emailRelay"]["tenants"] = [t for t in RELAY["tenants"] if t["slug"] != "my-shop"]
    cf.spec["emailRelay"]["secrets"] = {}
    with ui.scripted([True]):
        workers.apply(ctx, ["TENANT_MY_SHOP"])
    assert [t["slug"] for t in cf.configs["email-relay"]["list"]] == ["elsewhere"]
    assert "TENANT_MY_SHOP" not in cf.secrets["email-relay"]


def test_a_new_secret_or_anothers_deploy_is_a_change(ctx, cf, monkeypatch):
    with ui.scripted([True]):
        workers.apply(ctx, [])
    _c, _w, found = workers.survey(ctx)
    assert [w.changed for w in found] == [False, False]
    monkeypatch.setitem(VALUES, "my-shop-email-relay/secret", "another one")
    cf.tags["sign-in"] = ""  # deployed by something else since
    _c, _w, found = workers.survey(ctx)
    assert [w.changed for w in found] == [True, True]


def test_declining_changes_nothing(ctx, cf):
    with ui.scripted([False]):
        workers.apply(ctx, [])
    assert not cf.configs and not cf.buckets and not cf.databases


def test_sending_is_switched_on_only_where_it_is_off(ctx, cf):
    assert workers.sending(cf) == {"example.com"}
    cf.spec["emailRelay"]["sendDomains"] = ["example.com", "example.net"]
    with ui.scripted([True]):
        workers.apply(ctx, [])
    assert [a for a in cf.calls if a[:3] == ("email", "sending", "enable")] == [("email", "sending", "enable", "example.net")]
    cf.table = "No sending subdomains found in this account."
    assert workers.sending(cf) == set()


def test_the_tag_fits_and_does_not_carry_the_secret():
    tag = workers.fingerprint("k" * 32, "/nix/store/x", RELAY, {"TENANT_MY_SHOP": "a b"})
    assert tag.startswith("avc-") and len(tag) <= 25
    assert tag != workers.fingerprint("j" * 32, "/nix/store/x", RELAY, {"TENANT_MY_SHOP": "a b"})


def test_a_failure_says_what_wrangler_said_and_absence_is_not_one(tmp_path):
    fake = tmp_path / "wrangler"
    fake.write_text("#!/bin/sh\necho 'Worker \"x\" not found.' >&2\nexit 1\n")
    fake.chmod(0o755)
    wr = workers.Wrangler(fake, "acct", "tok3n")
    assert wr.json("secret", "list", absent=workers.NO_WORKER) is None
    with pytest.raises(AvcError, match="not found") as e:
        wr.run("secret", "list")
    assert "tok3n" not in str(e.value)
