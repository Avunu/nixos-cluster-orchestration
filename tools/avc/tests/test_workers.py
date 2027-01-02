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
    "classes": ["InboxQueue"],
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
    "classes": ["LoginGuard", "LoginFlow"],
}
VALUES = {"cloud-state/passphrase": "p" * 32, "cloudflare-client/provision-token": "theirs", "cloudflare/provision-token": "token", "my-shop-email-relay/secret": "the shop"}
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
        self.bindings: dict[str, list[dict]] = {}
        self.domains: dict[str, str] = {}
        self.classes: dict[str, str] = {}  # Worker -> its Durable Object class

    def api(self, path):
        if path == "workers/domains":
            return [{"hostname": h, "service": n} for h, n in self.domains.items()]
        assert path == "workers/durable_objects/namespaces"
        return [{"class": c, "script": n} for n, c in self.classes.items()]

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
                return json.dumps({"annotations": {"workers/tag": self.tags[name]} if self.tags.get(name) else {}, "resources": {"bindings": self.bindings.get(name, [])}})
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
    cloud.accounts = {"default": {"accountId": "acct", "token": "cloudflare/provision-token", "workers": spec}}
    cloud.others = {}
    monkeypatch.setattr(workers, "load", lambda _ctx: {"workers": cloud.accounts, "machine": "node1"})
    monkeypatch.setattr(workers, "package", lambda _ctx: Path("/nix/store/x-cluster-workers"))
    monkeypatch.setattr(workers, "Wrangler", lambda _bin, account, token: cloud.others[account, token] if account != "acct" else cloud)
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
    _c, found = workers.survey(ctx)
    assert [w.changed for w in found] == [False, False]
    monkeypatch.setitem(VALUES, "my-shop-email-relay/secret", "another one")
    cf.tags["sign-in"] = ""  # deployed by something else since
    _c, found = workers.survey(ctx)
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


@pytest.fixture
def client(cf):
    """A second account, with a relay of its own and the same names in it."""
    theirs = Cloudflare()
    relay = json.loads(json.dumps(RELAY))
    relay["config"] |= {"account_id": "theirs", "r2_buckets": [], "routes": [{"pattern": "relay.client.example", "custom_domain": True}]}
    relay["tenants"], relay["secrets"] = [{"slug": "my-shop", "platform": "wordpress"}], {"TENANT_MY_SHOP": "my-shop-email-relay/secret"}
    cf.accounts["client"] = {"accountId": "theirs", "token": "cloudflare-client/provision-token", "workers": {"emailRelay": relay}}
    cf.others["theirs", "theirs"] = theirs
    return theirs


def test_each_account_gets_its_own_workers_with_its_own_token(ctx, cf, client):
    cf.secrets = {"email-relay": {"TENANT_ELSEWHERE": "live"}}
    with ui.scripted([True]):
        workers.apply(ctx, [])
    # Used where there was one, made where there was none, and nothing in R2 for it.
    assert set(cf.secrets["email-relay"]) == {"TENANT_ELSEWHERE", "TENANT_MY_SHOP"}
    assert json.loads(client.secrets["email-relay"]["TENANT_MY_SHOP"]) == {"secret": "the shop"}
    assert client.configs["email-relay"]["account_id"] == "theirs" and not client.buckets
    assert "sign-in" not in client.configs


def test_one_account_can_be_deployed_alone(ctx, cf, client):
    with ui.scripted([True]):
        workers.apply(ctx, [], "client")
    assert client.configs and not cf.calls
    with pytest.raises(AvcError, match="client, default"):
        workers.apply(ctx, [], "nobody")


def test_a_drop_is_for_the_account_it_names(ctx, cf, client):
    cf.secrets = {"email-relay": {"TENANT_OLD": "ours"}}
    client.secrets = {"email-relay": {"TENANT_OLD": "theirs"}}
    with pytest.raises(AvcError, match=r"TENANT_OLD of email-relay\n") as e, ui.scripted([True]):
        workers.apply(ctx, ["client/TENANT_OLD"])
    assert "client/" not in str(e.value)
    assert "TENANT_OLD" in client.secrets["email-relay"]  # nothing was done
    with ui.scripted([True]):
        workers.apply(ctx, ["client/TENANT_OLD", "TENANT_OLD"])
    assert "TENANT_OLD" not in client.secrets["email-relay"] and "TENANT_OLD" not in cf.secrets["email-relay"]


def test_the_same_worker_under_another_name_is_found_not_doubled(ctx, cf):
    cf.secrets = {"their-relay": {}}
    cf.classes = {"their-relay": "InboxQueue", "something-else": "Counter"}
    cf.bindings = {"their-relay": [{"type": "r2_bucket", "name": "INBOX", "bucket_name": "their-mail"}]}
    with pytest.raises(AvcError) as e:
        workers.apply(ctx, [])
    assert 'topology.cloud.workers.emailRelay.name = "their-relay";' in str(e.value)
    assert 'topology.cloud.workers.emailRelay.bucket = "their-mail";' in str(e.value)
    assert "something-else" not in str(e.value) and not cf.configs and not cf.buckets
    # As it says: the one that is there is used.
    cf.spec["emailRelay"]["config"] |= {"name": "their-relay", "r2_buckets": [{"binding": "INBOX", "bucket_name": "their-mail"}]}
    with ui.scripted([True]):
        workers.apply(ctx, [])
    assert set(cf.configs) == {"their-relay", "sign-in"}


def test_data_kept_elsewhere_stops_the_deploy(ctx, cf):
    cf.secrets = {"sign-in": {"AUTH_SECRET": "live"}}
    cf.databases = {"people": "u1"}
    cf.bindings = {"sign-in": [{"type": "d1", "name": "DB", "id": "u1"}]}
    with pytest.raises(AvcError, match='signIn.database = "people";'):
        workers.apply(ctx, [])
    assert not cf.configs and set(cf.databases) == {"people"}


def test_a_hostname_another_worker_has_is_not_taken(ctx, cf):
    cf.domains = {"relay.example.com": "their-site"}
    with pytest.raises(AvcError, match="leads to another Worker, their-site"):
        workers.apply(ctx, [])
    assert not cf.configs


def test_the_api_reads_every_page_and_says_what_failed(monkeypatch, tmp_path):
    import io

    asked = []

    def urlopen(req, timeout):
        asked.append(req.full_url)
        page = len(asked)
        return io.BytesIO(json.dumps({"result": [{"id": page}], "result_info": {"total_pages": 2}}).encode())

    monkeypatch.setattr(workers.urllib.request, "urlopen", urlopen)
    assert workers.Wrangler(tmp_path, "acct", "tok3n").api("workers/domains") == [{"id": 1}, {"id": 2}]
    assert "/accounts/acct/workers/domains?" in asked[0]

    def refused(req, timeout):
        raise workers.urllib.error.HTTPError(req.full_url, 403, "no", {}, io.BytesIO(b"not allowed"))

    monkeypatch.setattr(workers.urllib.request, "urlopen", refused)
    with pytest.raises(AvcError, match="403 not allowed") as e:
        workers.Wrangler(tmp_path, "acct", "tok3n").api("workers/domains")
    assert "tok3n" not in str(e.value)
