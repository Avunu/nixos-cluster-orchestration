"""`avc cloud`: what a plan is allowed to do, and where what the providers issue goes."""

from __future__ import annotations

import json
import subprocess

import pytest

from avc.core import proc, secretstore
from avc.errors import AvcError
from avc.flows import cloud

PLAN = {
    "resource_changes": [
        {"address": "ovh_cloud_project_storage.juicefs", "change": {"actions": ["no-op"]}},
        {"address": "ovh_cloud_project_storage.state_backup", "change": {"actions": ["create"]}},
        {"address": "cloudflare_dns_record.shop_example_com", "change": {"actions": ["update"]}},
        {"address": "cloudflare_zero_trust_tunnel_cloudflared.shop", "change": {"actions": ["no-op"], "importing": {"id": "a/b"}}},
        {"address": "cloudflare_dns_record.old_example_com", "change": {"actions": ["delete"]}},
        {"address": "ovh_cloud_project_user_s3_credential.juicefs", "change": {"actions": ["delete", "create"]}},
    ]
}


def test_a_plan_is_read_by_what_it_does():
    ch = cloud.changes(PLAN)
    assert ch["create"] == ["ovh_cloud_project_storage.state_backup"]
    assert ch["update"] == ["cloudflare_dns_record.shop_example_com"]
    assert ch["delete"] == ["cloudflare_dns_record.old_example_com"]
    assert ch["replace"] == ["ovh_cloud_project_user_s3_credential.juicefs"]
    assert ch["import"] == ["cloudflare_zero_trust_tunnel_cloudflared.shop"]


def test_nothing_is_destroyed_unless_named():
    ch = cloud.changes(PLAN)
    # A replacement destroys too: the key pair a node is using.
    assert cloud.refused(ch, []) == ["cloudflare_dns_record.old_example_com", "ovh_cloud_project_user_s3_credential.juicefs"]
    assert cloud.refused(ch, ["cloudflare_dns_record.old_example_com"]) == ["ovh_cloud_project_user_s3_credential.juicefs"]
    assert cloud.refused(ch, ["cloudflare_dns_record.old_example_com", "ovh_cloud_project_user_s3_credential.juicefs"]) == []


# The first plan after the move off the provider's deprecated bucket type (lib/cloud.nix):
# each bucket imported under its new address, the legacy one forgotten, the lifecycle
# put again under its new type.
MIGRATION = {
    "resource_changes": [
        {"address": "ovh_cloud_storage_object_bucket.juicefs", "change": {"actions": ["no-op"], "importing": {"id": "p/US-EAST-VA_site-juicefs"}}},
        {"address": "ovh_cloud_storage_object_bucket.state_backup", "change": {"actions": ["no-op"], "importing": {"id": "p/US-EAST-VA_site-state"}}},
        {"address": "ovh_cloud_project_storage.juicefs", "change": {"actions": ["forget"]}},
        {"address": "ovh_cloud_project_storage.state_backup", "change": {"actions": ["forget"]}},
        {"address": "ovh_cloud_project_storage_object_bucket_lifecycle_configuration.state_backup", "change": {"actions": ["forget"]}},
        {"address": "ovh_cloud_storage_object_bucket_lifecycle.state_backup", "change": {"actions": ["create"]}},
        {"address": "ovh_cloud_project_user_s3_credential.juicefs", "change": {"actions": ["no-op"]}},
    ]
}


def test_a_bucket_moved_to_the_new_type_is_imported_and_forgotten_never_destroyed():
    ch = cloud.changes(MIGRATION)
    assert ch["import"] == ["ovh_cloud_storage_object_bucket.juicefs", "ovh_cloud_storage_object_bucket.state_backup"]
    assert ch["forget"] == [
        "ovh_cloud_project_storage.juicefs",
        "ovh_cloud_project_storage.state_backup",
        "ovh_cloud_project_storage_object_bucket_lifecycle_configuration.state_backup",
    ]
    assert ch["create"] == ["ovh_cloud_storage_object_bucket_lifecycle.state_backup"]
    assert ch["delete"] == ch["replace"] == ch["update"] == []
    # Forgetting is not destroying: nothing to name, nothing refused.
    assert cloud.refused(ch, []) == []
    assert cloud.remade(ch) == []


def test_a_bucket_forgotten_and_made_anew_is_refused():
    # The provider did not list the bucket (another region, a key without the v2 routes),
    # so there is no import: the plan would let go of the bucket and ask for a new one.
    plan = {
        "resource_changes": [
            {"address": "ovh_cloud_project_storage.juicefs", "change": {"actions": ["forget"]}},
            {"address": "ovh_cloud_storage_object_bucket.juicefs", "change": {"actions": ["create"]}},
            {"address": "ovh_cloud_storage_object_bucket.jfs_shop", "change": {"actions": ["create"]}},
        ]
    }
    ch = cloud.changes(plan)
    # A bucket that is new to the site (jfs_shop) is made, as ever.
    assert cloud.remade(ch) == ["ovh_cloud_storage_object_bucket.juicefs"]


def test_apply_refuses_a_bucket_made_anew_whatever_is_named(ctx, monkeypatch):
    plan = {
        "resource_changes": [
            {"address": "ovh_cloud_project_storage.juicefs", "change": {"actions": ["forget"]}},
            {"address": "ovh_cloud_storage_object_bucket.juicefs", "change": {"actions": ["create"]}},
        ]
    }
    applied = []
    monkeypatch.setattr(cloud, "load", lambda ctx: {})
    monkeypatch.setattr(cloud, "make_plan", lambda ctx, c: (ctx.root, {}, cloud.changes(plan)))
    monkeypatch.setattr(cloud, "tofu", lambda d, env, *args, capture=False: applied.append(args) or "{}")
    monkeypatch.setattr(cloud.ui, "confirm", lambda q, default=False: True)
    with pytest.raises(AvcError, match="makes a new one in its place"):
        cloud.apply(ctx, "ovh_cloud_storage_object_bucket.juicefs,ovh_cloud_project_storage.juicefs")
    assert applied == []


def test_apply_takes_the_move_to_the_new_type(ctx, monkeypatch):
    applied = []
    monkeypatch.setattr(cloud, "load", lambda ctx: {})
    monkeypatch.setattr(cloud, "make_plan", lambda ctx, c: (ctx.root, {}, cloud.changes(MIGRATION)))
    monkeypatch.setattr(cloud, "tofu", lambda d, env, *args, capture=False: applied.append(args[0]) or "{}")
    monkeypatch.setattr(cloud.ui, "confirm", lambda q, default=False: True)
    monkeypatch.setattr(cloud, "write_back", lambda ctx, c, outputs: [])
    monkeypatch.setattr(cloud.ship, "ship", lambda ctx, msg, paths: None)
    cloud.apply(ctx, None)
    assert applied == ["apply", "output"]


def test_an_ovh_key_without_the_v2_routes_is_named(ctx, monkeypatch):
    monkeypatch.setattr(cloud, "environment", lambda ctx, c: {})
    monkeypatch.setattr(cloud, "init", lambda d, env: None)

    def tofu(d, env, *args, capture=False):
        raise AvcError("tofu plan failed (1)")

    monkeypatch.setattr(cloud, "tofu", tofu)
    with pytest.raises(AvcError, match="/publicCloud/project/<project>/"):
        cloud.make_plan(ctx, minio_site({"ovh": {"source": "ovh/ovh"}}))


def test_the_state_is_encrypted_or_nothing_runs():
    hcl = cloud.encryption("0123456789abcdef" * 4)
    assert 'passphrase = "0123456789abcdef' in hcl
    # Both the state and a saved plan, and never in the clear.
    assert hcl.count("enforced = true") == 2
    for bad in ("short", 'has"quote-0123456789abcdef', "has\nnewline-0123456789abcdef"):
        with pytest.raises(AvcError, match="refusing"):
            cloud.encryption(bad)


def test_init_follows_the_providers_nix_supplies_not_an_old_lock(tmp_path, monkeypatch):
    # What a run before the library's nixpkgs moved leaves behind: a lock that names a
    # provider version the store no longer has, so a plain `tofu init` fails.
    (tmp_path / cloud.LOCK).write_text('provider "registry.opentofu.org/ovh/ovh" {\n  version = "2.22.0"\n}\n')
    calls = []

    def run(argv, cwd, env, text, capture_output):
        calls.append((argv, (cwd / cloud.LOCK).exists()))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    cloud.init(tmp_path, {})
    # Gone before tofu ran, so init writes it again from the plugins in the store.
    assert calls == [(["tofu", "init", "-input=false"], False)]
    # And with none there at all, init runs just the same.
    cloud.init(tmp_path, {})
    assert len(calls) == 2


def test_a_tunnels_credentials_are_what_cloudflared_reads():
    assert json.loads(cloud.credentials_file("acct", "tid", "c2VjcmV0")) == {
        "AccountTag": "acct",
        "TunnelID": "tid",
        "TunnelSecret": "c2VjcmV0",
    }


def test_a_tunnel_id_goes_into_the_apps_json_beside_what_is_there(tmp_path):
    (tmp_path / "apps").mkdir()
    (tmp_path / "apps" / "shop.json").write_text(json.dumps({"resources": {"cpu": 500}, "tunnel": {"default": "http_status:404"}}))
    cloud.set_tunnel_id(tmp_path, "shop", "tid-1")
    assert json.loads((tmp_path / "apps" / "shop.json").read_text()) == {
        "resources": {"cpu": 500},
        "tunnel": {"default": "http_status:404", "id": "tid-1"},
    }
    cloud.set_tunnel_id(tmp_path, "new", "tid-2")
    assert json.loads((tmp_path / "apps" / "new.json").read_text()) == {"tunnel": {"id": "tid-2"}}


def writeback():
    return {
        "writeback": {
            "machine": "node1",
            "unmanagedHosts": [],
            "vars": {"s3_juicefs_access_key": "ovh-s3/access-key", "s3_juicefs_secret_key": "ovh-s3/secret-key"},
            "tunnels": {
                "shop": {"output": "tunnel_shop", "known": False, "accountId": "acct", "credentials": "shop-cf/cloudflared"},
                "old": {"output": "tunnel_old", "known": True, "accountId": "acct", "credentials": "old-cf/cloudflared"},
            },
        }
    }


OUTPUTS = {
    "s3_juicefs_access_key": {"value": "AK"},
    "s3_juicefs_secret_key": {"value": "SK-new"},
    "tunnel_shop": {"value": {"id": "tid-shop", "secret": "c2hvcA=="}},
    # Not this tunnel's secret: it was made by hand, and adopted.
    "tunnel_old": {"value": {"id": "tid-old", "secret": "bm90LWl0cw=="}},
}


def test_what_the_providers_issue_goes_where_the_site_reads_it(ctx, monkeypatch):
    (ctx.root / "apps").mkdir(exist_ok=True)
    have = {"ovh-s3/access-key": "AK\n", "ovh-s3/secret-key": "SK-old\n"}
    ran, written = [], {}

    def run(cmd, cwd=None, check=True, **kw):
        ran.append(list(cmd))

        class P:
            returncode = 0
            stdout = ""

        return P()

    def get_value(root, machine, var_id):
        if var_id not in have:
            raise AvcError(f"{var_id} has no value")
        return have[var_id]

    rekeyed = []
    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(secretstore, "get_value", get_value)
    monkeypatch.setattr(secretstore, "set_value", lambda root, machine, var_id, value: written.__setitem__(var_id, (machine, value)))
    monkeypatch.setattr(secretstore, "rekey", lambda root: rekeyed.append(sorted(written)))
    done = cloud.write_back(ctx, writeback(), OUTPUTS)
    # Once, after everything was written: the nodes are given the new values.
    assert rekeyed == [["ovh-s3/secret-key", "shop-cf/cloudflared"]]

    # The new tunnel: its id where the app is declared, staged so that the flake's
    # evaluation sees the app's credentials generator, then the credentials.
    assert json.loads((ctx.root / "apps" / "shop.json").read_text()) == {"tunnel": {"id": "tid-shop"}}
    assert ["git", "add", "--", "apps/shop.json"] in ran
    assert json.loads(written["shop-cf/cloudflared"][1])["TunnelSecret"] == "c2hvcA=="
    # The adopted one keeps its own: nothing of it is written.
    assert "old-cf/cloudflared" not in written and not (ctx.root / "apps" / "old.json").exists()
    # A key pair is written when it differs, and left alone when it does not.
    assert written["ovh-s3/secret-key"] == ("node1", "SK-new")
    assert "ovh-s3/access-key" not in written
    assert len(done) == 2


def test_no_provider_is_said_plainly(ctx, monkeypatch):
    monkeypatch.setattr(proc, "out", lambda *a, **k: json.dumps({"enabled": False}))
    with pytest.raises(AvcError, match="topology.cloud"):
        cloud.load(ctx)


def minio_site(providers):
    return {
        "config": {"terraform": {"required_providers": providers}},
        "writeback": {"machine": "node1", "unmanagedHosts": [], "vars": {}, "tunnels": {}},
    }


def test_the_minio_account_reaches_tofu_in_its_environment_only(ctx, monkeypatch):
    values = {
        "cloud-state/passphrase": "0123456789abcdef" * 4,
        "cloud-minio/access-key": "operator\n",
        "cloud-minio/secret-key": "operator-secret\n",
        "cloudflare/provision-token": "token\n",
    }
    monkeypatch.setattr(secretstore, "get_value", lambda root, machine, var_id: values[var_id])
    env = cloud.environment(ctx, minio_site({"minio": {"source": "aminueza/minio"}}))
    assert env["MINIO_USER"] == "operator" and env["MINIO_PASSWORD"] == "operator-secret"
    # Without cloud.minio nothing of it is read, or asked for.
    env = cloud.environment(ctx, minio_site({"cloudflare": {"source": "cloudflare/cloudflare"}}))
    assert "MINIO_USER" not in env and "MINIO_PASSWORD" not in env


def test_a_minio_account_without_admin_rights_is_named(ctx, monkeypatch):
    site = minio_site({"minio": {"source": "aminueza/minio"}})
    monkeypatch.setattr(cloud, "environment", lambda ctx, c: {})
    monkeypatch.setattr(cloud, "init", lambda d, env: None)

    def tofu(d, env, *args, capture=False):
        raise AvcError("tofu plan failed (1)")

    monkeypatch.setattr(cloud, "tofu", tofu)
    with pytest.raises(AvcError, match="consoleAdmin"):
        cloud.make_plan(ctx, site)
    # Another provider's failure is its own.
    with pytest.raises(AvcError) as e:
        cloud.make_plan(ctx, minio_site({"ovh": {"source": "ovh/ovh"}}))
    assert "consoleAdmin" not in str(e.value)


def test_a_secret_the_state_does_not_hold_is_not_written(ctx, monkeypatch):
    # A MinIO user brought in with `tofu import` has no secret in the state: the nodes'
    # key stays what it was rather than becoming empty.
    site = minio_site({"minio": {"source": "aminueza/minio"}})
    site["writeback"]["vars"] = {
        "minio_backup_access_key": "backup-target/access-key",
        "minio_backup_secret_key": "backup-target/secret-key",
    }
    written = {}
    monkeypatch.setattr(secretstore, "get_value", lambda root, machine, var_id: "old\n")
    monkeypatch.setattr(secretstore, "set_value", lambda root, machine, var_id, value: written.__setitem__(var_id, value))
    monkeypatch.setattr(secretstore, "rekey", lambda root: None)
    outputs = {"minio_backup_access_key": {"value": "site-backup"}, "minio_backup_secret_key": {"value": ""}}
    cloud.write_back(ctx, site, outputs)
    assert written == {"backup-target/access-key": "site-backup"}
