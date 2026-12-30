"""The OVH buckets' move from ovh_cloud_project_storage to ovh_cloud_storage_object_bucket,
planned by the real OpenTofu and OVH provider against a stand-in for the OVH API.

    python3 cloud-ovh-migration.py <main.tf.json>     # tofu on PATH, with the OVH provider

The configuration is lib/cloud.nix's for a site whose topology names OVH and nothing
else. Three states are planned against it, each with the provider talking to a local
HTTP server that answers what the OVH API would, from the buckets the configuration
names:

  migrate   the state an earlier release of the library left: every bucket and
            lifecycle under the legacy types, with the users, key pairs and policies.
            The plan must import every bucket under its new address, forget every
            legacy address, make the lifecycles again (the same rule, put in place of
            itself), and change, replace and destroy nothing. The buckets at the
            stand-in differ in what the library never set (encryption, owner, tags, an
            unversioned bucket's versioning), and none of that may be a change.
  new       an empty state and a project with no bucket: everything is made, nothing
            imported or forgotten.
  migrated  the state the first plan's apply leaves: nothing at all to do, so the
            import and `removed` blocks, which stay in the configuration, are no-ops.

No plan may write to the API: the stand-in answers every request that is not a read
(the key pair's secret, which the provider reads with a POST, is the one exception)
with an error and records it, and the run fails on any.

Nothing here reaches the network: the stand-in is on 127.0.0.1, and `tofu apply` is
never run.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

config = json.loads(Path(sys.argv[1]).read_text())
resources = config["resource"]
BUCKETS = resources["ovh_cloud_storage_object_bucket"]
LIFECYCLES = resources.get("ovh_cloud_storage_object_bucket_lifecycle", {})
POLICIES = resources["ovh_cloud_project_user_s3_policy"]
USERS = resources["ovh_cloud_project_user"]
PROJECT = next(iter(BUCKETS.values()))["service_name"]
REGION = next(iter(BUCKETS.values()))["region"]
KEYS = sorted(BUCKETS)

failures: list[str] = []


def check(what: str, ok: bool, detail: object = "") -> None:
    print(("ok   " if ok else "FAIL ") + what + ("" if ok else f": {detail}"))
    if not ok:
        failures.append(what)


# What the stand-in holds for each bucket: what the library sets, and what it never
# did, varied from bucket to bucket the ways a real project's could be.
def target_spec(i: int, k: str) -> dict:
    b = BUCKETS[k]
    spec: dict = {"name": b["name"], "location": {"region": REGION}, "objectLock": {"status": "DISABLED"}}
    if k in LIFECYCLES:
        spec["versioning"] = {"status": "ENABLED"}
    elif i % 3 == 0:
        spec["versioning"] = {"status": "DISABLED"}
    if i % 2 == 0:
        spec["encryption"] = {"algorithm": "AES256"}
    elif i % 4 == 1:
        spec["encryption"] = {"algorithm": "PLAINTEXT"}
    if i % 3 == 1:
        spec["ownerUserId"] = str(4000 + i)
    if i % 5 == 2:
        spec["tags"] = {"made-by": "hand"}
    return spec


def bucket_id(k: str) -> str:
    return f"{REGION}_{BUCKETS[k]['name']}"


def api_bucket(i: int, k: str) -> dict:
    spec = target_spec(i, k)
    current = {key: v for key, v in spec.items()} | {"virtualHost": f"{spec['name']}.s3.example.net", "objectsCount": 7, "objectsSize": 4096}
    return {
        "id": bucket_id(k),
        "checksum": f"sum-{k}",
        "createdAt": "2026-01-01T00:00:00Z",
        "updatedAt": "2026-01-01T00:00:00Z",
        "resourceStatus": "READY",
        "targetSpec": spec,
        "currentState": current,
    }


def user_id(k: str) -> str:
    return str(100 + KEYS.index(k))


def access_key(k: str) -> str:
    return f"AK{KEYS.index(k):04d}"


OPENRC = (
    "export OS_AUTH_URL=https://auth.example.net/v3\n"
    "export OS_TENANT_ID=0000\nexport OS_TENANT_NAME=0000\nexport OS_USERNAME=user{uid}\n"
)

LIFECYCLE_RULE = {
    "id": "expire-hidden-versions",
    "status": "ENABLED",
    "noncurrentVersionExpiration": {"noncurrentDays": 30},
    "abortIncompleteMultipartUpload": {"daysAfterInitiation": 7},
}


class Fake:
    def __init__(self, live: list[str]):
        self.live = {k: api_bucket(KEYS.index(k), k) for k in live}
        self.writes: list[str] = []
        self.unknown: list[str] = []


def handler(fake: Fake):
    p = re.escape(PROJECT)
    routes_get = [
        (r"/1\.0/auth/time", lambda m: int(time.time())),
        (r"/1\.0/auth/details", lambda m: {"method": "account", "account": "xx0000-ovh"}),
        (rf"/v2/publicCloud/project/{p}/storage/object/bucket", lambda m: list(fake.live.values())),
        (rf"/v2/publicCloud/project/{p}/storage/object/bucket/([^/]+)", lambda m: next((b for b in fake.live.values() if b["id"] == m[1]), None)),
        (rf"/v2/publicCloud/project/{p}/storage/object/bucket/([^/]+)/lifecycle", lambda m: {"rules": [LIFECYCLE_RULE]}),
        (rf"/1\.0/cloud/project/{p}/region/[^/]+/storage/([^/?]+)", lambda m: {"name": m[1], "region": REGION, "objects": []}),
        (rf"/1\.0/cloud/project/{p}/region/[^/]+/storage/([^/]+)/lifecycle", lambda m: {"rules": [LIFECYCLE_RULE | {"status": "enabled"}]}),
        (rf"/1\.0/cloud/project/{p}/user/(\d+)", lambda m: user(m[1])),
        (rf"/1\.0/cloud/project/{p}/user/(\d+)/openrc", lambda m: {"content": OPENRC.format(uid=m[1])}),
        (rf"/1\.0/cloud/project/{p}/user/(\d+)/policy", lambda m: {"policy": POLICIES[key_of(m[1])]["policy"]}),
    ]

    def key_of(uid: str) -> str:
        return KEYS[int(uid) - 100]

    def user(uid: str):
        k = key_of(uid)
        return {
            "id": int(uid),
            "username": f"user-{uid}",
            "description": USERS[k]["description"],
            "status": "ok",
            "creationDate": "2026-01-01T00:00:00Z",
            "roles": [{"id": "1", "name": "objectstore_operator", "description": "", "permissions": []}],
        }

    class H(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def answer(self, code: int, body: object) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.split("?")[0]
            for pattern, fn in routes_get:
                m = re.fullmatch(pattern, path)
                if m:
                    body = fn(m)
                    if body is None:
                        return self.answer(404, {"message": "not found", "class": "Client::NotFound"})
                    return self.answer(200, body)
            fake.unknown.append(f"GET {self.path}")
            self.answer(404, {"message": "not found", "class": "Client::NotFound"})

        def do_POST(self):
            m = re.fullmatch(rf"/1\.0/cloud/project/{p}/user/(\d+)/s3Credentials/([^/]+)/secret", self.path)
            if m:
                return self.answer(200, {"secret": f"SK-{m[2]}"})
            self.write()

        def write(self):
            fake.writes.append(f"{self.command} {self.path}")
            self.answer(500, {"message": "the stand-in takes no writes", "class": "Server::InternalServerError"})

        do_PUT = do_DELETE = write

    return H


# ── The states ───────────────────────────────────────────────────────────────
PROVIDER = 'provider["registry.opentofu.org/ovh/ovh"]'


def instance(type_: str, name: str, attrs: dict) -> dict:
    return {"mode": "managed", "type": type_, "name": name, "provider": PROVIDER, "instances": [{"schema_version": 0, "attributes": attrs}]}


def keys_and_users() -> list[dict]:
    out = []
    for k in KEYS:
        out.append(instance("ovh_cloud_project_user", k, {
            "id": user_id(k), "service_name": PROJECT, "description": USERS[k]["description"],
            "role_name": "objectstore_operator", "username": f"user-{user_id(k)}", "status": "ok",
        }))
        out.append(instance("ovh_cloud_project_user_s3_credential", k, {
            "id": access_key(k), "service_name": PROJECT, "user_id": user_id(k),
            "access_key_id": access_key(k), "secret_access_key": f"SK-{access_key(k)}",
        }))
        out.append(instance("ovh_cloud_project_user_s3_policy", k, {
            "id": f"{PROJECT}/{user_id(k)}", "service_name": PROJECT, "user_id": user_id(k), "policy": POLICIES[k]["policy"],
        }))
    return out


def legacy_state() -> list[dict]:
    out = keys_and_users()
    for k in KEYS:
        name = BUCKETS[k]["name"]
        out.append(instance("ovh_cloud_project_storage", k, {
            "id": f"{PROJECT}/{REGION}/{name}", "service_name": PROJECT, "region_name": REGION, "name": name,
        }))
    for k in LIFECYCLES:
        out.append(instance("ovh_cloud_project_storage_object_bucket_lifecycle_configuration", k, {
            "id": f"{PROJECT}/{REGION}/{BUCKETS[k]['name']}", "service_name": PROJECT, "region_name": REGION,
            "container_name": BUCKETS[k]["name"],
        }))
    return out


def migrated_state() -> list[dict]:
    out = keys_and_users()
    for i, k in enumerate(KEYS):
        spec = target_spec(i, k)
        out.append(instance("ovh_cloud_storage_object_bucket", k, {
            "id": bucket_id(k), "service_name": PROJECT, "region": REGION, "name": BUCKETS[k]["name"],
            "owner_user_id": spec.get("ownerUserId"), "encryption": spec.get("encryption"),
            "versioning": spec.get("versioning"), "tags": spec.get("tags"), "checksum": f"sum-{k}",
        }))
    for k in LIFECYCLES:
        out.append(instance("ovh_cloud_storage_object_bucket_lifecycle", k, {
            "id": bucket_id(k), "service_name": PROJECT, "bucket_id": bucket_id(k),
            "rules": LIFECYCLES[k]["rules"],
        }))
    return out


def plan(name: str, state: list[dict], live: list[str]) -> tuple[dict, str, Fake]:
    fake = Fake(live)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler(fake))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    work = Path(tempfile.mkdtemp(prefix=f"plan-{name}-"))
    cfg = json.loads(json.dumps(config))
    cfg["provider"]["ovh"]["endpoint"] = f"http://127.0.0.1:{server.server_port}/1.0"
    (work / "main.tf.json").write_text(json.dumps(cfg, indent=2))
    if state:
        (work / "terraform.tfstate").write_text(json.dumps({
            "version": 4, "terraform_version": "1.13.0", "serial": 1,
            "lineage": "00000000-0000-4000-8000-000000000000", "outputs": {}, "resources": state,
        }))
    env = dict(os.environ, HOME=str(work), TF_IN_AUTOMATION="1", TF_INPUT="0",
               OVH_APPLICATION_KEY="fixture", OVH_APPLICATION_SECRET="fixture", OVH_CONSUMER_KEY="fixture")

    def tofu(*args: str) -> str:
        p = subprocess.run(["tofu", *args], cwd=work, env=env, text=True, capture_output=True, check=False)
        if p.returncode != 0:
            sys.exit(f"tofu {args[0]} ({name}) failed:\n{p.stdout}\n{p.stderr}\nunanswered: {fake.unknown}\nwrites: {fake.writes}")
        return p.stdout

    tofu("init", "-input=false")
    text = tofu("plan", "-input=false", "-no-color", "-out=plan.bin")
    shown = json.loads(tofu("show", "-json", "plan.bin"))
    server.shutdown()
    return shown, text, fake


def by_action(shown: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for rc in shown.get("resource_changes", []):
        actions = rc["change"]["actions"]
        verb = "replace" if set(actions) == {"delete", "create"} else actions[0]
        out.setdefault(verb, []).append(rc["address"])
        if rc["change"].get("importing"):
            out.setdefault("import", []).append(rc["address"])
    return {k: sorted(v) for k, v in out.items()}


def addresses(type_: str, keys) -> list[str]:
    return sorted(f"{type_}.{k}" for k in keys)


def no_api_writes(name: str, fake: Fake) -> None:
    check(f"{name}: the plan wrote nothing to the API", not fake.writes, fake.writes)


# ── migrate ──────────────────────────────────────────────────────────────────
shown, text, fake = plan("migrate", legacy_state(), KEYS)
ch = by_action(shown)
check("migrate: every bucket is imported under its new address", ch.get("import") == addresses("ovh_cloud_storage_object_bucket", KEYS), ch)
check("migrate: and nothing is changed on it", sorted(a for a in ch.get("no-op", []) if a.startswith("ovh_cloud_storage_object_bucket.")) == addresses("ovh_cloud_storage_object_bucket", KEYS), ch)
check(
    "migrate: every legacy bucket and lifecycle is forgotten, not destroyed",
    ch.get("forget") == sorted(addresses("ovh_cloud_project_storage", KEYS) + addresses("ovh_cloud_project_storage_object_bucket_lifecycle_configuration", LIFECYCLES)),
    ch,
)
check("migrate: the lifecycles are put again under the new type, and nothing else is made", ch.get("create", []) == addresses("ovh_cloud_storage_object_bucket_lifecycle", LIFECYCLES), ch)
check("migrate: nothing is updated, replaced or destroyed", not (ch.get("update") or ch.get("replace") or ch.get("delete")), ch)
check(
    "migrate: no user, key pair or policy changes",
    all(a in ch.get("no-op", []) for t in ("ovh_cloud_project_user", "ovh_cloud_project_user_s3_credential", "ovh_cloud_project_user_s3_policy") for a in addresses(t, KEYS)),
    ch,
)
summary = re.search(r"Plan: .*", text)
check("migrate: OpenTofu's own summary says 0 to destroy", bool(summary) and "0 to change, 0 to destroy" in summary[0], summary and summary[0])
check("migrate: nothing deprecated left, neither a resource nor a value read", "deprecated" not in text.lower(), re.findall(r"with (\S+),|(attribute \S+ is derived)", text)[:3])
no_api_writes("migrate", fake)

# ── new ──────────────────────────────────────────────────────────────────────
shown, text, fake = plan("new", [], [])
ch = by_action(shown)
check("new: every bucket is made", addresses("ovh_cloud_storage_object_bucket", KEYS) == sorted(a for a in ch.get("create", []) if a.startswith("ovh_cloud_storage_object_bucket.")), ch)
check("new: nothing is imported or forgotten", not (ch.get("import") or ch.get("forget")), ch)
check("new: nothing is destroyed", not (ch.get("delete") or ch.get("replace")), ch)
made = {rc["address"]: rc["change"]["after"] for rc in shown["resource_changes"]}
check(
    "new: a new bucket sets nothing the library never set",
    all(made[a].get(f) is None for a in addresses("ovh_cloud_storage_object_bucket", KEYS) for f in ("encryption", "owner_user_id", "tags")),
    {a: {f: made[a].get(f) for f in ("encryption", "owner_user_id", "tags")} for a in addresses("ovh_cloud_storage_object_bucket", KEYS)},
)
check(
    "new: and a versioned one is versioned",
    all(made[f"ovh_cloud_storage_object_bucket.{k}"]["versioning"] == {"status": "ENABLED"} for k in LIFECYCLES),
    {k: made[f"ovh_cloud_storage_object_bucket.{k}"]["versioning"] for k in LIFECYCLES},
)
no_api_writes("new", fake)

# ── migrated ─────────────────────────────────────────────────────────────────
shown, text, fake = plan("migrated", migrated_state(), KEYS)
ch = by_action(shown)
check("migrated: the next plan has nothing to do", set(ch) <= {"no-op"}, ch)
no_api_writes("migrated", fake)

if failures:
    sys.exit(f"{len(failures)} FAILED")
print("all passed")
