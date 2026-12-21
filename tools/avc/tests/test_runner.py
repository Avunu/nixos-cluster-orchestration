"""The generator runner, for real: scripts run, age encrypts and decrypts, files land.

The master key here is a plain age key in a file, where a site's is a YubiKey; node1's
recipient is a plain age key too, where a node's is its TPM's. Everything else is what an
operator's machine does: the export is the shape `nix eval --json .#clusterSecrets` gives
(modules/secrets.nix), and each script is a file, as a built `finalScript` is.
"""

from __future__ import annotations

import base64
import dataclasses
import os
import re
import shutil
import sys
import subprocess
import tempfile
from pathlib import Path

import pytest

from avc import actions, ui
from avc.context import Ctx
from avc.core import secretstore
from avc.core.secretstore import Store
from avc.errors import AvcError
from avc.flows import secrets as secrets_flow

BASH = shutil.which("bash") or "/bin/sh"
TOKEN = "tok-PLAINTEXT-7f3a"
CREDENTIALS = '{"TunnelSecret": "PLAINTEXT-multi"}\n'


def _bwrap_works() -> bool:
    if shutil.which("bwrap") is None:
        return False
    probe = ["bwrap", "--unshare-all", "--ro-bind", "/nix/store", "/nix/store", "--dev", "/dev", "--proc", "/proc", "--", BASH, "-c", "exit 0"]
    return subprocess.run(probe, capture_output=True).returncode == 0


BWRAP = _bwrap_works()


@pytest.fixture(autouse=True)
def sandbox(monkeypatch):
    """bubblewrap where this machine can make a user namespace (a Nix build's sandbox
    may not let it); the same run without it otherwise."""
    if not BWRAP:
        monkeypatch.setenv(secretstore.SANDBOX_ENV, "none")
    secretstore.forget()
    yield
    secretstore.forget()


@pytest.fixture
def scratch(monkeypatch):
    """The tmpfs the generators run on, in a directory of its own, so that what a run
    leaves behind can be listed."""
    d = Path(tempfile.mkdtemp(prefix="avc-test-", dir=secretstore.runtime_dir()))
    monkeypatch.setattr(secretstore, "runtime_dir", lambda: d)
    yield d
    shutil.rmtree(d, ignore_errors=True)


def keygen(path: Path) -> str:
    """A classical X25519 key, which age 1.4's age-keygen no longer makes by default."""
    subprocess.run(["age-keygen", "-pq=false", "-o", str(path)], check=True, capture_output=True)
    return subprocess.run(["age-keygen", "-y", str(path)], check=True, capture_output=True, text=True).stdout.strip()


SCRIPTS = {
    # A key nothing is given, and its public half.
    "ca": 'head -c 16 /dev/urandom | od -An -tx1 | tr -d " \\n" > "$out/key"\necho "cert-of-$(sha256sum < "$out/key" | cut -c1-16)" > "$out/cert"',
    # Reads both through $in.
    "tls": 'echo "signed-by:$(cat "$in/ca/key"):$(cat "$in/ca/cert")" > "$out/key"',
    # What modules/secrets.nix puts before a script for a persisted prompt, then the script.
    "token": 'cat "$prompts/token" > "$out/token"\necho "note=$(cat "$prompts/note")" > "$out/derived"',
    "tunnel": 'cat "$prompts/cloudflared" > "$out/cloudflared"',
    "mesh": 'head -c 8 /dev/urandom | od -An -tx1 | tr -d " \\n" > "$out/private"\necho "pub-of-$(cat "$out/private")" > "$out/public"',
    "luks": 'head -c 8 /dev/urandom | od -An -tx1 | tr -d " \\n" > "$out/passphrase"',
}


def write_script(root: Path, name: str, body: str) -> str:
    d = root / "scripts"
    d.mkdir(exist_ok=True)
    f = d / name
    f.write_text(f"#!{BASH}\nset -euo pipefail\nPATH={os.environ['PATH']}\n{body}\n")
    f.chmod(0o755)
    return str(f)


def declare(root: Path, machine: str, name: str, files: dict, share=False, prompts=None, deps=(), validation=None, body=None) -> dict:
    rel = "shared" if share else f"per-machine/{machine}"
    return {
        "share": share,
        "dependencies": list(deps),
        "validationHash": validation,
        "validationStoredAs": f"secrets/{rel}/{name}/.validation-hash",
        "script": write_script(root, name, body or SCRIPTS[name]),
        "scriptDrv": "",
        "runtimeInputs": [],
        "prompts": prompts or {},
        "files": {
            n: {
                "secret": f.get("secret", True),
                "deploy": f.get("deploy", True),
                "neededFor": f.get("neededFor", "services"),
                "storedAs": f"secrets/{rel}/{name}/{n}" + (".age" if f.get("secret", True) else ""),
                "path": (
                    f"/run/partitioning-secrets/{rel}/{name}/{n}"
                    if f.get("neededFor") == "partitioning"
                    else f"/run/secrets/{rel}/{name}/{n}"
                ),
            }
            for n, f in files.items()
        },
    }


SEALED = "/var/lib/cluster-secrets/identity.cred"
TOOLS = "/nix/store/node-age"


def machine_export(root: Path, machine: str, identities: list, mesh_hash="h1", extra=None) -> dict:
    gens = {
        "ca": declare(root, machine, "ca", {"key": {"deploy": False}, "cert": {"secret": False}}, share=True),
        "tls": declare(root, machine, "tls", {"key": {}}, deps=["ca"]),
        "token": declare(
            root, machine, "token", {"token": {}, "derived": {}}, share=True,
            prompts={"token": {"description": "the issued token", "type": "hidden", "persist": True},
                     "note": {"description": "a note", "type": "line", "persist": False}},
        ),
        "tunnel": declare(
            root, machine, "tunnel", {"cloudflared": {}}, share=True,
            prompts={"cloudflared": {"description": "credentials JSON", "type": "multiline-hidden", "persist": True}},
        ),
        "mesh": declare(root, machine, "mesh", {"private": {}, "public": {"secret": False}}, validation=mesh_hash),
        "luks": declare(root, machine, "luks", {"passphrase": {"neededFor": "partitioning"}}),
    }
    gens.update(extra or {})
    return {
        "machine": machine,
        "recipient": None,
        "recipientStoredAs": f"secrets/recipients/{machine}.pub",
        "identityStoredAs": f"secrets/identities/{machine}.age",
        "identityPath": "/var/lib/cluster-secrets/identity.txt",
        "sealedIdentityPath": SEALED,
        "masterIdentities": identities,
        "extraRecipients": [],
        "generators": gens,
    }


@dataclasses.dataclass
class Site:
    root: Path
    master: Path
    master_pub: str
    node_key: Path
    node_pub: str

    def export(self, **kw) -> dict:
        identities = kw.pop("identities", [{"identity": str(self.master), "pubkey": self.master_pub}])
        return {m: machine_export(self.root, m, identities, **kw) for m in ("node1", "node2")}

    def store(self, **kw) -> Store:
        return Store(self.root, self.export(**kw))

    def plain(self, rel: str, key: Path | None = None) -> str:
        return subprocess.run(["age", "-d", "-i", str(key or self.master), str(self.root / rel)], check=True, capture_output=True, text=True).stdout

    def snapshot(self) -> dict[str, bytes]:
        d = self.root / "secrets"
        return {str(p.relative_to(d)): p.read_bytes() for p in sorted(d.rglob("*")) if p.is_file()}


@pytest.fixture
def site(tmp_path, scratch) -> Site:
    root = tmp_path / "site"
    keys = tmp_path / "keys"
    (root / "secrets" / "recipients").mkdir(parents=True)
    keys.mkdir()
    master_pub = keygen(keys / "master.txt")
    node_pub = keygen(keys / "node1.txt")
    # node1 is installed: it has a recipient. node2 is a placeholder.
    (root / "secrets" / "recipients" / "node1.pub").write_text(node_pub + "\n")
    return Site(root, keys / "master.txt", master_pub, keys / "node1.txt", node_pub)


# token/note, token/token, tunnel/cloudflared: in the order asked.
ANSWERS = ["hello", TOKEN, CREDENTIALS]


def provision(store: Store) -> list[str]:
    plan = store.plan(None, reference="node1")
    with ui.scripted(ANSWERS):
        return store.run(plan)


def decryptions(store: Store, monkeypatch) -> list[str]:
    """The files the master identity is asked to decrypt from here on: each is a touch."""
    seen: list[str] = []
    real = store._age

    def counted(args, data, what):
        if args[0] == "-d":
            seen.append(Path(args[-1]).name)
        return real(args, data, what)

    monkeypatch.setattr(store, "_age", counted)
    return seen


# ── a fresh site ─────────────────────────────────────────────────────────────


def test_the_order_is_the_dependencies_and_a_shared_generator_is_one_unit(site):
    plan = site.store().plan(None, reference="node1")
    labels = [u.label for u in plan]
    # Shared ones once, not once per node; per-machine ones on each.
    assert sorted(labels) == sorted(
        ["ca", "token", "tunnel", *(f"{m}:{g}" for m in ("node1", "node2") for g in ("tls", "mesh", "luks"))]
    )
    assert labels.index("ca") < labels.index("node1:tls") and labels.index("ca") < labels.index("node2:tls")


def test_a_fresh_site_is_generated_encrypted_and_never_decrypted(site, scratch, monkeypatch):
    store = site.store()
    touches = decryptions(store, monkeypatch)
    written = provision(store)
    assert "secrets/shared/ca/key.age" in written and "secrets/per-machine/node2/tls/key.age" in written

    # Secrets are age files to the master key; public files are as the script wrote them.
    for rel in written:
        data = (site.root / rel).read_bytes()
        assert data.startswith(b"age-encryption.org/v1") == rel.endswith(".age"), rel
    ca_key = site.plain("secrets/shared/ca/key.age")
    assert len(ca_key) == 32
    cert = (site.root / "secrets/shared/ca/cert").read_text()
    assert cert.startswith("cert-of-") and len(cert) == 25

    # $in: a secret and a public file of the dependency, and the one CA for both nodes.
    for m in ("node1", "node2"):
        assert site.plain(f"secrets/per-machine/{m}/tls/key.age") == f"signed-by:{ca_key}:{cert}"
    # Each node its own.
    assert site.plain("secrets/per-machine/node1/mesh/private.age") != site.plain("secrets/per-machine/node2/mesh/private.age")

    # What the files were made from, and who they are encrypted to.
    assert (site.root / "secrets/per-machine/node1/mesh/.validation-hash").read_text() == "h1\n"
    assert not (site.root / "secrets/shared/ca/.validation-hash").exists()
    assert (site.root / "secrets/.master-recipients").read_text() == site.master_pub + "\n"

    # Nothing was decrypted: every input of this run was made in it.
    assert touches == []
    # Nothing is left on the tmpfs, and no plaintext is in the repository.
    assert list(scratch.iterdir()) == []
    everything = b"".join(p.read_bytes() for p in site.root.rglob("*") if p.is_file() and "scripts" not in p.parts)
    for secret in (ca_key, TOKEN, "PLAINTEXT-multi", site.plain("secrets/per-machine/node1/luks/passphrase.age")):
        assert secret.encode() not in everything

    # And then there is nothing to do.
    assert store.plan(None) == []
    assert all(store.status(m).clean for m in ("node1", "node2"))


def test_prompts_are_asked_by_type_and_a_persisted_one_is_its_file(site, monkeypatch):
    store = site.store()
    asked = []

    def ask(label, p):
        asked.append((label, p.name, p.type, p.persist))
        return {"token": TOKEN, "note": "hello", "cloudflared": CREDENTIALS}[p.name]

    store.run(store.plan(None, reference="node1"), ask=ask)
    assert asked == [
        ("token", "note", "line", False),
        ("token", "token", "hidden", True),
        ("tunnel", "cloudflared", "multiline-hidden", True),
    ]
    assert site.plain("secrets/shared/token/token.age") == TOKEN  # the bytes typed, no newline added
    assert site.plain("secrets/shared/token/derived.age") == "note=hello\n"
    assert site.plain("secrets/shared/tunnel/cloudflared.age") == CREDENTIALS
    # A prompt that is not persisted is nowhere but in what the script made of it.
    assert not (site.root / "secrets/shared/token/note.age").exists()

    # Through the terminal's own prompts: hidden, a line, and several hidden lines.
    kinds = []
    monkeypatch.setattr(ui, "secret", lambda q: kinds.append("secret") or "x")
    monkeypatch.setattr(ui, "text", lambda q, **k: kinds.append("text") or "x")
    monkeypatch.setattr(ui, "multiline", lambda q, hidden=False: kinds.append(f"multiline hidden={hidden}") or "x")
    for unit in store.plan([("node1", "token"), ("node1", "tunnel")], regenerate=True):
        for p in unit.gen.prompts:
            secretstore.ask_prompt(unit.label, p)
    assert kinds == ["text", "secret", "multiline hidden=True"]


# ── making again ─────────────────────────────────────────────────────────────


def test_a_changed_validation_hash_makes_the_generator_again(site):
    provision(site.store())
    before = site.plain("secrets/per-machine/node1/mesh/private.age")
    tls = site.plain("secrets/per-machine/node1/tls/key.age")

    store = site.store(mesh_hash="h2")
    assert store.status("node1").outdated == ["mesh"]
    plan = store.plan(None)
    assert [u.label for u in plan] == ["node1:mesh", "node2:mesh"]
    store.run(plan)
    assert site.plain("secrets/per-machine/node1/mesh/private.age") != before
    assert (site.root / "secrets/per-machine/node1/mesh/.validation-hash").read_text() == "h2\n"
    assert site.plain("secrets/per-machine/node1/tls/key.age") == tls
    assert store.plan(None) == []


def test_files_with_no_record_of_what_they_were_made_from_are_not_called_current(site):
    provision(site.store())
    (site.root / "secrets/per-machine/node1/mesh/.validation-hash").unlink()
    assert site.store().status("node1").outdated == ["mesh"]


def test_what_reads_a_regenerated_generator_is_regenerated_with_it(site, monkeypatch):
    provision(site.store())
    store = site.store()
    touches = decryptions(store, monkeypatch)
    plan = store.plan([("node1", "ca")], regenerate=True)
    assert [u.label for u in plan] == ["ca", "node1:tls", "node2:tls"]
    store.run(plan)
    ca_key = site.plain("secrets/shared/ca/key.age")
    assert site.plain("secrets/per-machine/node2/tls/key.age") == f"signed-by:{ca_key}:{(site.root / 'secrets/shared/ca/cert').read_text()}"
    # The new CA went to both from this run, not from the repository.
    assert touches == []


def test_an_input_from_the_repository_is_decrypted_once_for_every_generator_that_reads_it(site, monkeypatch):
    provision(site.store())
    store = site.store()
    touches = decryptions(store, monkeypatch)
    store.run(store.plan([("node1", "tls"), ("node2", "tls")], regenerate=True))
    assert touches == ["key.age"]
    # A target that needs nothing is not run without `regenerate`.
    assert store.plan([("node1", "tls")]) == []


def test_a_generator_that_reads_one_never_generated_is_refused(site):
    store = site.store()
    with pytest.raises(AvcError, match="ca/cert is needed as an input and has not been generated"):
        # Not through plan(): that would have put the CA first.
        store.run([u for u in store.plan(None) if u.label == "node1:tls"])
    assert site.snapshot() == {"recipients/node1.pub": site.node_pub.encode() + b"\n"}


# ── a run that fails ─────────────────────────────────────────────────────────

BROKEN = {
    "fails": ('echo -n half-a-PLAINTEXT-secret > "$out/a"\necho "it broke" >&2\nexit 3', "generator node1:broken failed \\(3\\)"),
    "missing": ('echo x > "$out/a"', "did not write b"),
    "extra": ('echo x > "$out/a"; echo x > "$out/b"; echo x > "$out/c"', "wrote c, which it does not declare"),
    "symlink": ('echo x > "$out/a"; ln -s /etc/passwd "$out/b"', "b is not a regular file"),
    "directory": ('echo x > "$out/a"; mkdir "$out/b"', "b is not a regular file"),
}


@pytest.mark.parametrize("how", sorted(BROKEN))
def test_a_failing_generator_leaves_nothing_behind(site, scratch, how):
    body, message = BROKEN[how]
    provision(site.store())
    before = site.snapshot()

    def extra(m):
        # After `ca` in the order, and `ca` is regenerated in the same run.
        return {"broken": declare(site.root, m, "broken", {"a": {}, "b": {}}, deps=["ca"], body=body)}

    export = {m: machine_export(site.root, m, [{"identity": str(site.master), "pubkey": site.master_pub}], extra=extra(m)) for m in ("node1", "node2")}
    store = Store(site.root, export)
    plan = store.plan([("node1", "ca")], regenerate=True)
    assert [u.label for u in plan][:1] == ["ca"] and "node1:broken" in [u.label for u in plan]
    with pytest.raises(AvcError, match=message):
        store.run(plan)
    # Not the CA that had already run, not half of the broken one, no stray temporary file.
    assert site.snapshot() == before
    assert list(scratch.iterdir()) == []


def test_plaintext_is_refused_a_disk(monkeypatch):
    monkeypatch.setattr(secretstore, "filesystem", lambda p: "ext4")
    with pytest.raises(AvcError, match="no tmpfs to run a generator on"):
        secretstore.runtime_dir()


def test_a_generator_runs_on_a_tmpfs_in_a_directory_of_its_own(site, scratch):
    assert secretstore.filesystem(scratch) in secretstore.RAM_FILESYSTEMS
    body = 'stat -c "%a %n" "$out/.." > "$out/where"'
    export = site.export(extra=None)
    export["node1"]["generators"]["where"] = declare(site.root, "node1", "where", {"where": {"secret": False}}, body=body)
    store = Store(site.root, export)
    store.run(store.plan([("node1", "where")]))
    mode, where = (site.root / "secrets/per-machine/node1/where/where").read_text().split()
    assert Path(where).resolve().parent == scratch and not Path(where).resolve().exists()
    if BWRAP:
        # Inside the sandbox the directory is a mount point of the sandbox's own.
        assert mode in ("700", "755")
    else:
        assert mode == "700"


@pytest.mark.skipif(not BWRAP, reason="this machine cannot make a user namespace for bubblewrap")
def test_the_sandbox_has_no_network_no_environment_and_one_place_to_write(site, monkeypatch):
    monkeypatch.setenv("LEAKED", "from-the-operators-shell")
    body = "\n".join([
        'grep -c : /proc/net/dev > "$out/interfaces"',
        'id -u > "$out/uid"; ssh-keygen -q -t ed25519 -N "" -f /tmp/k 2>/dev/null && echo yes > "$out/has-a-name" || echo no > "$out/has-a-name"',
        'echo "${LEAKED:-unset}" > "$out/env"',
        '(echo x > "$in/ca/cert") 2>/dev/null && echo yes > "$out/wrote-in" || echo no > "$out/wrote-in"',
        '(ls /home /root /etc) >/dev/null 2>&1 && echo yes > "$out/sees-host" || echo no > "$out/sees-host"',
    ])
    files = {n: {"secret": False} for n in ("interfaces", "env", "wrote-in", "sees-host", "uid", "has-a-name")}
    export = site.export()
    for m in export:
        export[m]["generators"]["probe"] = declare(site.root, m, "probe", files, deps=["ca"], body=body)
    store = Store(site.root, export)
    with ui.scripted([]):
        store.run(store.plan([("node1", "ca"), ("node1", "probe")], regenerate=True))
    got = {n: (site.root / f"secrets/per-machine/node1/probe/{n}").read_text().strip() for n in files}
    # Loopback and nothing else; nothing of the operator's shell; $in read-only; no host
    # files; a user of its own, with a passwd entry (ssh-keygen refuses to run without one).
    has_name = "yes" if shutil.which("ssh-keygen") else "no"
    assert got == {"interfaces": "1", "env": "unset", "wrote-in": "no", "sees-host": "no", "uid": "1000", "has-a-name": has_name}


def test_a_value_held_to_a_shape_is_refused_before_anything_is_stored(site, monkeypatch):
    """secretstore.VALUE_CHECKS (github-app/private-key's is a PEM key): asked or set,
    a value that does not have its shape writes nothing."""
    monkeypatch.setitem(secretstore.VALUE_CHECKS, "token/token", lambda v: None if v.startswith("tok") else "it is not a token")
    store = site.store()

    def ask(label, p):
        return {"token": "nope", "note": "hello", "cloudflared": CREDENTIALS}[p.name]

    with pytest.raises(AvcError, match="token/token was not stored: it is not a token"):
        store.run(store.plan(None, reference="node1"), ask=ask)
    assert not list((site.root / "secrets").rglob("*.age"))
    with pytest.raises(AvcError, match="token/token was not stored"):
        store.set("node1", "token/token", b"nope")
    assert not (site.root / "secrets/shared/token/token.age").exists()
    store.set("node1", "token/token", b"token-ok")
    assert site.plain("secrets/shared/token/token.age") == "token-ok"


# ── values ───────────────────────────────────────────────────────────────────


def test_set_and_get_and_a_value_is_decrypted_once(site, monkeypatch):
    store = site.store()
    touches = decryptions(store, monkeypatch)
    store.set("node1", "token/token", b"issued-PLAINTEXT")
    assert site.plain("secrets/shared/token/token.age") == "issued-PLAINTEXT"
    assert store.get("node1", "token/token") == b"issued-PLAINTEXT"
    assert touches == []  # what this run wrote, it knows

    again = site.store()
    touches = decryptions(again, monkeypatch)
    assert again.get("node1", "token/token") == b"issued-PLAINTEXT"
    assert again.get("node2", "token/token") == b"issued-PLAINTEXT"
    assert touches == ["token.age"]
    # A public file is read, not decrypted; a value that is not there is said plainly.
    again.set("node1", "mesh/public", b"pub\n")
    assert again.get("node1", "mesh/public") == b"pub\n" and (site.root / "secrets/per-machine/node1/mesh/public").read_bytes() == b"pub\n"
    with pytest.raises(AvcError, match="has no value for node2"):
        again.get("node2", "mesh/private")
    with pytest.raises(AvcError, match="has no file 'nope'"):
        again.get("node1", "mesh/nope")


def test_a_generator_set_by_hand_is_whole_once_its_last_file_is(site):
    store = site.store()
    store.set("node1", "mesh/private", b"k")
    assert not (site.root / "secrets/per-machine/node1/mesh/.validation-hash").exists()
    store.set("node1", "mesh/public", b"p")
    assert (site.root / "secrets/per-machine/node1/mesh/.validation-hash").read_text() == "h1\n"
    assert "mesh" not in store.status("node1").outdated and not [v for v in store.status("node1").missing if v.startswith("mesh/")]


def test_an_identity_file_names_its_recipient_as_the_plugin_wrote_it(site):
    stub = site.root / "secrets" / "master" / "yubikey.pub"
    stub.parent.mkdir()
    stub.write_text("#       Serial: 1, Slot: 1\n#    Recipient: age1yubikey1qexample\nAGE-PLUGIN-YUBIKEY-1EXAMPLE\n")
    store = site.store(identities=[{"identity": "secrets/master/yubikey.pub", "pubkey": None}, {"identity": str(site.master), "pubkey": site.master_pub}])
    assert store.master_recipient_args() == ["-r", "age1yubikey1qexample", "-r", site.master_pub]
    # Relative to the repository, and the key that is plugged in first.
    assert store._identity_args() == ["-i", str(stub), "-i", str(site.master)]
    os.environ[secretstore.PRIMARY_ENV] = site.master_pub
    try:
        assert store._identity_args() == ["-i", str(site.master), "-i", str(stub)]
    finally:
        del os.environ[secretstore.PRIMARY_ENV]


def test_new_master_recipients_are_seen_and_fixed(site, tmp_path, monkeypatch):
    provision(site.store())
    second = tmp_path / "keys" / "second.txt"
    second_pub = keygen(second)
    both = [{"identity": str(site.master), "pubkey": site.master_pub}, {"identity": str(second), "pubkey": second_pub}]

    store = site.store(identities=both)
    assert "ca/key" in store.status("node1").unfixed and "ca/cert" not in store.status("node1").unfixed
    # A new file among the old ones does not make the record say more than is true.
    store.set("node1", "token/token", b"new")
    assert (site.root / "secrets/.master-recipients").read_text() == site.master_pub + "\n"
    with pytest.raises(subprocess.CalledProcessError):
        site.plain("secrets/shared/ca/key.age", second)

    ca_key = site.plain("secrets/shared/ca/key.age")
    touches = decryptions(store, monkeypatch)
    count = store.fix()
    assert count == len(store.sources()) and len(touches) == count - 1  # token/token was written by this run
    assert site.plain("secrets/shared/ca/key.age", second) == ca_key == site.plain("secrets/shared/ca/key.age")
    assert (site.root / "secrets/.master-recipients").read_text().split() == sorted([site.master_pub, second_pub])
    assert site.store(identities=both).status("node1").unfixed == []


# ── what a node is given ─────────────────────────────────────────────────────


def test_rekeyed_names_are_agenix_rekeys():
    """The committed fixture site (tests/fixtures/agenix): its rekeyed files were written
    by agenix-rekey's own app, and tests/secrets-tpm.nix holds that app to these names."""
    fixture = os.environ.get("AVC_AGENIX_FIXTURE")
    root = Path(fixture) if fixture else Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "agenix"
    if not (root / "secrets").exists():
        pytest.skip("tests/fixtures/agenix is not here: not a checkout, and AVC_AGENIX_FIXTURE is not set")
    recipient = (root / "secrets/recipients/node1.pub").read_text().removesuffix("\n")
    committed = {str(p.relative_to(root / "secrets/rekeyed/node1")) for p in (root / "secrets/rekeyed/node1").rglob("*.age")}
    ours = {
        secretstore.rekeyed_name(recipient, (root / f"secrets/{name}.age").read_bytes(), name)
        for name in ("shared/canary/value", "per-machine/node1/wg-ctrl/private")
    }
    assert ours == committed and len(committed) == 2


def test_a_node_is_given_what_it_reads_and_nothing_else(site, monkeypatch):
    store = site.store()
    provision(store)
    touches = decryptions(store, monkeypatch)
    written = store.fill_rekeyed()
    d = site.root / "secrets/rekeyed/node1"
    names = sorted(str(p.relative_to(d)).split("-", 1)[1] for p in d.rglob("*.age"))
    # Not the CA's key (deploy = false), not the LUKS passphrase (read at install), no public file.
    assert names == [
        "per-machine/node1/mesh/private.age",
        "per-machine/node1/tls/key.age",
        "shared/token/derived.age",
        "shared/token/token.age",
        "shared/tunnel/cloudflared.age",
    ]
    assert len(written) == 5 and touches == []
    # node2 has no recipient: nothing is encrypted to nobody.
    assert not (site.root / "secrets/rekeyed/node2").exists()
    # node1's own key opens them, to the values the master key opens; the master key does not.
    token = next(p for p in d.rglob("*.age") if p.name == "token.age")
    assert site.plain(str(token), site.node_key) == TOKEN == site.plain("secrets/shared/token/token.age")
    with pytest.raises(subprocess.CalledProcessError):
        site.plain(str(token))
    assert store.fill_rekeyed() == []

    # A new value: its rekeyed file is new, and the old value's is gone.
    store.set("node1", "token/token", b"rotated")
    r = store.readiness("node1")
    assert r.unrekeyed == ("token/token",) and len(r.orphaned) == 1 and not r.ok
    store.fill_rekeyed()
    assert not token.exists()
    token = next(p for p in d.rglob("*.age") if p.name == "token.age")
    assert site.plain(str(token), site.node_key) == "rotated"
    assert store.readiness("node1").ok and touches == []

    # From a cold start a source is decrypted once, whatever number of files is missing.
    shutil.rmtree(d)
    cold = site.store()
    touches = decryptions(cold, monkeypatch)
    assert len(cold.fill_rekeyed()) == 5 and len(touches) == 5


# ── the commands ─────────────────────────────────────────────────────────────


@pytest.fixture
def cluster(site, index, monkeypatch):
    """A Ctx over the site, with the runner's store given the export instead of an
    evaluation, the flake's `agenix rekey` recorded, and the ship pipeline stubbed."""
    ctx = Ctx(site.root)
    ctx.__dict__["index"] = dataclasses.replace(index, nodes={n: dict(index.nodes["node1"]) for n in ("node1", "node2")})
    store = site.store()
    secretstore._stores[site.root] = store
    calls = {"agenix": 0, "shipped": []}
    monkeypatch.setattr(secretstore, "agenix_rekey", lambda root, env=None: calls.__setitem__("agenix", calls["agenix"] + 1))
    monkeypatch.setattr(secrets_flow.ship, "ship", lambda ctx, message, **k: calls["shipped"].append((message, k.get("paths"))) or True)
    return ctx, store, calls


def provision_before_install(ctx: Ctx, site: Site) -> None:
    """As a site is made: every node's secrets first, then node1 is installed and its
    recipient committed. (Its LUKS passphrase is never generated after that.)"""
    recipient = site.root / "secrets/recipients/node1.pub"
    recipient.unlink()
    ctx.__dict__.pop("installed", None)
    with ui.scripted([True, *ANSWERS]):
        actions.find("secrets", "provision").run(ctx, {})
    recipient.write_text(site.node_pub + "\n")
    ctx.__dict__.pop("installed", None)


def test_installed_is_having_a_recipient(cluster):
    ctx, _store, _calls = cluster
    assert ctx.installed == ["node1"]


def test_check_refuses_until_everything_is_generated_and_rekeyed(cluster, site):
    ctx, store, calls = cluster
    check = actions.find("secrets", "check")
    with pytest.raises(AvcError, match="would not reach their node"):
        check.run(ctx, {"node": "node1"})

    # Generated but not rekeyed: a node would build, switch, and have none of them.
    provision(store)
    with pytest.raises(AvcError, match="5 secret\\(s\\) would not reach"):
        check.run(ctx, {"node": "node1"})
    problems = secrets_flow.readiness_problems(ctx, ["node1"], strict=True)
    assert any("token/token is not rekeyed" in p for p in problems)

    actions.find("secrets", "rekey").run(ctx, {})
    assert calls["agenix"] == 1 and calls["shipped"] == [("chore(secrets): rekey", ["secrets/"])]
    check.run(ctx, {"node": "node1"})
    # Every node: node2 has no recipient, which is a node not installed yet.
    check.run(ctx, {})
    # Asked for by name, a node that could decrypt nothing is refused.
    with pytest.raises(AvcError, match="would not reach"):
        check.run(ctx, {"node": "node2"})

    # One source changed behind avc's back (a merge, `agenix edit`): stale.
    src = site.root / "secrets/shared/token/token.age"
    src.write_bytes(subprocess.run(["age", "-e", "-r", site.master_pub], input=b"edited", capture_output=True, check=True).stdout)
    with pytest.raises(AvcError, match="1 secret\\(s\\) would not reach"):
        check.run(ctx, {})
    # And one that was never generated, on the node with no recipient.
    (site.root / "secrets/per-machine/node2/tls/key.age").unlink()
    assert secrets_flow.readiness_problems(ctx, ["node2"], strict=False) == ["node2: tls/key is not generated (`avc secrets provision`)"]


def test_provision_generates_and_ships_and_an_install_is_followed_by_a_rekey(cluster, site):
    ctx, store, calls = cluster
    provision_before_install(ctx, site)
    # No node had a recipient: there was nothing to rekey, and the flake's app was not run.
    assert calls["agenix"] == 0 and calls["shipped"][0][1] == ["secrets/"]
    assert all(store.status(m).clean for m in ("node1", "node2"))
    assert ctx.installed == ["node1"]
    with pytest.raises(AvcError, match="would not reach"):
        actions.find("secrets", "check").run(ctx, {})
    actions.find("secrets", "rekey").run(ctx, {})
    assert calls["agenix"] == 1 and store.readiness("node1").ok
    actions.find("secrets", "check").run(ctx, {})
    # Nothing is left to provision.
    actions.find("secrets", "provision").run(ctx, {})
    assert len(calls["shipped"]) == 2


def test_provision_holds_what_an_installed_node_holds(cluster, site):
    ctx, store, calls = cluster
    provision_before_install(ctx, site)
    actions.find("secrets", "rekey").run(ctx, {})
    before = site.snapshot()
    # node1 is installed, and its LUKS passphrase is gone from the working tree; node2's too.
    for m in ("node1", "node2"):
        (site.root / f"secrets/per-machine/{m}/luks/passphrase.age").unlink()
    with ui.scripted([True]), pytest.raises(AvcError, match="not provisioned on node1"):
        actions.find("secrets", "provision").run(ctx, {})
    after = site.snapshot()
    assert "per-machine/node1/luks/passphrase.age" not in after
    assert "per-machine/node2/luks/passphrase.age" in after
    assert {k: v for k, v in after.items() if "luks" not in k} == {k: v for k, v in before.items() if "luks" not in k}


def test_rotate_regenerates_what_derives_from_it_and_refuses_what_must_not_change(cluster, site):
    ctx, store, calls = cluster
    provision_before_install(ctx, site)
    before = site.snapshot()

    with pytest.raises(AvcError, match="refusing to regenerate luks"):
        actions.find("secrets", "rotate").run(ctx, {"generator": "luks"})
    assert site.snapshot() == before

    # secrets/policy.toml: a file marked never, and a generator a dependent of which is.
    (site.root / "secrets/policy.toml").write_text('[[rule]]\nmatch = "tls"\nnever = ["key"]\nreason = "pinned by peers"\n')
    for generator in ("tls", "ca"):
        with pytest.raises(AvcError, match=f"refusing to regenerate {generator}"):
            actions.find("secrets", "rotate").run(ctx, {"generator": generator})
    assert {k: v for k, v in site.snapshot().items() if k != "policy.toml"} == before

    (site.root / "secrets/policy.toml").unlink()
    old = site.plain("secrets/shared/ca/key.age")
    with ui.scripted([True]):
        actions.find("secrets", "rotate").run(ctx, {"generator": "ca"})
    new = site.plain("secrets/shared/ca/key.age")
    assert new != old
    assert site.plain("secrets/per-machine/node1/tls/key.age") == f"signed-by:{new}:{(site.root / 'secrets/shared/ca/cert').read_text()}"
    assert calls["shipped"][-1] == ("chore(secrets): rotate ca", ["secrets/"])
    # The nodes were given the new certificates' keys before anything shipped.
    assert store.readiness("node1").ok and calls["agenix"] == 1


def test_set_and_reveal_through_the_commands(cluster, site, capsys, monkeypatch):
    ctx, store, calls = cluster
    with ui.scripted(["prompt", "issued-by-hand"]):
        actions.find("secrets", "set").run(ctx, {"var": "token/token"})
    assert site.plain("secrets/shared/token/token.age") == "issued-by-hand"
    assert calls["agenix"] == 1 and calls["shipped"][-1] == ("chore(secrets): set token/token", ["secrets/"])
    # Into a pipe: the bytes and nothing else, and no question, which would go down the
    # pipe with them.
    with ui.scripted([]):
        actions.find("secrets", "reveal").run(ctx, {"var": "token/token"})
    assert capsys.readouterr().out == "issued-by-hand"
    # On a terminal it asks first, and a no prints nothing.
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    with ui.scripted([False]):
        actions.find("secrets", "reveal").run(ctx, {"var": "token/token"})
    assert capsys.readouterr().out == ""
    with ui.scripted([True]):
        actions.find("secrets", "reveal").run(ctx, {"var": "token/token"})
    assert capsys.readouterr().out == "issued-by-hand\n"
    with pytest.raises(AvcError, match="per machine"):
        actions.find("secrets", "reveal").run(ctx, {"var": "mesh/private"})
    # The disk-bound ones ask for the name back before anything is written.
    with ui.scripted(["no"]), pytest.raises(Exception) as refused:
        actions.find("secrets", "set").run(ctx, {"var": "node1:luks/passphrase"})
    assert refused.type.__name__ == "Aborted"
    assert not (site.root / "secrets/per-machine/node1/luks/passphrase.age").exists()


# ── an install's step between the kexec and the partitioning ─────────────────

from avc.flows import boot as boot_flow  # noqa: E402


class FakeInstaller:
    """The target in its installer (or a running node), as `node_identity` uses it. Its
    "TPM" is the set of identities it opens: the post-quantum ones sealed on it, whose
    "credentials" (files on it, and the bytes `base64` reads back) are opaque tokens that
    only this TPM maps to an identity, and the age-plugin-tpm handles it holds (`hold`).
    The real thing, on a real TPM and through a real nixos-anywhere, is
    tests/install-node.nix, and the seal itself tests/secrets-tpm.nix."""

    target = "root@192.0.2.9"

    def __init__(self, tmp: Path, tpm: bool = True) -> None:
        self.tmp, self.tpm = tmp, tpm
        self.keys: list[str] = []  # sealed identities made here, in order
        self.opens: set[str] = set()  # what this TPM opens
        self.files: dict[str, str] = {}  # path on the machine -> credential token
        self.tokens: dict[str, str] = {}  # credential token -> identity
        self.copied: list[list[str]] = []
        self.written: list[tuple[str, str]] = []
        self.generated = 0
        self.dirs = 0

    def copy(self, paths):
        self.copied.append(list(paths))

    def clear_tpm(self):
        self.opens.clear()

    def hold(self, identity: str) -> None:
        """An age-plugin-tpm identity whose key this TPM has."""
        self.opens.add(identity.strip())

    def recipient_of(self, identity: str) -> str:
        f = self.tmp / "identity-for-recipient"
        f.write_text(identity + "\n")
        return subprocess.run(["age-keygen", "-y", str(f)], check=True, capture_output=True, text=True).stdout.strip()

    def opened(self, path: str) -> str | None:
        identity = self.tokens.get(self.files.get(path, ""))
        return identity if identity in self.opens else None

    def run(self, command, input=None, check=True, timeout=None):
        done = lambda rc, out="": subprocess.CompletedProcess([], rc, out, "")  # noqa: E731
        if command == boot_flow.WAIT_FOR_TPM:
            return done(0 if self.tpm else 1)
        if command == "mktemp -d -p /run avc-identity.XXXXXX":
            self.dirs += 1
            return done(0, f"/run/avc-identity.{self.dirs}\n")
        if command.startswith("rm -rf /run/avc-identity."):
            d = command.split()[-1] + "/"
            self.files = {k: v for k, v in self.files.items() if not k.startswith(d)}
            return done(0)
        if command.startswith("test -s "):
            return done(0 if command.split()[-1] in self.files else 1)
        if command.startswith(f"{TOOLS}/bin/cluster-age-identity new "):
            path = command.split()[-1]
            assert path.endswith(".cred") and path not in self.files
            self.generated += 1
            f = self.tmp / f"pq-key-{self.generated}"
            subprocess.run(["age-keygen", "-pq", "-o", str(f)], check=True, capture_output=True)
            identity = next(line for line in f.read_text().splitlines() if line.startswith("AGE-SECRET-KEY-"))
            token = f"SEALED-ON-THIS-TPM-{self.generated}"
            self.keys.append(identity)
            self.opens.add(identity)
            self.tokens[token] = identity
            self.files[path] = token
            return done(0, self.recipient_of(identity) + "\n")
        if command.startswith(f"{TOOLS}/bin/cluster-age-identity recipient "):
            identity = self.opened(command.split()[-1])
            return done(0, self.recipient_of(identity) + "\n") if identity else done(1)
        if command.startswith("base64 -w0 "):
            return done(0, base64.b64encode(self.files[command.split()[-1]].encode()).decode())
        if command.startswith("base64 -d | install -D -m 0400 /dev/stdin "):
            path, token = command.split()[-1], base64.b64decode(input).decode()
            self.files[path] = token
            self.written.append((path, token))
            return done(0)
        if f"{TOOLS}/bin/age -d -i " in command:
            if 'cat > "$d/identity"' in command:
                identity = input.strip() if input.strip() in self.opens else None
            else:
                identity = self.opened(re.search(r"/bin/age -d -i (\S+) ", command).group(1))
            if identity is None:
                return done(1)
            ciphertext = base64.b64decode(re.search(r"printf %s (\S+) \| base64 -d", command).group(1))
            ident = self.tmp / "presented"
            ident.write_text(identity + "\n")
            p = subprocess.run(["age", "-d", "-i", str(ident)], input=ciphertext, capture_output=True)
            return done(p.returncode, p.stdout.decode())
        raise AssertionError(f"unexpected command on the installer: {command}")


def legacy_identity(tmp: Path, name: str) -> tuple[str, str]:
    """An age-plugin-tpm identity file and its recipient, as far as avc can tell: any
    identity whose recipient is not `age1pq1` (here a plain key)."""
    f = tmp / name
    recipient = keygen(f)
    return f.read_text(), recipient


@pytest.fixture
def staging(site, scratch, tmp_path, monkeypatch):
    """node2, generated and never installed, and the two directories the installer hands
    its hook: one copied to the new root, one (a tmpfs) sent into the installer's memory."""
    monkeypatch.setenv(boot_flow.NODE_AGE_ENV, TOOLS)
    store = site.store()
    provision(store)
    extra = tmp_path / "extra"
    extra.mkdir()
    keys = scratch / "disk-keys"
    keys.mkdir()
    # A new recipient is confirmed by a person (the tests below this block are that
    # question's own): here it is answered, and what was asked is kept.
    confirmed.clear()
    monkeypatch.setattr(boot_flow, "confirm_recipient", lambda node, recipient, where: confirmed.append((node, recipient, where)))
    return store, FakeInstaller(tmp_path), extra, keys


confirmed: list[tuple[str, str, str]] = []


def files_under(d: Path) -> dict[str, bytes]:
    return {str(p.relative_to(d)): p.read_bytes() for p in sorted(d.rglob("*")) if p.is_file()}


def test_stage_seals_a_post_quantum_identity_rekeys_to_it_and_stages_what_the_install_reads(site, staging, monkeypatch):
    store, installer, extra, keys = staging
    rekeys = []
    recipient = boot_flow.stage_node(store, "node2", installer, extra, keys, rekey=lambda: rekeys.append(store.fill_rekeyed()))

    # Made and sealed on the target, with the node's age copied to it first.
    assert installer.generated == 1 and installer.copied == [[TOOLS]]
    identity = installer.keys[0]
    assert recipient.startswith("age1pq1") and recipient == installer.recipient_of(identity)
    assert confirmed == [("node2", recipient, "root@192.0.2.9")]
    # In the repository: the recipient in the clear, and no copy of the identity, in any form.
    assert (site.root / "secrets/recipients/node2.pub").read_text() == recipient + "\n"
    assert not (site.root / "secrets/identities").exists()
    assert identity.encode() not in b"".join(site.snapshot().values())
    # Rekeyed before the system is built, post-quantum: what node2 reads opens with the key sealed there.
    assert len(rekeys) == 1 and len([f for f in rekeys[0] if f.startswith("secrets/rekeyed/node2/")]) == 5
    made = site.root / "sealed-on-the-tpm"
    made.write_text(identity + "\n")
    token = next(p for p in (site.root / "secrets/rekeyed/node2").rglob("*.age") if p.name == "token.age")
    assert site.plain(str(token), made) == TOKEN
    assert b"mlkem768x25519" in token.read_bytes()
    assert store.readiness("node2").ok

    # For the new root: the sealed credential, where the node's agenix looks once it reads
    # the new recipient, and only that. Never the identity itself.
    staged = files_under(extra)
    assert list(staged) == ["var/lib/cluster-secrets/identity.cred"]
    assert installer.tokens[staged["var/lib/cluster-secrets/identity.cred"].decode()] == identity
    assert (extra / "var/lib/cluster-secrets/identity.cred").stat().st_mode & 0o777 == 0o400
    # The installer's scratch copy is gone.
    assert installer.files == {}
    # For the installer's memory: the partitioning secrets, at the paths disko reads, in plaintext.
    disk = files_under(keys)
    assert list(disk) == ["run/partitioning-secrets/per-machine/node2/luks/passphrase"]
    assert disk["run/partitioning-secrets/per-machine/node2/luks/passphrase"].decode() == site.plain("secrets/per-machine/node2/luks/passphrase.age")
    assert all(p.stat().st_mode & 0o777 == 0o400 for p in keys.rglob("*") if p.is_file())
    # And nowhere else: no service secret, and nothing in the clear in the repository.
    assert disk["run/partitioning-secrets/per-machine/node2/luks/passphrase"] not in b"".join(site.snapshot().values())


def test_stage_keeps_the_age_plugin_tpm_identity_of_a_tpm_that_still_answers_for_it(site, staging, tmp_path):
    # A node installed before identities were sealed, reinstalled on the same machine: the
    # same identity, and nothing in the repository moves.
    store, installer, extra, keys = staging
    handle, old = legacy_identity(tmp_path, "tpm-handle")
    store.set_node_identity("node2", handle, old)
    store.fill_rekeyed()
    installer.hold(handle)
    before = site.snapshot()
    again = site.store()
    assert boot_flow.stage_node(again, "node2", installer, extra, keys, rekey=again.fill_rekeyed) == old
    assert installer.generated == 0 and site.snapshot() == before and confirmed == []
    assert files_under(extra) == {"var/lib/cluster-secrets/identity.txt": handle.encode()}


def test_stage_makes_a_new_identity_when_the_tpm_no_longer_answers_and_rekeys_all_of_it(site, staging, tmp_path):
    store, installer, extra, keys = staging
    handle, old = legacy_identity(tmp_path, "tpm-handle")
    store.set_node_identity("node2", handle, old)
    store.fill_rekeyed()
    old_files = set(files_under(site.root / "secrets/rekeyed/node2"))
    # The TPM was cleared, or the mainboard replaced: the identity in the repository names a
    # key that is gone. The new one is post-quantum, and the old handle leaves the repository.
    again = site.store()
    new = boot_flow.stage_node(again, "node2", installer, extra, keys, rekey=again.fill_rekeyed)
    assert new != old and new.startswith("age1pq1") and installer.generated == 1
    assert (site.root / "secrets/recipients/node2.pub").read_text() == new + "\n"
    assert not (site.root / "secrets/identities/node2.age").exists()
    # Every file is named by the recipient it is for: all new, the old ones gone.
    now = set(files_under(site.root / "secrets/rekeyed/node2"))
    assert len(now) == 5 and not (now & old_files)
    assert again.readiness("node2").ok


def test_a_reinstall_of_a_sealed_node_seals_a_new_identity(site, staging):
    # The sealed identity was on the disks the reinstall wipes, and no copy was kept.
    store, installer, extra, keys = staging
    first = boot_flow.stage_node(store, "node2", installer, extra, keys, rekey=store.fill_rekeyed)
    again = site.store()
    second = boot_flow.stage_node(again, "node2", installer, extra, keys, rekey=again.fill_rekeyed)
    assert second != first and installer.generated == 2 and len(confirmed) == 2
    assert installer.tokens[files_under(extra)["var/lib/cluster-secrets/identity.cred"].decode()] == installer.keys[1]
    assert again.readiness("node2").ok


def test_stage_refuses_before_anything_is_written(site, staging, tmp_path):
    store, installer, extra, keys = staging
    before = site.snapshot()

    # A disk secret is never written to a disk on the operator's machine.
    on_disk = tmp_path / "keys-on-a-disk"
    on_disk.mkdir()
    if secretstore.filesystem(on_disk) not in secretstore.RAM_FILESYSTEMS:
        with pytest.raises(AvcError, match="not on a tmpfs"):
            boot_flow.stage_node(store, "node2", installer, extra, on_disk, rekey=store.fill_rekeyed)

    # A machine with no TPM could never unlock itself, or decrypt a secret.
    with pytest.raises(AvcError, match="has no TPM"):
        boot_flow.stage_node(store, "node2", FakeInstaller(tmp_path, tpm=False), extra, keys, rekey=store.fill_rekeyed)

    # Its recovery key was never generated: an install without one could never be recovered.
    (site.root / "secrets/per-machine/node2/luks/passphrase.age").rename(tmp_path / "away")
    with pytest.raises(AvcError, match="luks/passphrase"):
        boot_flow.stage_node(site.store(), "node2", installer, extra, keys, rekey=store.fill_rekeyed)
    (tmp_path / "away").rename(site.root / "secrets/per-machine/node2/luks/passphrase.age")

    assert site.snapshot() == before and installer.generated == 0
    assert files_under(extra) == {} and files_under(keys) == {}


def test_a_seal_that_does_not_open_is_refused(site, staging):
    # The tool sealed something this TPM then does not open: nothing is confirmed or written.
    store, installer, extra, keys = staging
    before = site.snapshot()
    real = installer.run

    def run(command, input=None, check=True, timeout=None):
        out = real(command, input=input, check=check, timeout=timeout)
        if "cluster-age-identity new" in command:
            installer.clear_tpm()
        return out

    installer.run = run
    with pytest.raises(AvcError, match="does not decrypt"):
        boot_flow.stage_node(store, "node2", installer, extra, keys, rekey=store.fill_rekeyed)
    assert site.snapshot() == before and confirmed == [] and files_under(extra) == {} and installer.files == {}


class Tty:
    """A terminal, to a program that asks whether its stdin is one."""

    def isatty(self):
        return True


@pytest.fixture
def asked(monkeypatch):
    """The real question about a new recipient, with the operator's answer given: what was
    asked, and what the repository and the rekeying looked like at that moment."""
    state = {"answer": True, "questions": []}

    class Question:
        def __init__(self, question, default=None):
            state["questions"].append((question, default))

        def ask(self):
            return state["answer"]

    import questionary

    monkeypatch.setattr(questionary, "confirm", Question)
    monkeypatch.setattr(boot_flow, "confirm_recipient", REAL_CONFIRM)
    return state


REAL_CONFIRM = boot_flow.confirm_recipient


def test_a_new_recipient_is_confirmed_before_anything_is_rekeyed_or_written(site, staging, asked, monkeypatch):
    store, installer, extra, keys = staging
    before = site.snapshot()
    rekeys = []
    seen = {}

    def confirm(node, recipient, where):
        # At the question: the repository is as it was, and nothing is rekeyed or staged.
        seen.update(snapshot=site.snapshot(), rekeys=list(rekeys), staged=files_under(extra) | files_under(keys), recipient=recipient)

    recipient = boot_flow.stage_node(store, "node2", installer, extra, keys, rekey=lambda: rekeys.append(1), confirm=confirm)
    assert seen == {"snapshot": before, "rekeys": [], "staged": {}, "recipient": recipient}
    assert rekeys == [1] and site.snapshot() != before


def test_a_recipient_that_is_not_confirmed_changes_nothing(site, staging, asked, monkeypatch):
    store, installer, extra, keys = staging
    before = site.snapshot()
    rekeys = []
    stage = lambda: boot_flow.stage_node(site.store(), "node2", installer, extra, keys, rekey=lambda: rekeys.append(1))  # noqa: E731

    # No terminal: refused, with or without --yes.
    for yes in (False, True):
        monkeypatch.setattr(ui, "assume_yes", yes)
        with pytest.raises(AvcError, match="confirmed at a terminal"):
            stage()
    assert asked["questions"] == []

    # A terminal: asked, whatever --yes says, with "no" as what Enter gives.
    monkeypatch.setattr(sys, "stdin", Tty())
    asked["answer"] = False
    with pytest.raises(AvcError, match="not confirmed"):
        stage()
    ((question, default),) = asked["questions"]
    assert "node2" in question and default is False

    assert site.snapshot() == before and rekeys == [] and files_under(extra) == {} and files_under(keys) == {}

    # And "yes" is what lets it through.
    asked["answer"] = True
    recipient = stage()
    assert rekeys == [1] and (site.root / "secrets/recipients/node2.pub").read_text() == recipient + "\n"


def test_a_nodes_identity_file_follows_the_master_recipients(site, staging, tmp_path):
    # `avc secrets fix` after an operator's key changes: an age-plugin-tpm identity file is a source too.
    store, installer, extra, keys = staging
    handle, recipient = legacy_identity(tmp_path, "tpm-handle")
    store.set_node_identity("node2", handle, recipient)
    assert site.root / "secrets/identities/node2.age" in store.sources()
    other = tmp_path / "other-master.txt"
    other_pub = keygen(other)
    moved = site.store(identities=[{"identity": str(other), "pubkey": other_pub}])
    moved._plain = dict(store._plain)  # what the old key could still read, as `fix` reads it
    moved.fix()
    assert site.plain("secrets/identities/node2.age", other) == handle


@pytest.fixture
def running(cluster, site, tmp_path, monkeypatch):
    """`avc boot identity` against node1, running: the step an install takes, over SSH."""
    ctx, store, calls = cluster
    monkeypatch.setenv(boot_flow.NODE_AGE_ENV, TOOLS)
    monkeypatch.setattr(boot_flow.ship, "ship", lambda ctx, message, **k: calls["shipped"].append((message, k.get("paths"))) or True)
    provision(store)
    node = FakeInstaller(tmp_path)

    def run(command, input=None, check=True, timeout=None):
        if command.startswith("install -D -m 0400 /dev/stdin "):
            node.written.append((command.split()[-1], input))
            return subprocess.CompletedProcess([], 0, "", "")
        return FakeInstaller.run(node, command, input=input, check=check, timeout=timeout)

    node.run = run
    monkeypatch.setattr(boot_flow, "Installer", lambda target, opts, control: node)
    node.close = lambda: None
    return ctx, store, calls, node


def test_identity_on_a_running_node_seals_a_new_one_or_keeps_the_one_in_place(running, site, monkeypatch):
    ctx, store, calls, node = running
    identity = lambda: actions.find("boot", "identity").run(ctx, {"node": "node1"})  # noqa: E731

    # node1's TPM has nothing for the recipient in the repository (the fixture's is a
    # plain key): a new identity, sealed, committed, rekeyed, shipped, and on the node.
    old = store.recipient("node1")
    before = site.snapshot()
    # A new recipient is a person's to confirm: --yes does not, and "no" leaves the node,
    # the repository and every secret as they were.
    monkeypatch.setattr(ui, "assume_yes", True)
    with pytest.raises(AvcError, match="confirmed at a terminal"):
        identity()
    with ui.scripted([False]), pytest.raises(AvcError, match="not confirmed"):
        identity()
    assert node.written == [] and SEALED not in node.files and site.snapshot() == before
    assert calls["agenix"] == 0 and calls["shipped"] == []
    with ui.scripted([True]):
        identity()
    new = store.recipient("node1")
    assert new != old and new.startswith("age1pq1") and node.generated == 3
    assert node.written == [(SEALED, "SEALED-ON-THIS-TPM-3")] and node.opened(SEALED) == node.keys[-1]
    assert not (site.root / "secrets/identities/node1.age").exists()
    assert calls["agenix"] == 1 and store.readiness("node1").ok
    assert calls["shipped"][-1] == ("feat(secrets): node1's new age identity, and what it reads rekeyed to it", ["secrets/"])

    # Run again: the sealed identity in place opens and is the repository's. Nothing moves.
    before, shipped = site.snapshot(), len(calls["shipped"])
    identity()
    assert node.generated == 3 and site.snapshot() == before and len(calls["shipped"]) == shipped and len(node.written) == 1

    # The TPM was cleared: the credential on the disk opens nothing, and a new one replaces it.
    node.clear_tpm()
    with ui.scripted([True]):
        identity()
    assert node.generated == 4 and store.recipient("node1") not in (old, new)
    assert node.written[-1] == (SEALED, "SEALED-ON-THIS-TPM-4") and store.readiness("node1").ok


def test_identity_puts_an_age_plugin_tpm_identity_file_back(running, site, tmp_path):
    # A node that has kept its age-plugin-tpm key lost the file: the same identity goes back,
    # and the repository does not move.
    ctx, store, calls, node = running
    handle, recipient = legacy_identity(tmp_path, "tpm-handle")
    store.set_node_identity("node1", handle, recipient)
    store.fill_rekeyed()
    node.hold(handle)
    before = site.snapshot()
    actions.find("boot", "identity").run(ctx, {"node": "node1"})
    assert node.generated == 0 and site.snapshot() == before and calls["shipped"] == []
    assert node.written == [("/var/lib/cluster-secrets/identity.txt", handle.rstrip() + "\n")]


def test_identity_pq_moves_a_node_off_its_age_plugin_tpm_key(running, site, tmp_path):
    # `avc boot identity --pq`: the age-plugin-tpm key still works, and is replaced anyway.
    ctx, store, calls, node = running
    handle, old = legacy_identity(tmp_path, "tpm-handle")
    store.set_node_identity("node1", handle, old)
    store.fill_rekeyed()
    node.hold(handle)
    old_files = set(files_under(site.root / "secrets/rekeyed/node1"))
    with ui.scripted([True]):
        actions.find("boot", "identity").run(ctx, {"node": "node1", "pq": True})
    new = store.recipient("node1")
    assert new.startswith("age1pq1") and node.generated == 1
    # Sealed beside the old file, which is not touched: the closure the node runs still reads it.
    assert node.written == [(SEALED, "SEALED-ON-THIS-TPM-1")]
    # The old handle leaves the repository, and what node1 reads is all rekeyed, post-quantum.
    assert not (site.root / "secrets/identities/node1.age").exists()
    now = set(files_under(site.root / "secrets/rekeyed/node1"))
    assert now and not (now & old_files) and store.readiness("node1").ok
    assert all(b"mlkem768x25519" in (site.root / "secrets/rekeyed/node1" / f).read_bytes() for f in now)
    assert calls["shipped"][-1][0] == "feat(secrets): node1's post-quantum age identity, sealed by its TPM, and what it reads rekeyed to it"

    # Again: in place and the repository's, so nothing changes.
    before = site.snapshot()
    actions.find("boot", "identity").run(ctx, {"node": "node1", "pq": True})
    assert node.generated == 1 and site.snapshot() == before and len(node.written) == 1


def committed(root: Path):
    """`root` made a git repository, everything in it committed; returns a `git` to run there."""

    def git(*a: str) -> None:
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=root, check=True, capture_output=True)

    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "before")
    return git


def test_identity_pq_finishes_a_conversion_whose_rekey_stopped(running, site, tmp_path, monkeypatch):
    # The first run sealed the identity and wrote its recipient, then the rekey stopped (a
    # YubiKey touch timed out). The next run keeps the identity, and rekeys and ships.
    ctx, store, calls, node = running
    handle, old = legacy_identity(tmp_path, "tpm-handle")
    store.set_node_identity("node1", handle, old)
    store.fill_rekeyed()
    node.hold(handle)
    committed(site.root)
    real = Store.rekey

    def touch_timed_out(self):
        raise AvcError("age-plugin-yubikey: timed out waiting for a touch")

    monkeypatch.setattr(Store, "rekey", touch_timed_out)
    with ui.scripted([True]), pytest.raises(AvcError, match="touch"):
        actions.find("boot", "identity").run(ctx, {"node": "node1", "pq": True})
    new = store.recipient("node1")
    assert new.startswith("age1pq1") and not store.readiness("node1").ok and calls["shipped"] == []

    monkeypatch.setattr(Store, "rekey", real)
    actions.find("boot", "identity").run(ctx, {"node": "node1", "pq": True})
    assert node.generated == 1 and len(node.written) == 1 and store.recipient("node1") == new
    assert calls["agenix"] == 1 and store.readiness("node1").ok
    conversion = "feat(secrets): node1's post-quantum age identity, sealed by its TPM, and what it reads rekeyed to it"
    assert calls["shipped"] == [(conversion, ["secrets/"])]


def test_identity_pq_ships_a_conversion_whose_commit_never_happened(running, site, tmp_path, monkeypatch):
    # Rekeyed, and then the ship stopped before its commit: the recipient in the working tree
    # is not HEAD's. The next run ships it, as the conversion it is; once committed, nothing.
    ctx, store, calls, node = running
    handle, old = legacy_identity(tmp_path, "tpm-handle")
    store.set_node_identity("node1", handle, old)
    store.fill_rekeyed()
    node.hold(handle)
    git = committed(site.root)
    shipped = []

    def ship_stops(ctx, message, **k):
        shipped.append(message)
        if len(shipped) == 1:
            raise AvcError("main is 1 commit(s) behind origin/main")
        return True

    monkeypatch.setattr(boot_flow.ship, "ship", ship_stops)
    with ui.scripted([True]), pytest.raises(AvcError, match="behind"):
        actions.find("boot", "identity").run(ctx, {"node": "node1", "pq": True})
    assert store.readiness("node1").ok and not store.recipient_committed("node1")
    conversion = "feat(secrets): node1's post-quantum age identity, sealed by its TPM, and what it reads rekeyed to it"
    actions.find("boot", "identity").run(ctx, {"node": "node1", "pq": True})
    assert shipped == [conversion, conversion] and node.generated == 1 and len(node.written) == 1

    git("add", "-A")
    git("commit", "-qm", "after")
    actions.find("boot", "identity").run(ctx, {"node": "node1", "pq": True})
    assert len(shipped) == 2


def test_identity_pq_uses_a_sealed_identity_an_unfinished_conversion_left(running, site, tmp_path):
    # A conversion whose change was never merged left a sealed identity on the node. The
    # next one uses it rather than sealing another over it.
    ctx, store, calls, node = running
    handle, old = legacy_identity(tmp_path, "tpm-handle")
    store.set_node_identity("node1", handle, old)
    store.fill_rekeyed()
    node.hold(handle)
    left = FakeInstaller.run(node, f"{TOOLS}/bin/cluster-age-identity new {SEALED}").stdout.strip()
    with ui.scripted([True]):
        actions.find("boot", "identity").run(ctx, {"node": "node1", "pq": True})
    assert store.recipient("node1") == left and node.generated == 1 and node.written == []
    assert store.readiness("node1").ok
