"""Shared generators go through one machine; per-machine ones, machine by machine."""

from __future__ import annotations

import dataclasses

import pytest

from avc import actions, ui
from avc.cli import build_parser
from avc.core import secretstore
from avc.core.node import Node
from avc.core.secretstore import GeneratorInfo, SecretFile, Summary
from avc.errors import AvcError
from avc.flows import secrets

SHARED = GeneratorInfo("nomad-ca", True, (SecretFile("ca.crt", False, True),), (), ())
PER_MACHINE = GeneratorInfo("wg-ctrl", False, (SecretFile("private", True, True),), (), ())
INITRD_SSH = GeneratorInfo("initrd-ssh", False, (SecretFile("ssh_host_ed25519_key", True, True),), (), ())
EMERGENCY = GeneratorInfo("emergency-access", False, (SecretFile("password", True, False),), (), ())
LUKS = GeneratorInfo("luks", False, (SecretFile("passphrase", True, True),), (), ())


@pytest.fixture
def fleet(ctx, index, monkeypatch):
    nodes = {n: dict(index.nodes["node1"]) for n in ("node1", "node2", "node3")}
    ctx.__dict__["index"] = dataclasses.replace(index, nodes=nodes)
    # node3 is opted out: it has no boot generators.
    boot = [PER_MACHINE, INITRD_SSH, EMERGENCY, LUKS]
    gens = {"node1": [SHARED, *boot], "node2": [SHARED, *boot], "node3": [SHARED]}
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: gens[machine])
    monkeypatch.setattr(secrets, "cloud_issued", lambda ctx: set())
    return ctx


@pytest.fixture
def generated(monkeypatch):
    """What the runner was asked for: (targets, regenerate) per call. Each is followed by a
    rekey, or a node would be deployed without the new value."""
    calls = []
    rekeyed = []

    def generate(root, targets=None, regenerate=False, reference=None, skip=()):
        calls.append((targets, regenerate))
        return []

    monkeypatch.setattr(secretstore, "generate", generate)
    monkeypatch.setattr(secretstore, "rekey", lambda root: rekeyed.append(len(calls)))
    monkeypatch.setattr(secrets.ship, "ship", lambda *a, **k: True)
    yield calls
    assert rekeyed == list(range(1, len(calls) + 1))


def test_a_shared_generator_rotates_on_one_machine_alone(fleet, generated):
    with ui.scripted([True]):
        actions.find("secrets", "rotate").run(fleet, {"generator": "nomad-ca"})
    assert generated == [([("node1", "nomad-ca")], True)]


def test_a_per_machine_generator_rotates_on_every_machine_that_has_it(fleet, generated):
    with ui.scripted([True]):
        actions.find("secrets", "rotate").run(fleet, {"generator": "wg-ctrl"})
    assert generated == [([("node1", "wg-ctrl"), ("node2", "wg-ctrl")], True)]


def test_the_disk_bound_generators_are_never_rotated(fleet, generated):
    with pytest.raises(AvcError, match="refusing to regenerate luks"):
        actions.find("secrets", "rotate").run(fleet, {"generator": "luks"})
    assert generated == []


@pytest.mark.parametrize("generator", ["initrd-ssh", "emergency-access"])
def test_what_the_node_holds_is_not_rotated_from_here(fleet, generated, generator):
    # A new initrd host key would reach only the repository: every node's initrd keeps
    # serving the one placed at install, and `avc boot unlock` then refuses them all.
    with pytest.raises(AvcError, match=f"refusing to regenerate {generator}"):
        actions.find("secrets", "rotate").run(fleet, {"generator": generator})
    assert generated == []


@pytest.mark.parametrize("generator", ["juicefs-rsa", "restic"])
def test_what_opens_existing_data_is_never_rotated_even_without_a_policy(fleet, generated, monkeypatch, generator):
    # No secrets/policy.toml at all, as a site made from the template starts: the refusal is
    # in code, not in the site's policy.
    gens = {m: [*g, GeneratorInfo(generator, True, (SecretFile("x", True, True),), (), ())] for m, g in
            {m: secretstore.generators(fleet.root, m) for m in ("node1", "node2", "node3")}.items()}
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: gens[machine])
    assert not (fleet.root / "secrets" / "policy.toml").exists()
    with pytest.raises(AvcError, match=f"refusing to regenerate {generator}"):
        actions.find("secrets", "rotate").run(fleet, {"generator": generator})
    assert generated == []


def test_the_inventory_does_not_call_the_initrd_key_safe(fleet, monkeypatch):
    rows = {}
    monkeypatch.setattr(secretstore, "status", lambda root, m: Summary([], [], []))
    monkeypatch.setattr(secrets, "_age_days", lambda root, s: 400)
    monkeypatch.setattr(ui, "table", lambda title, cols, data: rows.update({r[0]: r[5] for r in data}))
    actions.find("secrets", "inventory").run(fleet, {})
    assert "manual" in rows["initrd-ssh"] and "manual" in rows["emergency-access"]
    assert "never" in rows["luks"]
    assert "safe" not in rows["initrd-ssh"]


def test_per_machine_vars_are_named_by_machine(fleet):
    ids = secrets._var_ids(fleet)
    assert "nomad-ca/ca.crt" in ids
    assert {"node1:initrd-ssh/ssh_host_ed25519_key", "node2:initrd-ssh/ssh_host_ed25519_key"} <= set(ids)
    assert not any(i.startswith("node3:initrd-ssh") for i in ids)
    assert secrets.parse_var(fleet, "node2:luks/passphrase") == ("node2", "luks/passphrase")
    assert secrets.parse_var(fleet, "nomad-ca/ca.crt") == ("node1", "nomad-ca/ca.crt")
    with pytest.raises(AvcError, match="per machine"):
        secrets.parse_var(fleet, "luks/passphrase")


# A mesh link's preshared key: shared, and declared by the pair's two nodes alone.
PAIR = GeneratorInfo("wg-ctrl-psk-node2-node3", True, (SecretFile("psk", True, True),), (), ())


@pytest.fixture
def paired(fleet, monkeypatch):
    gens = {"node1": [SHARED, PER_MACHINE], "node2": [SHARED, PER_MACHINE, PAIR], "node3": [SHARED, PAIR]}
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: gens[machine])
    return fleet


def test_a_pairs_shared_generator_goes_through_a_node_of_the_pair(paired, generated):
    # node1, the reference, does not declare it: through it, the runner would find no
    # such generator.
    assert secrets.rotation_targets(paired, PAIR.name) == ("node2",)
    assert secrets.parse_var(paired, f"{PAIR.name}/psk") == ("node2", f"{PAIR.name}/psk")
    assert secrets.parse_var(paired, "nomad-ca/ca.crt") == ("node1", "nomad-ca/ca.crt")
    assert f"{PAIR.name}/psk" in secrets._var_ids(paired)
    # Manual even with no rule in the site's policy (avc/core/policy.py BUILTIN): by hand,
    # `avc secrets set wg-ctrl-psk-<a>-<b>/psk`, which goes through node2 as above.
    with ui.scripted([]), pytest.raises(AvcError, match="refusing to regenerate"):
        actions.find("secrets", "rotate").run(paired, {"generator": PAIR.name})
    assert generated == []


def test_provision_generates_on_each_machine_that_needs_it(fleet, generated, monkeypatch):
    statuses = {
        "node1": Summary([], [], []),
        "node2": Summary(["initrd-ssh/ssh_host_ed25519_key"], [], []),
        "node3": Summary([], [], []),
    }
    monkeypatch.setattr(secretstore, "status", lambda root, m: statuses[m])
    with ui.scripted([True]):
        actions.find("secrets", "provision").run(fleet, {})
    assert generated == [([("node2", "initrd-ssh")], False)]


def test_provision_leaves_a_key_pair_the_provider_issues_to_cloud_apply(fleet, generated, monkeypatch):
    # With topology.cloud, nobody has ovh-s3 to type before the first `avc cloud apply`.
    statuses = {
        "node1": Summary(["ovh-s3/access-key", "ovh-s3/secret-key", "backup-target/access-key"], [], []),
        "node2": Summary([], [], []),
        "node3": Summary([], [], []),
    }
    monkeypatch.setattr(secretstore, "status", lambda root, m: statuses[m])
    monkeypatch.setattr(secrets, "cloud_issued", lambda ctx: {"ovh-s3", "backup-state-target"})
    with ui.scripted([True]):
        actions.find("secrets", "provision").run(fleet, {})
    assert generated == [([("node1", "backup-target")], False)]


def test_provision_with_only_issued_pairs_missing_asks_for_nothing(fleet, generated, monkeypatch):
    statuses = {m: Summary(["ovh-s3/access-key"] if m == "node1" else [], [], []) for m in ("node1", "node2", "node3")}
    monkeypatch.setattr(secretstore, "status", lambda root, m: statuses[m])
    monkeypatch.setattr(secrets, "cloud_issued", lambda ctx: {"ovh-s3"})
    actions.find("secrets", "provision").run(fleet, {})
    assert generated == []


def test_provision_asks_for_the_pair_where_no_provider_is_named(fleet, generated, monkeypatch):
    statuses = {m: Summary(["ovh-s3/access-key"] if m == "node1" else [], [], []) for m in ("node1", "node2", "node3")}
    monkeypatch.setattr(secretstore, "status", lambda root, m: statuses[m])
    with ui.scripted([True]):
        actions.find("secrets", "provision").run(fleet, {})
    assert generated == [([("node1", "ovh-s3")], False)]


@pytest.mark.parametrize(
    "summary",
    [
        Summary([], [], ["luks"]),
        Summary(["volume-identity/secret"], [], []),
        Summary(["initrd-ssh/ssh_host_ed25519_key"], [], []),
        Summary([], [], ["emergency-access"]),
    ],
)
def test_provision_does_not_make_a_node_held_secret_anew_on_an_installed_node(fleet, generated, monkeypatch, summary):
    # Generating it for node1 would make it anew, and node1 is installed: its disks, its
    # initrd and its ESP all still have the old value. node2 is not installed yet, so it is
    # generated there as usual, and the run still fails for node1.
    statuses = {"node1": summary, "node2": summary, "node3": Summary([], [], [])}
    monkeypatch.setattr(secretstore, "status", lambda root, m: statuses[m])
    assert fleet.installed == ["node1"]
    with ui.scripted([True]), pytest.raises(AvcError, match="not provisioned on node1"):
        actions.find("secrets", "provision").run(fleet, {})
    name = (summary.missing or summary.outdated)[0].split("/")[0]
    assert generated == [([("node2", name)], False)]


@pytest.mark.parametrize("generator", ["juicefs-rsa", "restic", "blog-jfs"])
def test_provision_does_not_make_what_opens_existing_data_through_another_machine(fleet, generated, monkeypatch, generator):
    # A shared generator is every node's. node1 is installed and holds the data the old
    # value opens; that node2 is not installed must not let the fleet's value be made anew
    # through node2. What node2 alone is short of is still made.
    gens = {m: [*secretstore.generators(fleet.root, m), GeneratorInfo(generator, True, (SecretFile("x", True, True),), (), ())]
            for m in ("node1", "node2", "node3")}
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: gens[machine])
    shared = Summary([f"{generator}/x"], [], [])
    statuses = {"node1": shared, "node2": Summary([f"{generator}/x", "wg-ctrl/private"], [], []), "node3": shared}
    monkeypatch.setattr(secretstore, "status", lambda root, m: statuses[m])
    with ui.scripted([True]), pytest.raises(AvcError, match="not provisioned on node1"):
        actions.find("secrets", "provision").run(fleet, {})
    assert generated == [([("node2", "wg-ctrl")], False)]


def _app_volume_key(fleet, monkeypatch, committed: bool):
    """blog-jfs, shared and missing everywhere, node1 installed; its file once in git when
    `committed` (then lost), never otherwise."""
    import subprocess

    stored = "secrets/shared/blog-jfs/rsa.pem.age"
    gen = GeneratorInfo("blog-jfs", True, (SecretFile("rsa.pem", True, True, "services", stored),), (), ())
    gens = {m: [*secretstore.generators(fleet.root, m), gen] for m in ("node1", "node2", "node3")}
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: gens[machine])
    monkeypatch.setattr(secretstore, "status", lambda root, m: Summary(["blog-jfs/rsa.pem"], [], []))
    git = lambda *a: subprocess.run(["git", *a], cwd=fleet.root, check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "start")
    if committed:
        (fleet.root / stored).parent.mkdir(parents=True)
        (fleet.root / stored).write_text("ciphertext")
        git("add", stored)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "the key")
        git("rm", "-q", stored)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "lost")


def test_provision_makes_a_new_apps_volume_key_on_an_installed_fleet(fleet, generated, monkeypatch):
    # An app added to a running cluster: its volume key has never existed, so nothing has
    # formatted its volume, and it is made like any other (once, through node1).
    _app_volume_key(fleet, monkeypatch, committed=False)
    with ui.scripted([True]):
        actions.find("secrets", "provision").run(fleet, {})
    assert len(generated) == 1, generated
    assert {g for _, g in generated[0][0]} == {"blog-jfs"}, generated


def test_provision_does_not_make_an_apps_volume_key_git_once_held(fleet, generated, monkeypatch):
    # Lost, not new: git has it, the volume was formatted with it, and a new one reads none
    # of the app's files.
    _app_volume_key(fleet, monkeypatch, committed=True)
    # Nothing is left to make, so nothing is asked.
    with ui.scripted([]), pytest.raises(AvcError, match="not provisioned on node1"):
        actions.find("secrets", "provision").run(fleet, {})
    assert generated == []


def _initrd_pq(fleet, monkeypatch, committed_for: tuple[str, ...]):
    """initrd-ssh-pq, per machine and missing on node1 and node2, node1 installed; its file
    once in git (then lost) for the machines in `committed_for`."""
    import subprocess

    def gen_for(m):
        stored = f"secrets/per-machine/{m}/initrd-ssh-pq/ssh_host_mldsa44_ed25519_key.age"
        return GeneratorInfo(
            "initrd-ssh-pq", False, (SecretFile("ssh_host_mldsa44_ed25519_key", True, True, "partitioning", stored),), (), ()
        )

    gens = {m: [*secretstore.generators(fleet.root, m), *([gen_for(m)] if m != "node3" else [])] for m in ("node1", "node2", "node3")}
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: gens[machine])
    missing = Summary(["initrd-ssh-pq/ssh_host_mldsa44_ed25519_key"], [], [])
    statuses = {"node1": missing, "node2": missing, "node3": Summary([], [], [])}
    monkeypatch.setattr(secretstore, "status", lambda root, m: statuses[m])
    git = lambda *a: subprocess.run(["git", *a], cwd=fleet.root, check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "start")
    for m in committed_for:
        stored = fleet.root / f"secrets/per-machine/{m}/initrd-ssh-pq/ssh_host_mldsa44_ed25519_key.age"
        stored.parent.mkdir(parents=True)
        stored.write_text("ciphertext")
        git("add", str(stored))
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", f"{m}'s key")
        git("rm", "-q", str(stored))
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "lost")


def test_provision_makes_the_initrds_post_quantum_key_for_an_installed_node_the_first_time(fleet, generated, monkeypatch):
    # The library gained initrd-ssh-pq after node1 was installed: no node holds one yet, so it
    # is made for node1 as for node2, and placed by hand before the closure that names it.
    _initrd_pq(fleet, monkeypatch, committed_for=())
    said = []
    monkeypatch.setattr(secrets.ui, "say", lambda m: said.append(m))
    shipped = []
    monkeypatch.setattr(secrets.ship, "ship", lambda *a, **k: shipped.append(k) or False)
    with ui.scripted([True]):
        actions.find("secrets", "provision").run(fleet, {})
    assert generated == [([("node1", "initrd-ssh-pq"), ("node2", "initrd-ssh-pq")], False)]
    # The installed node's command, with its name, and none for the one not installed yet,
    # which its install gives the key.
    place = "secrets reveal node1:initrd-ssh-pq/ssh_host_mldsa44_ed25519_key | ssh root@node1 install -D -m 0400"
    assert any(m.startswith("node1: ") and place in m for m in said), said
    assert not any("node2" in m for m in said), said
    # Merged before the key is placed, every installed node would refuse each closure: the
    # pull request is opened and left off auto-merge until then.
    assert len(shipped) == 1 and "node1" in shipped[0]["hold"] and "node2" not in shipped[0]["hold"], shipped


def test_provision_puts_a_change_that_needs_nothing_placed_on_auto_merge(fleet, generated, monkeypatch):
    # Only node2, not installed, needs the key: its install places it, so nothing waits.
    _initrd_pq(fleet, monkeypatch, committed_for=("node1",))
    shipped = []
    monkeypatch.setattr(secrets.ship, "ship", lambda *a, **k: shipped.append(k) or True)
    with ui.scripted([True]), pytest.raises(AvcError, match="not provisioned on node1"):
        actions.find("secrets", "provision").run(fleet, {})
    assert len(shipped) == 1 and shipped[0]["hold"] is None, shipped


def test_provision_does_not_remake_the_initrds_post_quantum_key_git_once_held_for_that_node(fleet, generated, monkeypatch):
    # Held, lost from the tree: node1's initrd serves the old one, so a new one is not made
    # for it. node2's was never committed (another machine's history does not count), so
    # node2's is made.
    _initrd_pq(fleet, monkeypatch, committed_for=("node1",))
    with ui.scripted([True]), pytest.raises(AvcError, match="not provisioned on node1"):
        actions.find("secrets", "provision").run(fleet, {})
    assert generated == [([("node2", "initrd-ssh-pq")], False)]


def test_the_initrds_post_quantum_key_is_not_rotated_from_here(fleet, generated, monkeypatch):
    _initrd_pq(fleet, monkeypatch, committed_for=())
    with pytest.raises(AvcError, match="refusing to regenerate initrd-ssh-pq"):
        actions.find("secrets", "rotate").run(fleet, {"generator": "initrd-ssh-pq"})
    assert generated == []


def test_provision_makes_what_reads_a_missing_generator_too(fleet, generated, monkeypatch):
    # nomad-tls is issued by nomad-ca: a new CA with the old certificates is a cluster that
    # refuses itself. And luks reading a missing generator on an installed node is held.
    tls = GeneratorInfo("nomad-tls", False, (SecretFile("agent.key", True, True),), (), ("nomad-ca",))
    gens = {m: [*secretstore.generators(fleet.root, m), tls] for m in ("node1", "node2", "node3")}
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: gens[machine])
    monkeypatch.setattr(secretstore, "status", lambda root, m: Summary(["nomad-ca/ca.crt"], [], []))
    with ui.scripted([True]):
        actions.find("secrets", "provision").run(fleet, {})
    assert generated == [([(m, g) for m in ("node1", "node2", "node3") for g in ("nomad-ca", "nomad-tls")], False)]


def test_a_per_machine_path_names_its_machine(tmp_path):
    # Where a file is kept comes from the flake (lib/secrets-layout.nix), per machine.
    f = SecretFile("ssh_host_ed25519_key", True, True, "partitioning", "secrets/per-machine/node2/initrd-ssh/ssh_host_ed25519_key.age")
    gen = GeneratorInfo("initrd-ssh", False, (f,))
    assert gen.path(tmp_path, f) == tmp_path / "secrets/per-machine/node2/initrd-ssh/ssh_host_ed25519_key.age"
    assert f.age_name == "per-machine/node2/initrd-ssh/ssh_host_ed25519_key" and not f.lowered


# ── replacing a data-bound key, after a node left the operators' control ─────


@pytest.fixture
def with_data_keys(fleet, monkeypatch):
    extra = [GeneratorInfo(n, True, (SecretFile("x", True, True),), (), ()) for n in ("juicefs-rsa", "restic", "blog-jfs")]
    gens = {m: [*secretstore.generators(fleet.root, m), *extra] for m in ("node1", "node2", "node3")}
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: gens[machine])
    return fleet


@pytest.mark.parametrize("generator", ["juicefs-rsa", "restic", "blog-jfs"])
def test_replace_makes_a_data_bound_key_only_for_its_name_typed_back(with_data_keys, generated, generator):
    # What `rotate` and `provision` refuse for good has one way through, and it is typed.
    with ui.scripted([f"replace {generator}"]):
        actions.find("secrets", "replace").run(with_data_keys, {"generator": generator})
    assert generated == [([("node1", generator)], True)]


@pytest.mark.parametrize("answer", ["juicefs-rsa", "yes", "replace restic", ""])
def test_replace_makes_nothing_for_any_other_answer(with_data_keys, generated, answer):
    from avc.errors import Aborted

    with ui.scripted([answer]), pytest.raises(Aborted):
        actions.find("secrets", "replace").run(with_data_keys, {"generator": "juicefs-rsa"})
    assert generated == []


def test_replace_is_not_something_yes_answers(with_data_keys, generated, monkeypatch):
    # `avc -y` takes confirmations as given. This is not a confirmation.
    monkeypatch.setattr(ui, "assume_yes", True)
    with pytest.raises(AvcError, match="not something `-y` answers"):
        actions.find("secrets", "replace").run(with_data_keys, {"generator": "restic"})
    assert generated == []


@pytest.mark.parametrize("generator", ["luks", "initrd-ssh", "nomad-ca", "wg-ctrl"])
def test_replace_is_for_data_bound_keys_and_nothing_else(with_data_keys, generated, generator):
    # The disk-bound ones stay refused by every command: a new recovery key opens no disk.
    with pytest.raises(AvcError, match="is not bound to data"):
        actions.find("secrets", "replace").run(with_data_keys, {"generator": generator})
    assert generated == []


def test_replace_offers_only_the_data_bound_keys(with_data_keys):
    assert secrets.replaceable(with_data_keys) == ["blog-jfs", "juicefs-rsa", "restic"]


def test_the_readers_are_planned_without_asking_a_node(fleet, monkeypatch):
    # Planned before the commit: a probe of every node here would stop a change from
    # shipping because no node answers.
    fleet.__dict__["installed"] = ["node1", "node2", "node3"]
    monkeypatch.setattr(Node, "run", lambda *a, **k: pytest.fail("planning ran something on a node"))
    assert secrets._readers(fleet, ["wp-blog", "wp-blog-api"]) == ["blog"]


def test_a_rotation_asks_nomad_for_no_restart(fleet, generated, monkeypatch):
    # The deploy restarts every app that mounts the new value, on each node once it has
    # switched (modules/app-container.nix). A restart asked of Nomad after the deploy as
    # well would restart each of them twice.
    blog = GeneratorInfo("wp-blog", True, (SecretFile("env", True, True),), (), ())
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: [blog])
    shipped = []
    monkeypatch.setattr(secrets.ship, "ship", lambda *a, **k: shipped.append(k) or True)
    with ui.scripted([True]):
        actions.find("secrets", "rotate").run(fleet, {"generator": "wp-blog"})
    assert generated == [([("node1", "wp-blog")], True)]
    assert shipped and all(not k.get("post") for k in shipped)


def test_an_r2_rotation_asks_nomad_for_no_restart(fleet, monkeypatch):
    # The R2 key is a secret the site's app mounts (wp-<slug>-api), so the deploy restarts
    # the app as for any other rotation, and a restart asked of Nomad as well would be a
    # second one.
    from avc.flows import sites

    monkeypatch.setattr(sites, "_provision", lambda *a, **k: None)
    shipped = []
    monkeypatch.setattr(sites.ship, "ship", lambda *a, **k: shipped.append(k) or True)
    sites.r2_rotate(fleet, "blog")
    assert shipped and all(not k.get("post") for k in shipped)


@pytest.fixture
def stored(fleet, monkeypatch):
    """What was stored: (machine, generator/file, bytes), and what followed it."""
    calls = []

    class Store:
        def set(self, machine, var_id, value):
            calls.append((machine, var_id, value))

    monkeypatch.setattr(secretstore, "store", lambda root: Store())
    monkeypatch.setattr(secretstore, "rekey", lambda root: calls.append("rekey"))
    monkeypatch.setattr(secrets.ship, "ship", lambda ctx, message, **k: calls.append(message) or True)
    return calls


def _set(fleet, *argv):
    args = build_parser().parse_args(["secrets", "set", *argv])
    args._action.run(fleet, {a.name: getattr(args, a.name) for a in args._action.args})


@pytest.mark.parametrize("content", [b"token", b"token\n", b"a\r\nb\n\n", "clé\n".encode()])
@pytest.mark.parametrize("var", ["nomad-ca/ca.crt", "node2:wg-ctrl/private"])
def test_set_stores_from_a_path_what_the_file_choice_stores(fleet, stored, tmp_path, var, content):
    file = tmp_path / "value"
    file.write_bytes(content)
    with ui.scripted(["file", str(file)]):
        _set(fleet, var)
    asked = list(stored)
    stored.clear()
    with ui.scripted([]):
        _set(fleet, var, str(file))
    assert stored == asked
    assert len(stored) == 3


def test_set_reads_a_path_from_the_working_directory_or_home(fleet, stored, tmp_path, monkeypatch):
    for name in ("cwd", "home"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "value").write_text(name)
    monkeypatch.chdir(tmp_path / "cwd")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    with ui.scripted([]):
        _set(fleet, "nomad-ca/ca.crt", "value")
        _set(fleet, "nomad-ca/ca.crt", "~/value")
    assert [c[2] for c in stored if isinstance(c, tuple)] == [b"cwd", b"home"]


def test_set_refuses_a_path_it_cannot_use_and_writes_nothing(fleet, stored, tmp_path):
    (tmp_path / "empty").touch()
    (tmp_path / "binary").write_bytes(b"\xff\xfe")
    for name, why in {"missing": "No such file", ".": "Is a directory", "empty": "is empty", "binary": "not UTF-8"}.items():
        # A disk-bound secret asks before it is overwritten: not even that is asked.
        with ui.scripted([]), pytest.raises(AvcError, match=why):
            _set(fleet, "node1:luks/passphrase", str(tmp_path / name))
    assert stored == []


def test_set_with_a_path_still_asks_before_overwriting_what_is_bound(fleet, stored, tmp_path):
    (tmp_path / "value").write_text("x")
    with ui.scripted(["no"]), pytest.raises(ui.Aborted):
        _set(fleet, "node1:luks/passphrase", str(tmp_path / "value"))
    assert stored == []


def test_set_without_a_path_asks_for_the_value(fleet, stored):
    with ui.scripted(["prompt", "typed"]):
        _set(fleet, "nomad-ca/ca.crt")
    assert stored[0] == ("node1", "nomad-ca/ca.crt", b"typed")
