"""What the rollback commands send to a node, and what they do with the answer.
tests/deploy-safety.nix runs the same scripts on a real profile and tick."""

from __future__ import annotations

import dataclasses
import json
import os
import shlex
import subprocess

import pytest

from avc import actions
from avc.cli import build_parser
from avc.core import deploy_state
from avc.core.node import Node
from avc.errors import Aborted, AvcError

BASENAME = "0" * 32 + "-nixos-system-node1-26.05"


@pytest.fixture
def ssh(monkeypatch):
    """Answers per host: (exit status, stdout, stderr). Records what each host was sent."""
    answers: dict[str, tuple[int, str, str]] = {}
    sent: list[tuple[str, str]] = []

    def run(self, command, check=True, timeout=60):
        rc, out, err = answers.get(self.name, (0, "", ""))
        sent.append((self.name, command))
        if check and rc != 0:
            raise AvcError(err)
        return subprocess.CompletedProcess([], rc, out, err)

    monkeypatch.setattr(Node, "run", run)
    return answers, sent


@pytest.fixture
def fleet(ctx, index):
    nodes = {n: dict(index.nodes["node1"]) for n in ("node1", "node2", "node3")}
    ctx.__dict__["index"] = dataclasses.replace(index, nodes=nodes)
    ctx.__dict__["installed"] = list(nodes)
    return ctx


def run(ctx, group, name, **given):
    actions.find(group, name).run(ctx, given)


def test_the_commands_parse():
    parser = build_parser()
    args = parser.parse_args(["boot", "rollback", "--all"])
    assert args.all and args.node is None and args._action.name == "rollback"
    args = parser.parse_args(["boot", "unrollback", "node1", BASENAME])
    assert (args.node, args.closure) == ("node1", BASENAME)
    assert parser.parse_args(["deploy", "retry", "node1"]).node == "node1"


def test_retry_sends_the_script(ctx, ssh):
    run(ctx, "deploy", "retry", node="node1")
    assert ssh[1] == [("node1", deploy_state.RETRY)]


def test_rollback_sends_the_script(ctx, ssh):
    answers, sent = ssh
    answers["node1"] = (0, BASENAME + "\n", "")
    run(ctx, "boot", "rollback", node="node1", all=False)
    assert sent == [("node1", deploy_state.REFUSE_LATER)]


def test_rollback_with_nothing_after_is_an_error_on_one_node(ctx, ssh):
    ssh[0]["node1"] = (deploy_state.NOTHING_AFTER, "", "it runs its newest generation")
    with pytest.raises(AvcError, match="newest generation"):
        run(ctx, "boot", "rollback", node="node1", all=False)


@pytest.mark.parametrize("answer", [(255, "", "Connection refused"), (0, "", "")])
def test_rollback_that_did_not_refuse_anything_is_an_error(ctx, ssh, answer):
    # The second is a clean exit that names no closure: no proof anything was listed.
    ssh[0]["node1"] = answer
    with pytest.raises(AvcError):
        run(ctx, "boot", "rollback", node="node1", all=False)


def test_rollback_all_tries_every_node_and_then_fails(fleet, ssh):
    answers, sent = ssh
    answers["node1"] = (255, "", "Connection refused")
    answers["node2"] = (deploy_state.NOTHING_AFTER, "", "it runs its newest generation")
    answers["node3"] = (0, BASENAME + "\n", "")
    with pytest.raises(AvcError, match="not rolled back: node1$"):
        run(fleet, "boot", "rollback", node=None, all=True)
    assert [host for host, _ in sent] == ["node1", "node2", "node3"]


def test_rollback_all_allows_a_node_with_nothing_after(fleet, ssh):
    answers, _ = ssh
    answers["node1"] = (deploy_state.NOTHING_AFTER, "", "it runs its newest generation")
    answers["node2"] = (deploy_state.NOTHING_AFTER, "", "it runs its newest generation")
    answers["node3"] = (0, BASENAME + "\n", "")
    run(fleet, "boot", "rollback", node=None, all=True)


def test_rollback_all_with_nothing_anywhere_is_an_error(fleet, ssh):
    answers, _ = ssh
    for n in ("node1", "node2", "node3"):
        answers[n] = (deploy_state.NOTHING_AFTER, "", "it runs its newest generation")
    with pytest.raises(AvcError, match="no node had anything"):
        run(fleet, "boot", "rollback", node=None, all=True)


def test_rollback_refuses_a_node_and_all(ctx, ssh):
    with pytest.raises(AvcError, match="not both"):
        run(ctx, "boot", "rollback", node="node1", all=True)
    assert ssh[1] == []


@pytest.mark.parametrize("closure", [BASENAME, f"/nix/store/{BASENAME}"])
def test_unrollback_takes_a_basename_or_a_store_path(ctx, ssh, closure):
    run(ctx, "boot", "unrollback", node="node1", closure=closure)
    assert ssh[1] == [("node1", deploy_state.unrefuse_script(BASENAME))]


@pytest.mark.parametrize(
    "closure",
    [
        "x",
        f"{BASENAME}; rm -rf /",
        f"$(reboot)-{BASENAME}",
        f"/nix/store/../{BASENAME}",
        "e" * 32 + "-nixos-system",  # e is not in Nix's alphabet
        BASENAME + "\nsecond",
    ],
)
def test_unrollback_sends_nothing_for_a_bad_name(ctx, ssh, closure):
    with pytest.raises(AvcError, match="not a closure"):
        run(ctx, "boot", "unrollback", node="node1", closure=closure)
    assert ssh[1] == []


# ── install, unlock, bind, reboot ───────────────────────────────────────────

from avc.core import repo  # noqa: E402
from avc.core import secretstore  # noqa: E402
from avc.core.repo import Change  # noqa: E402
from avc.flows import boot as boot_flow  # noqa: E402

PASSPHRASE = "0f" * 32


def test_every_boot_command_is_registered():
    names = {a.name for a in actions.in_group("boot")}
    assert {"preflight", "install", "unlock", "status", "enroll", "bind", "reboot", "rollback", "unrollback"} <= names


@pytest.mark.parametrize(
    "change",
    [
        Change("??", "secrets/per-machine/node1/volume-identity/hash"),
        Change(" M", "secrets/per-machine/node1/luks/passphrase.age"),
        Change("??", "secrets/rekeyed/node1/0a6b3fd375141137c563ac0eb80eed1f-per-machine/node1/wg-ctrl/private.age"),
    ],
)
def test_preflight_refuses_secrets_that_are_not_committed(ctx, monkeypatch, change):
    evaluated = []
    monkeypatch.setattr(repo, "changes", lambda root: [Change(" M", "topology.nix"), change])
    monkeypatch.setattr(boot_flow.proc, "out", lambda *a, **k: evaluated.append(a) or "{}")
    with pytest.raises(AvcError, match="not committed"):
        run(ctx, "boot", "preflight", node="node1")
    assert evaluated == []


def test_preflight_forces_both_drvpaths(ctx, monkeypatch):
    seen = []
    monkeypatch.setattr(repo, "changes", lambda root: [Change(" M", "topology.nix")])

    def out(cmd, cwd=None, timeout=None):
        seen.append(cmd)
        return '{"toplevel": "/nix/store/x.drv", "disko": "/nix/store/y.drv", "identity": "ab"}'

    monkeypatch.setattr(boot_flow.proc, "out", out)
    monkeypatch.setattr(boot_flow, "_fingerprint", lambda pub: "fp")
    run(ctx, "boot", "preflight", node="node1")
    (cmd,) = seen
    assert cmd[:4] == ["nix", "eval", "--json", ".#nixosConfigurations.node1.config"]
    assert "system.build.toplevel.drvPath" in cmd[-1] and "system.build.diskoScript.drvPath" in cmd[-1]
    # And reads nothing else but the identity hash and what the build gate would refuse,
    # both options the library declares on every node: one the node's configuration does
    # not define would fail the whole evaluation.
    assert cmd[-1] == (
        "c: { toplevel = c.system.build.toplevel.drvPath; disko = c.system.build.diskoScript.drvPath; "
        "identity = c.cluster.boot.identity.hash; "
        "unprovisioned = if c.cluster.secrets.requireProvisioned then c.cluster.secrets.unprovisioned else [ ]; }"
    )


UNPROVISIONED_LINE = (
    "secrets/shared/demo-jfs/pg-password.age is not in the repository "
    "(demo-jfs/pg-password, for /run/secrets/shared/demo-jfs/pg-password): `avc secrets provision`"
)


@pytest.mark.parametrize("opted_out", [False, True])
def test_preflight_refuses_a_node_short_of_a_secret(ctx, monkeypatch, opted_out):
    # The toplevel's drvPath evaluates without the secret (the gate is a build failure, so a
    # site evaluates before its secrets exist); the install would fail at the build, after
    # the node's identity was made. The preflight refuses first, naming the file.
    if opted_out:
        monkeypatch.setitem(ctx.index.nodes["node1"], "boot", {"enabled": False})
    monkeypatch.setattr(repo, "changes", lambda root: [])
    facts = {"toplevel": "t", "disko": "d", "identity": "i", "unprovisioned": [UNPROVISIONED_LINE]}
    monkeypatch.setattr(boot_flow.proc, "out", lambda *a, **k: json.dumps(facts))
    monkeypatch.setattr(boot_flow, "_fingerprint", lambda pub: "fp")
    with pytest.raises(AvcError, match="would not build: 1 secret") as e:
        if opted_out:
            boot_flow.plain_preflight(ctx, "node1")
        else:
            run(ctx, "boot", "preflight", node="node1")
    assert UNPROVISIONED_LINE in str(e.value)


def test_preflight_refuses_an_opted_out_node(ctx, monkeypatch):
    monkeypatch.setitem(ctx.index.nodes["node1"], "boot", {"enabled": False, "sshPort": 2222, "hostKeyPub": None})
    with pytest.raises(AvcError, match="boot security off"):
        run(ctx, "boot", "preflight", node="node1")


def test_unlock_argv_is_exact():
    assert boot_flow.unlock_argv("192.0.2.1", 2222, "/tmp/kh") == [
        "ssh",
        "-tt",
        "-p",
        "2222",
        "-o",
        "UserKnownHostsFile=/tmp/kh",
        "-o",
        "StrictHostKeyChecking=yes",
        "root@192.0.2.1",
        "systemd-tty-ask-password-agent",
        "--query",
    ]
    assert (
        boot_flow.known_hosts_line("192.0.2.1", 2222, "ssh-ed25519 AAAAkey initrd-host")
        == "[192.0.2.1]:2222 ssh-ed25519 AAAAkey\n"
    )


def test_unlock_pins_the_repositorys_host_key(ctx, monkeypatch):
    calls = []

    def fake_run(argv):
        known = argv[argv.index("-o") + 1].removeprefix("UserKnownHostsFile=")
        calls.append((argv, open(known).read()))
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(boot_flow.subprocess, "run", fake_run)
    run(ctx, "boot", "unlock", node="node1")
    ((argv, known),) = calls
    pub = ctx.index.nodes["node1"]["boot"]["hostKeyPub"]
    assert known == f"[192.0.2.1]:2222 {' '.join(pub.split()[:2])}\n"
    assert argv[-3:] == ["root@192.0.2.1", "systemd-tty-ask-password-agent", "--query"]


HYBRID_PUB = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkFixtureHybridHostKeyNotARealOne initrd-host"


def test_unlock_pins_the_hybrid_host_key_alone_when_the_repository_has_it(ctx, monkeypatch):
    # With the ed25519 key beside it, whoever can forge Ed25519 would only have to offer that.
    monkeypatch.setitem(ctx.index.nodes["node1"]["boot"], "hybridHostKeyPub", HYBRID_PUB)
    calls = []

    def fake_run(argv):
        known = argv[argv.index("-o") + 1].removeprefix("UserKnownHostsFile=")
        calls.append((argv, open(known).read()))
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(boot_flow.subprocess, "run", fake_run)
    run(ctx, "boot", "unlock", node="node1")
    run(ctx, "boot", "unlock", node="node1", ed25519=True)
    (argv, known), (argv_ed, known_ed) = calls
    assert known == f"[192.0.2.1]:2222 {' '.join(HYBRID_PUB.split()[:2])}\n"
    assert "HostKeyAlgorithms=ssh-mldsa44-ed25519" in argv
    assert argv[-3:] == ["root@192.0.2.1", "systemd-tty-ask-password-agent", "--query"]
    # --ed25519: the old key, for an initrd built before the hybrid one, and no algorithm pinned.
    pub = ctx.index.nodes["node1"]["boot"]["hostKeyPub"]
    assert known_ed == f"[192.0.2.1]:2222 {' '.join(pub.split()[:2])}\n"
    assert not any(a.startswith("HostKeyAlgorithms=") for a in argv_ed)


def test_unlock_refused_by_an_older_initrd_names_the_way_back(ctx, monkeypatch):
    monkeypatch.setitem(ctx.index.nodes["node1"]["boot"], "hybridHostKeyPub", HYBRID_PUB)
    monkeypatch.setattr(boot_flow.subprocess, "run", lambda argv: subprocess.CompletedProcess(argv, 255))
    with pytest.raises(AvcError, match="avc boot unlock node1 --ed25519"):
        run(ctx, "boot", "unlock", node="node1")


def test_the_hybrid_host_key_is_shown_first_with_its_own_file():
    hybrid = ("ssh-mldsa44-ed25519", "AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkA")
    ed = ("ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAA")
    text = f"h {ed[0]} {ed[1]}\nh {hybrid[0]} {hybrid[1]}\n"
    assert boot_flow.hostpin.parse_keys(text, hosted=True) == [hybrid, ed]
    assert boot_flow._console_command(hybrid) == "ssh-keygen -lf /etc/ssh/ssh_host_mldsa44_ed25519_key.pub"
    assert boot_flow._console_command(ed) == "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    assert boot_flow._console_command(("ecdsa-sha2-nistp256", "AAAA")) == "ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub"


RESCUE_KEY = ("ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAIFixtureRescueHostKeyNotARealOne".ljust(68, "0"))
RESCUE_FP = boot_flow.hostpin.fingerprint(RESCUE_KEY)


@pytest.fixture
def installer_runs(ctx, monkeypatch):
    """`avc boot install` with its preflight answered and the site's installer recorded:
    (argv, env) per run, the exit status it is given, and what was shipped after."""
    state = {"runs": [], "rc": 0, "shipped": [], "scans": [], "ssh": []}
    monkeypatch.setattr(repo, "changes", lambda root: [])
    monkeypatch.setattr(boot_flow.proc, "out", lambda *a, **k: '{"toplevel": "t", "disko": "d", "identity": "i"}')
    monkeypatch.setattr(boot_flow.proc, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "", ""))
    # The rescue system: the host key it presents, and the one in its /etc/ssh, which the
    # kexec carries (here the same).
    monkeypatch.setattr(boot_flow.hostpin, "scan", lambda host, port=None: state["scans"].append((host, port)) or [RESCUE_KEY])

    def fake_ssh(argv, **k):
        state["ssh"].append(list(argv))
        return subprocess.CompletedProcess(argv, 0, " ".join(RESCUE_KEY) + " root@rescue\nnic eth0 02:00:00:00:00:01\n", "")

    def fake_installer(argv, cwd, env, pin):
        state["runs"].append((list(argv), dict(env or {}), cwd))
        state["known_hosts"] = pin.known_hosts.read_text()
        return state["rc"]

    monkeypatch.setattr(boot_flow.subprocess, "run", fake_ssh)
    monkeypatch.setattr(boot_flow.hostpin, "run_watched", fake_installer)
    monkeypatch.setattr(boot_flow.ship, "ship", lambda ctx, message, **k: state["shipped"].append((message, k.get("paths"))) or True)
    monkeypatch.delenv(boot_flow.INSTALL_ARGS_ENV, raising=False)
    return state


def test_install_refuses_a_node_without_a_wan_mac(ctx, installer_runs, monkeypatch):
    # br-wan would take a MAC made from the machine-id, and OVH drops every frame from it.
    monkeypatch.delitem(ctx.index.nodes["node1"], "wanMac")
    with pytest.raises(AvcError, match="no wanMac"):
        run(ctx, "boot", "install", node="node1", target="192.0.2.9")
    assert installer_runs["scans"] == [] and installer_runs["runs"] == []


def test_install_asks_then_runs_the_sites_installer_and_ships_the_identity(ctx, installer_runs):
    from avc import ui

    with ui.scripted([True, "node1"]):
        run(ctx, "boot", "install", node="node1", target="192.0.2.9", identity="/keys/rescue")
    ((argv, env, cwd),) = installer_runs["runs"]
    # The site's own app for this node (lib/mk-cluster.nix); what follows the target is nixos-anywhere's.
    assert argv == ["nix", "run", ".#install-node1", "--", "root@192.0.2.9", "-i", "/keys/rescue"]
    assert cwd == ctx.root
    # Asked here, once, by name; the installer does not ask again.
    assert env["IH_ASSUME_YES"] == "1"
    # The hook is this program, and reaches the installer with the same key, under the
    # same pin (tests/test_install_pin.py is what the pin does).
    assert os.path.isabs(env[boot_flow.SELF_ENV])
    assert shlex.split(env[boot_flow.INSTALL_SSH_ENV]) == ["-i", "/keys/rescue"]
    assert env["PATH"].split(os.pathsep)[0] == os.path.join(env[boot_flow.hostpin.PIN_ENV], "bin")
    assert installer_runs["known_hosts"] == f"avc-install-node1 {' '.join(RESCUE_KEY)}\n"
    # What the hook wrote is the node's recipient and what was rekeyed to it.
    assert installer_runs["shipped"] == [("feat(secrets): node1's age identity, and what it reads rekeyed to it", ["secrets/"])]


def test_install_passes_a_sites_extra_arguments_to_nixos_anywhere(ctx, installer_runs, monkeypatch):
    from avc import ui

    monkeypatch.setenv(boot_flow.INSTALL_ARGS_ENV, "--kexec /tmp/kexec.tar.gz --ssh-option Port=2200")
    with ui.scripted([True, "node1"]):
        run(ctx, "boot", "install", node="node1", target="root@192.0.2.9", identity=None)
    assert installer_runs["runs"][0][0][4:] == ["root@192.0.2.9", "--kexec", "/tmp/kexec.tar.gz", "--ssh-option", "Port=2200"]


def test_install_reads_the_host_key_on_the_port_nixos_anywhere_is_given(ctx, installer_runs, monkeypatch):
    from avc import ui

    monkeypatch.setenv(boot_flow.INSTALL_ARGS_ENV, "--ssh-port 2200 --kexec /tmp/kexec.tar.gz")
    with ui.scripted([True, "node1"]):
        run(ctx, "boot", "install", node="node1", target="root@192.0.2.9", identity=None)
    assert installer_runs["scans"] == [("192.0.2.9", 2200)]
    (carry,) = installer_runs["ssh"]
    assert carry[carry.index("-p") + 1] == "2200"


def test_install_runs_nothing_unless_the_nodes_name_is_typed(ctx, installer_runs):
    from avc import ui
    from avc.errors import Aborted

    with ui.scripted([True, "node2"]), pytest.raises(Aborted):
        run(ctx, "boot", "install", node="node1", target="192.0.2.9", identity=None)
    assert installer_runs["runs"] == [] and installer_runs["shipped"] == [] and installer_runs["ssh"] == []


def test_a_failed_install_ships_nothing(ctx, installer_runs):
    from avc import ui

    installer_runs["rc"] = 1
    with ui.scripted([True, "node1"]), pytest.raises(AvcError, match="ended with status 1"):
        run(ctx, "boot", "install", node="node1", target="192.0.2.9", identity=None)
    assert installer_runs["shipped"] == []


def test_install_of_an_opted_out_node_skips_what_it_does_not_have(ctx, installer_runs, monkeypatch):
    # insecurePlaintextBoot: no identity hash and no initrd key to print, plain disks. Its
    # secrets are still its TPM's, so the installer and its hook run all the same.
    from avc import ui

    ctx.index.nodes["node1"]["boot"] = {"enabled": False}
    evaluated = []
    monkeypatch.setattr(boot_flow.proc, "out", lambda cmd, **k: evaluated.append(cmd[-1]) or "{}")
    with ui.scripted([True, "node1"]):
        run(ctx, "boot", "install", node="node1", target="192.0.2.9", identity=None)
    assert evaluated == [boot_flow.PLAIN_PREFLIGHT_APPLY]
    assert installer_runs["runs"][0][0][:4] == ["nix", "run", ".#install-node1", "--"]
    assert len(installer_runs["shipped"]) == 1


def test_stage_is_the_installers_hook_and_says_so_when_run_by_hand(ctx, monkeypatch):
    for v in ("IH_TARGET", "IH_EXTRA_FILES", "IH_DISK_KEYS", boot_flow.hostpin.PIN_ENV):
        monkeypatch.delenv(v, raising=False)
    with pytest.raises(AvcError, match="avc boot install node1"):
        run(ctx, "boot", "stage", node="node1")


@pytest.fixture
def piped(monkeypatch):
    """What each pipe to a node sent: (command, stdin)."""
    sent: list[tuple[str, str]] = []

    def pipe(self, command, data, check=True, timeout=120):
        sent.append((command, data))
        return subprocess.CompletedProcess([], 0, "Bound.\n", "")

    monkeypatch.setattr(Node, "pipe", pipe)
    return sent


def test_bind_parses_a_node_and_two_switches():
    parser = build_parser()
    args = parser.parse_args(["boot", "bind", "node1", "--replace", "--device", "/dev/disk/by-partlabel/disk-nvme1-luks"])
    assert (args.node, args.replace, args.device) == ("node1", True, "/dev/disk/by-partlabel/disk-nvme1-luks")
    args = parser.parse_args(["boot", "bind", "node1"])
    assert (args.node, args.replace, args.device, args.recovery_key) == ("node1", False, None, False)
    assert parser.parse_args(["boot", "bind", "node1", "--recovery-key"]).recovery_key is True
    # The node is the only positional: a file or a device after it is an error, not a guess.
    with pytest.raises(SystemExit):
        parser.parse_args(["boot", "bind", "node1", "/dev/disk/by-partlabel/disk-nvme1-luks"])


def test_bind_asks_for_nothing_but_the_node_and_reads_no_secret(ctx, monkeypatch, piped):
    # From the menu, where nothing is given: the node is chosen, and the rest is left out.
    # Each leg's own TPM slot authorises its new one, so the recovery key is not decrypted:
    # no YubiKey is touched, and nothing is sent.
    from avc import ui

    read = []
    monkeypatch.setattr(secretstore, "get_value", lambda root, machine, var: read.append(var) or PASSPHRASE)
    with ui.scripted(["node1"]):
        run(ctx, "boot", "bind")
    assert piped == [(boot_flow.bind_script(False, None), "")]
    assert read == []


def test_bind_sends_the_recovery_key_on_stdin_only_and_only_when_asked(ctx, monkeypatch, piped, ssh, capsys):
    read = []
    monkeypatch.setattr(secretstore, "get_value", lambda root, machine, var: read.append((machine, var)) or PASSPHRASE)
    run(ctx, "boot", "bind", node="node1", replace=False, device=None, recovery_key=True)
    assert read == [("node1", "luks/passphrase")]
    # One pipe to the node, and the key is all it carries.
    assert piped == [(boot_flow.bind_script(False, None), PASSPHRASE)]
    assert piped[0][0].startswith("rc=0; cluster-boot-seal bind || rc=$?; ")
    # Never on a command line, and never printed.
    assert all(PASSPHRASE not in command for command, _ in piped)
    assert all(PASSPHRASE not in command for _, command in ssh[1])
    out = capsys.readouterr()
    assert PASSPHRASE not in out.out and PASSPHRASE not in out.err


def test_bind_replace_and_device(ctx, monkeypatch, piped):
    monkeypatch.setattr(secretstore, "get_value", lambda root, machine, var: PASSPHRASE)
    run(ctx, "boot", "bind", node="node1", replace=True, device="/dev/disk/by-partlabel/disk-nvme1-luks")
    assert piped[-1][0].startswith(
        "rc=0; cluster-boot-seal bind --replace --device /dev/disk/by-partlabel/disk-nvme1-luks || rc=$?; "
    )


def _run_bind_script(tmp_path, seal_rc):
    """bind_script as the node's shell runs it, with a stand-in cluster-boot-seal that reads
    the passphrase and exits with `seal_rc`."""
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    (stub / "cluster-boot-seal").write_text(f"#!/bin/sh\ncat >/dev/null\nexit {seal_rc}\n")
    (stub / "cluster-boot-seal").chmod(0o755)
    marker = tmp_path / "bound"
    script = boot_flow.bind_script(True, None, marker=str(marker))
    env = {**os.environ, "PATH": f"{stub}:{os.environ.get('PATH', '/bin')}"}
    p = subprocess.run(["sh", "-c", script], input=PASSPHRASE, text=True, env=env, capture_output=True)
    return p.returncode, marker.exists()


def test_a_failed_bind_leaves_no_marker(tmp_path):
    # Setup Mode, say: cluster-boot-seal refuses before touching a slot.
    rc, marker = _run_bind_script(tmp_path, 1)
    assert (rc, marker) == (1, False)
    # So `avc boot reboot` still refuses the short TPM count of the boot before.
    report = "cluster_boot_unlock_tpm_devices 0\ncluster_boot_unlock_expected_devices 2\n"
    refusals, _ = boot_flow.reboot_verdict(check_output(report=report) + ("bound_this_boot=yes\n" if marker else "bound_this_boot=no\n"))
    assert any("0 of 2" in r for r in refusals)


def test_a_bind_that_succeeded_leaves_the_marker(tmp_path):
    assert _run_bind_script(tmp_path, 0) == (0, True)


def test_a_bind_whose_marker_cannot_be_written_fails(tmp_path):
    # The bind itself returned 0, and nothing records it: say so, not "bound".
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "cluster-boot-seal").write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n")
    (stub / "cluster-boot-seal").chmod(0o755)
    script = boot_flow.bind_script(False, None, marker=str(tmp_path / "no such directory" / "bound"))
    env = {**os.environ, "PATH": f"{stub}:{os.environ.get('PATH', '/bin')}"}
    p = subprocess.run(["sh", "-c", script], input=PASSPHRASE, text=True, env=env, capture_output=True)
    assert p.returncode != 0


def test_a_failed_bind_after_a_good_one_keeps_the_good_ones_marker(tmp_path):
    # The first bind this boot succeeded; a second one is refused. The first one's binding is
    # still on disk, and the seal check is what judges it.
    assert _run_bind_script(tmp_path, 0)[1]
    assert _run_bind_script(tmp_path, 1) == (1, True)


def test_bind_reports_a_failed_bind(ctx, monkeypatch):
    monkeypatch.setattr(secretstore, "get_value", lambda root, machine, var: PASSPHRASE)
    monkeypatch.setattr(
        Node,
        "pipe",
        lambda self, command, data, check=True, timeout=120: subprocess.CompletedProcess(
            [], 1 if "cluster-boot-seal" in command else 0, "", "refusing: SecureBoot=0 SetupMode=1. Binding here seals to a PCR 7 anyone can reproduce."
        ),
    )
    with pytest.raises(AvcError, match="SecureBoot=0 SetupMode=1"):
        run(ctx, "boot", "bind", node="node1", replace=True, device=None)


@pytest.mark.parametrize("device", ["nvme1", "/dev/x; reboot", "/dev/$(id)", "/dev/a b"])
def test_bind_refuses_a_device_that_is_not_a_plain_path(ctx, piped, device):
    with pytest.raises(AvcError, match="not a device path"):
        run(ctx, "boot", "bind", node="node1", replace=False, device=device)
    assert piped == []


REPORT_OK = "cluster_boot_unlock_tpm_devices 2\ncluster_boot_unlock_expected_devices 2\n"


SEAL_OK = "seal_check=0\nseal: OK: /dev/a token 0\nseal: OK: /dev/b token 0\n"
IDENTITY_OK = "identity_check=0\nidentity: identity OK\n"


def check_output(
    contract="same",
    burned="no",
    report=REPORT_OK,
    esps=("/boot 9000000", "/boot-fallback 9000000"),
    seal=SEAL_OK,
    identity=IDENTITY_OK,
    default=f"default_entry={BASENAME}\ndefault_refused=no\ndefault_is_running=yes\n",
):
    head = "\n".join([f"contract={contract}", *(f"esp {e}" for e in esps), f"burned={burned}"]) + "\n"
    return head + default + seal + identity + report


def test_reboot_preflight_passes_a_clean_node():
    refusals, notes = boot_flow.reboot_verdict(check_output())
    assert refusals == []
    assert any("Only a real reboot" in n for n in notes)


def test_reboot_preflight_refuses_a_contract_change():
    refusals, _ = boot_flow.reboot_verdict(check_output(contract="differs"))
    assert any("boot contract" in r for r in refusals)


def test_reboot_preflight_refuses_a_default_entry_on_the_rollback_denylist():
    # Rolled back from a kernel bump: the same boot contract, and the bad closure still the
    # default entry. A reboot would go straight back into it.
    default = f"default_entry={BASENAME}\ndefault_refused=yes\ndefault_is_running=no\n"
    refusals, _ = boot_flow.reboot_verdict(check_output(default=default))
    assert any("rollback denylist" in r and BASENAME in r for r in refusals)


@pytest.mark.parametrize(
    "default",
    ["default_entry=\ndefault_refused=unknown\ndefault_is_running=no\n", f"default_entry={BASENAME}\ndefault_refused=unknown\n", ""],
)
def test_reboot_preflight_refuses_when_the_denylist_cannot_be_read(default):
    refusals, _ = boot_flow.reboot_verdict(check_output(default=default))
    assert any("can't tell whether the default entry" in r for r in refusals)


def test_reboot_preflight_notes_a_default_entry_that_is_not_running():
    default = f"default_entry={BASENAME}\ndefault_refused=no\ndefault_is_running=no\n"
    refusals, notes = boot_flow.reboot_verdict(check_output(default=default))
    assert refusals == []
    assert any("not the running closure" in n for n in notes)


def test_reboot_check_reads_the_default_entry():
    assert deploy_state.DEFAULT_ENTRY in boot_flow.REBOOT_CHECK
    assert "/var/lib/cluster-upgrade/refused" in deploy_state.DEFAULT_ENTRY.replace("$S", deploy_state.STATE)


def test_reboot_messages_point_at_the_readme_not_the_design():
    import inspect

    assert "design section" not in inspect.getsource(boot_flow)


def test_reboot_preflight_refuses_a_partial_tpm_unlock():
    report = "cluster_boot_unlock_tpm_devices 1\ncluster_boot_unlock_expected_devices 2\n"
    refusals, _ = boot_flow.reboot_verdict(check_output(report=report))
    assert any("1 of 2" in r for r in refusals)


def test_reboot_preflight_refuses_a_passphrase_boot_that_nothing_rebound():
    report = "cluster_boot_unlock_tpm_devices 0\ncluster_boot_unlock_expected_devices 2\n"
    refusals, _ = boot_flow.reboot_verdict(check_output(report=report))
    assert any("0 of 2" in r for r in refusals)


def test_reboot_preflight_after_a_bind_this_boot():
    # Install S7: the last boot (S5) was typed, the node was bound since, and only a reboot
    # can prove the binding. The seal check still has to pass.
    report = "cluster_boot_unlock_tpm_devices 0\ncluster_boot_unlock_expected_devices 2\n"
    refusals, notes = boot_flow.reboot_verdict(check_output(report=report) + "bound_this_boot=yes\n")
    assert refusals == []
    assert any("proves the new binding" in n for n in notes)
    seal = "seal_check=1\nseal: FAILED: /dev/b has no TPM binding\n"
    refusals, _ = boot_flow.reboot_verdict(check_output(report=report, seal=seal) + "bound_this_boot=yes\n")
    assert any("/dev/b has no TPM binding" in r for r in refusals)


def test_reboot_check_reports_a_bind_this_boot():
    assert f"test -e {boot_flow.BOUND_MARKER}" in boot_flow.REBOOT_CHECK
    # The marker the bind writes is the one the check reads, and it does not outlive the boot.
    assert f"touch {boot_flow.BOUND_MARKER} " in boot_flow.bind_script(False, None)
    assert boot_flow.BOUND_MARKER.startswith("/run/")


def test_reboot_preflight_lets_a_burned_boot_through():
    # Emergency recovery burned PCR 7: the binding only looks broken, and a reboot clears it.
    report = "cluster_boot_unlock_tpm_devices 0\ncluster_boot_unlock_expected_devices 2\n"
    refusals, notes = boot_flow.reboot_verdict(check_output(burned="yes", report=report))
    assert refusals == []
    assert any("burned" in n for n in notes)


def test_reboot_preflight_refuses_with_no_esp_mounted():
    refusals, _ = boot_flow.reboot_verdict(check_output(esps=("/boot unmounted", "/boot-fallback unmounted")))
    assert any("no ESP" in r for r in refusals)


def test_reboot_preflight_refuses_while_an_automated_hold_is_set():
    refusals, _ = boot_flow.reboot_verdict(check_output() + "hold restore-app-x\n")
    assert any("restore-app-x" in r for r in refusals)


def test_reboot_preflight_refuses_a_leg_with_no_binding():
    # A disk replaced and never bound: the boot report from before the swap still says 2 of 2.
    seal = "seal_check=1\nseal: OK: /dev/a token 0\nseal: FAILED: /dev/b has no TPM binding\n"
    refusals, _ = boot_flow.reboot_verdict(check_output(seal=seal))
    assert any("/dev/b has no TPM binding" in r for r in refusals)


def test_reboot_preflight_refuses_when_the_seal_check_cannot_run():
    refusals, _ = boot_flow.reboot_verdict(check_output(seal="seal_check=127\nseal: command not found\n"))
    assert any("could not run" in r for r in refusals)
    refusals, _ = boot_flow.reboot_verdict(check_output(seal=""))
    assert any("could not run" in r for r in refusals)


@pytest.mark.parametrize("rc", ["2", "4", "126"])
def test_reboot_preflight_refuses_a_seal_check_status_it_does_not_know(rc):
    # 0, 1 and 3 are all the check returns. Anything else proves nothing, whatever it prints.
    seal = f"seal_check={rc}\nseal: OK: /dev/a token 0\nseal: OK: /dev/b token 0\n"
    refusals, _ = boot_flow.reboot_verdict(check_output(seal=seal))
    assert any(f"could not run (rc={rc})" in r for r in refusals)


def test_reboot_preflight_lets_a_burned_seal_check_through():
    seal = "seal_check=3\nseal: BURNED: PCR 7 was burned this boot\n"
    report = "cluster_boot_unlock_tpm_devices 0\ncluster_boot_unlock_expected_devices 2\n"
    refusals, _ = boot_flow.reboot_verdict(check_output(burned="yes", seal=seal, report=report))
    assert refusals == []


@pytest.mark.parametrize("identity", ["identity_check=1\nidentity: refusing: no identity file\n", ""])
def test_reboot_preflight_refuses_a_missing_identity_secret(identity):
    # Every generation would halt at its identity check: KVM and rescue, not a reboot.
    refusals, _ = boot_flow.reboot_verdict(check_output(identity=identity))
    assert any("identity secret" in r for r in refusals)


def test_reboot_check_runs_the_seal_and_identity_checks():
    assert "cluster-boot-seal check" in boot_flow.REBOOT_CHECK
    assert "cluster-boot-seal identity" in boot_flow.REBOOT_CHECK


class FakeNode:
    """Answers BOOT_ID from a script of answers: a string, None for no answer, or an error."""

    name = "node1"

    def __init__(self, answers):
        self.answers = list(answers)

    def run(self, command, check=True, timeout=60):
        assert command == boot_flow.BOOT_ID
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(a, Exception):
            raise a
        if a is None:
            return subprocess.CompletedProcess([], 255, "", "Connection refused")
        return subprocess.CompletedProcess([], 0, a + "\n", "")


def test_wait_back_needs_a_new_boot():
    n = FakeNode(["old", None, AvcError("timed out after 10s"), None, "new"])
    boot_flow._wait_back(n, "old", down_for=5, back_in=5, every=0)


def test_wait_back_fails_when_the_node_never_went_down():
    # Shutdown stuck with sshd still up, or the reboot command failed.
    with pytest.raises(AvcError, match="did not reboot"):
        boot_flow._wait_back(FakeNode(["old"]), "old", down_for=0.05, back_in=5, every=0.01)


def test_wait_back_fails_when_the_same_boot_answers_again():
    with pytest.raises(AvcError, match="did not come back"):
        boot_flow._wait_back(FakeNode([None, "old"]), "old", down_for=0.05, back_in=0.05, every=0.01)


def test_wait_back_survives_a_probe_that_times_out_while_going_down():
    n = FakeNode([AvcError("timed out after 10s"), "new"])
    boot_flow._wait_back(n, "old", down_for=5, back_in=5, every=0)


class StatusNode:
    name, host = "node1", "192.0.2.1"

    def __init__(self, rc, out="", err=""):
        self.p = subprocess.CompletedProcess([], rc, out, err)

    def run(self, command, check=True, timeout=60):
        assert "cluster-boot-seal status" in command
        return self.p


class StatusCtx:
    def __init__(self, n):
        self.n = n

    def node(self, name):
        return self.n


def test_status_says_when_ssh_failed():
    # It printed nothing and exited 0, which read as a node with nothing to report.
    n = StatusNode(255, err="ssh: connect to host 192.0.2.1 port 22: Connection timed out\n")
    with pytest.raises(AvcError, match="no SSH connection to node1.*Connection timed out"):
        boot_flow.status(StatusCtx(n), "node1")


def test_status_refuses_an_empty_answer():
    with pytest.raises(AvcError, match="gave nothing"):
        boot_flow.status(StatusCtx(StatusNode(0)), "node1")


def test_status_prints_what_the_node_says(capsys):
    boot_flow.status(StatusCtx(StatusNode(0, out="Secure Boot: setup mode\n")), "node1")
    assert "setup mode" in capsys.readouterr().out


# ── reboot: the drain first ─────────────────────────────────────────────────

import json  # noqa: E402

from avc import ui  # noqa: E402

NODE_ID = "0b6c2a4e-1f3d-4c5b-9a8e-7d6f5e4c3b2a"
OTHER = {"ID": "1c7d3b5f-2a4e-4d6c-8b9f-8e7a6f5d4c3b", "Name": "node2", "Status": "ready", "SchedulingEligibility": "eligible", "Drain": False}


def alloc(job="app-demo", status="running", kill_s=300):
    return {
        "JobID": job,
        "TaskGroup": "g",
        "ClientStatus": status,
        "Job": {"TaskGroups": [{"Name": "g", "Tasks": [{"Name": "activate", "KillTimeout": kill_s * 1_000_000_000}]}]},
    }


class DrainNode:
    """A node as `avc boot reboot` sees it: Nomad's answers, cluster-state's, and its boot
    id. A list of answers is consumed in order, its last one repeating. Records, in order,
    everything it was sent."""

    name, host = "node1", "192.0.2.1"

    def __init__(self, *, others=(OTHER,), eligible="eligible", allocs=([alloc()], []), held=("demo", ""),
                 drain_rc=0, undrain_rc=(0,), boots=("old", "new"), nomad_down=False, me=None):
        self.others, self.eligible, self.nomad_down = list(others), eligible, nomad_down
        self.me = me or {}
        self.allocs, self.held, self.drain_rc = list(allocs), list(held), drain_rc
        self.undrain_rc, self.boots = list(undrain_rc), list(boots)
        self.sent: list[str] = []
        self.rebooted = False

    @staticmethod
    def _next(answers):
        return answers.pop(0) if len(answers) > 1 else answers[0]

    def nomad(self, args, timeout=120):
        self.sent.append(f"nomad {args}")
        cp = lambda rc, out="", err="": subprocess.CompletedProcess([], rc, out, err)  # noqa: E731
        if self.nomad_down:
            return cp(1, err="Error querying agent info: connection refused")
        if args == "node status -self -json":
            return cp(0, json.dumps({"ID": NODE_ID, "Name": "node1", "SchedulingEligibility": self.eligible, **self.me}))
        if args == "node status -json":
            return cp(0, json.dumps([{"ID": NODE_ID, "Name": "node1", "Status": "ready", "SchedulingEligibility": self.eligible, "Drain": False}, *self.others]))
        if args == f"operator api -X GET /v1/node/{NODE_ID}/allocations":
            return cp(0, json.dumps(self._next(self.allocs)))
        if args.startswith("node drain -self -enable"):
            if self.drain_rc == "timeout":
                raise AvcError("ssh -o BatchMode=yes…: timed out after 120s")
            return cp(self.drain_rc, err="" if self.drain_rc == 0 else "Error updating drain specification: Unexpected response code: 403 (Permission denied)")
        if args.startswith("node drain -self -disable"):
            rc = self._next(self.undrain_rc)
            return cp(rc, err="" if rc == 0 else "Error querying agent info: connection refused")
        raise AssertionError(f"unexpected nomad {args}")

    def run(self, command, check=True, timeout=60):
        self.sent.append(command)
        if command == boot_flow.REBOOT_CHECK:
            return subprocess.CompletedProcess([], 0, check_output(), "")
        if command == boot_flow.HELD:
            h = self._next(self.held)
            if isinstance(h, int):
                return subprocess.CompletedProcess([], h, "", "Traceback: zfs failed")
            return subprocess.CompletedProcess([], 0, h + "\n" if h else "", "")
        if command == "systemctl reboot":
            self.rebooted = True
            return subprocess.CompletedProcess([], 0, "", "")
        if command == boot_flow.BOOT_ID:
            return subprocess.CompletedProcess([], 0, (self.boots[-1] if self.rebooted else self.boots[0]) + "\n", "")
        raise AssertionError(f"unexpected command {command}")

    def index(self, prefix):
        """Where the first command starting with `prefix` was sent, or -1."""
        return next((i for i, c in enumerate(self.sent) if c.startswith(prefix)), -1)


@pytest.fixture
def fast(monkeypatch):
    monkeypatch.setattr(boot_flow.time, "sleep", lambda s: None)


@pytest.fixture
def on(ctx, index, monkeypatch):
    # A node with boot security on, whatever an earlier test did to the shared fixture.
    node1 = {**index.nodes["node1"], "boot": {**index.nodes["node1"]["boot"], "enabled": True}}
    ctx.__dict__["index"] = dataclasses.replace(index, nodes={"node1": node1})

    def use(n):
        monkeypatch.setattr(type(ctx), "node", lambda self, name: n)
        return n

    return use


def test_reboot_drains_waits_for_the_release_reboots_and_ends_the_drain(ctx, on, fast):
    # The allocation before the drain, then at each poll: running, stopped, stopped. Its
    # state: held, held (the container has stopped, its release not yet done), released.
    n = on(DrainNode(allocs=[[alloc()], [alloc()], []], held=["demo", "demo", ""]))
    with ui.scripted([True]):
        boot_flow.reboot(ctx, "node1")
    drain = n.index("nomad node drain -self -enable")
    # The deadline is the slowest task's kill timeout (300 s) and the margin.
    assert f"-deadline {300 + boot_flow.DRAIN_MARGIN}s" in n.sent[drain] and "-detach" in n.sent[drain]
    # Not rebooted until a poll found nothing running there and nothing held: a stopped
    # allocation is not enough while the release is still to come.
    polls = [i for i, c in enumerate(n.sent) if c == boot_flow.HELD]
    assert len(polls) == 3
    assert drain < polls[-1] < n.index("systemctl reboot")
    # And only on a new boot is it given back to Nomad, eligible.
    undrain = n.index("nomad node drain -self -disable")
    assert undrain > n.index("systemctl reboot")
    assert n.sent[undrain] == "nomad node drain -self -disable -yes"


def test_reboot_waits_until_another_node_has_taken_the_release(ctx, on, fast):
    # Nothing runs there any more and the app is released, but `cluster-state held` names
    # it until the node Nomad placed it on has pulled the release snapshot: a reboot
    # before that makes that node wait out the fence and start from an older replica.
    n = on(DrainNode(allocs=[[alloc()], []], held=["demo", "demo", "demo", ""]))
    with ui.scripted([True]):
        boot_flow.reboot(ctx, "node1")
    polls = [i for i, c in enumerate(n.sent) if c == boot_flow.HELD]
    assert len(polls) == 4
    assert polls[-1] < n.index("systemctl reboot")


def test_a_release_never_taken_is_not_rebooted_over_unasked(ctx, on, fast, monkeypatch):
    monkeypatch.setattr(boot_flow, "DRAIN_MARGIN", 0)
    monkeypatch.setattr(ui, "can_ask", lambda: False)
    n = on(DrainNode(allocs=[[alloc(kill_s=0)], []], held=["demo"]))
    with ui.scripted([True]), pytest.raises(AvcError, match="not rebooting"):
        boot_flow.reboot(ctx, "node1")
    assert not n.rebooted


def test_reboot_waits_for_the_allocations_to_stop(ctx, on, fast):
    # Nothing held (a stateless app), and its allocation still stopping at the second poll.
    n = on(DrainNode(allocs=[[alloc()], [alloc()], [alloc()], []], held=[""]))
    with ui.scripted([True]):
        boot_flow.reboot(ctx, "node1")
    assert sum(c == boot_flow.HELD for c in n.sent) == 3
    assert n.rebooted


def test_reboot_without_another_node_does_not_drain(ctx, on, fast):
    # One node: a drain would only stop its apps and keep them from coming back.
    n = on(DrainNode(others=[]))
    with ui.scripted([True]):
        boot_flow.reboot(ctx, "node1")
    assert n.index("nomad node drain") == -1
    assert n.rebooted


def test_another_node_that_cannot_take_work_does_not_count(ctx, on, fast):
    others = [dict(OTHER, Status="down"), dict(OTHER, Name="node3", SchedulingEligibility="ineligible"), dict(OTHER, Name="node4", Drain=True)]
    n = on(DrainNode(others=others))
    with ui.scripted([True]):
        boot_flow.reboot(ctx, "node1")
    assert n.index("nomad node drain") == -1


def test_a_drain_that_does_not_finish_can_be_abandoned(ctx, on, fast, monkeypatch):
    monkeypatch.setattr(boot_flow, "DRAIN_MARGIN", 0)
    n = on(DrainNode(allocs=[[alloc(kill_s=0)]], held=["demo"]))
    with ui.scripted([True, False]), pytest.raises(AvcError, match="not rebooting node1: what has moved stays"):
        boot_flow.reboot(ctx, "node1")
    assert not n.rebooted
    # The node is not left drained by a reboot that did not happen.
    assert n.sent[-1] == "nomad node drain -self -disable -yes"


def test_a_drain_that_does_not_finish_can_be_overridden(ctx, on, fast, monkeypatch):
    monkeypatch.setattr(boot_flow, "DRAIN_MARGIN", 0)
    n = on(DrainNode(allocs=[[alloc(kill_s=0)]], held=["demo"]))
    with ui.scripted([True, True]):
        boot_flow.reboot(ctx, "node1")
    assert n.rebooted
    assert n.index("nomad node drain -self -disable") > n.index("systemctl reboot")


def test_a_drain_that_does_not_finish_is_not_overridden_without_a_terminal(ctx, on, fast, monkeypatch):
    # --yes in a script: rebooting anyway is the failover the drain was for, so no.
    monkeypatch.setattr(boot_flow, "DRAIN_MARGIN", 0)
    monkeypatch.setattr(ui, "can_ask", lambda: False)
    n = on(DrainNode(allocs=[[alloc(kill_s=0)]], held=["demo"]))
    with ui.scripted([True]), pytest.raises(AvcError, match="not rebooting"):
        boot_flow.reboot(ctx, "node1")
    assert not n.rebooted
    assert n.sent[-1] == "nomad node drain -self -disable -yes"


def test_a_cluster_state_that_cannot_answer_counts_as_held(ctx, on, fast, monkeypatch):
    monkeypatch.setattr(boot_flow, "DRAIN_MARGIN", 0)
    n = on(DrainNode(allocs=[[]], held=[1]))
    assert boot_flow.left_on(n, NODE_ID) == ["cluster-state can't say what it holds: Traceback: zfs failed"]
    with ui.scripted([True, False]), pytest.raises(AvcError, match="not rebooting"):
        boot_flow.reboot(ctx, "node1")
    assert not n.rebooted


def test_a_refused_drain_reboots_only_if_the_operator_says(ctx, on, fast):
    # The avc token without node:write (servers not yet on this policy): nothing to undo.
    n = on(DrainNode(drain_rc=1))
    with ui.scripted([True, False]), pytest.raises(AvcError, match="^not rebooting node1$"):
        boot_flow.reboot(ctx, "node1")
    assert not n.rebooted and n.index("nomad node drain -self -disable") == -1
    n = on(DrainNode(drain_rc=1))
    with ui.scripted([True, True]):
        boot_flow.reboot(ctx, "node1")
    assert n.rebooted and n.index("nomad node drain -self -disable") == -1


def test_a_drain_with_no_answer_is_ended_when_the_node_stays_up(ctx, on, fast):
    # The drain may have been set all the same: leaving the node up must not leave it drained.
    n = on(DrainNode(drain_rc="timeout"))
    with ui.scripted([True, False]), pytest.raises(AvcError, match="not rebooting"):
        boot_flow.reboot(ctx, "node1")
    assert not n.rebooted and n.sent[-1] == "nomad node drain -self -disable -yes"


def test_nomad_that_cannot_be_asked_reboots_only_if_the_operator_says(ctx, on, fast):
    n = on(DrainNode(nomad_down=True))
    with ui.scripted([True, False]), pytest.raises(AvcError, match="not rebooting"):
        boot_flow.reboot(ctx, "node1")
    assert not n.rebooted


def test_a_node_an_operator_made_ineligible_stays_so(ctx, on, fast):
    n = on(DrainNode(eligible="ineligible"))
    with ui.scripted([True]):
        boot_flow.reboot(ctx, "node1")
    assert n.sent[n.index("nomad node drain -self -disable")] == "nomad node drain -self -disable -yes -keep-ineligible"


def test_the_drain_ends_once_the_agent_is_back(ctx, on, fast):
    # Just after the boot, the agent (or the avc token) is not up yet.
    n = on(DrainNode(undrain_rc=[1, 1, 0]))
    with ui.scripted([True]):
        boot_flow.reboot(ctx, "node1")
    assert sum(c.startswith("nomad node drain -self -disable") for c in n.sent) == 3


def test_a_drain_that_cannot_be_ended_says_how(ctx, on, fast):
    n = on(DrainNode(undrain_rc=[1]))
    with ui.scripted([True]), pytest.raises(AvcError, match=r"still drained.*nomad node drain -self -disable -yes"):
        boot_flow.reboot(ctx, "node1")
    assert n.rebooted


def test_a_node_that_does_not_come_back_says_it_is_still_drained(ctx, on, fast, monkeypatch):
    n = on(DrainNode(boots=("old", "old")))

    def wait_back(node, before, **k):
        raise AvcError("node1 still runs the same boot after 120s: it did not reboot")

    monkeypatch.setattr(boot_flow, "_wait_back", wait_back)
    with ui.scripted([True]), pytest.raises(AvcError, match="did not reboot. It is still drained"):
        boot_flow.reboot(ctx, "node1")
    assert n.index("nomad node drain -self -disable") == -1


def test_kill_timeout_reads_each_allocation_s_own_group():
    a = alloc(kill_s=30)
    a["Job"]["TaskGroups"].append({"Name": "other", "Tasks": [{"KillTimeout": 900 * 1_000_000_000}]})
    assert boot_flow.kill_timeout([a, alloc(kill_s=120)]) == 120
    assert boot_flow.kill_timeout([]) == 0


def test_left_on_names_what_still_runs_and_what_is_held(fast):
    n = DrainNode(allocs=[[alloc(), alloc("app-web", "pending"), alloc("app-old", "complete")]], held=["demo"])
    assert boot_flow.left_on(n, NODE_ID) == ["app-demo (running)", "app-web (pending)", "demo's state, on this node alone (not released, or no other node has its release yet)"]


# ── reboot: stopped part way, and a drain an earlier run left ─────────────


def _aborted(*a, **k):
    raise Aborted


def test_escape_at_the_prompt_ends_the_drain(ctx, on, fast, monkeypatch):
    # The drain does not finish, and the operator leaves the "Reboot anyway?" prompt
    # (Esc or Ctrl-C there is Aborted): the node is not left drained.
    monkeypatch.setattr(boot_flow, "DRAIN_MARGIN", 0)
    n = on(DrainNode(allocs=[[alloc(kill_s=0)]], held=["demo"]))
    monkeypatch.setattr(ui, "choose", _aborted)
    with ui.scripted([True]), pytest.raises(Aborted):
        boot_flow.reboot(ctx, "node1")
    assert not n.rebooted
    assert n.sent[-1] == "nomad node drain -self -disable -yes"


def test_ctrl_c_during_the_wait_ends_the_drain(ctx, on, monkeypatch):
    n = on(DrainNode(allocs=[[alloc()]], held=["demo"]))

    def interrupt(s):
        raise KeyboardInterrupt

    monkeypatch.setattr(boot_flow.time, "sleep", interrupt)
    with ui.scripted([True]), pytest.raises(KeyboardInterrupt):
        boot_flow.reboot(ctx, "node1")
    assert not n.rebooted
    assert n.sent[-1] == "nomad node drain -self -disable -yes"


def test_ctrl_c_with_no_way_to_end_the_drain_says_how(ctx, on, monkeypatch, capsys):
    n = on(DrainNode(allocs=[[alloc()]], held=["demo"], undrain_rc=[1]))

    def interrupt(s):
        raise KeyboardInterrupt

    monkeypatch.setattr(boot_flow.time, "sleep", interrupt)
    with ui.scripted([True]), pytest.raises(KeyboardInterrupt):
        boot_flow.reboot(ctx, "node1")
    assert "still drained" in capsys.readouterr().err
    assert not n.rebooted


def test_ctrl_c_while_it_reboots_says_it_is_still_drained(ctx, on, fast, monkeypatch, capsys):
    n = on(DrainNode())

    def wait_back(node, before, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(boot_flow, "_wait_back", wait_back)
    with ui.scripted([True]), pytest.raises(KeyboardInterrupt):
        boot_flow.reboot(ctx, "node1")
    # Rebooting: too late to end the drain from here, so it says how, once the node is up.
    assert n.rebooted and n.index("nomad node drain -self -disable") == -1
    out = " ".join(capsys.readouterr().err.split())
    assert "still drained" in out and "nomad node drain -self -disable -yes" in out


def _avc_drain(was="true", status="complete"):
    return {"Status": status, "Meta": {"message": boot_flow.DRAIN_MESSAGE, boot_flow.WAS_ELIGIBLE: was}}


def _events(*messages):
    return [{"Message": m, "Subsystem": "Drain"} for m in messages]


def test_the_drain_records_whether_the_node_was_eligible(ctx, on, fast):
    for eligible, was in (("eligible", "true"), ("ineligible", "false")):
        n = on(DrainNode(eligible=eligible))
        with ui.scripted([True]):
            boot_flow.reboot(ctx, "node1")
        drain = n.sent[n.index("nomad node drain -self -enable")]
        assert f"-m '{boot_flow.DRAIN_MESSAGE}'" in drain and f"-meta {boot_flow.WAS_ELIGIBLE}={was}" in drain


def test_a_drain_an_earlier_run_left_is_ended_eligible(ctx, on, fast):
    # An earlier run was stopped, or its node came back too slowly: the node is ineligible
    # only because of avc's own drain, and was eligible before it.
    me = {"LastDrain": _avc_drain(), "Events": _events("Node drain strategy set", "Node drain complete")}
    n = on(DrainNode(eligible="ineligible", me=me))
    with ui.scripted([True]):
        boot_flow.reboot(ctx, "node1")
    assert f"-meta {boot_flow.WAS_ELIGIBLE}=true" in n.sent[n.index("nomad node drain -self -enable")]
    assert n.sent[n.index("nomad node drain -self -disable")] == "nomad node drain -self -disable -yes"


def test_was_eligible_tells_avc_s_drain_from_an_operator_s_choice():
    ineligible = {"SchedulingEligibility": "ineligible"}
    assert boot_flow.was_eligible({"SchedulingEligibility": "eligible"})
    assert not boot_flow.was_eligible(ineligible)
    # avc's own drain, still running or complete: as it was before.
    assert boot_flow.was_eligible({**ineligible, "LastDrain": _avc_drain(status="draining"), "Events": _events("Node drain strategy set")})
    assert not boot_flow.was_eligible({**ineligible, "LastDrain": _avc_drain(was="false"), "Events": _events("Node drain complete")})
    # An operator's drain.
    assert not boot_flow.was_eligible({**ineligible, "LastDrain": {"Status": "draining", "Meta": {"message": "disk swap"}}})
    # avc's drain ended, then an operator made it ineligible.
    me = {**ineligible, "LastDrain": _avc_drain(), "Events": _events("Node drain complete", boot_flow.MADE_INELIGIBLE)}
    assert not boot_flow.was_eligible(me)
    # ...and later events that are not about eligibility do not hide that.
    me["Events"] += [{"Message": "Node heartbeat missed", "Subsystem": "Cluster"}]
    assert not boot_flow.was_eligible(me)
