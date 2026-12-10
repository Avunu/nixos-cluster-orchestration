from __future__ import annotations

import shlex

import pytest

from avc.core.node import Node


def test_nomad_cmd_presents_the_nodes_client_certificate(index):
    """The API refuses a TLS handshake without a client certificate
    (verify_https_client), so every CLI call avc makes on a node names the CA, the
    node's CLI certificate and its key from the index, over https."""
    info = index.nodes["node1"]
    cmd = Node("node1", info).nomad_cmd("job status")
    words = shlex.split(cmd.replace('"$(cat ', "").replace(')"', ""))
    env = dict(w.split("=", 1) for w in words if "=" in w)
    assert env["NOMAD_ADDR"] == "https://10.10.0.1:4646"
    assert env["NOMAD_CACERT"] == info["nomad"]["caCert"]
    assert env["NOMAD_CLIENT_CERT"] == info["nomad"]["clientCert"]
    assert env["NOMAD_CLIENT_KEY"] == info["nomad"]["clientKey"]
    assert cmd.endswith("nomad job status")


def test_nomad_cmd_uses_the_scoped_avc_token_in_the_apps_namespace(index):
    """Every app's job is in `apps`, and `default` runs nothing, so a bare `nomad job
    status` must look there. The token is the node's own `avc` login, never the
    management token (which only the Nomad servers hold)."""
    info = index.nodes["node1"]
    cmd = Node("node1", info).nomad_cmd("job status")
    words = shlex.split(cmd.replace('"$(cat ', "").replace(')"', ""))
    env = dict(w.split("=", 1) for w in words if "=" in w)
    assert env["NOMAD_NAMESPACE"] == "apps"
    assert env["NOMAD_TOKEN"] == "/run/nomad-tokens/avc"
    assert "nomad-acl" not in cmd


# ── the main sshd's hybrid host key ─────────────────────────────────────────

def _pub(tmp_path, kind):
    import subprocess

    key = tmp_path / f"host_{kind}"
    subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", str(key)], check=True)
    return " ".join(key.with_suffix(".pub").read_text().split()[:2])


@pytest.fixture
def known_hosts(tmp_path, monkeypatch):
    """An operator's known_hosts, and what `ssh -G` resolves a target to: ssh-keygen -F is
    the real one, reading that file."""
    import subprocess

    from avc.core import node as node_mod

    kh = tmp_path / "known_hosts"
    real = subprocess.run

    def run(argv, **k):
        if argv[:2] == ["ssh", "-G"]:
            host = argv[2].split("@")[-1]
            out = f"hostname {host}\nport 22\nuserknownhostsfile {kh} {tmp_path}/known_hosts2\n"
            return subprocess.CompletedProcess(argv, 0, out, "")
        return real(argv, **k)

    monkeypatch.setattr(node_mod.subprocess, "run", run)
    node_mod.hybrid_pin.cache_clear()
    yield kh, _pub(tmp_path, "mldsa44-ed25519"), _pub(tmp_path, "ed25519")
    node_mod.hybrid_pin.cache_clear()


def test_a_node_whose_hybrid_key_is_known_is_reached_under_it_alone(index, known_hosts):
    known_hosts, HYBRID, ED25519 = known_hosts
    # Someone able to forge Ed25519 would otherwise only have to offer that key.
    known_hosts.write_text(f"192.0.2.10 {ED25519}\n192.0.2.10 {HYBRID}\n")
    n = Node("node1", {**index.nodes["node1"], "deployHost": "192.0.2.10"})
    argv = n._argv("true")
    assert argv[argv.index("HostKeyAlgorithms=ssh-mldsa44-ed25519") - 1] == "-o"
    assert argv[-2:] == ["root@192.0.2.10", "true"]


def test_a_node_whose_hybrid_key_is_not_known_yet_is_reached_as_before(index, known_hosts):
    known_hosts, HYBRID, ED25519 = known_hosts
    # Its ssh learns the key after this connection (UpdateHostKeys): pinning now would
    # refuse the node.
    known_hosts.write_text(f"192.0.2.10 {ED25519}\n192.0.2.11 {HYBRID}\n@revoked 192.0.2.10 {HYBRID}\n")
    n = Node("node1", {**index.nodes["node1"], "deployHost": "192.0.2.10"})
    assert not any("HostKeyAlgorithms" in w for w in n._argv("true"))


def test_break_glass_pushes_under_the_hybrid_key_alone_once_known(known_hosts, tmp_path):
    from avc.flows import deploy

    known_hosts, HYBRID, _ = known_hosts
    known_hosts.write_text(f"192.0.2.10 {HYBRID}\n")
    argv = deploy.push_argv(tmp_path, "node1", "192.0.2.10")
    assert argv[0] == "env" and "HostKeyAlgorithms=ssh-mldsa44-ed25519" in argv[1]
    assert argv[1].startswith("NIX_SSHOPTS=")
    assert argv[2:4] == ["nixos-rebuild", "switch"]
    assert deploy.push_argv(tmp_path, "node2", "192.0.2.12")[0] == "nixos-rebuild"
