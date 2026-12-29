"""`avc node connect` (avc/core/connect.py): the operator's key found and used, whatever
their ssh_config says.

A real ssh logs in to a real sshd, unprivileged and on a port of its own. The `ssh` on PATH
only puts that port and this user in front, and stands in for the operator's ~/.ssh/config
(ssh finds the home in passwd, not in $HOME): any call that does not say `-F none` reads
the one a test wrote. Plain ed25519 files stand in for a YubiKey's handles: a private key
file's public half is read the same way for both.
"""

from __future__ import annotations

import getpass
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from avc.core import connect
from avc.core import node as node_mod
from avc.errors import AvcError
from avc.flows import boot
from avc.flows import node as flow

HOST = "192.0.2.1"  # node1's deployHost (conftest.py)

# What would keep an operator out: the wrong user, key, agent, host, port and proxy.
HOSTILE = """Host *
  User somebody
  HostName 203.0.113.9
  Port 1
  IdentityFile /nonexistent
  IdentityAgent /nonexistent
  ProxyCommand /nonexistent
  PubkeyAuthentication no
"""


def keygen(path: Path, comment: str) -> str:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], check=True)
    pub = path.with_suffix(".pub").read_text().strip()
    path.with_suffix(".pub").unlink()  # the private file alone has to be enough
    return pub


def script(path: Path, body: str) -> None:
    path.write_text(f"#!{sys.executable}\nimport os, sys\n{body}")
    path.chmod(0o755)


@pytest.fixture
def world(tmp_path, monkeypatch, index, ctx):
    # Short: a socket's path has to fit in 108 bytes.
    short = Path(tempfile.mkdtemp(prefix="avc-", dir=connect.secretstore.runtime_dir()))
    home, bin_dir, etc = short / "h", tmp_path / "bin", tmp_path / "etc"
    for d in (home / ".ssh", bin_dir, etc):
        d.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.delenv("AVC_NODE_SSH", raising=False)
    monkeypatch.setattr(connect.secretstore, "runtime_dir", lambda: tmp_path)
    node_mod.hybrid_pin.cache_clear()

    host_pub = keygen(etc / "host", "host")
    ssh_config = etc / "ssh_config"
    ssh_config.write_text("")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    class World:
        ssh = home / ".ssh"
        log = etc / "calls"

        def config(self, text: str) -> None:
            ssh_config.write_text(text)

        def accepts(self, *pubs: str) -> None:
            (etc / "authorized_keys").write_text("\n".join(pubs) + "\n")
            index.nodes["node1"]["sshKeys"] = list(pubs)

        def yubikeys(self, *serials: str) -> None:
            script(bin_dir / "ykman", f"print({chr(10).join(serials)!r})\n")

        def resident(self, *files: Path) -> None:
            """What `ssh-keygen -K` downloads; every other use is the real one."""
            real = shutil.which("ssh-keygen", path=PATH)
            script(
                bin_dir / "ssh-keygen",
                f"import shutil\nif '-K' not in sys.argv: os.execv({real!r}, sys.argv)\n"
                f"for i, f in enumerate({[str(f) for f in files]!r}): shutil.copy(f, f'id_ed25519_sk_rk_{{i}}')\n",
            )

    PATH = os.environ["PATH"]
    known = etc / "known_hosts"
    known.write_text(f"{HOST} {' '.join(host_pub.split()[:2])}\n")
    index.nodes["node1"]["sshKeys"] = []
    script(
        bin_dir / "ssh",
        f"args = sys.argv[1:]\nopen({str(World.log)!r}, 'a').write(' '.join(args) + '\\n')\n"
        "none = args[:2] == ['-F', 'none'] or any(a == '-F' and b == 'none' for a, b in zip(args, args[1:]))\n"
        f"cfg = [] if none else ['-F', {str(ssh_config)!r}]\n"
        "if '-G' in args: extra = []\n"
        f"else: extra = ['-o', 'HostName=127.0.0.1', '-o', 'HostKeyAlias={HOST}', '-p', '{port}', '-l', {getpass.getuser()!r}] if none else []\n"
        f"known = ['-o', 'UserKnownHostsFile={known}']\n"
        f"os.execv({shutil.which('ssh')!r}, ['ssh', *cfg, *extra, *known, *args])\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{PATH}")
    # sshd lets nobody in whose shell does not exist, and the build user has none.
    me = pwd.getpwuid(os.getuid())
    (etc / "passwd").write_text(":".join((me.pw_name, "x", str(me.pw_uid), str(me.pw_gid), "", str(home), "/bin/sh")) + "\n")
    (etc / "sshd_config").write_text(
        f"ListenAddress 127.0.0.1:{port}\nHostKey {etc}/host\nAuthorizedKeysFile {etc}/authorized_keys\n"
        f"StrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPidFile none\n"
    )
    sshd = subprocess.Popen(
        ["bwrap", "--die-with-parent", "--dev-bind", "/", "/", "--ro-bind", str(etc / "passwd"), "/etc/passwd"]
        + [str(Path(shutil.which("sshd", path=PATH) or shutil.which("ssh", path=PATH)).resolve().parent / "sshd"), "-D", "-e", "-f", str(etc / "sshd_config")],
        stderr=(etc / "sshd.log").open("w"),
    )
    for _ in range(100):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                break
        time.sleep(0.05)
    w = World()
    w.yubikeys()
    w.resident()
    yield w
    flow.disconnect(ctx, None)
    sshd.kill()
    sshd.wait()
    shutil.rmtree(short)
    node_mod.hybrid_pin.cache_clear()


def used(world) -> list[str]:
    """The -i of the ssh that opened a connection."""
    opened = [line.split() for line in world.log.read_text().splitlines() if "ControlMaster=yes" in line]
    return [Path(b).name for a, b in zip(opened[-1], opened[-1][1:]) if a == "-i"] if opened else []


def test_connects_whatever_ssh_config_says_and_avc_uses_it(world, ctx):
    world.accepts(keygen(world.ssh / "some-name", "me@yubikey-111"))
    keygen(world.ssh / "id_ed25519", "not one the nodes accept")
    world.config(HOSTILE)
    flow.connect(ctx, None)
    flow.check(ctx, None)
    assert used(world) == ["some-name"]
    sock = world.ssh / f"avc-{HOST}"
    assert sock.is_socket()
    # Every later call of avc's goes over it: ssh's own first-value-wins, so in front of
    # nothing that would name another.
    opts = ctx.node("node1").ssh_opts
    assert f"ControlPath={sock}" in opts and "ControlMaster=no" in opts
    assert subprocess.run(["ssh", *opts, "-O", "check", f"root@{HOST}"], capture_output=True).returncode == 0
    # `avc boot identity` borrows it and leaves it open.
    boot.Installer(f"root@{HOST}", opts, world.ssh / "own").close()
    flow.check(ctx, "node1")
    flow.disconnect(ctx, None)
    assert connect.shared(HOST) == ()
    with pytest.raises(AvcError, match="not connected: node1"):
        flow.check(ctx, None)


def test_the_operators_own_control_path_is_the_one_used(world, ctx):
    world.accepts(keygen(world.ssh / "k", "me"))
    world.config(f"Host {HOST}\n  ControlPath {world.ssh}/cm-%r@%h:%p\n")
    flow.connect(ctx, "node1")
    assert (world.ssh / f"cm-root@{HOST}:22").is_socket()
    # ssh_config already leads avc's calls there.
    assert connect.shared(HOST) == ()


def test_a_connection_that_is_open_is_not_opened_again(world, ctx):
    world.accepts(keygen(world.ssh / "k", "me"))
    flow.connect(ctx, None)
    flow.connect(ctx, None)
    assert world.log.read_text().count("ControlMaster=yes") == 1


def test_a_socket_left_by_a_dead_connection_is_replaced(world, ctx):
    world.accepts(keygen(world.ssh / "k", "me"))
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(str(world.ssh / f"avc-{HOST}"))
    flow.connect(ctx, None)
    flow.check(ctx, None)


def test_only_the_plugged_in_yubikeys_key_is_offered(world, ctx):
    world.accepts(keygen(world.ssh / "a", "gideon@yubikey-111"), keygen(world.ssh / "b", "kevin@yubikey-222"))
    world.yubikeys("222")
    flow.connect(ctx, None)
    assert used(world) == ["b"]


def test_with_no_word_on_what_is_plugged_in_every_accepted_key_is_offered(world, ctx):
    world.accepts(keygen(world.ssh / "a", "gideon@yubikey-111"), keygen(world.ssh / "b", "kevin@yubikey-222"))
    flow.connect(ctx, None)
    assert used(world) == ["a", "b"]


def test_a_machine_without_the_key_file_gets_it_from_the_yubikey_once(world, ctx, tmp_path):
    mine, other = tmp_path / "mine", tmp_path / "other"
    world.accepts(keygen(mine, "me@yubikey-222"))
    keygen(other, "resident too, and for something else")
    world.yubikeys("222")
    world.resident(other, mine)
    flow.connect(ctx, None)
    kept = list(world.ssh.glob("avc-key-*"))
    assert len(kept) == 1 and kept[0].stat().st_mode & 0o777 == 0o600
    assert kept[0].read_text() == mine.read_text()
    flow.disconnect(ctx, None)
    world.resident()  # and then nothing is asked of it again
    flow.connect(ctx, None)
    assert used(world) == [kept[0].name]


def test_a_yubikey_no_node_accepts_is_said_so(world, ctx, capsys):
    world.accepts(keygen(world.ssh / "a", "gideon@yubikey-111"))
    world.yubikeys("333")
    with pytest.raises(AvcError, match="not connected: node1"):
        flow.connect(ctx, None)
    said = " ".join("".join(capsys.readouterr()).split())
    assert "YubiKey 333 is plugged in" in said and "gideon@yubikey-111" in said
    assert "ControlMaster=yes" not in world.log.read_text()


def test_a_bastion_is_reached_by_ssh_config(world, monkeypatch, index):
    monkeypatch.setenv("AVC_NODE_SSH", "through-the-bastion")
    c = connect.Connection("node1", "through-the-bastion", index.nodes["node1"]["sshKeys"])
    argv = c.argv(None)
    assert "none" not in argv and "-i" not in argv and argv[-1] == "root@through-the-bastion"


def test_authorized_keys_lines():
    keys = connect.accepted(['from="10.0.0.0/8",no-pty ssh-ed25519 AAAAB me@yubikey-7', "ssh-ed25519 AAAAC", "# nothing"])
    assert [(k.blob, k.comment, k.serial) for k in keys] == [("AAAAB", "me@yubikey-7", "7"), ("AAAAC", "", None)]


def test_other_files_are_not_keys(tmp_path):
    for i, text in enumerate(("", "Host *\n", "-----BEGIN OPENSSH PRIVATE KEY-----\n!!\n-----END OPENSSH PRIVATE KEY-----\n")):
        f = tmp_path / str(i)
        f.write_text(text)
        assert connect.public_blob(f) is None
    assert connect.public_blob(tmp_path / "missing") is None
