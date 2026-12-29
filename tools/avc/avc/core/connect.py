"""One shared SSH connection per node, opened with the operator's YubiKey.

avc's own calls never prompt (BatchMode), and a key that wants a PIN and a touch wants them
for every connection. So one is opened in the foreground and kept in the background, and
everything after it goes over it.

What it takes does not depend on the operator's ssh_config, which may name another user, an
old key or an agent that cannot ask for a PIN. `ssh -F none` reads no configuration, and
avc names the rest itself:

  * the host and root, from the topology;
  * the key: the nodes accept the site's `admins` and no other, so it is whichever private
    key file here is the other half of one (`~/.ssh`, and any IdentityFile ssh_config
    names). For a YubiKey that file is only a handle; the key does not leave the device. A
    machine without the file gets it from the YubiKey, where a resident key keeps it
    (`ssh-keygen -K`);
  * which of them, when there are several: an `admins` comment that ends in
    `yubikey-<serial>` says which device a key is on, and those that are not plugged in are
    left out. Without that, ssh tries each and passes over a device that is not there.

Two things are still read from ssh_config (`ssh -G`): which known_hosts the operator uses,
so that a host key already checked is not asked about again, and the ControlPath for the
node, if there is one, so that a plain `ssh root@<node>` uses the connection too. Without a
ControlPath it is ~/.ssh/avc-<host>, which avc's own calls look for (`shared`).

AVC_NODE_SSH names an ssh_config alias or a bastion: ssh_config is then what says how to get
there, and all of it is read.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import stat
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from avc import ui
from avc.core import proc, secretstore
from avc.errors import AvcError

PERSIST = "48h"
_SERIAL = re.compile(r"yubikey-(\d+)\s*$")
_BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----"
_END = "-----END OPENSSH PRIVATE KEY-----"
_MAGIC = b"openssh-key-v1\0"


@dataclass(frozen=True)
class Accepted:
    """One line of root's authorized_keys on a node."""

    blob: str
    comment: str

    @property
    def serial(self) -> str | None:
        m = _SERIAL.search(self.comment)
        return m.group(1) if m else None


def accepted(lines: Sequence[str]) -> list[Accepted]:
    found = []
    for line in lines:
        words = line.split()
        # Options may come before the type; the key is the first word of base64.
        at = next((i for i, w in enumerate(words) if w.startswith("AAAA")), None)
        if at is not None:
            found.append(Accepted(words[at], " ".join(words[at + 1 :])))
    return found


# ── the operator's side ─────────────────────────────────────────────────────


def ssh_dir() -> Path:
    return Path.home() / ".ssh"


def config(target: str) -> dict[str, list[str]]:
    """What the operator's ssh_config makes of `target`; empty when ssh cannot say."""
    try:
        p = subprocess.run(["ssh", "-G", target], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    out: dict[str, list[str]] = {}
    for line in p.stdout.splitlines() if p.returncode == 0 else []:
        key, _, value = line.partition(" ")
        out.setdefault(key.lower(), []).append(value)
    return out


def public_blob(path: Path) -> str | None:
    """The public half of an OpenSSH private key file, which it holds in the clear, under a
    passphrase or not. None for any other file."""
    try:
        if not path.is_file() or path.stat().st_size > 64 << 10:
            return None
        text = path.read_text()
    except (OSError, UnicodeDecodeError):
        return None
    if _BEGIN not in text or _END not in text:
        return None
    try:
        raw = base64.b64decode("".join(text.split(_BEGIN, 1)[1].split(_END, 1)[0].split()), validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw.startswith(_MAGIC):
        return None
    rest = raw[len(_MAGIC) :]

    def field() -> bytes:
        nonlocal rest
        size = int.from_bytes(rest[:4], "big")
        value, rest = rest[4 : 4 + size], rest[4 + size :]
        return value

    for _ in ("cipher", "kdf", "kdf options"):
        field()
    rest = rest[4:]  # how many keys: always one
    return base64.b64encode(field()).decode()


def plugged_in() -> set[str] | None:
    """Serials of the YubiKeys that are plugged in, or None when that is not known. ykman
    exits 0 with an empty list when it may not open one, so an empty list is not 'none'."""
    try:
        p = subprocess.run(["ykman", "list", "--serials"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return {w for w in p.stdout.split() if w.isdigit()} or None


def usable(keys: Sequence[Accepted], serials: set[str] | None) -> list[Accepted]:
    """Without the keys known to be on a YubiKey that is not plugged in."""
    return [k for k in keys if serials is None or k.serial is None or k.serial in serials]


def key_files(keys: Sequence[Accepted], named: Sequence[str]) -> list[Path]:
    """Private key files here that are the other half of one of `keys`, one for each."""
    wanted = {k.blob for k in keys}
    here = ssh_dir()
    files = [Path(os.path.expanduser(n)) for n in named]
    files += sorted(here.iterdir()) if here.is_dir() else []
    found: dict[str, Path] = {}
    for f in files:
        blob = public_blob(f)
        if blob in wanted:
            found.setdefault(blob, f)
    return list(found.values())


def fetch(keys: Sequence[Accepted]) -> list[Path]:
    """The handles of `keys` from the YubiKey itself, kept in ~/.ssh for the next time."""
    ui.info("no key file here is one the nodes accept: reading the YubiKey's own (its FIDO2 PIN, and a touch)")
    wanted = {k.blob for k in keys}
    found = []
    with tempfile.TemporaryDirectory(prefix="avc-sk-", dir=secretstore.runtime_dir()) as tmp:
        # On the terminal: it asks for the PIN. -N: no passphrase on a handle that is of no
        # use without the device and its PIN.
        try:
            rc = subprocess.run(["ssh-keygen", "-K", "-N", ""], cwd=tmp).returncode
        except FileNotFoundError as e:
            raise AvcError("ssh-keygen: not found on PATH") from e
        if rc != 0:
            raise AvcError("could not read the SSH keys on the YubiKey (ssh-keygen's message is above). Is it plugged in?")
        for f in sorted(Path(tmp).iterdir()):
            blob = public_blob(f)
            if blob not in wanted:
                continue
            ssh_dir().mkdir(mode=0o700, exist_ok=True)
            kept = ssh_dir() / f"avc-key-{hashlib.sha256(blob.encode()).hexdigest()[:12]}"
            fd = os.open(kept, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as out:
                out.write(f.read_text())
            ui.ok(f"kept as {kept}: a handle, of no use without the YubiKey")
            found.append(kept)
    return found


# ── the connection ──────────────────────────────────────────────────────────


def own_socket(host: str) -> Path:
    return ssh_dir() / f"avc-{host}"


def shared(host: str) -> tuple[str, ...]:
    """ssh options that use the connection `avc node connect` opened, when it is where the
    operator's own ssh_config does not look."""
    sock = own_socket(host)
    return ("-o", "ControlMaster=no", "-o", f"ControlPath={sock}") if sock.is_socket() else ()


class Connection:
    def __init__(self, name: str, host: str, keys: Sequence[str]) -> None:
        self.name = name
        self.host = host
        self.target = f"root@{host}"
        self.keys = accepted(keys)
        self.cfg = config(self.target)
        path = self.cfg.get("controlpath", ["none"])[0]
        self.socket = Path(path) if path != "none" and Path(path).parent.is_dir() else own_socket(host)

    def _ctl(self, command: str) -> bool:
        return (
            subprocess.run(
                ["ssh", "-F", "none", "-S", str(self.socket), "-O", command, self.target],
                stdin=subprocess.DEVNULL,
                capture_output=True,
            ).returncode
            == 0
        )

    def is_open(self) -> bool:
        return self._ctl("check")

    def close(self) -> bool:
        return self._ctl("exit")

    def identities(self) -> list[Path]:
        if not self.keys:
            raise AvcError(f"{self.name} accepts no operator's SSH key (`admins`)")
        serials = plugged_in()
        keys = usable(self.keys, serials)
        if keys:
            found = key_files(keys, self.cfg.get("identityfile", [])) or fetch(keys)
            if found:
                return found
        there = f"YubiKey {', '.join(sorted(serials))} is plugged in, and " if serials else ""
        raise AvcError(
            f"{there}no SSH key was found that {self.name} accepts. It accepts:\n"
            + "\n".join(f"  {k.comment or k.blob[-16:]}" for k in self.keys)
            + "\nA key that is not resident on its YubiKey needs its file in ~/.ssh."
        )

    def argv(self, identities: Sequence[Path] | None) -> list[str]:
        """`identities` None: by the operator's ssh_config, all of it."""
        opts: list[str] = []
        if identities is not None:
            opts += ["-F", "none", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"]
            opts += ["-o", "PreferredAuthentications=publickey"]
            for key in ("UserKnownHostsFile", "HostKeyAlias"):
                if value := self.cfg.get(key.lower()):
                    opts += ["-o", f"{key}={value[0]}"]
            for i in identities:
                opts += ["-i", str(i)]
        return [
            "ssh",
            *opts,
            *("-o", "ControlMaster=yes", "-o", f"ControlPath={self.socket}", "-o", f"ControlPersist={PERSIST}"),
            *("-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=10"),
            "-fN",
            self.target,
        ]

    def open(self, pin: Sequence[str] = ()) -> None:
        """`pin`: the host key options (node.hybrid_pin)."""
        identities = None if os.environ.get("AVC_NODE_SSH") else self.identities()
        # One left by a master that died: ssh would connect and share nothing.
        try:
            if stat.S_ISSOCK(self.socket.lstat().st_mode):
                self.socket.unlink()
        except FileNotFoundError:
            pass
        self.socket.parent.mkdir(mode=0o700, exist_ok=True)
        argv = self.argv(identities)
        # The terminal is ssh's: a new host key, the PIN and the touch are asked for there.
        p = proc.run([argv[0], *pin, *argv[1:]], check=False, capture=False)
        if p.returncode != 0 or not self.is_open():
            raise AvcError(
                f"no connection to {self.name} ({self.host}): ssh's message is above. `device not found` is a YubiKey that is "
                "not plugged in; a key added to `admins` lately is accepted once the node has deployed it"
            )
