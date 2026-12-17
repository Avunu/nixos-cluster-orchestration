"""Boot: install, unlock and seal an encrypted node (modules/boot-security.nix), and keep
a node off a closure that did not survive a reboot.

The order of a fresh install is docs/nodes/installing.md: preflight, install (which
makes the node's age identity, sealed by its TPM, and leaves each leg a TPM slot bound to no PCR and
a slot for the recovery key), a first boot nobody types into, enroll, reboot, bind (the TPM
slot sealed to PCR 7), reboot. Each command runs one step and says what comes next.

Where a disk secret is, at an install: the recovery key (`luks/passphrase`) is ciphertext in
the repository, encrypted to the operators; `stage` decrypts it into a tmpfs here, the
installer (nixos-anywhere) sends it into the target's /run, the disko hook gives each leg a
slot for it, and the target's reboot and the installer's exit forget both copies. The key
a leg is formatted with never leaves the target's memory. Nothing else opens a disk. It is
sent over SSH to a host key the operator compared with the server's console before
anything else was sent, and to no other (avc/core/hostpin.py).

Rollback's order: hold every node, revert or pin the private repo, boot the old
generation at the console, then `avc boot rollback`.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from avc import ui
from avc.actions import Arg, action
from avc.core import deploy_state, hostpin, proc, repo, secretstore, ship
from avc.core.node import HOLD_DIR, Node, NothingAfter
from avc.errors import Aborted, AvcError

if TYPE_CHECKING:
    from avc.context import Ctx

# Written by emergency-pcr-burn in the initrd; /run outlives switch-root.
BURN_MARKER = "/run/cluster-boot/pcr7-burned"
TEXTFILES = "/var/lib/prometheus-node-exporter-text"
# `avc boot bind` writes this once `cluster-boot-seal bind` has returned 0, so its presence
# says that a bind succeeded this boot (/run clears at boot). `avc boot reboot` relies on that.
BOUND_MARKER = "/run/avc-boot-bound"
# New at every boot, so a node that answers with the old one has not rebooted.
BOOT_ID = "cat /proc/sys/kernel/random/boot_id"


def _nodes(ctx: Ctx) -> list[str]:
    return ctx.installed


def _all_nodes(ctx: Ctx) -> list[str]:
    # Install and preflight come before a node exists, so they choose from the topology.
    return list(ctx.index.nodes)


def _boot_info(ctx: Ctx, node: str) -> dict[str, Any]:
    info = ctx.index.nodes.get(node)
    if info is None:
        raise AvcError(f"unknown node {node!r} (known: {', '.join(ctx.index.nodes)})")
    boot = info.get("boot") or {}
    if not boot.get("enabled"):
        raise AvcError(f"{node} has boot security off (insecurePlaintextBoot): nothing to do here")
    return boot


# ── preflight ───────────────────────────────────────────────────────────────


def _changed_secrets(root: Path) -> list[str]:
    return sorted(c.path for c in repo.changes(root) if c.path.startswith("secrets/"))


# What a node is given and the repository does not hold (modules/secrets.nix,
# `requireProvisioned`). That is a build gate, not an assertion, because a site evaluates
# before its secrets exist; so evaluating the toplevel's drvPath passes, and without this
# the install would find out only when it builds the system, after the node's identity was
# made and rekeyed to. Read through `requireProvisioned`, as the gate is.
UNPROVISIONED = "unprovisioned = if c.cluster.secrets.requireProvisioned then c.cluster.secrets.unprovisioned else [ ];"

PREFLIGHT_APPLY = (
    "c: { toplevel = c.system.build.toplevel.drvPath; disko = c.system.build.diskoScript.drvPath; "
    f"identity = c.cluster.boot.identity.hash; {UNPROVISIONED} }}"
)


def refuse_unprovisioned(node: str, facts: dict[str, Any]) -> None:
    """The preflight's refusal of a node whose system would not build for want of a secret:
    each file, and the command that makes it, as the build gate would print them."""
    lines = facts.get("unprovisioned") or []
    if lines:
        raise AvcError(
            f"{node}'s system would not build: {len(lines)} secret(s) it reads are not in the repository, or not rekeyed for it:\n  "
            + "\n  ".join(lines)
            + "\nRun the command named for each, commit, and preflight again. Nothing has touched a machine."
        )


def preflight_facts(ctx: Ctx, node: str) -> dict[str, Any]:
    """What preflight checks, without printing. Refuses on secrets that are not committed,
    since an install uploads what is committed and a node built from anything else will not
    match it. Forcing both drvPaths is what makes every posture assertion fire here rather than on
    the server."""
    boot = _boot_info(ctx, node)
    changed = _changed_secrets(ctx.root)
    if changed:
        raise AvcError("secrets are not committed (git add secrets, then commit):\n  " + "\n  ".join(changed))
    with ui.spin(f"evaluating {node}: toplevel and disko script"):
        out = proc.out(
            ["nix", "eval", "--json", f".#nixosConfigurations.{node}.config", "--apply", PREFLIGHT_APPLY],
            cwd=ctx.root,
        )
    facts = json.loads(out)
    refuse_unprovisioned(node, facts)
    facts["hostKeyPub"] = boot.get("hostKeyPub")
    facts["hybridHostKeyPub"] = boot.get("hybridHostKeyPub")
    facts["sshPort"] = boot.get("sshPort")
    return facts


def _opted_out(ctx: Ctx, node: str) -> bool:
    info = ctx.index.nodes.get(node)
    if info is None:
        raise AvcError(f"unknown node {node!r} (known: {', '.join(ctx.index.nodes)})")
    return not (info.get("boot") or {}).get("enabled")


PLAIN_PREFLIGHT_APPLY = f"c: {{ toplevel = c.system.build.toplevel.drvPath; disko = c.system.build.diskoScript.drvPath; {UNPROVISIONED} }}"


def plain_preflight(ctx: Ctx, node: str) -> None:
    """Before installing a node that opted out of boot security: the same two refusals, less
    what such a node does not have (an identity hash, an initrd host key)."""
    changed = _changed_secrets(ctx.root)
    if changed:
        raise AvcError("secrets are not committed (git add secrets, then commit):\n  " + "\n  ".join(changed))
    with ui.spin(f"evaluating {node}: toplevel and disko script"):
        out = proc.out(["nix", "eval", "--json", f".#nixosConfigurations.{node}.config", "--apply", PLAIN_PREFLIGHT_APPLY], cwd=ctx.root)
    refuse_unprovisioned(node, json.loads(out))
    ui.ok(f"{node} evaluates")


def _fingerprint(pub: str | None) -> str:
    if not pub:
        return "(none: run `avc secrets provision`)"
    p = proc.run(["ssh-keygen", "-lf", "-"], input=pub + "\n", check=False)
    return p.stdout.strip() if p.returncode == 0 else "(unreadable)"


@action("boot", "preflight", "Check a node before install or reboot (forces every assertion)", Arg("node", "Node", choices=_all_nodes))
def preflight(ctx: Ctx, node: str) -> None:
    facts = preflight_facts(ctx, node)
    ui.ok(f"{node} evaluates: every boot security assertion holds, and every secret it reads is in the repository")
    ui.say(f"volume identity hash: {facts['identity']}")
    ui.say(f"initrd host key: {_fingerprint(facts['hostKeyPub'])}")
    if facts.get("hybridHostKeyPub"):
        ui.say(f"initrd post-quantum host key: {_fingerprint(facts['hybridHostKeyPub'])}")
    ui.say("Record these with the node. Never regenerate volume-identity or luks after install.")


# ── install ─────────────────────────────────────────────────────────────────
#
# `install` verifies the rescue system's SSH host key, asks, then runs the site's installer
# for the node (`nix run .#install-<node>`, lib/mk-cluster.nix): nixos-anywhere from
# nixos-install-helper, in two runs with `stage` between them.
#
#   0. The rescue system's host key, read from it and compared by the operator with what
#      the server's console shows (or with --host-key-fingerprint), then pinned: every
#      connection of the run, avc's and nixos-anywhere's, is checked against it and against
#      nothing else (avc/core/hostpin.py). Over the first of them the host keys the kexec
#      will carry into the installer are read, and pinned too.
#   1. kexec: the rescue system becomes the NixOS installer, in memory, with the rescue
#      system's host keys (nixos-images' kexec `run` copies /etc/ssh/ssh_host_* into the
#      installer's initrd, and its restore-remote-access module puts them back).
#   2. `avc boot stage <node>`, started by the installer as its pre-install hook:
#        - the node's age identity: a new post-quantum one (`age-keygen -pq`) sealed by the
#          machine's TPM (`cluster-age-identity`, lib/age.nix), or, for a node that has an
#          age-plugin-tpm identity, the one from the last install if this TPM still
#          holds its key;
#        - a new recipient shown and confirmed, then written to the repository, and every
#          secret the node reads rekeyed to it. A sealed identity is kept nowhere else: it
#          opens on this TPM only, and a reinstall makes a new one;
#        - the identity staged for the new root;
#        - the partitioning secrets decrypted for the installer's /run.
#   3. disko, nixos-install, reboot. The flake is evaluated only now, so the closure that
#      is installed holds the secrets the node can decrypt.
#
# The identity is made in the kexec'd installer and not in the provider's rescue system:
# that is the kernel and the TPM driver that will format the disks and enroll the TPM slot a
# moment later, it has Nix, so the plugin is the one this library pins and not a static
# build kept beside it, and a rescue system's kernel need not have a TPM driver at all.
# The identity is sealed with --with-key=tpm2 (no host key: the installer's is gone with
# it) and to no PCR (PCR 7 moves when the node enrolls its own Secure Boot keys), so the
# system installed a moment later opens it, and goes on opening it (lib/age.nix).

# Set by `install` for the hook, which the installer starts: what its ssh takes besides
# the pinned host key (an identity file). The pin itself is hostpin.PIN_ENV.
INSTALL_SSH_ENV = "AVC_INSTALL_SSH"
# This program, for the hook to run (lib/mk-cluster.nix).
SELF_ENV = "AVC"
# Extra arguments for nixos-anywhere, for a site that needs them (--kexec <tarball>, …).
INSTALL_ARGS_ENV = "AVC_INSTALL_ARGS"
# The store path copied to the machine a node's identity is made on (lib/avc.nix,
# lib/age.nix `node`): the node's own `age` (age-plugin-tpm, and a sealed identity opened
# through systemd-creds) and `cluster-age-identity`, which makes and seals one.
NODE_AGE_ENV = "AVC_NODE_AGE"
# Where a sealed identity goes when the export does not say (modules/secrets.nix).
SEALED_IDENTITY_PATH = "/var/lib/cluster-secrets/identity.cred"

NOTHING_SENT = "Nothing was sent to it, and nothing on its disks, on its TPM or in the repository was changed."


def install_target(target: str) -> str:
    return target if "@" in target else f"root@{target}"


def install_argv(node: str, target: str, identity: str | None = None, extra: str = "") -> list[str]:
    """The site's installer for `node`, and what follows the target, which is nixos-anywhere's."""
    argv = ["nix", "run", f".#install-{node}", "--", install_target(target)]
    if identity:
        argv += ["-i", identity]
    return argv + shlex.split(extra)


def install_ssh(identity: str | None = None) -> list[str]:
    return ["-i", identity] if identity else []


def install_port(extra: list[str]) -> int | None:
    """The rescue system's SSH port, when nixos-anywhere is told one."""
    for flag, value in zip(extra, extra[1:], strict=False):
        if flag in ("-p", "--ssh-port") and value.isdigit():
            return int(value)
    return None


def _console_command(key: hostpin.HostKey) -> str:
    # The file sshd's defaults name each type by: ssh-mldsa44-ed25519 is
    # ssh_host_mldsa44_ed25519_key; the classical ones by their first word.
    if key[0] == hostpin.HYBRID_KEY_TYPE:
        kind = key[0].removeprefix("ssh-").replace("-", "_")
    else:
        kind = key[0].removeprefix("ssh-").split("-")[0]  # ed25519, rsa, ecdsa
    return f"ssh-keygen -lf /etc/ssh/ssh_host_{kind}_key.pub"


def verify_host_key(host: str, keys: list[hostpin.HostKey], expected: str | None) -> hostpin.HostKey:
    """The one key of `keys` (what `host` presented, to a connection nothing authenticated)
    that is known to be the machine's: by the fingerprint given up front, or by the operator
    comparing it with the server's console. --yes does not answer this, and without a
    terminal only the fingerprint does."""
    shown = [(k, hostpin.fingerprint(k)) for k in keys]
    listing = "\n".join(f"  {fp} ({k[0]})" for k, fp in shown)
    if expected is not None:
        want = expected.strip().rstrip("=")
        if not want.startswith("SHA256:"):
            raise AvcError(f"--host-key-fingerprint takes a fingerprint as `ssh-keygen -lf` prints it (SHA256:…), not {expected!r}. {NOTHING_SENT}")
        for key, fp in shown:
            if fp == want:
                ui.ok(f"{host} presents the host key given: {fp} ({key[0]})")
                return key
        raise AvcError(
            f"{host} does not present the host key {want}. It presents:\n{listing}\n"
            f"That is another machine, or someone between you and it. {NOTHING_SENT}"
        )
    key, fp = shown[0]
    ui.info(f"{host} presents this SSH host key, and nothing has verified it yet:")
    ui.say(f"{fp} ({key[0]})")
    ui.say(f"At the server's console (IPMI/KVM, not SSH), in the rescue system, run: {_console_command(key)}")
    if not ui.can_ask():
        raise AvcError(
            f"{host}'s host key has to be compared with what its console shows, and there is no terminal to ask at: "
            f"read it there and give --host-key-fingerprint SHA256:…. {NOTHING_SENT}"
        )
    if not ui.attest(f"Does the console show exactly {fp}?"):
        raise AvcError(f"{host}'s host key was not confirmed. {NOTHING_SENT}")
    return key


# In the verified session: the host keys the kexec carries into the installer are the
# files /etc/ssh/ssh_host_*, which need not be the key the rescue system's sshd presents,
# and the installer's sshd reads the ed25519 and the rsa one. So an ed25519 key is made
# there if there is none (in the rescue system's memory: the installer will present it),
# and the public half of each, computed from the private file, is this command's output.
CARRIED_HOST_KEYS = (
    's=; [ "$(id -u)" = 0 ] || s="sudo -n"; k=/etc/ssh/ssh_host_ed25519_key; '
    'if ! $s test -s "$k"; then { $s mkdir -p /etc/ssh && $s ssh-keygen -q -t ed25519 -N "" -f "$k"; } </dev/null >/dev/null 2>&1 || true; fi; '
    'for t in ed25519 rsa; do k=/etc/ssh/ssh_host_${t}_key; if $s test -s "$k"; then $s ssh-keygen -y -f "$k" 2>/dev/null || true; fi; done; '
    # And the machine's NICs, `nic <name> <mac>` a line: not a key, so parse_keys passes over them.
    'for d in /sys/class/net/*; do if [ -e "$d/device" ]; then printf "nic %s %s\\n" "${d##*/}" "$(cat "$d/address")"; fi; done; true'
)


def parse_nics(text: str) -> dict[str, str]:
    """The `nic <name> <mac>` lines of CARRIED_HOST_KEYS' output: MAC (lower case) to name."""
    nics: dict[str, str] = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == "nic":
            nics[fields[2].lower()] = fields[1]
    return nics


def check_wan_mac(target: str, want: str, nics: dict[str, str]) -> None:
    """br-wan takes the topology's wanMac (modules/overlay-network.nix), and a provider that
    filters by source MAC drops every frame from any other: a node installed with the wrong
    one boots and is never on the network. Refused here, before anything is sent."""
    if want.lower() in nics:
        return
    seen = ", ".join(f"{name} {mac}" for mac, name in sorted(nics.items(), key=lambda i: i[1])) or "none read"
    raise AvcError(
        f"the topology's wanMac for this node is {want}, and {target} has no NIC with it (its NICs: {seen}). "
        f"br-wan takes that MAC, and a node whose bridge has a MAC its provider does not know is off the network "
        f"once installed: set wanMac to the WAN NIC's (the one the default route goes out of in the rescue system). {NOTHING_SENT}"
    )


def carry_host_key(
    pin: hostpin.Pin, target: str, identity: str | None = None, port: int | None = None, wan_mac: str | None = None
) -> list[hostpin.HostKey]:
    """The first authenticated connection of an install: reads, over it, the host keys the
    installer will present after the kexec, and pins them. No key is trusted that did not
    come over a connection the pin had already checked. With `wan_mac`, the machine must
    have a NIC with it (check_wan_mac), read over the same connection."""
    cmd = ["ssh", *pin.options(), "-o", "ConnectTimeout=15", *(["-i", identity] if identity else []), *(["-p", str(port)] if port else [])]
    # ssh's own words go to the terminal: a password or a touch may be asked for there.
    p = subprocess.run([*cmd, target, CARRIED_HOST_KEYS], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
    if p.returncode == 255:
        raise AvcError(
            f"no verified SSH connection to {target} (ssh's message is above): if it names the host key, the machine that "
            f"answers now is not the one whose key was just verified; if the connection was reset, its sshd may be holding off an "
            f"address that has just made several connections without logging in (wait a minute, and run this again). {NOTHING_SENT}"
        )
    if wan_mac is not None:
        check_wan_mac(target, wan_mac, parse_nics(p.stdout))
    keys = hostpin.parse_keys(p.stdout, hosted=False)
    for key in keys:
        pin.trust(key)
    if not keys:
        ui.warn(
            f"could not read the host keys {target} will carry into the installer (/etc/ssh/ssh_host_*): if the installer "
            "presents a key other than the one verified, the install stops there, before anything is partitioned or sent"
        )
    return keys


def _refusal(node: str, target: str, pin: hostpin.Pin) -> str:
    head = (
        f"{target} answered with an SSH host key that is not one verified for this install, and the connection was "
        f"refused ({pin.note('refused').strip() or 'ssh'}). Whatever answers there now is not known to be the machine. "
    )
    if not pin.marked("staging"):
        return head + (
            "That was before `avc boot stage`: nothing on its disks was changed, nothing was rekeyed or written to "
            "the repository, and no secret was sent."
        )
    kept = (
        f"If secrets/ changed (`git status secrets/`), it holds {node}'s recipient, read from the verified machine, "
        "and what was rekeyed to it; nothing was shipped."
    )
    if not pin.marked("staged"):
        return head + f"That was during `avc boot stage`: nothing on its disks was changed, and no disk secret was sent. {kept}"
    return head + (
        "That was after `avc boot stage`: the disks may be partitioned or partly installed, so install again from the "
        "rescue system. What had been sent by then (the recovery key, the volume identity secret and the initrd host "
        f"key, once the partitioning began) went to the verified machine, and the refused connection was sent nothing. {kept}"
    )


def install_pinned(
    root: Path,
    node: str,
    target: str,
    argv: list[str],
    identity: str | None = None,
    fingerprint: str | None = None,
    port: int | None = None,
    ask: Any = None,
    wan_mac: str | None = None,
) -> None:
    """Everything of an install that reaches the machine, under one pinned host key: the
    key verified, `ask` (the question about the disks), the keys the kexec carries, then the
    installer `argv` with the pin on its PATH and in its environment, watched for a refused
    key. tests/install-node.nix runs this with the installer app itself as `argv`."""
    target = install_target(target)
    host = target.split("@", 1)[1]
    with hostpin.pinned(node, host) as pin:
        with ui.spin(f"reading {host}'s SSH host key"):
            keys = hostpin.scan(host, port)
        pin.trust(verify_host_key(host, keys, fingerprint))
        if ask is not None:
            ask()
        carry_host_key(pin, target, identity, port, wan_mac)
        env = dict(os.environ)
        env["IH_ASSUME_YES"] = "1"  # asked above
        env[SELF_ENV] = os.path.abspath(sys.argv[0])
        env[INSTALL_SSH_ENV] = shlex.join(install_ssh(identity))
        env[hostpin.PIN_ENV] = str(pin.dir)
        # nixos-anywhere, ssh-copy-id and Nix find `ssh` on PATH: this one holds them to the pin.
        env["PATH"] = f"{pin.shim()}{os.pathsep}{env.get('PATH', '')}"
        rc = hostpin.run_watched(argv, root, env, pin)
        if pin.marked("refused"):
            # The installer was stopped, not left to end: what it staged in memory goes now.
            for left in pin.note("staged").splitlines():
                shutil.rmtree(left, ignore_errors=True)
            raise AvcError(_refusal(node, target, pin))
    if rc != 0:
        raise AvcError(
            f"the install of {node} ended with status {rc}. Before the partitioning nothing on the disks has changed; "
            "after it, run it again from the rescue system: it formats again. What it wrote under secrets/ is "
            f"{node}'s recipient and what was rekeyed to it; the next run makes a new identity and rekeys again "
            "(an age-plugin-tpm identity the TPM still has is used again)."
        )


@action(
    "boot",
    "install",
    "Install a node from a rescue system (destroys its disks)",
    Arg("node", "Node", choices=_all_nodes),
    Arg("target", "Rescue system, root@<address>"),
    Arg("identity", "SSH private key for the rescue system", option=True),
    Arg("host_key_fingerprint", "The SHA256:… fingerprint of the rescue system's SSH host key, read at its console: given, nothing is asked", option=True),
)
def install(ctx: Ctx, node: str, target: str, identity: str | None = None, host_key_fingerprint: str | None = None) -> None:
    opted_out = _opted_out(ctx, node)
    wan_mac = ctx.index.nodes[node].get("wanMac")
    if not wan_mac:
        raise AvcError(
            f"{node} has no wanMac in the topology: br-wan takes the WAN NIC's MAC, and without it the installed node "
            "is off the network wherever the provider filters by source MAC (OVH does). Set it to the MAC of the "
            "rescue system's NIC with the default route (`ip -br link`, or BOOTMAC= in /proc/cmdline)."
        )
    if opted_out:
        # Plain disks and no Secure Boot, by the topology's own word. Its secrets are still
        # its TPM's to decrypt, so the rest of an install is the same.
        plain_preflight(ctx, node)
        ui.warn(f"{node} has boot security off (insecurePlaintextBoot): its disks will be plaintext")
    else:
        preflight(ctx, node)

    def ask() -> None:
        ui.warn(f"this wipes every disk of {target} and installs {node} on it")
        ui.type_to_confirm(f"Type the node's name to install {node} on {target}", node)

    extra = os.environ.get(INSTALL_ARGS_ENV, "")
    install_pinned(
        ctx.root,
        node,
        target,
        install_argv(node, target, identity, extra),
        identity=identity,
        fingerprint=host_key_fingerprint,
        port=install_port(shlex.split(extra)),
        ask=ask,
        wan_mac=wan_mac,
    )
    ui.ok(f"{node} is installed and rebooting: its first boot unlocks from its TPM, and nobody types")
    ctx.forget()
    ship.ship(ctx, f"feat(secrets): {node}'s age identity, and what it reads rekeyed to it", paths=["secrets/"])
    if not opted_out:
        ui.say(
            f"Next: `avc boot status {node}` (Setup Mode, both legs ONLINE, TPM slots not sealed yet), "
            f"then `avc boot enroll {node}`, `avc boot reboot {node}`, `avc boot bind {node}`, `avc boot reboot {node}`."
        )


class Installer:
    """A machine whose TPM makes a node's identity, root over SSH: the target once it is the
    NixOS installer, under the install's pinned host key, or a running node, under the
    operator's known_hosts. One connection for all of it, so that a key that wants a touch
    wants one."""

    def __init__(self, target: str, ssh_opts: list[str], control: Path) -> None:
        self.target = install_target(target)
        # Without the node's BatchMode=yes: the one connection may need the operator's key,
        # and a FIDO key with a PIN asks for it (BatchMode refuses the prompt, and the first
        # command, the TPM check, then failed as if the node had no TPM).
        opts: list[str] = []
        for o in ssh_opts:
            if o == "BatchMode=yes":
                if opts and opts[-1] == "-o":
                    opts.pop()
                continue
            opts.append(o)
        self.opts = [*opts, "-o", "ControlMaster=auto", "-o", f"ControlPath={control}", "-o", "ControlPersist=120"]

    def run(self, command: str, input: str | None = None, check: bool = True, timeout: float | None = 300) -> subprocess.CompletedProcess[str]:
        return proc.run(["ssh", *self.opts, self.target, command], input=input, check=check, timeout=timeout)

    def copy(self, paths: list[str]) -> None:
        """Store paths, with what they need: the installer has Nix and nothing of ours."""
        env = dict(os.environ, NIX_SSHOPTS=shlex.join(self.opts))
        cmd = ["nix", "--extra-experimental-features", "nix-command", "copy", "--no-check-sigs", "--to", f"ssh-ng://{self.target}", *paths]
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise AvcError(f"could not copy age and its TPM plugin to {self.target}:\n{(p.stderr or p.stdout).strip()}")

    def close(self) -> None:
        subprocess.run(["ssh", *self.opts, "-O", "exit", self.target], capture_output=True)


def _tools() -> str:
    tools = os.environ.get(NODE_AGE_ENV)
    if not tools:
        raise AvcError(f"{NODE_AGE_ENV} is not set: run avc from `nix run .#avc` or the devShell (lib/avc.nix)")
    return tools


WAIT_FOR_TPM = (
    "modprobe -a tpm_crb tpm_tis 2>/dev/null; i=0; "
    "while [ ! -e /dev/tpmrm0 ] && [ $i -lt 15 ]; do sleep 1; i=$((i+1)); done; test -e /dev/tpmrm0"
)


def post_quantum(recipient: str | None) -> bool:
    """Whether a node's recipient is a sealed, post-quantum identity's (modules/secrets.nix,
    `identityKind`): `age1pq1`. Anything else is an age-plugin-tpm key's."""
    return bool(recipient) and recipient.startswith("age1pq1")


def sealed_identity_path(store: secretstore.Store, node: str) -> str:
    return store.export[node].get("sealedIdentityPath") or SEALED_IDENTITY_PATH


@dataclasses.dataclass(frozen=True)
class NodeIdentity:
    """What opens a node's secrets, found or made on the machine `node_identity` reached.

    `handle` is an age-plugin-tpm identity file (the repository's copy, which this TPM
    still answers for). `sealed` is a new post-quantum identity sealed by this TPM, the
    credential base64-encoded: useless on any other machine. Neither, for a sealed
    identity that is already in place on the machine."""

    recipient: str
    new: bool
    handle: str | None = None
    sealed: str | None = None


def identity_works(
    installer: Installer, store: secretstore.Store, tools: str, recipient: str, *, handle: str | None = None, cred: str | None = None
) -> bool:
    """Whether this machine opens what is encrypted to `recipient`: a value encrypted here,
    decrypted there by the node's own age, with an age-plugin-tpm identity file (`handle`,
    on stdin and written nowhere but /run) or the sealed identity at `cred` on it."""
    nonce = os.urandom(16).hex()
    ciphertext = base64.b64encode(store.encrypt(nonce.encode(), ["-r", recipient])).decode()
    given = 'cat > "$d/identity"; ' if handle is not None else ""
    ident = '"$d/identity"' if handle is not None else shlex.quote(cred or "")
    script = (
        f"set -eu; d=$(mktemp -d -p /run); trap 'rm -rf \"$d\"' EXIT; {given}"
        f"printf %s {shlex.quote(ciphertext)} | base64 -d > \"$d/ciphertext\"; "
        f"{shlex.quote(tools)}/bin/age -d -i {ident} \"$d/ciphertext\""
    )
    p = installer.run(script, input=handle.rstrip() + "\n" if handle is not None else None, check=False)
    return p.returncode == 0 and p.stdout.strip() == nonce


def make_sealed(installer: Installer, store: secretstore.Store, tools: str) -> tuple[str, str]:
    """A new post-quantum identity, made and sealed on this machine's TPM: (recipient, the
    credential base64-encoded). Its plaintext is never a file, there or here."""
    d = installer.run("mktemp -d -p /run avc-identity.XXXXXX").stdout.strip()
    try:
        cred = f"{d}/identity.cred"
        made = installer.run(f"{shlex.quote(tools)}/bin/cluster-age-identity new {shlex.quote(cred)}", check=False)
        recipient = made.stdout.strip()
        if made.returncode != 0 or not post_quantum(recipient):
            raise AvcError(f"cluster-age-identity on {installer.target} did not seal an identity to its TPM:\n{(made.stderr or made.stdout).strip()}")
        if not identity_works(installer, store, tools, recipient, cred=cred):
            raise AvcError(f"the identity just sealed on {installer.target}'s TPM does not decrypt what is encrypted to it")
        sealed = installer.run(f"base64 -w0 {shlex.quote(cred)}").stdout.strip()
    finally:
        installer.run(f"rm -rf {shlex.quote(d)}", check=False)
    return recipient, sealed


def node_identity(installer: Installer, store: secretstore.Store, node: str, pq: bool = False) -> NodeIdentity:
    """The identity for the machine `installer` reaches. In order:

      - a sealed identity already at the node's `sealedIdentityPath` that this TPM opens,
        when the repository's recipient is post-quantum or `pq` asks for one (a running
        node; an installer has none);
      - the age-plugin-tpm identity the repository keeps, when its recipient is that kind,
        `pq` does not ask otherwise, and this TPM still answers for it (a reinstall:
        nothing to rekey);
      - else a new post-quantum identity, sealed by this TPM."""
    tools = _tools()
    r = installer.run(WAIT_FOR_TPM, check=False)
    if r.returncode == 255:
        raise AvcError(f"could not reach {installer.target} over SSH:\n{(r.stderr or r.stdout).strip()}")
    if r.returncode != 0:
        raise AvcError(f"{installer.target} has no TPM (/dev/tpmrm0): enable it in the firmware. Nothing on its disks was changed.")
    with ui.spin("copying the node's age to the machine"):
        installer.copy([tools])
    committed = store.recipient(node)
    sealed_at = sealed_identity_path(store, node)
    if (pq or post_quantum(committed)) and installer.run(f"test -s {shlex.quote(sealed_at)}", check=False).returncode == 0:
        r = installer.run(f"{shlex.quote(tools)}/bin/cluster-age-identity recipient {shlex.quote(sealed_at)}", check=False)
        there = r.stdout.strip()
        if r.returncode == 0 and post_quantum(there) and identity_works(installer, store, tools, there, cred=sealed_at):
            if there == committed:
                ui.ok(f"{node}'s sealed identity at {sealed_at} opens on its TPM and is the repository's: it is kept, not replaced")
                return NodeIdentity(there, False)
            ui.warn(f"{node} already has a sealed identity at {sealed_at}, opened by its TPM, that the repository does not name: it is used")
            return NodeIdentity(there, True)
        ui.warn(f"{node}'s sealed identity at {sealed_at} does not open on this TPM (cleared, or another machine's): a new one is made")
    kept = store.node_identity(node)
    if not pq and kept is not None and committed is not None and not post_quantum(committed):
        if identity_works(installer, store, tools, committed, handle=kept):
            ui.ok(f"{node}'s TPM still holds its age key: the identity in the repository is kept, and nothing is rekeyed")
            return NodeIdentity(committed, False, handle=kept)
        ui.warn(f"{node}'s identity in the repository does not work on this TPM (cleared, or another machine): a new one is made")
    recipient, sealed = make_sealed(installer, store, tools)
    return NodeIdentity(recipient, True, sealed=sealed)


def unfinished(store: secretstore.Store, node: str) -> str | None:
    """What an earlier `avc boot identity` that wrote the node's recipient to the working
    tree did not get to, or None: the rekey (a rekeyed file the recipient names is missing,
    or an old one is left), or the commit (the recipient is not the one git's HEAD has)."""
    r = store.readiness(node)
    if r.unrekeyed or r.orphaned:
        return "rekeying what it reads to its recipient"
    if not store.recipient_committed(node):
        return "committing its recipient and opening the pull request"
    return None


def confirm_recipient(node: str, recipient: str, where: str) -> None:
    """A new identity: everything `node` reads is about to be encrypted to a recipient that
    `where` printed. Shown, and confirmed by a person: --yes does not answer, and without a
    terminal it is refused. An identity the repository already holds asks nothing."""
    ui.warn(f"{where} has a new age identity for {node}, sealed by its TPM. Its recipient:")
    ui.say(recipient)
    ui.say(f"Every secret {node} reads, the fleet's shared keys among them, is about to be encrypted to it and written to the repository.")
    refusal = f"Nothing was rekeyed or written to the repository, and nothing on {node}'s disks was changed."
    if not ui.can_ask():
        raise AvcError(f"a new recipient for {node} is confirmed at a terminal, and there is none. {refusal}")
    if not ui.attest(f"Encrypt everything {node} reads to this recipient?"):
        raise AvcError(f"{node}'s new recipient was not confirmed. {refusal}")


def _stage_file(base: Path, absolute: str, data: bytes) -> Path:
    path = base / absolute.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


def stage_node(
    store: secretstore.Store,
    node: str,
    installer: Installer,
    extra_files: Path,
    disk_keys: Path,
    rekey: Any = None,
    confirm: Any = None,
) -> str:
    """What `stage` does, with everything it touches given (tests/install-node.nix runs it in a
    VM, against a real TPM and a real installer). Returns the node's recipient."""
    partitioning = [(g, f) for g in store.generators(node) for f in g.files if f.secret and f.needed_for == "partitioning"]
    missing = [f"{g.name}/{f.name}" for g, f in partitioning if not g.path(store.root, f).exists()]
    if missing:
        raise AvcError(f"{node}'s install secrets are not generated ({', '.join(missing)}): `avc secrets provision`. Nothing was partitioned.")
    # Plaintext waits in this directory for the installer to send it: memory, or refuse.
    if secretstore.filesystem(disk_keys) not in secretstore.RAM_FILESYSTEMS:
        raise AvcError(f"{disk_keys} is not on a tmpfs: a disk secret is never written to a disk. Nothing was partitioned.")

    ident = node_identity(installer, store, node)
    if ident.new:
        # Before the repository or a single secret is touched.
        (confirm or confirm_recipient)(node, ident.recipient, installer.target)
        store.set_node_identity(node, ident.handle, ident.recipient)
    # Rekeyed before the build, which is the installer's next step: the closure it installs
    # is the first one this node boots, and it must hold what the node can decrypt.
    (rekey or store.rekey)()

    cfg = store.export[node]
    if ident.sealed is not None:
        # The closure built next reads the new recipient, and with it looks here.
        _stage_file(extra_files, sealed_identity_path(store, node), base64.b64decode(ident.sealed))
    elif ident.handle is not None:
        _stage_file(extra_files, cfg["identityPath"], ident.handle.encode())
    for g, f in partitioning:
        _stage_file(disk_keys, cfg["generators"][g.name]["files"][f.name]["path"], store.decrypt(g.path(store.root, f)))
    return ident.recipient


@action(
    "boot",
    "stage",
    "The installer's step between the kexec and the partitioning (run by `avc boot install`, not by hand)",
    Arg("node", "Node", choices=_all_nodes),
)
def stage(ctx: Ctx, node: str) -> None:
    need = {v: os.environ.get(v) for v in ("IH_TARGET", "IH_EXTRA_FILES", "IH_DISK_KEYS", hostpin.PIN_ENV)}
    if not all(need.values()):
        raise AvcError(
            "`avc boot stage` is the installer's pre-install hook and reads "
            f"{', '.join(need)} from it: run `avc boot install {node} root@<rescue address>`"
        )
    _opted_out(ctx, node)  # an unknown node is refused; an opted-out one has no partitioning secrets, and is staged
    store = secretstore.store(ctx.root)
    extra_files, disk_keys = Path(need["IH_EXTRA_FILES"]), Path(need["IH_DISK_KEYS"])
    with staging(extra_files, disk_keys) as ssh_opts, tempfile.TemporaryDirectory(prefix="avc-ssh-", dir=secretstore.runtime_dir()) as control:
        installer = Installer(need["IH_TARGET"], ssh_opts, Path(control) / "c")
        try:
            recipient = stage_node(store, node, installer, extra_files, disk_keys)
        finally:
            installer.close()
    ui.ok(f"{node}'s recipient is {recipient}; its secrets are rekeyed to it, and the install secrets are staged")


@contextlib.contextmanager
def staging(extra_files: Path, disk_keys: Path) -> Iterator[list[str]]:
    """The hook's side of an install's pin (hostpin.PIN_ENV): the ssh options for the
    installer, the pinned ones first, and the marks `avc boot install` reads to say what had
    and had not happened if a host key is refused. Refuses to begin unless the installer's
    own connections went through the pin: the kexec is behind it, and if those were not
    checked, what answers now is not known to be the machine whose key was verified."""
    pin = hostpin.Pin.load(Path(os.environ.get(hostpin.PIN_ENV, "")))
    if not pin.keys():
        raise AvcError(f"this install has no verified host key for {pin.host}. Nothing was partitioned, rekeyed or sent.")
    if pin.uses() == 0:
        raise AvcError(
            f"the installer reached {pin.host} without this install's pinned host key: its ssh is not the one "
            f"`avc boot install` put on its PATH ({pin.dir}/bin). Nothing was partitioned, rekeyed or sent."
        )
    pin.mark("staging")
    try:
        yield [*pin.options(), *shlex.split(os.environ.get(INSTALL_SSH_ENV, ""))]
    except AvcError as e:
        if hostpin.refused(str(e)):
            pin.mark("refused", "avc boot stage")
        raise
    pin.mark("staged", f"{disk_keys}\n{extra_files}\n")


@action(
    "boot",
    "identity",
    "Make a node's age identity on its TPM again (the TPM was cleared or replaced, the identity is gone), or --pq: a post-quantum one in place of its age-plugin-tpm key",
    Arg("node", "Node", choices=_nodes),
    Arg("pq", "Replace an age-plugin-tpm identity with a post-quantum one sealed by the TPM", flag=True),
)
def identity(ctx: Ctx, node: str, pq: bool = False) -> None:
    """On the running node, the step an install takes. A node that boots and decrypts none
    of its secrets: its TPM no longer opens its identity, or the identity is gone from its
    disk. An age-plugin-tpm identity the repository holds and this TPM still answers for is
    put back (nothing else changes); otherwise a new post-quantum identity is sealed by the
    TPM, its recipient committed and everything the node reads rekeyed to it.

    With --pq, a node that has an age-plugin-tpm identity moves to a sealed post-quantum
    one: sealed on the node, beside the old one, which the running closure goes on
    decrypting with until the closure built from this change is deployed."""
    n = ctx.node(node)
    store = secretstore.store(ctx.root)
    old = store.recipient(node)
    converting = pq and old is not None and not post_quantum(old)
    sealed_at = sealed_identity_path(store, node)
    with tempfile.TemporaryDirectory(prefix="avc-ssh-", dir=secretstore.runtime_dir()) as control:
        running = Installer(f"root@{n.host}", n.ssh_opts, Path(control) / "c")
        try:
            ident = node_identity(running, store, node, pq=pq)
            if ident.new:
                # Before the node, the repository or a secret is touched.
                confirm_recipient(node, ident.recipient, running.target)
            if ident.sealed is not None:
                running.run(f"base64 -d | install -D -m 0400 /dev/stdin {shlex.quote(sealed_at)}", input=ident.sealed)
            elif ident.handle is not None and not ident.new:
                path = store.export[node]["identityPath"]
                running.run(f"install -D -m 0400 /dev/stdin {shlex.quote(path)}", input=ident.handle.rstrip() + "\n")
        finally:
            running.close()
    if not ident.new:
        if ident.handle is not None:
            ui.ok(f"{node}'s identity file is back at {path}: its secrets decrypt at the next activation (a deploy, or a reboot)")
            return
        stopped = unfinished(store, node)
        if stopped is None:
            return
        # The sealed identity is the working tree's, and an earlier run stopped after writing
        # it there: finish what it left, rather than call it done.
        ui.warn(f"an earlier `avc boot identity {node}` stopped before {stopped}: this run finishes it")
        head = store.recipient_at_head(node)
        converting = head is not None and not post_quantum(head)
    else:
        store.set_node_identity(node, ident.handle, ident.recipient)
    store.rekey()
    ui.ok(f"{node} has a new post-quantum identity ({ident.recipient}) at {sealed_at}, and what it reads is rekeyed to it")
    if converting:
        ui.say(
            f"Its age-plugin-tpm identity stays where it is, and the closure {node} runs keeps decrypting with it, until "
            f"the closure built from this change is deployed (merge it, or `avc deploy break-glass {node}`). Leave the old "
            "identity file there while a rollback to an older generation may be wanted; docs, \"Post-quantum\"."
        )
        message = f"feat(secrets): {node}'s post-quantum age identity, sealed by its TPM, and what it reads rekeyed to it"
    else:
        ui.warn(
            f"{node} holds none of its secrets until a closure built from this tree is on it, and without them it cannot "
            f"pull one: `avc deploy break-glass {node}` applies the working tree over SSH"
        )
        message = f"feat(secrets): {node}'s new age identity, and what it reads rekeyed to it"
    ship.ship(ctx, message, paths=["secrets/"])


# ── unlock ──────────────────────────────────────────────────────────────────


def unlock_argv(host: str, port: int, known_hosts: str, key_type: str | None = None) -> list[str]:
    """Answers the initrd's password queries on a terminal, over the initrd's own sshd. Strict
    host key checking against the repository's public key: this protects against connecting
    to the wrong machine by accident, not against someone who has read the ESP, where the
    key is too. With `key_type`, ssh asks for that host key algorithm alone, so that a host
    offering only another (an ed25519 key, to a client that pinned the hybrid one) is
    refused at the handshake."""
    return [
        "ssh",
        "-tt",
        "-p",
        str(port),
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-o",
        "StrictHostKeyChecking=yes",
        *(["-o", f"HostKeyAlgorithms={key_type}"] if key_type else []),
        f"root@{host}",
        "systemd-tty-ask-password-agent",
        "--query",
    ]


def known_hosts_line(host: str, port: int, pub: str) -> str:
    keytype, key = pub.split()[:2]
    return f"[{host}]:{port} {keytype} {key}\n"


def unlock_pin(boot: dict[str, Any], node: str, ed25519: bool = False) -> tuple[str, str | None]:
    """The one initrd host key `avc boot unlock` pins, and the host key algorithm it asks for.
    The hybrid key when the repository has it, alone: with the ed25519 key pinned beside it,
    someone able to forge Ed25519 would only have to offer that. `ed25519`: the ed25519 key,
    for an initrd built before its node was given the hybrid one (a generation still on the
    ESP, or one booted from the menu)."""
    hybrid = boot.get("hybridHostKeyPub")
    if hybrid and not ed25519:
        return hybrid, hostpin.HYBRID_KEY_TYPE
    pub = boot.get("hostKeyPub")
    if not pub:
        raise AvcError(f"{node} has no initrd host key in the repository: run `avc secrets provision`")
    return pub, None


@action(
    "boot",
    "unlock",
    "Type the recovery key over the initrd's SSH (a node whose TPM refused)",
    Arg("node", "Node", choices=_all_nodes),
    Arg("ed25519", "Pin the initrd's ed25519 host key, not its post-quantum one: for an initrd older than that key", flag=True),
)
def unlock(ctx: Ctx, node: str, ed25519: bool = False) -> None:
    boot = _boot_info(ctx, node)
    pub, key_type = unlock_pin(boot, node, ed25519)
    if ed25519 and boot.get("hybridHostKeyPub"):
        ui.warn(
            f"pinning {node}'s initrd by its ed25519 host key, not its post-quantum one: only for an initrd built before "
            "the node had that key. One that has it and does not offer it is not your node's initrd."
        )
    host = ctx.index.nodes[node]["deployHost"]
    port = int(boot["sshPort"])
    ui.say(f"the recovery key is `avc secrets reveal {node}:luks/passphrase`. A typo puts the prompts out of step, so it may ask again.")
    with tempfile.NamedTemporaryFile("w", prefix="avc-initrd-", suffix=".known_hosts") as f:
        f.write(known_hosts_line(host, port, pub))
        f.flush()
        rc = subprocess.run(unlock_argv(host, port, f.name, key_type)).returncode
    if rc != 0:
        hint = (
            f" If it said no matching host key type, or that the remote host identification has changed, that "
            f"initrd predates its node's current post-quantum host key (a generation older than it, or one built "
            f"before a new key was placed): `avc boot unlock {node} --ed25519`"
            if key_type
            else ""
        )
        raise AvcError(f"ssh to {node}'s initrd ended with status {rc}.{hint}")


# ── on the running node ─────────────────────────────────────────────────────


def _metrics(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if line and not line.startswith("#") and " " in line:
            name, value = line.rsplit(" ", 1)
            out[name] = value
    return out


@action("boot", "status", "Secure Boot, bindings, identity and the boot report", Arg("node", "Node", choices=_nodes))
def status(ctx: Ctx, node: str) -> None:
    n = ctx.node(node)
    p = n.run(f"cluster-boot-seal status 2>&1; cat {TEXTFILES}/boot_report.prom {TEXTFILES}/boot_audit.prom 2>/dev/null; true", check=False)
    if p.returncode == 255:
        # ssh's own failure, not the node's: say so, where it used to print nothing.
        msg = (p.stderr or "").strip().splitlines()
        raise AvcError(
            f"no SSH connection to {node} ({n.host}): {msg[-1] if msg else 'ssh exited 255'}. If it is still in its initrd, "
            f"`avc boot unlock {node}` reaches that; if it has booted and does not answer, its console says why."
        )
    if p.returncode != 0 or not p.stdout.strip():
        raise AvcError(f"{node} answered, but `cluster-boot-seal status` gave nothing (exit {p.returncode}): {(p.stderr or '').strip()}")
    ui.out(p.stdout)


@action("boot", "enroll", "Enroll the node's own Secure Boot keys (firmware in Setup Mode)", Arg("node", "Node", choices=_nodes))
def enroll(ctx: Ctx, node: str) -> None:
    rc = ctx.node(node).stream("cluster-boot-seal enroll")
    if rc != 0:
        raise AvcError("enrollment refused or failed: see above")
    ui.ok(f"enrolled. Next: `avc boot reboot {node}` (still unlocked by the install's TPM slot), then `avc boot bind {node}`")


def bind_command(replace: bool, device: str | None) -> str:
    cmd = "cluster-boot-seal bind"
    if replace:
        cmd += " --replace"
    if device:
        if not device.startswith("/dev/") or any(c.isspace() or c in "'\"$`;&|\\" for c in device):
            raise AvcError(f"not a device path: {device!r}")
        cmd += f" --device {device}"
    return cmd


def bind_script(replace: bool, device: str | None, marker: str = BOUND_MARKER) -> str:
    """The bind, then the marker: `marker` is written only if the bind returned 0. A failed
    bind (Setup Mode, a burned PCR 7, a missing identity) must not leave the marker that
    turns `avc boot reboot`'s refusal of a short TPM count into a note. Its exit status is
    the bind's, or the marker's if writing it fails. The recovery key, when one is sent, is
    this script's stdin, and only the bind reads it."""
    bind = bind_command(replace, device)
    return f'rc=0; {bind} || rc=$?; if [ "$rc" = 0 ]; then touch {shlex.quote(marker)} || rc=$?; fi; exit "$rc"'


@action(
    "boot",
    "bind",
    "Bind each LUKS leg to the TPM, sealed to PCR 7 (enforcing Secure Boot only)",
    Arg("node", "Node", choices=_nodes),
    Arg("replace", "Replace the existing TPM binding", flag=True),
    Arg("device", "Only this leg, e.g. after a disk replacement", option=True),
    Arg("recovery_key", "Authorise with the node's recovery key, for a leg whose TPM slot is gone or does not open", flag=True),
)
def bind(ctx: Ctx, node: str, replace: bool = False, device: str | None = None, recovery_key: bool = False) -> None:
    command = bind_script(replace, device)
    # Without the key, each leg's own TPM slot authorises its new one, and the key stays
    # encrypted in the repository. With it: on stdin, from the repository (decrypted in
    # memory) to the node, and nowhere in between that prints.
    key = secretstore.get_value(ctx.root, node, "luks/passphrase") if recovery_key else ""
    p = ctx.node(node).pipe(command, key, check=False, timeout=600)
    ui.out(p.stdout)
    if p.returncode != 0:
        hint = "" if recovery_key else f" (a leg with no TPM slot that opens needs `avc boot bind {node} --recovery-key`)"
        raise AvcError(f"bind refused or failed ({p.returncode}): {(p.stderr or '').strip()}{hint}")
    ui.ok(f"bound. Next: `avc boot reboot {node}`, and nobody should have to type")


# ── reboot ──────────────────────────────────────────────────────────────────

# What the next boot depends on, read now, while it can still be fixed: the boot contract,
# the ESPs, holds, the bindings as they are on disk (`cluster-boot-seal check`: every leg
# that is there has a TPM slot that opens now), and the identity secret the
# initrd will look for. The last boot report says how the previous unlock went, which
# says nothing about a leg bound or replaced since, or a secret deleted since. And which
# closure the default entry is: after a rollback it is still the one rolled back from.
REBOOT_CHECK = rf"""
set -u
cmp -s /nix/var/nix/profiles/system/boot-contract /run/current-system/boot-contract && echo contract=same || echo contract=differs
{deploy_state.DEFAULT_ENTRY}
for e in /boot /boot-fallback; do
  if mountpoint -q "$e"; then echo "esp $e $(df --output=avail -B1 "$e" | tail -n 1 | tr -d ' ')"; else echo "esp $e unmounted"; fi
done
test -e {BURN_MARKER} && echo burned=yes || echo burned=no
test -e {BOUND_MARKER} && echo bound_this_boot=yes || echo bound_this_boot=no
for h in {HOLD_DIR}/*; do [ -e "$h" ] && echo "hold $(basename "$h")"; done
if out=$(cluster-boot-seal check 2>&1); then rc=0; else rc=$?; fi
echo "seal_check=$rc"
printf '%s\n' "$out" | sed 's/^/seal: /'
if out=$(cluster-boot-seal identity 2>&1); then rc=0; else rc=$?; fi
echo "identity_check=$rc"
printf '%s\n' "$out" | sed 's/^/identity: /'
cat {TEXTFILES}/boot_report.prom 2>/dev/null
"""


def _field(lines: list[str], key: str) -> str | None:
    for line in lines:
        if line.startswith(key):
            return line[len(key) :]
    return None


def reboot_verdict(text: str) -> tuple[list[str], list[str]]:
    """(refusals, notes) from what REBOOT_CHECK printed."""
    refusals: list[str] = []
    notes: list[str] = []
    lines = text.splitlines()
    if "contract=same" not in lines:
        refusals.append("the default entry's boot contract differs from the running one: the next boot may need the console")
    # Positive form: only a denylist read as not naming it lets this through.
    default = _field(lines, "default_entry=") or "(unreadable)"
    refused = _field(lines, "default_refused=")
    if refused == "yes":
        refusals.append(
            f"the default entry, {default}, is on the rollback denylist: this node would boot straight back into "
            "the closure it was rolled back from. Deploy a good closure first, which becomes the default, or pick the "
            "generation at the console"
        )
    elif refused != "no":
        refusals.append(
            f"can't tell whether the default entry, {default}, is on the rollback denylist "
            "(/var/lib/cluster-upgrade/refused unreadable, or the profile is)"
        )
    if "default_is_running=yes" not in lines and refused == "no":
        notes.append(f"the default entry, {default}, is not the running closure: the next boot runs {default}, not this one")
    esps = [line.split() for line in lines if line.startswith("esp ")]
    if not any(len(e) == 3 and e[2] != "unmounted" for e in esps):
        refusals.append("no ESP is mounted")
    for e in esps:
        if len(e) == 3 and e[2] == "unmounted":
            notes.append(f"{e[1]} is not mounted: that leg's ESP is not up to date")
    # Automated holds are what a running job (a backup, a failover restore) sets to keep the
    # node still. A reboot would pull the node out from under it.
    holds = [line.split(" ", 1)[1] for line in lines if line.startswith("hold ")]
    if holds:
        refusals.append(f"automated holds are set ({', '.join(holds)}): something is running that needs this node up")
    burned = "burned=yes" in lines
    if burned:
        notes.append("PCR 7 was burned this boot (emergency recovery): the binding only looks broken. Reboot to clear it.")
    seal = _field(lines, "seal_check=")
    failed = "; ".join(line.removeprefix("seal: ") for line in lines if line.startswith("seal: FAILED"))
    if seal == "1":
        refusals.append(
            f"a leg has no TPM binding, or its TPM slot does not open ({failed or 'cluster-boot-seal check'}): "
            "the next boot would wait at the prompt. Rebind first (`avc boot bind`, with --device for one leg)"
        )
    elif seal == "3" and not burned:
        refusals.append("cluster-boot-seal check says PCR 7 was burned, and the burn marker is gone: can't tell")
    elif seal not in ("0", "3"):
        refusals.append(f"cluster-boot-seal check could not run (rc={seal}): nothing says this node unlocks unattended")
    if any(line.startswith("seal: OK") and "NOT SEALED" in line for line in lines):
        notes.append(
            "a leg's TPM slot is the install's, not sealed to PCR 7: the next boot is unattended, and so is anyone "
            "else's boot of this machine. `avc boot bind` once Secure Boot is enforcing"
        )
    if _field(lines, "identity_check=") != "0":
        why = "; ".join(line.removeprefix("identity: ") for line in lines if line.startswith("identity: "))
        refusals.append(
            f"the volume identity secret is missing or wrong ({why or 'no answer'}): the node would halt at its next "
            "boot. Restore it first (docs, Recovery: 'Identity secret damaged')"
        )
    m = _metrics(text)
    tpm, expected = m.get("cluster_boot_unlock_tpm_devices"), m.get("cluster_boot_unlock_expected_devices")
    # `avc boot bind` leaves its marker in /run only when the bind succeeded, so it is there
    # only if this boot was bound. Then the last unlock predates the binding: it was typed
    # (install S5, or the recovery that needed the bind), and only this reboot can prove the
    # new binding. The seal check above has already refused a leg that is unbound or whose
    # TPM slot does not open.
    bound_this_boot = "bound_this_boot=yes" in lines
    if tpm is None or expected is None:
        notes.append("no boot report on this node yet, so the last unlock's health is unknown")
    elif tpm != expected and not burned and bound_this_boot:
        notes.append(
            f"the last boot unlocked {tpm} of {expected} devices from the TPM, before this boot's "
            "`avc boot bind`: this reboot is what proves the new binding"
        )
    elif tpm != expected and not burned:
        refusals.append(f"the last boot unlocked {tpm} of {expected} devices from the TPM: fix the binding first")
    notes.append("These checks ran on the booted system. Only a real reboot proves the initrd unlocks from the TPM.")
    return refusals, notes


# ── drain ───────────────────────────────────────────────────────────────────

# A reboot that does not drain first is a node's death to each stateful app on it: the
# container stops at shutdown and its release snapshot stays on this node, the servers
# place the app elsewhere, and that node waits out the fence and starts from the newest
# replica, up to an interval older, while the newer copy is orphaned when this node
# returns (docs/architecture.md, "Where an app runs"). A drain is the move instead: Nomad stops each
# app here while this node can still be asked, and the node taking it over pulls the
# release snapshot. Nomad's own drain_on_shutdown would do it at every agent stop too,
# and the agent restarts on many deploys (modules/cluster-common.nix), so avc does it,
# for the reboots it makes.

# Beyond the slowest task's kill timeout, twice: in the drain's deadline, for a group of
# several, moved one at a time, to see its replacement healthy; and in the wait after
# it, for the release that follows a container's stop, and the new holder's pull of it.
DRAIN_MARGIN = 60
NODE_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
LIVE = ("pending", "running")
# The apps whose newest state is on this node alone (modules/app-state.py): running,
# not released, or released and not yet received by another node. A node with no
# stateful app has no cluster-state at all, and nothing to release.
HELD = "command -v cluster-state >/dev/null || exit 0; cluster-state held"
# avc's drain says it is avc's, and whether the node was eligible before it (Nomad keeps
# both in the node's LastDrain), so a later run can tell a drain an earlier one left
# behind from an operator's choice.
DRAIN_MESSAGE = "avc boot reboot"
WAS_ELIGIBLE = "avc_was_eligible"
# The node events that change whether Nomad may place work there; only an operator sends
# the ineligible one (`nomad node eligibility -disable`).
MADE_INELIGIBLE = "Node marked as ineligible for scheduling"
ELIGIBILITY_EVENTS = (
    "Node marked as eligible for scheduling",
    MADE_INELIGIBLE,
    "Node drain strategy set",
    "Node drain strategy updated",
    "Node drain disabled",
    "Node drain complete",
)


def undrain_by_hand(was_eligible: bool) -> str:
    """What an operator types on the node when avc could not end the drain."""
    return "NOMAD_TOKEN=$(cat /run/nomad-tokens/avc) nomad node drain -self -disable -yes" + ("" if was_eligible else " -keep-ineligible")


def _nomad_json(n: Node, args: str) -> Any:
    p = n.nomad(args)
    if p.returncode != 0:
        msg = (p.stderr or p.stdout or "").strip().splitlines()
        raise AvcError(f"`nomad {args}` failed ({p.returncode}): {msg[-1] if msg else 'no output'}")
    try:
        return json.loads(p.stdout)
    except ValueError as e:
        raise AvcError(f"`nomad {args}` printed no JSON") from e


def was_eligible(me: dict[str, Any]) -> bool:
    """Whether the node took work before anyone drained it, so ending avc's drain may let
    it take work again. Nomad makes a node ineligible for as long as it drains, and keeps
    it so when the drain completes, so an ineligible node may be an operator's choice or a
    drain an earlier run left behind (cancelled, or a node slow to come back). It is the
    latter when the last drain is avc's and no operator has made the node ineligible since;
    then that drain recorded the answer."""
    if me.get("SchedulingEligibility") == "eligible":
        return True
    last = me.get("LastDrain") or {}
    meta = last.get("Meta") or {}
    if meta.get("message") != DRAIN_MESSAGE:
        return False
    # Nomad appends node events in order.
    latest = next((e.get("Message") for e in reversed(me.get("Events") or []) if e.get("Message") in ELIGIBILITY_EVENTS), None)
    return latest != MADE_INELIGIBLE and meta.get(WAS_ELIGIBLE) == "true"


def _live_allocs(n: Node, node_id: str) -> list[dict[str, Any]]:
    # -X GET: with no -X, `nomad operator api` sends a POST whenever its stdin is not a
    # terminal, which over SSH it never is, and Nomad answers "Invalid method", not JSON.
    allocs = _nomad_json(n, f"operator api -X GET /v1/node/{node_id}/allocations")
    return [a for a in allocs if a.get("ClientStatus") in LIVE]


def kill_timeout(allocs: list[dict[str, Any]]) -> int:
    """The longest kill timeout, in seconds, of a task in these allocations: how long
    the slowest of them may take to stop. Nomad gives it in nanoseconds."""
    longest = 0
    for a in allocs:
        for group in (a.get("Job") or {}).get("TaskGroups") or []:
            if group.get("Name") == a.get("TaskGroup"):
                for task in group.get("Tasks") or []:
                    longest = max(longest, int(task.get("KillTimeout") or 0) // 1_000_000_000)
    return longest


@dataclasses.dataclass(frozen=True)
class Drain:
    node_id: str
    deadline: int  # seconds, after which Nomad stops what is left without waiting its turn
    wait: int  # seconds avc waits for nothing to be left
    was_eligible: bool  # false: an operator had made it ineligible, and it stays so


def left_on(n: Node, node_id: str) -> list[str]:
    """What still keeps the node from rebooting: allocations not stopped, apps not
    released. Anything that cannot be asked counts, since it may be either."""
    left: list[str] = []
    try:
        left += [f"{a.get('JobID', '?')} ({a['ClientStatus']})" for a in _live_allocs(n, node_id)]
    except AvcError as e:
        left.append(f"Nomad can't say what runs there: {e}")
    try:
        p = n.run(HELD, check=False, timeout=60)
    except AvcError as e:
        left.append(f"cluster-state can't say what it holds: {e}")
        return left
    if p.returncode != 0:
        msg = (p.stderr or "").strip().splitlines()
        left.append(f"cluster-state can't say what it holds: {msg[-1] if msg else f'exit {p.returncode}'}")
    else:
        left += [f"{app}'s state, on this node alone (not released, or no other node has its release yet)" for app in p.stdout.split()]
    return left


def _wait_drained(n: Node, d: Drain, every: float = 5) -> list[str]:
    """What is left when the wait ends: nothing, once the drain is complete."""
    end = time.monotonic() + d.wait
    with ui.spin(f"draining {n.name}: each app stops here and starts on another node with its state"):
        while True:
            left = left_on(n, d.node_id)
            if not left or time.monotonic() >= end:
                return left
            time.sleep(every)


def undrain(n: Node, was_eligible: bool, tries: int = 1, every: float = 5) -> None:
    """End the drain, and let Nomad place work here again, unless an operator had
    stopped that before. Just after a boot, the agent or the token may not be up yet."""
    args = "node drain -self -disable -yes" + ("" if was_eligible else " -keep-ineligible")
    last = ""
    for attempt in range(tries):
        try:
            p = n.nomad(args)
        except AvcError as e:
            last = str(e)
        else:
            if p.returncode == 0:
                ui.ok(f"{n.name}'s drain is over" + ("" if was_eligible else ", and it stays ineligible, as it was"))
                return
            msg = (p.stderr or p.stdout or "").strip().splitlines()
            last = msg[-1] if msg else f"exit {p.returncode}"
        if attempt + 1 < tries:
            time.sleep(every)
    raise AvcError(f"{n.name} is still drained ({last}), so Nomad places nothing there. On it: `{undrain_by_hand(was_eligible)}`")


def _stay_up(n: Node, d: Drain) -> None:
    """The operator stopped avc while the node was drained and not yet rebooting: end the
    drain rather than leave the node taking no work, or say how to."""
    ui.warn(f"{n.name} is not rebooting; ending its drain")
    try:
        undrain(n, d.was_eligible)
    except (AvcError, KeyboardInterrupt):
        ui.err(f"{n.name} is still drained, so Nomad places nothing there. On it: `{undrain_by_hand(d.was_eligible)}`")


def _go_on(n: Node, why: str, d: Drain | None) -> None:
    """The operator's call, never --yes's: reboot without the move, or leave the node up.
    Rebooting anyway is the failover the drain was for."""
    ui.err(why)
    go = ui.can_ask() and ui.choose(
        f"Reboot {n.name} anyway?",
        [
            ("No: leave it up" + (", and end the drain" if d else ""), False),
            ("Yes: whatever is still there stops with the node and fails over, as if it had died", True),
        ],
    )
    if go:
        return
    if d:
        try:
            undrain(n, d.was_eligible)
        except AvcError as e:
            raise AvcError(f"not rebooting {n.name}. {e}") from e
    raise AvcError(f"not rebooting {n.name}" + (": what has moved stays where it is" if d else ""))


def drain(n: Node) -> Drain | None:
    """Move every app off the node, each with its state, and wait until none is left.
    None when nothing was drained: no other node could take the apps, or the operator
    chose to reboot without it."""
    try:
        me = _nomad_json(n, "node status -self -json")
        node_id = me.get("ID", "")
        if not NODE_ID.match(node_id):
            raise AvcError(f"its node ID is {node_id!r}")
        nodes = _nomad_json(n, "node status -json")
        allocs = _live_allocs(n, node_id)
    except AvcError as e:
        _go_on(n, f"Nomad on {n.name} can't be asked, so its apps can't be moved first: {e}", None)
        return None
    others = any(
        o.get("ID") != node_id and o.get("Status") == "ready" and o.get("SchedulingEligibility") == "eligible" and not o.get("Drain")
        for o in nodes
    )
    if not others:
        # A single node, or every other one down or drained: a drain would only stop the
        # apps, and then keep them from coming back with the node until it ends.
        ui.info(
            f"no other node is ready to take {n.name}'s apps, so it is not drained: each stops with the node, "
            "its state released, and starts again when it is back"
        )
        return None
    kill = kill_timeout(allocs)
    d = Drain(node_id, kill + DRAIN_MARGIN, 2 * (kill + DRAIN_MARGIN), was_eligible(me))
    meta = f"{WAS_ELIGIBLE}={'true' if d.was_eligible else 'false'}"
    # From here the drain may be set, and Ctrl-C (or Esc at the prompt) at any point, the
    # wait being up to twice the deadline, must not leave the node drained and unrebooted.
    try:
        try:
            p = n.nomad(f"node drain -self -enable -detach -yes -deadline {d.deadline}s -m {shlex.quote(DRAIN_MESSAGE)} -meta {meta}")
        except AvcError as e:
            # No answer: the drain may have been set all the same, so leaving the node up ends it.
            _go_on(n, f"no answer to the drain of {n.name}: {e}", d)
            return d
        if p.returncode == 0:
            left = _wait_drained(n, d)
            if left:
                why = f"{n.name} has not drained after {d.wait}s. Still there: " + "; ".join(left)
                if any("on this node alone" in x for x in left):
                    why += f". On {n.name}, `cluster-state status` says which node has which app's newest snapshot"
                _go_on(n, why, d)
            else:
                ui.ok(f"{n.name} is drained: nothing runs there, and every app it ran has released its state to another node")
            return d
    except (Aborted, KeyboardInterrupt):
        _stay_up(n, d)
        raise
    msg = (p.stderr or p.stdout or "").strip().splitlines()
    _go_on(n, f"Nomad refused to drain {n.name}: {msg[-1] if msg else f'exit {p.returncode}'}", None)
    return None


@action("boot", "reboot", "Reboot one node, after checking it should come back unattended; its apps move first", Arg("node", "Node", choices=_nodes))
def reboot(ctx: Ctx, node: str) -> None:
    _boot_info(ctx, node)
    n = ctx.node(node)
    refusals, notes = reboot_verdict(n.run(REBOOT_CHECK, check=False).stdout)
    for note in notes:
        ui.info(note)
    if refusals:
        for r in refusals:
            ui.err(r)
        raise AvcError(f"not rebooting {node}")
    if not ui.confirm(f"Reboot {node} now?"):
        return
    d = drain(n)
    rebooting = False
    try:
        before = n.run(BOOT_ID, timeout=10).stdout.strip()
        rebooting = True
        try:
            n.run("systemctl reboot", check=False, timeout=30)
        except AvcError:
            pass  # the connection may go before the command returns
        try:
            _wait_back(n, before)
        except AvcError as e:
            if d:
                raise AvcError(f"{e}. It is still drained: once it is up, on it, `{undrain_by_hand(d.was_eligible)}`") from e
            raise
        if d:
            undrain(n, d.was_eligible, tries=60)
    except (Aborted, KeyboardInterrupt):
        # Stopped while it reboots, or before it was told to: either way not left drained
        # without a word.
        if d and rebooting:
            ui.err(f"{n.name} is rebooting and still drained. Once it is up, on it: `{undrain_by_hand(d.was_eligible)}`")
        elif d:
            _stay_up(n, d)
        raise


def _probe_boot_id(n: Node) -> str | None:
    """This boot's id, or None while the node does not answer."""
    try:
        p = n.run(BOOT_ID, check=False, timeout=10)
    except AvcError:
        return None
    return p.stdout.strip() if p.returncode == 0 and p.stdout.strip() else None


def _wait_back(n: Node, before: str, down_for: float = 120, back_in: float = 900, every: float = 3) -> None:
    """Back means a new boot id. A node that still answers with the old one never rebooted:
    the command failed, or shutdown is stuck. Saying it was back would claim an unattended
    unlock nothing proved."""
    start = time.monotonic()
    gone = False
    with ui.spin(f"waiting for {n.name} to reboot and come back, unattended"):
        while True:
            now = _probe_boot_id(n)
            if now is None:
                gone = True
            elif now != before:
                ui.ok(f"{n.name} is back, on a new boot")
                return
            elapsed = time.monotonic() - start
            if not gone and elapsed > down_for:
                raise AvcError(f"{n.name} still runs the same boot after {down_for:.0f}s: it did not reboot")
            if elapsed > down_for + back_in:
                raise AvcError(
                    f"{n.name} did not come back within {down_for + back_in:.0f}s: it may be at the prompt "
                    f"(`avc boot unlock {n.name}`, with its recovery key)"
                )
            time.sleep(every)


# ── rollback ────────────────────────────────────────────────────────────────


def _report(node: str, refused: list[str]) -> None:
    for name in refused:
        ui.ok(f"{node}: refusing {name}")


def _rollback_all(ctx: Ctx) -> None:
    # Keep going past a node that fails: the others still need it, and the operator is
    # probably in the middle of an outage. The failure is reported at the end.
    any_refused = False
    failed = []
    for node in _nodes(ctx):
        try:
            _report(node, ctx.node(node).refuse_later())
            any_refused = True
        except NothingAfter as e:
            ui.warn(f"{node}: {e}")
        except AvcError as e:
            ui.err(f"{node}: {e}")
            failed.append(node)
    if failed:
        raise AvcError(f"not rolled back: {', '.join(failed)}")
    if not any_refused:
        raise AvcError("no node had anything to refuse")


@action(
    "boot",
    "rollback",
    "Refuse the generations after the running one, so the timer can't re-activate them",
    Arg("node", "Node", choices=_nodes, optional=True),
    Arg("all", "Every node", flag=True),
)
def rollback(ctx: Ctx, node: str | None, all: bool) -> None:
    if node and all:
        raise AvcError("give a node or --all, not both")
    if all:
        _rollback_all(ctx)
    else:
        node = node or ui.choose("Node", _nodes(ctx))
        _report(node, ctx.node(node).refuse_later())
    # The tick refuses these and goes no further, so nothing moves the profile.
    ui.warn("the boot default does not change: a reboot goes back to it until a good closure deploys")


@action(
    "boot",
    "unrollback",
    "Take a closure off a node's rollback denylist",
    Arg("node", "Node", choices=_nodes),
    Arg("closure", "Closure, as a basename or store path"),
)
def unrollback(ctx: Ctx, node: str, closure: str) -> None:
    basename = deploy_state.closure_basename(closure)
    if basename is None:
        raise AvcError(f"not a closure basename or store path: {closure!r}")
    ctx.node(node).unrefuse(basename)
    ui.ok(f"{node}: {basename} is no longer refused")
