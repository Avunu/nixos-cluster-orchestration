"""container-delegate: what the host gives a container that runs in a user namespace of its own.

    container-delegate <machine> <first id> [--nesting] [--dataset <zfs dataset>]

For as long as it runs, and for each start of the container (a guest's reboot is a new user
namespace):

  --nesting   a proc of the container's pid namespace and a sysfs of its network namespace,
              unmasked, at /run/nesting in the container. The kernel lets a nested user
              namespace (an Incus or Docker instance) mount either only where a fully visible
              one is mounted already, and the container's root may not make those itself. The
              files in them stay the host root's: container root can write none of them that
              it could not write anyway. The directory is not the container root's to open.
              And the files of its cgroup that the kernel names as a delegation's
              (/sys/kernel/cgroup/delegate) and systemd-nspawn leaves the host root's: LXC
              takes a cgroup without all of them for one it may not use, and then sets none
              of its instances' limits.
  --dataset   the dataset, `zoned`, delegated to the user namespace (`zfs zone`): the
              container's root manages it and what is below it, and nothing else.

rakazo-nix's incus-userns test runs a copy of this file (tests/support/container-delegate.py
there) against the real server and Incus; a change to one belongs in both.

Only the standard library, and `machinectl` and `zfs` on PATH. Runs as the host's root.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import pathlib
import select
import signal
import subprocess
import sys
import time

LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long

# x86_64 and aarch64 share these numbers.
MOVE_MOUNT, FSOPEN, FSCONFIG, FSMOUNT, FSPICK = 429, 430, 431, 432, 433
CLOEXEC = 1
FSCONFIG_SET_FLAG, FSCONFIG_CMD_CREATE, FSCONFIG_CMD_RECONFIGURE = 0, 6, 7
FSPICK_EMPTY_PATH = 8
MOVE_MOUNT_F_EMPTY_PATH = 4
AT_FDCWD = -100
NOSUID, NODEV, NOEXEC = 2, 4, 8

NESTING = "/run/nesting"


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def syscall(number: int, *args: object) -> int:
    r = LIBC.syscall(ctypes.c_long(number), *args)
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


def delegate_cgroup(pid: int, first: int) -> None:
    """The container's top cgroup is the highest one nspawn gave its root."""
    with open(f"/proc/{pid}/cgroup") as f:
        rel = f.read().strip().removeprefix("0::/")
    at, top = pathlib.Path("/sys/fs/cgroup"), None
    for part in pathlib.PurePosixPath(rel).parts:
        at /= part
        if (at / "cgroup.procs").stat().st_uid == first:
            top = at
            break
    if top is None:
        raise RuntimeError(f"no cgroup of the container's own above {rel}")
    for name in pathlib.Path("/sys/kernel/cgroup/delegate").read_text().split():
        if (top / name).exists():
            os.chown(top / name, first, first, follow_symlinks=False)


def visible(fstype: str) -> int:
    """A mount of the namespaces this process is in, attached nowhere yet. Made in the host's
    mount namespace, where one is fully visible, which is what the kernel asks."""
    fs = syscall(FSOPEN, fstype.encode(), CLOEXEC)
    syscall(FSCONFIG, fs, FSCONFIG_CMD_CREATE, None, None, 0)
    tree = syscall(FSMOUNT, fs, CLOEXEC, NOSUID | NODEV | NOEXEC)
    # nspawn mounted this network namespace's sysfs read-only, superblock and all, and a
    # read-only one is not "fully visible" for a writable mount. Made writable here, through
    # the mount's own descriptor and never by a path in the container: its root could put
    # another mount at that path in time, one of the host's file systems among them, and have
    # that one made writable.
    pick = syscall(FSPICK, tree, b"", CLOEXEC | FSPICK_EMPTY_PATH)
    syscall(FSCONFIG, pick, FSCONFIG_SET_FLAG, b"rw", None, 0)
    syscall(FSCONFIG, pick, FSCONFIG_CMD_RECONFIGURE, None, None, 0)
    return tree


def nesting(pid: int) -> None:
    ns = {
        n: os.open(f"/proc/{pid}/ns/{n}", os.O_RDONLY | os.O_CLOEXEC)
        for n in ("mnt", "net", "pid")
    }
    os.setns(ns["net"], os.CLONE_NEWNET)
    os.setns(ns["pid"], os.CLONE_NEWPID)
    # A pid namespace is a child's, not the caller's.
    in_child(place, ns["mnt"])


def place(mnt: int) -> None:
    trees = {"proc": visible("proc"), "sys": visible("sysfs")}
    os.setns(mnt, os.CLONE_NEWNS)
    # From here on every path is the container's to have made: the worst it can do is to have
    # these two somewhere else in its own mount namespace.
    os.makedirs(NESTING, mode=0o700, exist_ok=True)
    for name, tree in trees.items():
        os.makedirs(f"{NESTING}/{name}", exist_ok=True)
        syscall(
            MOVE_MOUNT,
            tree,
            b"",
            AT_FDCWD,
            f"{NESTING}/{name}".encode(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )


def in_child(work, *args) -> None:
    """In a process of its own: it does not come back from the container's namespaces."""
    pid = os.fork()
    if pid == 0:
        try:
            work(*args)
        except BaseException as e:  # noqa: BLE001 - reported, and the exit status says so
            log(f"{work.__name__}: {e!r}")
            os._exit(1)
        os._exit(0)
    if os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) != 0:
        raise RuntimeError(f"{work.__name__} failed")


def zfs(*argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["zfs", *argv], check=False, capture_output=True, text=True)


class Leader:
    """The container's init, held by a pidfd, once it is one in the user namespace expected."""

    def __init__(self, machine: str, first: int) -> None:
        p = subprocess.run(
            ["machinectl", "show", machine, "-p", "Leader", "--value"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.pid = int(p.stdout.strip() or 0) if p.returncode == 0 else 0
        if not self.pid:
            raise LookupError("not running")
        self.fd = os.pidfd_open(self.pid)
        self.userns = -1
        try:
            with open(f"/proc/{self.pid}/uid_map") as f:
                rows = [line.split() for line in f]
            # Neither the host's namespace nor one the container made for something else.
            if len(rows) != 1 or rows[0][:2] != ["0", str(first)]:
                raise LookupError(f"its ids are not the ones it is to have: {rows}")
            self.userns = os.open(f"/proc/{self.pid}/ns/user", os.O_RDONLY)
            # Still the process machined named: a number is reused only once it is gone.
            if select.select([self.fd], [], [], 0)[0]:
                raise LookupError("gone")
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        for fd in (self.fd, self.userns):
            if fd >= 0:
                os.close(fd)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("machine")
    ap.add_argument("first", type=int)
    ap.add_argument("--nesting", action="store_true")
    ap.add_argument("--dataset")
    a = ap.parse_args()

    stop_r, stop_w = os.pipe()
    os.set_blocking(stop_w, False)
    signal.set_wakeup_fd(stop_w)
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: None)

    said = ""
    while True:
        try:
            leader = Leader(a.machine, a.first)
        except (LookupError, OSError) as e:
            if str(e) not in (said, "not running"):
                said = str(e)
                log(f"{a.machine}: {e}")
            if select.select([stop_r], [], [], 0.2)[0]:
                return 0
            continue
        ns = f"/proc/{os.getpid()}/fd/{leader.userns}"
        try:
            if a.dataset:
                p = zfs("zone", ns, a.dataset)
                if p.returncode != 0:
                    raise RuntimeError(f"zfs zone {a.dataset}: {p.stderr.strip()}")
            if a.nesting:
                delegate_cgroup(leader.pid, a.first)
                in_child(nesting, leader.pid)
            log(f"{a.machine}: set up for the container of pid {leader.pid}")
            stop = stop_r in select.select([stop_r, leader.fd], [], [])[0]
        except (RuntimeError, OSError) as e:
            log(f"{a.machine}: {e}")
            stop = bool(select.select([stop_r], [], [], 2)[0])
        finally:
            if a.dataset:
                # What was mounted from it went with the container's mount namespace. ZFS
                # keeps the namespace from being reused for as long as this is not undone.
                p = zfs("unzone", ns, a.dataset)
                if p.returncode != 0:
                    log(f"{a.machine}: zfs unzone {a.dataset}: {p.stderr.strip()}")
            leader.close()
        if stop:
            return 0
        time.sleep(0.2)


if __name__ == "__main__":
    sys.exit(main())
