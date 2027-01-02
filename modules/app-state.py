"""cluster-state — an app's local state, on whichever node Nomad runs the app.

The design is in modules/app-state.nix. In short: each app with `localState` has a ZFS
dataset of its own, <state>/apps/<app>, mounted at /state/clients/<app> on the one node
that runs the app (its holder) and kept as an unmounted, read-only replica on the others.

    acquire <app>     cluster-state-hold@<app>'s start, before container@<app>: stop the
                      app wherever else it runs, bring the newest copy here, mount it
                      read-write
    release <app>     its stop, after container@<app> has stopped: a last snapshot,
                      unmount, read-only
    replicate         the timer: snapshot what this node holds, pull what it doesn't
    serve             one request from a peer, on the mesh (socket-activated)
    status            what this node and its peers hold
    where <app>       the peers running the app; fails when one cannot be asked
    held              the apps whose newest state is on this node alone: running here,
                      not released, or released and not yet taken by another node.
                      None, once a drain has moved them all (`avc boot reboot` waits
                      for that)
    backup-source <app>   the snapshot to back up off-site, if this node is the one to
    newest <app>      the newest snapshot this node has of the app's state: its own of a
                      minute ago where the app runs here, a replica's elsewhere
    init <app>        an empty dataset for a new app, when a peer cannot be asked
    restore <app> -- <command…>
                      cluster-state-restore's: take the app's state here, run the
                      command with its mountpoint as the last argument, release it
    orphans           copies set aside because another node's history replaced them
    drop-orphan <name> [--yes]

Only the standard library, and `zfs`, `systemctl` and `findmnt` on PATH.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

CFG = json.loads(pathlib.Path(os.environ["STATE_CONFIG"]).read_text())
ME: str = CFG["node"]
APPS: dict[str, dict] = CFG["apps"]
PEERS: dict[str, str] = CFG["peers"]
RUN = pathlib.Path(os.environ.get("STATE_RUN_DIR", "/run/cluster-state"))
METRICS = pathlib.Path(os.environ.get("STATE_METRICS_DIR", "/var/lib/prometheus-node-exporter-text"))
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]*$")

# `cluster:holder` on a dataset says whose history its newest data is:
#   <this node>   it is, or was when the node died, the app's live data
#   released      it was, and was stopped cleanly: its last snapshot may be one no peer has
#   -             a replica: everything in it was received from a peer
HOLDER = "cluster:holder"
RELEASED = "released"
REPLICA = "-"

# `cluster:restoring` on a dataset names the node replacing its contents (`restore`). Set
# for as long as that runs, and left set by a restore that died half way, so that nothing
# starts the app on files that are partly the old state and partly the restored one: not
# acquire here, and not a peer, to which this node says the app is running.
RESTORING = "cluster:restoring"


class Refused(Exception):
    """Said to whoever asked; the app does not start."""


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def run(*argv: str, check: bool = True, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)}: exit {p.returncode}: {p.stderr.strip()[-400:]}")
    return p


def zfs(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run("zfs", *args, check=check)


# ── what is on this node ─────────────────────────────────────────────────────


def root() -> str:
    """The dataset mounted at /state, whatever the pool is called."""
    return run("findmnt", "-n", "-o", "SOURCE", CFG["stateMount"]).stdout.strip()


def ds(app: str) -> str:
    return f"{root()}/apps/{app}"


def exists(name: str) -> bool:
    return zfs("list", "-H", "-o", "name", name, check=False).returncode == 0


def prop(name: str, key: str) -> str:
    return zfs("get", "-H", "-p", "-o", "value", key, name).stdout.strip()


def group(name: str) -> None:
    """A dataset that only holds others."""
    if exists(name):
        return
    new = ("create", "-o", "mountpoint=none", "-o", "canmount=off", "-o", "com.sun:auto-snapshot=false", name)
    # Two apps that start at once on a new node both come here, and one is second.
    made = zfs(*new, check=False)
    if made.returncode != 0 and not exists(name):
        raise RuntimeError(f"zfs create {name}: exit {made.returncode}: {made.stderr.strip()[-400:]}")


def snaps(name: str) -> list[list]:
    """[name, guid, creation], oldest first. The guid and the creation time are the
    sender's, on every node that received the snapshot."""
    out = zfs("list", "-H", "-p", "-t", "snapshot", "-d", "1", "-o", "name,guid,creation", "-s", "createtxg", name)
    rows = []
    for line in out.stdout.splitlines():
        full, guid, created = line.split("\t")
        rows.append([full.split("@", 1)[1], guid, int(created)])
    return rows


def unit_state(app: str, unit: str = "container") -> str:
    return run("systemctl", "show", "-p", "ActiveState", "--value", f"{unit}@{app}.service", check=False).stdout.strip()


# The unit whose start is acquire and whose stop is release (modules/app-state.nix). It
# is not the container's ExecStartPre, which runs inside the container's device policy
# and cannot open /dev/zfs.
HOLD = "cluster-state-hold"


def running(app: str) -> bool:
    """Starting and stopping count: the first is about to write, the second still is. An
    acquire in progress is a start (the container itself waits for it, inactive)."""
    return any(unit_state(app, u) not in ("inactive", "failed", "") for u in ("container", HOLD))


def legacy(app: str) -> bool:
    """The app's state as a plain directory of /state, from before it had a dataset."""
    path = pathlib.Path(APPS[app]["mount"])
    # The dataset last: it takes processes to ask, for every app with none here.
    if not path.is_dir() or path.is_mount() or exists(ds(app)):
        return False
    return any(files for _dir, _dirs, files in os.walk(path))


def restorer(app: str) -> str | None:
    """The node restoring the app's state into this node's dataset, if one is."""
    d = ds(app)
    if not exists(d):
        return None
    who = prop(d, RESTORING)
    return None if who in ("", "-") else who


def snapshot(d: str) -> None:
    zfs("snapshot", f"{d}@repl-{int(time.time())}")


# ── every app at once ────────────────────────────────────────────────────────
#
# What a peer is told is about every app, and each start asks for it. When a node drains
# or dies, all of its apps start together, so the same peer is asked many times at once.
# One process per question per app made that thousands of processes, a peer that answered
# too late, and a fence waited out for a node that was up. So these ask once for all.


def all_running() -> set[str]:
    """The apps `running` is true of. A `systemctl` that fails is an error, not a node
    with nothing running."""
    units = {f"{u}@{app}.service": app for app in APPS for u in ("container", HOLD)}
    if not units:
        return set()
    out = run("systemctl", "show", "-p", "Id", "-p", "ActiveState", *units).stdout
    state: dict[str, str] = {}
    for block in out.strip().split("\n\n"):
        fields = dict(row.split("=", 1) for row in block.splitlines() if "=" in row)
        state[fields.get("Id", "")] = fields.get("ActiveState", "")
    missing = units.keys() - state.keys()
    if missing:
        raise RuntimeError(f"systemctl show said nothing of {', '.join(sorted(missing))}")
    return {app for unit, app in units.items() if state[unit] not in ("inactive", "failed", "")}


def all_holders() -> dict[str, tuple[str, str | None]]:
    """(holder, restorer) of each app with a dataset here."""
    parent = f"{root()}/apps"
    if not exists(parent):
        return {}
    out = zfs("list", "-H", "-p", "-d", "1", "-t", "filesystem", "-o", f"name,{HOLDER},{RESTORING}", parent).stdout
    found = {}
    for row in out.splitlines():
        name, holder, restoring = row.split("\t")
        app = name.removeprefix(f"{parent}/")
        if app in APPS:
            found[app] = (holder, None if restoring in ("", "-") else restoring)
    return found


def all_snaps() -> dict[str, list[list]]:
    """`snaps` of each app with a dataset here."""
    parent = f"{root()}/apps"
    out = zfs("list", "-H", "-p", "-t", "snapshot", "-d", "2", "-o", "name,guid,creation", "-s", "createtxg", parent).stdout
    found: dict[str, list[list]] = {}
    for row in out.splitlines():
        full, guid, created = row.split("\t")
        name, snap = full.split("@", 1)
        found.setdefault(name.removeprefix(f"{parent}/"), []).append([snap, guid, int(created)])
    return found


def local_status() -> dict:
    # In this order. An app seen stopped has its last snapshot in a list read after that,
    # and one seen released was snapshotted before it was marked so. Read the other way
    # round, a stop in between would be told without the snapshot it ended with.
    up = all_running()
    holders = all_holders()
    have = all_snaps() if holders else {}
    apps = {}
    for app in APPS:
        holder, restoring = holders.get(app, (None, None))
        apps[app] = {
            # A restore under way is the app about to start on what it writes.
            "running": app in up or restoring is not None,
            "restoring": restoring,
            "snaps": have.get(app, []) if app in holders else [],
            "holder": holder,
            "legacy": app not in holders and legacy(app),
        }
    return {"node": ME, "apps": apps}


def shared_status() -> dict:
    """`local_status` for one peer's request, worked out once for all that wait for it.

    Every app of a draining node asks it at the same moment, twenty and more at once, and
    as many answers worked out side by side, on a node busy stopping those apps, took
    minutes each. So one request works it out and the ones that were waiting take that.

    Only an answer begun after this request came in will do. An older one may say
    "running" of an app that has stopped since, or miss the snapshot it ended with. So a
    burst costs two answers at most: the one under way, and one for all who came during
    it. The clock is the monotonic one, the same in every process, and RUN does not
    outlive a boot."""
    came = time.monotonic()
    RUN.mkdir(parents=True, exist_ok=True)
    path = RUN / "status.json"
    with open(RUN / "status.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            last = json.loads(path.read_text())
            if last["began"] >= came:
                return last["status"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        began = time.monotonic()
        status = local_status()
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"began": began, "status": status}))
        tmp.replace(path)
    return status


@contextlib.contextmanager
def locked(app: str, wait: bool = True):
    """One decision about an app's dataset at a time, on this node."""
    RUN.mkdir(parents=True, exist_ok=True)
    with open(RUN / f"{app}.lock", "w") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True


# ── peers ────────────────────────────────────────────────────────────────────


def connect(peer: str, timeout: float = 5) -> socket.socket:
    s = socket.create_connection((PEERS[peer], CFG["port"]), timeout=timeout)
    # A peer that dies in the middle of a stream is noticed, in about a minute.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    return s


def line(s: socket.socket) -> str:
    """One line and not a byte more: what follows may be a stream for `zfs receive`."""
    out = bytearray()
    while not out.endswith(b"\n"):
        b = s.recv(1)
        if not b:
            break
        out += b
        if len(out) > 4 << 20:
            raise RuntimeError("answer too long")
    return out.decode().strip()


# How long a peer that took the connection has to answer: at first, and once its fence
# runs. One that is off or cut off does not take it, and costs `connect`'s few seconds
# either way. One that does is up, may hold the app's last writes, and is only slow:
# giving up on it starts the app without them.
ANSWER = 15
ANSWER_PATIENT = 60


def ask(peer: str, request: dict, timeout: float = ANSWER) -> dict | None:
    """A peer's answer, or None when it gave none: off, cut off, or not yet deployed."""
    try:
        with connect(peer) as s:
            s.settimeout(timeout)
            s.sendall(json.dumps(request).encode() + b"\n")
            answer = json.loads(line(s))
        return answer if "apps" in answer else None
    except (OSError, ValueError, RuntimeError):
        return None


def poll(peers: list[str] | None = None, timeout: float = ANSWER) -> dict[str, dict | None]:
    out: dict[str, dict | None] = {}

    def one(peer: str) -> None:
        out[peer] = ask(peer, {"do": "status"}, timeout)

    threads = [threading.Thread(target=one, args=(p,)) for p in (PEERS if peers is None else peers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    note_reachable(out)
    return out


def note_reachable(st: dict[str, dict | None]) -> dict[str, float]:
    """When each silent peer of `st` was first found silent, by this node, since this
    boot. What is known of a peer not in `st` stays as it is."""
    RUN.mkdir(parents=True, exist_ok=True)
    path = RUN / "unreachable.json"
    with open(RUN / "unreachable.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            seen = json.loads(path.read_text())
        except (OSError, ValueError):
            seen = {}
        now = time.time()
        silent = {p: seen.get(p, now) for p, s in st.items() if s is None}
        seen = {p: t for p, t in seen.items() if p not in st} | silent
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(seen))
        tmp.replace(path)
    return silent


def receive(app: str, peer: str, since: str | None, to: str) -> None:
    d = ds(app)
    with connect(peer) as s:
        s.settimeout(60)
        s.sendall(json.dumps({"do": "send", "app": app, "from": since, "to": to}).encode() + b"\n")
        first = line(s)
        if first != "ok":
            raise RuntimeError(f"{peer} would not send {app}@{to}: {first or 'no answer'}")
        s.settimeout(None)
        argv = ["zfs", "receive", "-u"]
        if since is None:
            # Never mounted by anything but `acquire`, and never written to as a replica.
            argv += ["-o", "readonly=on", "-o", "canmount=noauto", "-o", f"mountpoint={APPS[app]['mount']}"]
        p = subprocess.run([*argv, d], stdin=s.fileno(), capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"zfs receive {d} from {peer}: {p.stderr.strip()[-400:]}")


def limit(app: str, quota: str | None) -> None:
    """The app's stateQuota, while it runs here. A quota below what is there already is
    refused by ZFS; the app then starts without one rather than not at all."""
    d = ds(app)
    if quota is None and prop(d, "quota") == "0":
        return
    p = zfs("set", f"quota={quota or 'none'}", d, check=False)
    if p.returncode != 0:
        log(f"{app}: stateQuota {quota} is not in force: {p.stderr.strip()[-200:]}")


def orphan(app: str, why: str) -> None:
    """Set this node's copy aside, whole. Nothing here deletes one."""
    d = ds(app)
    parent = f"{root()}/orphans"
    group(parent)
    stamp = int(time.time())
    if prop(d, "mounted") == "yes":
        zfs("unmount", "-f", d)
    zfs("snapshot", f"{d}@orphaned-{stamp}")
    name = f"{parent}/{app}-{stamp}"
    zfs("rename", d, name)
    zfs("set", "readonly=on", "canmount=noauto", "mountpoint=none", name)
    log(f"{app}: this node's copy is set aside as {name}: {why}. It holds writes no other node has; see `cluster-state orphans`.")


# Past a clean release, more than this in `written` is not asked about: it is set aside.
# The metadata a release leaves behind is a few KiB; what is above this is a write to
# keep, or `zfs diff` would take long to say so.
QUIET_BYTES = 1 << 20


def unchanged_since(d: str, snap: str) -> bool:
    """Whether no file in a released copy has changed since `snap`, its newest snapshot.

    `zfs diff` lists every file created, removed, renamed or with a new ctime, which any
    write to its contents or attributes sets; a change of access time alone is not one.
    It reads paths through the mount, so the copy is mounted read-only for it: as such it
    neither writes nor replays an intent log. Only a copy found unmounted: one still
    mounted since its release may yet be written to. Anything unexpected is a no, and
    the copy is set aside as before.
    """
    if int(prop(d, "written")) >= QUIET_BYTES or prop(d, "mounted") == "yes":
        return False
    if zfs("mount", "-o", "ro", d, check=False).returncode != 0:
        return False
    try:
        p = zfs("diff", "-H", f"{d}@{snap}", d, check=False)
    finally:
        unmounted = zfs("unmount", d, check=False).returncode == 0
    return unmounted and p.returncode == 0 and not p.stdout.strip() and not p.stderr.strip()


def ahead(mine: list[list] | None, theirs: list[list]) -> bool:
    """Whether a peer's copy has history this node's has not, and newer than it."""
    if not theirs:
        return False
    if not mine:
        return True
    if theirs[-1][1] in {g for _n, g, _c in mine}:
        return False
    return theirs[-1][2] > mine[-1][2]


def pull(app: str, peer: str, theirs: list[list]) -> bool:
    """Make this node's copy the peer's, up to the peer's newest snapshot."""
    d = ds(app)
    head = theirs[-1]
    since = None
    if exists(d):
        # A replica holds more snapshots than its sender may: no quota of the holder's.
        limit(app, None)
        mine = snaps(d)
        if head[1] in {g for _n, g, _c in mine}:
            return False
        known = {g for _n, g, _c in theirs}
        common = max((i for i, (_n, g, _c) in enumerate(mine) if g in known), default=None)
        holder = prop(d, HOLDER)
        own = common is None or common < len(mine) - 1 or int(prop(d, "written")) > 0
        if holder == REPLICA:
            # A replica has nothing of its own, but its history is its own to keep: the
            # node running the app, taken over or mistaken, must not be able to erase it
            # here. So past the common snapshot only the sender's one-off snapshots (a
            # backup's, an upgrade's) are rolled back; a replication snapshot the sender
            # no longer has, or no common snapshot at all, sets the whole copy aside.
            past = [] if common is None else [n for n, _g, _c in mine[common + 1 :]]
            if common is None or any(n.startswith("repl-") for n in past):
                orphan(app, f"{peer} no longer has the history this replica holds")
            else:
                if past:
                    zfs("rollback", "-r", f"{d}@{mine[common][0]}")
                since = mine[common][0]
        elif own and holder == RELEASED and common == len(mine) - 1 and unchanged_since(d, mine[common][0]):
            # A clean handover: this node's newest snapshot is the one it released the app
            # at, and the peer went on from that very snapshot. What `written` counts past
            # it is metadata that reached the disk after the release (an unmount, access
            # times), not a write of the app's: nothing to keep, so the stream goes on
            # from that snapshot, incrementally, instead of setting the copy aside and
            # receiving the whole of it again.
            zfs("rollback", f"{d}@{mine[common][0]}")
            since = mine[common][0]
        elif own:
            orphan(app, f"{peer} has run the app since, from an earlier snapshot")
        else:
            since = mine[common][0]
    group(f"{root()}/apps")
    receive(app, peer, since, head[0])
    zfs("set", f"{HOLDER}={REPLICA}", "readonly=on", f"cluster:source={peer}", d)
    # Replication snapshots are thinned here by this node's own clock, to the same rule
    # as the sender's, and never because the sender dropped one. Its one-off snapshots
    # go when it drops them.
    kept = {g for _n, g, _c in theirs}
    for name, guid, _c in snaps(d):
        if guid not in kept and not name.startswith("repl-"):
            zfs("destroy", f"{d}@{name}", check=False)
    thin(d)
    return True


def source(app: str, st: dict[str, dict | None]) -> tuple[str, list[list]] | None:
    """The peer to take the app's state from: the one running it, else the newest ahead."""
    d = ds(app)
    mine = snaps(d) if exists(d) else None
    best = None
    for peer, s in st.items():
        info = (s or {}).get("apps", {}).get(app)
        if not info or not ahead(mine, info["snaps"]):
            continue
        if info["running"]:
            return peer, info["snaps"]
        if best is None or info["snaps"][-1][2] > best[1][-1][2]:
            best = (peer, info["snaps"])
    return best


# ── the verbs ────────────────────────────────────────────────────────────────


def create(app: str) -> None:
    d = ds(app)
    group(f"{root()}/apps")
    zfs("create", "-o", "canmount=noauto", "-o", f"mountpoint={APPS[app]['mount']}", "-o", f"{HOLDER}={ME}", d)
    snapshot(d)


def adopt(app: str) -> None:
    """The app's directory from before datasets, copied into one. The directory is kept."""
    mount = pathlib.Path(APPS[app]["mount"])
    old = mount.with_name(f".{mount.name}.before-datasets")
    d = ds(app)
    if exists(d):  # an adoption this node did not finish
        zfs("destroy", "-r", d)
    if not old.exists():
        mount.rename(old)
    log(f"{app}: copying {old} into a dataset of its own; this takes as long as the data is large")
    group(f"{root()}/apps")
    zfs("create", "-o", "canmount=noauto", "-o", f"mountpoint={mount}", "-o", "cluster:adopting=1", d)
    zfs("mount", d)
    run("cp", "-a", "--reflink=auto", f"{old}/.", f"{mount}/")
    snapshot(d)
    zfs("set", f"{HOLDER}={ME}", d)
    zfs("inherit", "cluster:adopting", d)
    log(f"{app}: done. {old} is the copy from before and is not used again; remove it once the app is seen to work.")


def unfinished_adoption(app: str) -> bool:
    mount = pathlib.Path(APPS[app]["mount"])
    d = ds(app)
    return mount.with_name(f".{mount.name}.before-datasets").exists() and (
        not exists(d) or prop(d, "cluster:adopting") == "1"
    )


# How often a peer that did not answer is asked again, while its fence runs.
ASK_AGAIN = 5


def fence(app: str, st: dict[str, dict | None]) -> dict[str, dict | None]:
    """A peer that does not answer may be running the app, cut off. Nomad makes such a
    node stop its apps by itself (disconnect.stop_on_client_after), and `fence` seconds
    after this node first found it silent, it has.

    One that answers meanwhile, late or back, is not waited for: it is as one that
    answered at once. If it says the app does not run there, it holds no state for it (an
    app that merely went down keeps its hold, which counts as running), so a start there
    goes through its own `acquire`. That finds this node's start under way and stops it
    first, or, cut off again, waits out a fence of its own."""
    said = waited = False
    while True:
        silent = [p for p, s in st.items() if s is None]
        seen = note_reachable(dict.fromkeys(silent))
        wait = max((seen[p] + APPS[app]["fence"] - time.time() for p in seen), default=0)
        if wait <= 0:
            if not waited:
                return st
            # What the others said is from before the wait.
            st, waited = poll(timeout=ANSWER_PATIENT), False
            continue
        if not said:
            log(f"{app}: {', '.join(sorted(seen))} not answering; waiting up to {int(wait)}s for it to have stopped its apps")
            said = True
        time.sleep(min(wait, ASK_AGAIN))
        # Only the silent: every app of a drained node may be waiting here at once.
        st |= poll(silent, ANSWER_PATIENT)
        waited = True


def stop_elsewhere(app: str, st: dict[str, dict | None], stop: bool = True) -> None:
    for peer, s in st.items():
        if not (s or {}).get("apps", {}).get(app, {}).get("running"):
            continue
        if s["apps"][app].get("restoring"):
            raise Refused(f"{app}'s state is being restored on {peer} (cluster-state-restore)")
        if not stop:
            raise Refused(f"{app} is running on {peer}; stop it first (nomad job stop app-{app})")
        log(f"{app}: running on {peer}; Nomad placed it here, so stopping it there")
        st[peer] = ask(peer, {"do": "release", "app": app}, timeout=APPS[app]["fence"] + 60)
        if st[peer] is None or st[peer]["apps"][app]["running"]:
            raise Refused(f"{app} is running on {peer} and did not stop there")


def handed_over(app: str, st: dict[str, dict | None]) -> bool:
    """Whether this node's copy ends at the snapshot a peer took as it stopped the app."""
    head = snaps(ds(app))[-1][1]
    for s in st.values():
        info = (s or {}).get("apps", {}).get(app) or {}
        if info.get("holder") == RELEASED and info.get("snaps") and info["snaps"][-1][1] == head:
            return True
    return False


def not_restoring(app: str) -> None:
    if restorer(app):
        raise Refused(
            f"{app}'s state on this node is being restored, or a restore of it did not finish: "
            f"it starts once `cluster-state-restore {app}` has run to the end"
        )


def acquire(app: str) -> None:
    # Before the lock too: a restore holds it for as long as restic runs, and a start
    # should be refused at once, not after waiting that long.
    not_restoring(app)
    with locked(app):
        not_restoring(app)
        take(app)


def take(app: str, stop: bool = True) -> None:
    """acquire's work, under the app's lock. With `stop` false, the app running on a peer
    is a refusal rather than something to stop there."""
    d = ds(app)
    if unfinished_adoption(app):
        adopt(app)
    st = poll()
    stop_elsewhere(app, st, stop)
    st = fence(app, st)
    stop_elsewhere(app, st, stop)
    src = source(app, st)
    if src:
        log(f"{app}: taking its state from {src[0]}, up to {src[1][-1][0]}")
        pull(app, *src)
    elif not exists(d):
        silent = sorted(p for p, s in st.items() if s is None)
        elsewhere = sorted(p for p, s in st.items() if s and s["apps"].get(app, {}).get("legacy"))
        if legacy(app):
            adopt(app)
        elif elsewhere:
            raise Refused(
                f"{app}'s data is a directory on {', '.join(elsewhere)}, from before apps had datasets; "
                "it has to start there once, which copies it into one"
            )
        elif silent:
            raise Refused(
                f"no copy of {app}'s state on this node, and {', '.join(silent)} cannot be asked for one. "
                f"If the app is new, `cluster-state init {app}` on this node says so."
            )
        else:
            log(f"{app}: no node has state for it; starting it empty")
            create(app)
    if prop(d, HOLDER) == REPLICA and not handed_over(app, st):
        # Said once, where the operator of the app will look for why it restarted.
        log(
            f"{app}: starting from a replicated snapshot ({snaps(d)[-1][0]}), not from a clean stop: whatever the "
            "node that ran it wrote after that is not here, and is in an orphan on that node once it returns."
        )
    zfs("set", "readonly=off", f"{HOLDER}={ME}", d)
    limit(app, APPS[app].get("quota"))
    if prop(d, "mounted") != "yes":
        zfs("mount", d)


def release(app: str) -> None:
    # The container's failed start, during a restore: the restore releases it itself.
    if restorer(app):
        return
    with locked(app):
        give_up(app)


def give_up(app: str) -> None:
    """release's work, under the app's lock."""
    d = ds(app)
    if not exists(d) or prop(d, HOLDER) != ME:
        return
    # Always: `written` counts what has reached the disk, and the last seconds of
    # writes may not have. A snapshot waits for them.
    snapshot(d)
    zfs("set", f"{HOLDER}={RELEASED}", d)
    zfs("unmount", d, check=False)
    zfs("set", "readonly=on", d)


def restore(app: str, argv: list[str]) -> int:
    """Replace the app's state on this node with what `argv` writes into its mountpoint.

    Under the app's lock from the acquire to the release, and with RESTORING set, so that
    neither a start here nor one on a peer can use the dataset while the command is
    replacing it. A command that fails is undone: the dataset is rolled back to the
    snapshot taken just before it ran.
    """
    with locked(app):
        if running(app):
            raise Refused(f"{app} is running on this node; stop it first (nomad job stop app-{app})")
        d = ds(app)
        # Marked before take as well as after: from the moment take has asked the peers
        # until the marker is set, a peer's acquire would find the app stopped everywhere
        # and start it from its own copy. With the marker set, this node tells it the app
        # is running here, and it refuses. Its own marker, from a restore that died, is
        # not a reason to refuse this one; it is kept if this one is refused.
        before_take = restorer(app)
        if exists(d):
            zfs("set", f"{RESTORING}={ME}", d)
        try:
            # The app running on a peer is the operator's to stop (docs/operations/backups.md: the job
            # stopped first), not this restore's.
            take(app, stop=False)
        except BaseException:
            if exists(d) and not before_take:
                zfs("inherit", RESTORING, d)
            raise
        zfs("set", f"{RESTORING}={ME}", d)
        before = f"pre-restore-state-{time.strftime('%Y%m%d-%H%M%S')}"
        zfs("snapshot", f"{d}@{before}")
        rc = subprocess.run([*argv, APPS[app]["mount"]]).returncode
        if rc != 0:
            # Partly the old files and partly the new: no state to start on.
            zfs("rollback", f"{d}@{before}")
            log(f"{app}: the restore failed (exit {rc}); its state is back to {d}@{before}, as it was")
        zfs("inherit", RESTORING, d)
        give_up(app)
        return rc


def thin(d: str) -> None:
    """Every snapshot of the last `recentMinutes`, then one an hour, then one a day."""
    keep = CFG["keep"]
    now = time.time()
    seen: set[tuple[str, int]] = set()
    rows = [r for r in snaps(d) if r[0].startswith("repl-")]
    for name, _guid, created in rows[:-1]:
        age = now - created
        if age <= keep["recentMinutes"] * 60:
            continue
        if age <= keep["hourly"] * 3600:
            bucket = ("h", created // 3600)
        elif age <= keep["daily"] * 86400:
            bucket = ("d", created // 86400)
        else:
            bucket = None
        if bucket and bucket not in seen:
            seen.add(bucket)
            continue
        zfs("destroy", f"{d}@{name}", check=False)


def replicate() -> int:
    st = poll()
    failed = 0
    lag: dict[str, int] = {}
    holding: dict[str, int] = {}
    for app in APPS:
        with locked(app, wait=False) as mine:
            if not mine:
                continue  # being acquired or released right now
            try:
                d = ds(app)
                state = unit_state(app)
                held = exists(d) and prop(d, HOLDER) == ME
                holding[app] = int(state == "active" and held)
                if state == "active" and held:
                    if int(prop(d, "written")) > 0:
                        snapshot(d)
                    thin(d)
                    continue
                if state not in ("inactive", "failed", "") or restorer(app):
                    continue
                src = source(app, st)
                if src:
                    pull(app, *src)
                runner = next((s for s in st.values() if s and s["apps"].get(app, {}).get("running")), None)
                if runner and runner["apps"][app]["snaps"]:
                    have = snaps(d)[-1][2] if exists(d) else 0
                    lag[app] = max(0, runner["apps"][app]["snaps"][-1][2] - have)
            except Exception as e:  # noqa: BLE001 — one app's failure is not the others'
                failed += 1
                log(f"{app}: {e}")
    write_metrics(st, lag, holding, failed)
    return 1 if failed else 0


def backup_source(app: str) -> str | None:
    """The snapshot this node should back up off-site now, if it is the node to do it.

    One node per app: a replica, so that reading a whole database costs the app nothing,
    and of the replicas the one whose name sorts first. With no replica (one node, or
    none caught up yet) the node holding the app. Peers that do not answer are not
    counted, so two nodes cut off from each other may both back up, which costs storage
    nothing: the same blocks.
    """
    st = {ME: local_status(), **poll()}
    have = {n: s["apps"][app] for n, s in st.items() if s and s["apps"].get(app, {}).get("snaps")}
    replicas = sorted(n for n, a in have.items() if a["holder"] == REPLICA and not a["running"])
    chosen = replicas[0] if replicas else min(have, default=None, key=lambda n: (not have[n]["running"], n))
    if chosen != ME:
        return None
    mine = [n for n, _g, _c in have[ME]["snaps"] if n.startswith("repl-")]
    return f"{ds(app)}@{mine[-1]}" if mine else None


def newest(app: str) -> str:
    """What a copy of the app's state is cloned from (modules/dev-data.nix). Not one made
    now: a snapshot of this node's own on a replica would stop the next from arriving."""
    d = ds(app)
    mine = [n for n, _g, _c in snaps(d) if n.startswith("repl-")] if exists(d) else []
    if not mine:
        raise Refused(f"this node has no copy of {app}'s state yet (`cluster-state status`)")
    return f"{d}@{mine[-1]}"


def taken(app: str, st: dict[str, dict | None]) -> bool:
    """Whether the snapshot this node released the app at is on a peer as well, so that
    this node going down costs the app nothing.

    A release only marks this node's copy; the node Nomad places the app on next pulls
    that last snapshot from here, in its acquire. Until it has, it is on this node alone,
    and a reboot then makes that node wait out the fence for this one and start from an
    older replica, its last writes set aside in an orphan here. A peer has it when its
    copy has a snapshot of the same guid (a stream keeps the sender's guids).

    With a peer running the app, that peer: it is the one Nomad placed it on, and has it
    once its acquire has pulled. While its acquire is still under way it counts as
    running without it, and so not yet taken. With none running it (Nomad has not placed
    it yet, or the job is stopped), any peer: the state is then off this node, and the
    node the app starts on takes it from that peer. A peer that does not answer has
    nothing, as far as this node can tell."""
    d = ds(app)
    mine = snaps(d) if exists(d) else []
    if not mine:
        return True
    head = mine[-1][1]
    has: dict[str, bool] = {}
    runners = []
    for peer, s in st.items():
        info = (s or {}).get("apps", {}).get(app)
        if not info:
            continue
        has[peer] = head in {g for _n, g, _c in info["snaps"]}
        if info["running"]:
            runners.append(peer)
    if runners:
        return all(has[p] for p in runners)
    return any(has.values())


def held() -> list[str]:
    """The apps whose newest state is on this node alone: running here, stopped without
    a release, with the release still to come, or released and not yet taken by a peer
    (`taken`). A node about to reboot must have none, or the app's newest writes go down
    with it and the node taking it over starts from an older replica."""
    up = all_running()
    holders = all_holders()
    out, released = [], []
    for app in APPS:
        holder = holders.get(app, (None, None))[0]
        if app in up or holder == ME:
            out.append(app)
        elif holder == RELEASED:
            released.append(app)
    # With no peer there is no one to hand it to, and nothing a reboot could move.
    if released and PEERS:
        st = poll()
        out += [app for app in released if not taken(app, st)]
    return [app for app in APPS if app in out]


def orphans() -> list[list]:
    parent = f"{root()}/orphans"
    if not exists(parent):
        return []
    out = zfs("list", "-H", "-p", "-d", "1", "-o", "name,used,creation", parent).stdout
    return [r.split("\t") for r in out.splitlines() if r.split("\t")[0] != parent]


def write_metrics(st: dict, lag: dict[str, int], holding: dict[str, int], failed: int) -> None:
    lines = [
        f"cluster_state_last_run_timestamp_seconds {int(time.time())}",
        f"cluster_state_failed_apps {failed}",
        f"cluster_state_orphans {len(orphans())}",
        f"cluster_state_peers_unreachable {sum(1 for s in st.values() if s is None)}",
    ]
    lines += [f'cluster_state_holder{{app="{a}"}} {v}' for a, v in sorted(holding.items())]
    lines += [f'cluster_state_replica_lag_seconds{{app="{a}"}} {v}' for a, v in sorted(lag.items())]
    METRICS.mkdir(parents=True, exist_ok=True)
    tmp = METRICS / "cluster_state.prom.tmp"
    tmp.write_text("\n".join(lines) + "\n")
    tmp.replace(METRICS / "cluster_state.prom")


def serve() -> None:
    """One request, from a peer on the mesh: WireGuard is what says it is a node."""
    request = json.loads(sys.stdin.buffer.readline())
    do, app = request.get("do"), request.get("app")
    if do == "status":
        print(json.dumps(shared_status()), flush=True)
        return
    if app not in APPS:
        print(f"no app {app!r} here", flush=True)
        return
    if do == "release":
        if running(app):
            log(f"{app}: stopped at a peer's request (Nomad placed it there)")
            # Both: an acquire still under way is stopped with the start it was for.
            run("systemctl", "stop", f"container@{app}.service", f"{HOLD}@{app}.service", check=False, timeout=APPS[app]["fence"] + 30)
        # When systemd cannot say whether it stopped, this fails and the peer gets no
        # answer: it refuses its start, and Nomad tries again. Never "stopped" on a guess.
        print(json.dumps(shared_status()), flush=True)
    elif do == "send":
        since, to = request.get("from"), request.get("to")
        if not NAME.match(to or "") or (since is not None and not NAME.match(since)):
            print("bad snapshot name", flush=True)
            return
        d = ds(app)
        if not exists(f"{d}@{to}") or (since and not exists(f"{d}@{since}")):
            print("no such snapshot any more", flush=True)
            return
        print("ok", flush=True)
        # Large blocks, embedded data and compressed records go as they are on disk.
        argv = ["zfs", "send", "-L", "-e", "-c"] + (["-I", f"@{since}"] if since else []) + [f"{d}@{to}"]
        os.execvp("zfs", argv)
    else:
        print("unknown request", flush=True)


def show() -> None:
    st = {ME: local_status(), **poll()}
    now = time.time()
    for app in APPS:
        print(app)
        for node, s in sorted(st.items()):
            if s is None:
                print(f"  {node:<12} no answer")
                continue
            a = s["apps"].get(app)
            if not a or (not a["snaps"] and not a["legacy"]):
                print(f"  {node:<12} nothing")
                continue
            role = "running" if a["running"] else {REPLICA: "replica", RELEASED: "stopped here"}.get(a["holder"], "held, not running")
            if node == ME and role == "stopped here" and PEERS and not taken(app, {p: v for p, v in st.items() if p != ME}):
                role = "released, only copy"
            if a.get("restoring"):
                role = f"restoring ({a['restoring']})"
            if a["legacy"]:
                role = "a directory, from before datasets"
            age = f"newest snapshot {int(now - a['snaps'][-1][2])}s ago" if a["snaps"] else "no snapshot"
            print(f"  {node:<12} {role:<20} {age}")
    for name, used, created in orphans():
        print(f"orphan {name}  {int(used) >> 20} MiB  set aside {time.strftime('%Y-%m-%d %H:%M', time.localtime(int(created)))}")


def main() -> int:
    args = sys.argv[1:]
    verb = args[0] if args else "status"
    try:
        if verb == "serve":
            serve()
        elif verb == "status":
            show()
        elif verb == "replicate":
            return replicate()
        elif verb == "where" and len(args) == 2 and args[1] in APPS:
            # The peers running the app, for a caller that must not act beside them.
            st = poll()
            silent = sorted(p for p, v in st.items() if v is None)
            if silent:
                raise Refused(f"{', '.join(silent)} not answering, so whether {args[1]} runs there is not known")
            print(" ".join(sorted(p for p, v in st.items() if v["apps"].get(args[1], {}).get("running"))))
        elif verb == "held" and len(args) == 1:
            for app in held():
                print(app)
        elif verb == "dataset" and len(args) == 2 and args[1] in APPS:
            print(ds(args[1]))
        elif verb == "backup-source" and len(args) == 2 and args[1] in APPS:
            print(backup_source(args[1]) or "")
        elif verb == "newest" and len(args) == 2 and args[1] in APPS:
            print(newest(args[1]))
        elif verb == "orphans":
            for name, used, _created in orphans():
                print(f"{name}\t{int(used) >> 20} MiB")
        elif verb == "drop-orphan" and len(args) >= 2:
            name = args[1]
            if not name.startswith(f"{root()}/orphans/") or not exists(name):
                raise Refused(f"{name} is not an orphan on this node (`cluster-state orphans`)")
            if "--yes" not in args:
                print(f"would destroy {name} and its snapshots; add --yes")
            else:
                zfs("destroy", "-r", name)
        elif verb == "restore" and len(args) >= 4 and args[1] in APPS and args[2] == "--":
            return restore(args[1], args[3:])
        elif verb in ("acquire", "release", "init") and len(args) == 2 and args[1] in APPS:
            app = args[1]
            if verb == "acquire":
                acquire(app)
            elif verb == "release":
                release(app)
            else:
                with locked(app):
                    if exists(ds(app)) or legacy(app):
                        raise Refused(f"{app} has state on this node already")
                    create(app)
                    zfs("set", f"{HOLDER}={RELEASED}", "readonly=on", ds(app))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except Refused as e:
        log(f"cluster-state: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
