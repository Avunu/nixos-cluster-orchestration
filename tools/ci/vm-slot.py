"""tools/ci/vm-slot.py SLOTS NAME -- COMMAND... — run COMMAND once one of SLOTS slots on
this host is free, and hold that slot until COMMAND exits.

Why: every runner on a host builds through the one nix-daemon there, and so boots its VM
tests on the same CPUs and memory. `max-parallel` in ci.yml bounds the jobs of one run,
not the host: five pull requests' runs at once put about fifteen multi-VM tests on one
64 GB host, and each failed on a different timeout (etcd reads, polkit, the TPM unlock).
A slot bounds the host, whichever run, pull request or runner the job came from.

How: a slot is an abstract Unix socket, `@NAME-<i>`, bound by the process that holds it.
The runner units share nothing writable (PrivateTmp, ProtectSystem=strict, their own
users), but they do share the host's network namespace, which is where abstract sockets
live; the kernel frees the name the moment the holder dies, so a cancelled or killed job
can never leave a slot taken. The socket is not inherited by COMMAND (Python's sockets
are close-on-exec), so the slot is this process's, and is released when it exits, which
is after COMMAND has.

Waiting counts against the job's timeout; it prints a line now and then, so a job that
waits says so.
"""

import ctypes
import os
import signal
import socket
import subprocess
import sys
import time

PR_SET_PDEATHSIG = 1
POLL_SECONDS = float(os.environ.get("CI_VM_SLOT_POLL", "10"))
REPORT_EVERY = 300.0


def take(name, slots):
    for i in range(slots):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(f"\0{name}-{i}")
        except OSError:
            s.close()
            continue
        return i, s
    return None, None


def main(argv):
    try:
        slots, name, sep, *command = argv[1:]
        slots = int(slots)
    except ValueError:
        sys.exit("usage: vm-slot.py SLOTS NAME -- COMMAND...")
    if sep != "--" or not command or slots < 1 or not name:
        sys.exit("usage: vm-slot.py SLOTS NAME -- COMMAND...")

    child = None

    # A cancelled job signals the step's processes. Before the build starts that ends the
    # wait; after, it is passed on, and this waits for the build to stop, so the slot is
    # not freed while its VMs still run.
    def forward(signum, _frame):
        if child is None:
            sys.exit(128 + signum)
        child.send_signal(signum)

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, forward)

    start = time.monotonic()
    reported = start
    i, held = take(name, slots)
    if held is None:
        print(f"vm-slot: all {slots} VM slots on this host are taken; waiting", flush=True)
    while held is None:
        time.sleep(POLL_SECONDS)
        i, held = take(name, slots)
        now = time.monotonic()
        if held is None and now - reported >= REPORT_EVERY:
            print(f"vm-slot: still waiting, {int(now - start)}s so far", flush=True)
            reported = now
    print(f"vm-slot: slot {i + 1} of {slots} after {int(time.monotonic() - start)}s", flush=True)

    # And if this process dies without passing anything on (SIGKILL, or a signal between
    # the build starting and `child` naming it), the build is stopped with it: the kernel
    # frees the slot then, and the build must not run on outside it.
    libc = ctypes.CDLL(None, use_errno=True)

    def die_with_parent():
        if libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_PDEATHSIG)")
        if os.getppid() != parent:
            os._exit(1)

    parent = os.getpid()
    child = subprocess.Popen(command, preexec_fn=die_with_parent)
    rc = child.wait()
    held.close()
    return rc if rc >= 0 else 128 - rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
