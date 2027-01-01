"""A command inside an app's container, as the node's root runs it.

Standalone, so that the VM test (tests/app-user-namespace.nix) runs what `avc` sends.
"""

from __future__ import annotations

import shlex

BASH = "/run/current-system/sw/bin/bash"


def exec_command(app: str, argv: list[str], tty: bool) -> str:
    """The node's shell line for `argv` in the app's container, or for a shell there when
    `argv` is empty. It exits with the command's status.

    A unit of the guest's systemd, as in_guest_unit in modules/backup-core.nix is:
    `nixos-container run` leaves its command outside the container's cgroups. User= gives it
    a HOME. A login shell gives it the PATH and variables an operator would have there, and
    is replaced by it: NixOS's login shell writes to the terminal when it ends.
    The arguments reach the command as they were typed: nothing expands a `$` in them.
    The unit has a description of its own because the default one, which goes to the journal
    and from there to Loki, is the whole command line.
    """
    return shlex.join(
        [
            "systemd-run",
            f"--machine={app}",
            "--pty" if tty else "--pipe",
            "--wait",
            "--quiet",
            "--collect",
            "--expand-environment=no",
            "--background=",
            "--description=avc app exec",
            "--property=User=root",
            "--property=WorkingDirectory=~",
            "--",
            BASH,
            "-l",
            "-c",
            'exec "$@"',
            "bash",
            *(argv or [BASH]),
        ]
    )
