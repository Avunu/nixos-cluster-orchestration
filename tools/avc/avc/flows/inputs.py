"""The flake inputs that apps/*.json declare (`source`), written into flake.nix.

Nix takes only literals in a flake's `inputs`, so flake.nix cannot read them from the
JSON itself. The flake renders the block (lib/app-sources.nix, exported by the site as
`appInputs`); this puts it between flake.nix's two marker lines and locks what is new.
The merge gate holds the block to the JSON (`checks.app-inputs`).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from avc import ui
from avc.actions import action
from avc.core import proc
from avc.errors import AvcError

if TYPE_CHECKING:
    from pathlib import Path

    from avc.context import Ctx

BEGIN = "# BEGIN app inputs"
END = "# END app inputs"


def replace_block(text: str, block: str) -> str:
    """flake.nix with what is between its markers replaced by `block`."""
    lines = text.splitlines(keepends=True)
    begins = [i for i, line in enumerate(lines) if line.strip().startswith(BEGIN)]
    ends = [i for i, line in enumerate(lines) if line.strip().startswith(END)]
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise AvcError(f"flake.nix needs one line `{BEGIN}` and, below it, one line `{END}`, inside `inputs`: the apps' inputs go between them")
    return "".join(lines[: begins[0] + 1]) + block + "".join(lines[ends[0] :])


def track_new_apps(root: Path) -> None:
    """A flake sees only the files git knows, so tell it of a new app (nothing is staged)."""
    new = proc.out(["git", "ls-files", "--others", "--exclude-standard", "--", "apps/*.json"], cwd=root).splitlines()
    if new:
        proc.run(["git", "add", "--intent-to-add", "--", *new], cwd=root)


@action("app", "inputs", "Write the apps' source repositories (apps/*.json) into flake.nix, and lock them")
def inputs(ctx: Ctx) -> None:
    track_new_apps(ctx.root)
    # Not ctx.index: that evaluates the apps, which fails while an input is missing.
    block = proc.run(["nix", "eval", "--raw", f"{ctx.root}#appInputs"], cwd=ctx.root).stdout
    path = ctx.root / "flake.nix"
    before = path.read_text()
    after = replace_block(before, block)
    if after != before:
        path.write_text(after)
    # Also when flake.nix was current: an earlier run may have failed to lock, on a
    # repository it could not read. Locks what is new, drops what is gone, moves nothing.
    proc.run(["nix", "flake", "lock"], cwd=ctx.root)
    if after == before:
        ui.ok("flake.nix is current, and locked")
        return
    ctx.forget()
    ui.ok("flake.nix has the apps' inputs, and flake.lock pins them")
    ui.say("Commit both with the app's JSON: the merge gate holds flake.nix to it.")
