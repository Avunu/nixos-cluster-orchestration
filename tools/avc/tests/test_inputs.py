"""`avc app inputs`: the block of flake.nix that the apps' JSON decides."""

from __future__ import annotations

import subprocess

import pytest

from avc.core import proc
from avc.errors import AvcError
from avc.flows import inputs

FLAKE = """{
  inputs = {
    cluster.url = "github:example/library";
    # BEGIN app inputs (avc app inputs)
    old.url = "github:acme/old";
    # END app inputs
  };
}
"""
BLOCK = """    shop = {
      url = "github:acme/shop";
    };
"""


def test_only_what_is_between_the_markers_is_replaced():
    got = inputs.replace_block(FLAKE, BLOCK)
    assert got == FLAKE.replace('    old.url = "github:acme/old";\n', BLOCK)
    assert inputs.replace_block(got, BLOCK) == got
    assert "shop" not in inputs.replace_block(got, "")


@pytest.mark.parametrize("text", ["{ }\n", FLAKE.replace("# END", "# end"), FLAKE + FLAKE, "# END app inputs\n# BEGIN app inputs\n"])
def test_a_flake_without_one_pair_of_markers_is_refused(text):
    with pytest.raises(AvcError, match="BEGIN app inputs"):
        inputs.replace_block(text, BLOCK)


def test_it_writes_the_block_then_locks_and_a_second_run_leaves_the_file(ctx, monkeypatch):
    git = ["git", "-C", str(ctx.root)]
    subprocess.run([*git, "init", "-q"], check=True)
    (ctx.root / "apps").mkdir()
    (ctx.root / "apps" / "shop.json").write_text("{}")
    flake = ctx.root / "flake.nix"
    flake.write_text(FLAKE)
    real, calls = proc.run, []

    def run(cmd, **kw):
        if cmd[0] != "nix":
            return real(cmd, **kw)
        calls.append(list(cmd[1:3]))
        if cmd[1] == "eval":
            # The new app is there for the flake to see by now.
            known = subprocess.run([*git, "ls-files"], capture_output=True, text=True, check=True).stdout
            assert "apps/shop.json" in known
        else:
            assert "shop" in flake.read_text()
        return subprocess.CompletedProcess(cmd, 0, BLOCK if cmd[1] == "eval" else "", "")

    monkeypatch.setattr(proc, "run", run)
    inputs.inputs(ctx)
    assert calls == [["eval", "--raw"], ["flake", "lock"]]
    before = flake.stat().st_mtime_ns
    inputs.inputs(ctx)
    assert flake.stat().st_mtime_ns == before
