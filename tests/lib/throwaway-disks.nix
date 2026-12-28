# Every disk of a test VM gets cache=unsafe: QEMU drops the guest's flushes instead of
# passing each on as an fsync of the image. The images are deleted with the build, so the
# only thing a flush protects them from, the build host losing power, ends the test anyway.
# On a runner whose jobs share one disk those fsyncs are what the others wait behind.
#
# A test that crashes a VM, or kills its QEMU, still means what it did: QEMU writes a
# flushed image's data and metadata to the host's page cache either way, and that outlives
# the process.
#
# flake.nix gives it to every node of every `pkgs.testers.runNixOSTest`. Declaring the
# option again merges with qemu-vm.nix's type, so it reaches each drive in the list,
# qemu-vm.nix's own root disk included.
{ lib, ... }:
{
  options.virtualisation.qemu.drives = lib.mkOption {
    type = lib.types.listOf (
      lib.types.submodule { config.driveExtraOpts.cache = lib.mkForce "unsafe"; }
    );
  };
}
