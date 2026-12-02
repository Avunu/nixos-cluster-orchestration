# lib/boot-stack.nix — the boot stack (design D22): what a node's next boot runs that a
# switch does not, named so that a follower can ask whether the canary has booted it.
#
#   cluster.deploy.bootStack = import ../lib/boot-stack.nix { inherit lib; } canaryConfig;
#
# A switch already runs most of a new closure: the activation script, every changed unit,
# PID 1 re-executed when systemd changes, the bootloader install. Whatever fails there fails
# the tick on each node, visibly, and the rollback guard and attempt limit take over. What
# a switch never runs is the boot itself: the firmware loading the stub, the kernel, the
# initrd opening every leg from the TPM, and the mounts stage 2 waits for. Those first run
# at a reboot, on every node at once if nothing holds them, so they are the stack.
#
# Built outputs, not sources. Until this file the stack named the sources a boot is built
# from (nixpkgs, the kernel, agenix, agenix-rekey, Lanzaboote, disko and the whole of this
# library's modules/ and lib/), so any change there was a new stack: a fix to a userspace
# tool like cluster-boot-seal, which lives in modules/boot-security-core.nix, held every
# follower for a canary reboot that tested nothing new. Every value below is an input-
# addressed store path or a hash of generated text, so it changes when, and only when,
# something the boot runs changes, whichever source that came from: a nixpkgs bump that
# rebuilds systemd changes the initrd; one that rebuilds only userspace changes nothing
# here.
#
# Whose boot. The canary's, on every node (modules/pull-deploy.nix): a follower names the
# canary's boot, not its own. An initrd carries per-node values (host name, addresses, the
# legs), so no node's own outputs would match another's, and a key the canary publishes has
# to be the key every follower computes. The canary's boot is also exactly what its reboot
# proves: a change that reaches only a follower's boot (its host file, a disk layout only
# it has) is not something the canary's reboot could vouch for under any naming, and the
# boot contract (modules/pull-deploy-core.nix) is what holds a node's own unlock path.
#
# Each value must be a pure function of the flake, identical on every evaluation and every
# Nix, and carry no string context: it is a name written into the closure, never a
# dependency of it.
{ lib }:
config:
lib.mapAttrs (_: builtins.unsafeDiscardStringContext) {
  # IN. The kernel the firmware's stub hands control to.
  kernel = toString config.boot.kernelPackages.kernel;

  # IN. Every kernel module a boot loads: the kernel's own and boot.extraModulePackages,
  # among them ZFS, which imports the pool the root is on. A switch loads none of them into
  # the running kernel, which is the old one.
  kernelModules = toString config.system.modulesTree;

  # IN. The initrd: systemd, cryptsetup and the TPM stack, the units that open each leg and
  # import the pool, the initrd's network and SSH for a typed unlock, and the microcode
  # boot.initrd.prepend puts in front. Input-addressed, so a change to anything it is built
  # from, in nixpkgs or in this library's boot modules, is a new path.
  initrd = toString config.system.build.initialRamdisk;

  # IN. What the bootloader install appends to the initrd at install time
  # (boot.initrd.secrets): part of the image the stub loads, though not of the initrd above.
  initrdSecrets = toString config.system.build.initialRamdiskSecretAppender;

  # IN. The kernel command line, which Lanzaboote signs into each image: the IOMMU, the
  # credentials switch, ZFS and swap tuning. `init=` is not in it; the bootloader adds that
  # per generation, and it names the closure, not the stack.
  kernelParams = lib.concatStringsSep " " config.boot.kernelParams;

  # IN. Firmware the kernel loads for the hardware it finds, NICs among them: first read at
  # a boot, never by a switch.
  firmware = toString config.hardware.firmware;

  # IN. The bootloader install: with boot security, Lanzaboote's lzbt (and through it the
  # stub every image starts from and systemd-boot) under modules/boot-security-core.nix's
  # guard; opted out, systemd-boot's installer and the second-ESP sync. A switch runs it,
  # but only the next boot runs what it wrote.
  bootloader = toString config.system.build.installBootLoader;

  # IN. Every mount stage 2 makes, and the swap: a boot that cannot mount one stops in
  # local-fs.target, which a switch never reaches. A hash, because the text holds device
  # paths and options, not store paths.
  mounts = builtins.hashString "sha256" config.environment.etc.fstab.text;

  # OUT, and why:
  #   - nixpkgs, agenix, agenix-rekey, Lanzaboote and disko as sources, and this library's
  #     modules/ and lib/: whatever of them a boot runs is in an output above; the rest is
  #     userspace a switch runs.
  #   - agenix itself: it decrypts in the activation script, which every switch runs the
  #     same way a boot does. agenix-rekey only acts on the operator's machine.
  #   - disko's partitioning: it runs at install. Its layout reaches a running node's boot
  #     as the initrd's legs and stage 2's mounts, both above.
  #   - systemd as PID 1, the stage 2 init, units, /etc: a switch re-executes and restarts
  #     them. systemd's boot-time half is in the initrd and the bootloader above.
  #   - kernel.sysctl: applied by every switch.
}
