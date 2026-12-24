# lib/boot-stack.nix — the boot stack (design D22): what the site's next boots run that a
# switch does not, named so that a follower can ask whether the canary has booted it.
#
#   cluster.deploy.bootStack = (import ../lib/boot-stack.nix { inherit lib; }).stack {
#     agenix = <the library's agenix input>.narHash;
#     systems = { node1 = <node1's config>; node2 = …; };   # every provisioned node
#   };
#
# A switch already runs most of a new closure: the activation script, every changed unit,
# PID 1 re-executed when systemd changes, the bootloader install. Whatever fails there fails
# the tick on each node, visibly, and the rollback guard and attempt limit take over. What
# a switch never runs is the boot itself: the firmware loading the stub, the kernel, the
# initrd opening every leg from the TPM, the activation it runs from the new root, the
# mounts stage 2 waits for and the units that run once per boot. Those first run at a
# reboot, on every node at once if nothing holds them, so they are the stack.
#
# Built outputs, not sources. Until this file the stack named the sources a boot is built
# from (nixpkgs, the kernel, agenix, agenix-rekey, Lanzaboote, disko and the whole of this
# library's modules/ and lib/), so any change there was a new stack: a fix to a userspace
# tool like cluster-boot-seal, which modules/boot-security-core.nix configures, held every
# follower for a canary reboot that tested nothing new. Every value below is an input-
# addressed store path or a hash of generated text, so it changes when, and only when,
# something a boot runs changes, whichever source that came from: a nixpkgs bump that
# rebuilds systemd changes the initrd; one that rebuilds only userspace changes nothing
# here.
#
# Whose boot. Every provisioned node's, each under its name, and the same file on every
# node. An initrd carries per-node values (host name, addresses, the legs), so a node's own
# outputs never match another's, and the key the canary publishes has to be the key every
# follower computes: hence one file holding them all, rather than each node's own. Every
# node's, rather than the canary's alone, so that a change which reaches only the
# followers' boots is a new stack too: a code path only their hardware takes (another NIC,
# AMD microcode on an Intel canary), the systemd-boot install of a follower that opted out
# of boot security, a follower's own host file. The canary's reboot does not run those, but
# it is what releases the hold, and the hold is what makes a human reboot one node, look,
# and only then let every other node take it (or list the closure in
# /run/cluster-upgrade.skip-canary). Before this file every library and nixpkgs change held
# the followers; a boot change that reaches only them must not be the one that stops
# holding them.
#
# The cost: a node's build evaluates every provisioned node's system as far as these store
# paths (not its toplevel), and an evaluation error in any node's boot fails every node's
# build. The site's merge gate builds every toplevel anyway, so such an error never reaches
# main there.
#
# Each value must be a pure function of the flake, identical on every evaluation and every
# Nix, and carry no string context: it is a name written into the closure, never a
# dependency of it.
{ lib }:
let
  # This library's units that run once per boot and never on a switch (restartIfChanged =
  # false, wanted by multi-user.target), and that a node needs at boot: the secrets gate
  # every service with a secret waits for, the rollback guard the pull loop `requires`
  # (a guard that fails at boot stops every later deploy, the one that would fix it
  # included), and the boot report the canary's publication reads. A change to one first
  # runs at the next reboot, so it is in the stack.
  #
  # The secrets gate's unit file is its code and not its data: the check it runs, the
  # identity it names, the units it holds. Which secrets it requires it reads from /etc
  # (modules/secrets.nix), so a secret added, removed or rotated is not a new stack.
  # That is sound because nothing about a node's secret list first runs at a boot:
  #   - A switch runs the whole activation script of the new closure, agenix's part
  #     included, and that decrypts every secret the closure lists, on this node, from
  #     the ciphertexts in the closure, with `age.ageBin`, the identity file at
  #     `age.identityPaths` and this node's TPM.
  #   - A boot runs the same activation script of the same closure: under systemd stage 1
  #     initrd-nixos-activation chroots into the new root and runs its prepare-root, so
  #     the script, the ciphertexts, the `age` and the identity file are the same files
  #     the switch used. What is new at a boot is the world around them (the initrd's
  #     /dev and TPM, the mounts, the agenix code, the `age` and its plugin, which
  #     identity), and each of those is in the stack.
  #   - The gate runs the same command as cluster-secrets-watch, which a switch's
  #     timer runs within the minute, over the same list.
  # So a list that decrypted and passed at the switch decrypts and passes at the boot,
  # and one that did not has already failed the watch (SecretsMissing) on that node,
  # before any reboot. Nor could the canary's reboot vouch for another node's list: each
  # node's secrets are rekeyed to its own TPM.
  #
  # The units it holds stay in its unit file (Before=), and so in the stack: which units
  # wait for the gate at boot is its logic. They change with the roles a node has, and
  # once with a site's first app, which brings nomad-bootstrap (modules/nomad-register.nix);
  # a later app adds none.
  bootUnits = [
    "cluster-boot-report"
    "cluster-secrets"
    "cluster-upgrade-rollback-guard"
  ];

  # This library's other restartIfChanged = false units, and why a switch is enough: each
  # runs again on its own timer after a switch, with the new closure, so a broken one fails
  # on every node within a tick, visibly, and not first at a reboot. checks.security-policy
  # holds every `cluster-*` unit with restartIfChanged = false to one of the two lists.
  # The app containers and nixpkgs' own (getty, systemd-fsck@, …) are not this library's:
  # systemd's are in the initrd and the kernel above, and an app's container is restarted
  # by its own reload on every switch (lib/mk-app-container.nix).
  notBootUnits = [
    "cluster-canary-scan" # weekly, on its timer
    "cluster-deploy-canary-publish" # on its timer, and only about the booted closure
    "cluster-upgrade" # the tick itself, on its timer
  ];

  # One node's boot.
  of =
    config:
    lib.mapAttrs (_: builtins.unsafeDiscardStringContext) (
      {
        # IN. The kernel the firmware's stub hands control to.
        kernel = toString config.boot.kernelPackages.kernel;

        # IN. Every kernel module a boot loads: the kernel's own and
        # boot.extraModulePackages, among them ZFS, which imports the pool the root is on.
        # A switch loads none of them into the running kernel, which is the old one.
        kernelModules = toString config.system.modulesTree;

        # IN. The initrd: systemd, cryptsetup and the TPM stack, the units that open each
        # leg and import the pool, the initrd's network and SSH for a typed unlock, and the
        # microcode boot.initrd.prepend puts in front. Input-addressed, so a change to
        # anything it is built from, in nixpkgs or in this library's boot modules, is a new
        # path.
        initrd = toString config.system.build.initialRamdisk;

        # IN. What the bootloader install appends to the initrd at install time
        # (boot.initrd.secrets): part of the image the stub loads, though not of the
        # initrd above.
        initrdSecrets = toString config.system.build.initialRamdiskSecretAppender;

        # IN. The kernel command line, which Lanzaboote signs into each image: the IOMMU,
        # the credentials switch, ZFS and swap tuning. `init=` is not in it; the
        # bootloader adds that per generation, and it names the closure, not the stack.
        kernelParams = lib.concatStringsSep " " config.boot.kernelParams;

        # IN. Firmware the kernel loads for the hardware it finds, NICs among them: first
        # read at a boot, never by a switch.
        firmware = toString config.hardware.firmware;

        # IN. The bootloader install: with boot security, Lanzaboote's lzbt (and through it
        # the stub every image starts from and systemd-boot) under
        # modules/boot-security-core.nix's guard; opted out, systemd-boot's installer and
        # the second-ESP sync. A switch runs it, but only the next boot runs what it wrote.
        bootloader = toString config.system.build.installBootLoader;

        # IN. Every mount stage 2 makes, and the swap: a boot that cannot mount one stops
        # in local-fs.target, which a switch never reaches. A hash, because the text holds
        # device paths and options, not store paths.
        mounts = builtins.hashString "sha256" config.environment.etc.fstab.text;

        # IN. The unit files of bootUnits above, which a switch leaves alone. Each names
        # its script by store path, so a change to the script is a new unit file. None
        # names the node's secrets (bootUnits above says why).
        bootUnits = builtins.hashString "sha256" (
          lib.concatMapStringsSep "\n" (
            n: "${n} ${builtins.unsafeDiscardStringContext (toString config.systemd.units."${n}.service".unit)}"
          ) (lib.filter (n: (config.systemd.services.${n}.enable or false)) bootUnits)
        );
      }
      // lib.optionalAttrs (config ? age) {
        # IN. The age binary, its TPM plugin and systemd-creds (lib/age.nix, `node`) that
        # decrypt every secret at boot. Under
        # systemd stage 1 the activation script runs from the initrd
        # (initrd-nixos-activation, modules/boot-security-core.nix), so a boot decrypts in
        # the initrd's world, not the running system's a switch decrypts in. agenix's own
        # script is the `agenix` key of `stack` below.
        ageBin = toString config.age.ageBin;
        # IN. The identity it decrypts with, sealed by the TPM or held in it
        # (cluster.secrets.identityPath, which follows the node's recipient, so moving a
        # node to a sealed identity is a new boot stack): a boot that looks for it elsewhere decrypts
        # nothing. Named here, not left to the gate's message that mentions it.
        ageIdentityPaths = lib.concatStringsSep " " config.age.identityPaths;
      }
    );

  # OUT, and why:
  #   - nixpkgs, agenix-rekey, Lanzaboote and disko as sources, and this library's modules/
  #     and lib/: whatever of them a boot runs is in an output above; the rest is userspace
  #     a switch runs.
  #   - agenix-rekey: it acts on the operator's machine. Its module only names the
  #     rekeyed files agenix decrypts.
  #   - disko's partitioning: it runs at install. Its layout reaches a running node's boot
  #     as the initrd's legs and stage 2's mounts, both above.
  #   - systemd as PID 1, the stage 2 init, units other than bootUnits, /etc: a switch
  #     re-executes PID 1 and restarts changed units. systemd's boot-time half is in the
  #     initrd and the bootloader above.
  #   - the rest of the activation script: it runs on every switch too, and it names /etc
  #     and every unit, so in the stack it would make every change a new one. agenix's part
  #     is the one that touches the TPM, hence `agenix` and `ageBin`.
  #   - kernel.sysctl: applied by every switch.
  stack =
    { agenix, systems }:
    {
      # IN. agenix's activation script, which decrypts every secret from the initrd at
      # boot (`ageBin` above). By the library's lock, the same on every node and every Nix:
      # the script's own text lists each secret, and in the stack would make every secret
      # added or rotated a new stack, which nothing at a boot needs (bootUnits above).
      inherit agenix;
      nodes = lib.mapAttrs (_: of) systems;
    };
in
{
  inherit
    bootUnits
    notBootUnits
    of
    stack
    ;
}
