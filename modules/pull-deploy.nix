# modules/pull-deploy.nix — GitOps pull deployment (steady state).
#
# The "pull" paradigm (rebuild from a GitHub flake ref), run frequently, and applies with `switch` (live) rather than
# `boot`. Each node rebuilds ITSELF from <flakeUrl>#<hostName> on a timer.
#
# Bootstrap is still push (the install); this takes over once a node
# is up. Private-repo access (this flake + private flake inputs) is
# modules/github-access.nix: short-lived, read-only tokens the cluster-ci Worker hands
# the node, asked for before every tick.
#
# This loop is why the whole secrets design has to work with no operator and no
# operator key: every secret a node reads is in its closure, encrypted to the identity
# its TPM holds (modules/secrets.nix), so a switch here needs nothing uploaded.
#
# What a tick does is lib/cluster-upgrade.nix: a closure gets three attempts and then
# waits for a new commit, a closure whose boot contract differs from the running one
# waits for an approval on the node, and it never reboots. The state and the two hand
# controls, both per closure basename, one a line:
#
#   /var/lib/cluster-upgrade/{good,target,attempts}   what the tick last saw
#   /var/lib/cluster-upgrade/deployed                 the site's commit this node runs
#   /var/lib/cluster-upgrade/refused                  never activate these, across reboots
#   /run/cluster-upgrade.approve                      activate these despite the contract
#
# A node's kernel and initrd are first used at the next reboot, which a human does. So
# the gate is what stands between a topology edit and a node that cannot unlock.
#
# The staged rollout (design D22) is the same problem for what every node shares: a
# nixpkgs, Lanzaboote or library bump that changes the kernel, the initrd or the
# bootloader changes no contract, reaches every node within the pull interval, and first
# runs at the next reboot, on all of them (lib/boot-stack.nix). So
# one node, `topology.nodes.<n>.canary = true`, takes each new boot stack first and is
# rebooted into it with someone watching; when that boot unlocked cleanly it publishes
# the stack on /mnt/jfs, and only then do the others activate it. Their profile and
# default boot entry stay on the old stack until then. By hand, per closure and node:
#
#   /run/cluster-upgrade.skip-canary                 activate these without the canary
{
  config,
  lib,
  topology,
  node,
  nodeName,
  clusterLib,
  clusterBoot,
  ...
}:
let
  d = topology.deploy;
  host = node.hostName;
  toplevel = "nixosConfigurations.${host}.config.system.build.toplevel";

  boot = config.cluster.boot;

  # Every mount a boot waits for (no nofail, no noauto): a new one whose dataset or device
  # the node does not have halts the node at its next reboot (local-fs.target fails, and
  # on a sealed node the emergency shell burns PCR 7), while the closure itself activates
  # and passes every check. disko creates datasets only at install, so a dataset added to
  # the layout later (rpool/loki, WS12) is exactly that. Listed in the contract, so such a
  # closure waits for an approval on each node, after the dataset has been created there.
  requiredMounts = lib.sort lib.lessThan (
    lib.mapAttrsToList (_: fs: "${fs.mountPoint} ${toString fs.device} ${fs.fsType}") (
      lib.filterAttrs (
        _: fs: !(lib.elem "nofail" fs.options) && !(lib.elem "noauto" fs.options)
      ) config.fileSystems
    )
  );

  # ── the staged rollout ─────────────────────────────────────────────────────
  canaries = lib.attrNames (lib.filterAttrs (_: n: n.canary or false) topology.nodes);
  provisioned = lib.attrNames (lib.filterAttrs (_: n: n.provisioned or true) topology.nodes);
  optedOut = n: (topology.nodes.${n}.insecurePlaintextBoot or null) != null;
  withoutCanary = d.withoutCanary or null;
  isReason = r: builtins.isString r && lib.trim r != "";
  role =
    if canaries == [ ] then
      "none"
    else if lib.elem nodeName canaries then
      "canary"
    else
      "follower";
in
{
  imports = [ ./pull-deploy-core.nix ];

  assertions = [
    {
      assertion = lib.length canaries <= 1;
      message = "topology: at most one node may set canary = true; these do: ${toString canaries}.";
    }
    {
      assertion = lib.all (n: lib.elem n provisioned) canaries;
      message = "topology: the canary (${toString canaries}) is a placeholder (provisioned = false). Every other node would wait for a boot that never happens; make a real node the canary.";
    }
    {
      assertion = lib.length provisioned <= 1 || canaries != [ ] || isReason withoutCanary;
      message =
        "topology: a site with more than one node needs a canary. Set `canary = true` on one node: "
        + "it takes each new boot stack (a new kernel, initrd, bootloader or mount) first, and the others "
        + "activate it only once that node has rebooted into it with a clean unlock (modules/pull-deploy.nix). "
        + "Without one, a bump that cannot boot reaches every node at once. To go without, set "
        + "deploy.withoutCanary = \"<reason>\".";
    }
    {
      assertion = withoutCanary == null || (isReason withoutCanary && canaries == [ ]);
      message = "topology: deploy.withoutCanary must be a non-empty reason, and only on a site with no canary node.";
    }
    {
      # An opted-out canary's boot has no unlock to prove, so it would vouch for a stack whose
      # TPM unlock it never ran.
      assertion = canaries == [ ] || !optedOut (lib.head canaries) || lib.all optedOut provisioned;
      message = "topology: the canary (${toString canaries}) opted out of boot security (insecurePlaintextBoot) while other nodes did not. Its boots cannot prove a TPM unlock; make a node with boot security the canary.";
    }
  ];

  # The boot stack (lib/boot-stack.nix says what is in it and why): every provisioned
  # node's boot, the same file on every node, so the key a follower looks for is the one
  # the canary publishes, and a change that reaches only a follower's boot still holds the
  # followers. `clusterBoot` comes from mkCluster and is read only here. This node's own
  # entry is nixosConfigurations' system, not `config`: they are the same on a node, but
  # not in a VM test that adds a harness on top, where every node must still render the
  # same file. A node's build evaluates the others as far as their kernel, initrd,
  # bootloader and boot units' store paths, not their toplevels.
  cluster.deploy.bootStack = (import ../lib/boot-stack.nix { inherit lib; }).stack clusterBoot;

  cluster.deploy.canary = {
    inherit role;
    markerDir = "${clusterLib.juicefs.mountPoint}/.cluster-deploy/canary-booted";
    markerMount = clusterLib.juicefs.mountPoint;
    requireReport = config.cluster.bootReport.enable;
    # The unlock is what the fleet's next reboots depend on, on every node with boot security.
    requireCleanUnlock = config.cluster.boot.enable;
  };

  # --refresh bypasses the flake tarball cache so a fresh push is picked up within
  # the interval. The branch is resolved to a commit first, and that commit is what is
  # built, so that what the tick records as deployed (`$S/source`, lib/cluster-upgrade.nix)
  # is what it deployed, whatever is pushed meanwhile.
  cluster.deploy.targetCommand = lib.concatStringsSep " && " [
    "meta=$(nix flake metadata --refresh --json ${lib.escapeShellArg d.flakeUrl})"
    ''nix build --no-link --print-out-paths "$(jq -r .url <<<"$meta")"${lib.escapeShellArg "#${toplevel}"}''
    ''jq -r '.revision // empty' <<<"$meta" >"$S/source"''
  ];
  cluster.deploy.pullInterval = d.pullInterval;

  # Topology and library settings only, so a nixpkgs or kernel bump does not trip the gate.
  # The authorized keys are a hash so that the contract holds no key material and stays
  # comparable. All of this is read only when the toplevel is built, after the assertions
  # in modules/boot-security.nix have had their say.
  cluster.deploy.bootContract =
    if !boot.enable then
      {
        insecurePlaintextBoot = true;
        inherit requiredMounts;
      }
    else
      {
        inherit requiredMounts;
        luksDevices = lib.mapAttrs (_: device: device.device) config.boot.initrd.luks.devices;
        # What decides how a leg is opened: its crypttab options, where `tpm2-device=auto`
        # makes systemd-cryptsetup try the TPM slot before it asks, and TPM2 support in the
        # initrd. A closure without either builds, activates, and waits at the prompt at its
        # next reboot.
        unlock = {
          tpm2 = config.boot.initrd.systemd.tpm2.enable;
          crypttabExtraOpts = lib.mapAttrs (
            _: device: device.crypttabExtraOpts
          ) config.boot.initrd.luks.devices;
        };
        identityHash = boot.identity.hash;
        # Where the initrd looks for the secret, and where the bootloader install reads the
        # initrd's host key. Both were written once, at install: a new default here would
        # pass every check at build time and halt the node at its next boot (the identity),
        # or leave the next new generation without its host key.
        identityPath = boot.identity.path;
        hostKeyPath = boot.ssh.hostKeyPath;
        inherit (boot) espMounts;
        initrdSshPort = boot.ssh.port;
        wan = {
          inherit (boot.network.wan) interface address4 gateway4;
        };
        initrdKernelModules = boot.network.kernelModules;
        authorizedKeysSha256 = builtins.hashString "sha256" (
          lib.concatStringsSep "\n" (lib.sort lib.lessThan boot.ssh.authorizedKeys)
        );
      }
      # The initrd's hybrid host key, which no installed node had before
      # modules/boot-security.nix grew it: the closure that first names it is a new
      # contract, approved per node once the key is on it, and cluster-upgrade refuses it
      # while it is not (lib/cluster-upgrade.nix). Left out while null, so that the nodes'
      # contracts do not all change with the library.
      // lib.optionalAttrs (boot.ssh.hybridHostKeyPath != null) {
        inherit (boot.ssh) hybridHostKeyPath;
      }
      # And a hash of its public half (type and key, no comment: keys do not go in a
      # closure's text), so that a new key is a new contract too, and cluster-upgrade
      # refuses it while the key on the root is not its pair: a rotated key that never
      # reached the node would otherwise deploy, the initrd keep the old one, and
      # `avc boot unlock` pin the new one.
      // lib.optionalAttrs (boot.ssh.hybridHostKeyPath != null && boot.ssh.hybridHostKeyPub != null) {
        hybridHostKeySha256 = builtins.hashString "sha256" (
          lib.concatStringsSep " " (
            lib.take 2 (lib.filter (w: w != "") (lib.splitString " " (lib.trim boot.ssh.hybridHostKeyPub)))
          )
        );
      };

  systemd.services.cluster-upgrade.description = "Pull + apply cluster config from ${d.flakeUrl}#${host}";

  # We drive `switch` ourselves; make sure the built-in (which can stage for
  # boot) isn't also enabled.
  system.autoUpgrade.enable = lib.mkDefault false;
}
