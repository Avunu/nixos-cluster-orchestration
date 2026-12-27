# lib/mk-cluster.nix — `lib.mkCluster`: one site's machines, from this library's modules.
#
#   site = inputs.cluster.lib.mkCluster {
#     inherit self inputs topology;
#     directory = ./.;
#     meta.name = "my-cluster";
#     masterIdentities = [ ./secrets/master/yubikey-1.pub ];
#     admins = [ "ssh-ed25519 AAAA… me@laptop" ];
#     appsDir = ./apps;
#     hostsDir = ./hosts;
#   };
#   # site.{nixosConfigurations,agenix-rekey,secrets,machineModules,installers,apps,
#   #       githubRepos,appInputs,checks}
#
# See docs/reference/interface.md.
#
# A node's disks are encrypted, and it boots through Secure Boot and unlocks from its TPM. A node
# that does not end up that way fails to evaluate (modules/boot-security.nix). The
# one opt-out is topology data, not an argument here:
#
#   topology.nodes.<n>.insecurePlaintextBoot = "<reason>";
#
# The topology is the SINGLE SOURCE OF TRUTH: one NixOS system per key of
# `topology.nodes`, and nothing here is a second place to list machines.
{
  lib,
  # This library's own flake inputs: nixpkgs, agenix, agenix-rekey, disko, and the
  # payload flakes the kinds import (wordpress-nix, frappe-nix, odoo-nix, rakazo-nix,
  # cloudflare-email).
  libraryInputs,
  clusterLib,
  clusterModules,
}:
{
  # The consumer's flake. Its `inputs.nixpkgs` is what the machines are built from
  # (this library's, without one): keep a consumer on the tested revision with
  # `inputs.nixpkgs.follows = "cluster/nixpkgs"`. `agenix rekey` writes below it.
  self,
  # The consumer's flake inputs, which app files see as `inputs.<name>`. They win
  # over this library's own, so a consumer can bring its own frappe-nix; what it
  # does not set falls through to the library's.
  inputs ? { },
  # Where the site's secrets live (lib/secrets-layout.nix).
  directory,
  topology,
  # { name; }. The name signs alert emails and names the cache's signing key.
  meta,
  # The operators' age identities, as agenix-rekey's `age.rekey.masterIdentities`
  # takes them: every secret in the repository is encrypted to them, and `agenix
  # rekey` decrypts with one. A YubiKey's is the identity file age-plugin-yubikey
  # writes, which holds no private key and belongs in the repository.
  masterIdentities,
  # age recipients every secret is also encrypted to, and that nothing decrypts with
  # day to day: the offline one.
  extraRecipients ? [ ],
  # SSH public keys of the operators: root's and `admin`'s authorized_keys.
  admins,
  # One file per app (modules/apps.nix). null = no apps.
  appsDir ? null,
  # Per-machine `<name>.nix`, each optional. null = none.
  hostsDir ? null,
  # What the grafana kind provisions.
  grafanaDashboards ? ../configs/grafana-dashboards,
  # NixOS modules imported on every machine.
  extraModules ? [ ],
}:
let
  nixpkgs = self.inputs.nixpkgs or libraryInputs.nixpkgs;

  hostModule =
    name:
    lib.optional (hostsDir != null && builtins.pathExists (hostsDir + "/${name}.nix")) (
      hostsDir + "/${name}.nix"
    );

  # Site-wide args only. `node` and `nodeName` are per machine and CANNOT go here
  # (specialArgs is shared by every machine, so it would be wrong for all but one);
  # they are injected per machine via `_module.args` below.
  specialArgs = {
    inherit topology clusterLib;
    inputs = libraryInputs // inputs // { inherit self; };
    # What differs per site and is not topology. A separate attrset so modules
    # imported directly by tests need only the args they actually read.
    # modules/boot-security.nix reads `admins`, for the initrd's SSH keys.
    clusterSite = {
      inherit admins appsDir grafanaDashboards;
      inherit (meta) name;
    };
  };

  # What every node names as its boot stack (modules/pull-deploy.nix, lib/boot-stack.nix):
  # every provisioned node's system, and the library's agenix by its lock's narHash. From
  # nixosConfigurations and not from a machine module, so a VM test that boots these
  # machines with a harness on top still renders the same stack on every node. Lazy: a
  # check that never reads a stack never evaluates another node's system.
  #
  # The narHash, never `outPath`: with lazy trees (Determinate Nix's default) an input's
  # outPath is a virtual store path that differs on every evaluation, so no follower would
  # match the canary's key.
  clusterBoot = {
    agenix =
      libraryInputs.agenix.narHash
        or (throw "mkCluster: the library input agenix has no narHash, so it cannot name a boot stack the same way on every node.");
    systems = lib.mapAttrs (n: _: nixosConfigurations.${n}.config) (
      lib.filterAttrs (_: n: n.provisioned or true) topology.nodes
    );
  };

  # The generators whose files `avc cloud apply` writes (lib/cloud.nix, `writeback`;
  # tools/avc/avc/flows/cloud.py, `issued`): an S3 pair of a bucket it makes, and the
  # credentials of a tunnel it makes. A node missing one is told to run that and not
  # `avc secrets provision`, which leaves them to it. Read only to say so, and a
  # topology cloud.nix cannot read names none.
  cloudIssued =
    let
      cloud = import ./cloud.nix {
        inherit lib topology clusterLib;
        inherit nixosConfigurations;
      };
      issued = lib.unique (
        map (v: lib.head (lib.splitString "/" v)) (
          lib.attrValues cloud.writeback.vars
          ++ map (t: t.credentials) (lib.filter (t: !t.known) (lib.attrValues cloud.writeback.tunnels))
        )
      );
      tried = builtins.tryEval (if cloud.enabled then builtins.deepSeq issued issued else [ ]);
    in
    if tried.success then tried.value else [ ];

  # A machine as a module, so a test can boot it with what a VM needs on top
  # (tests/lib/cluster-harness.nix). nixosConfigurations.<name> is this and nothing else.
  machineModules = lib.mapAttrs (
    name: node:
    { ... }:
    {
      _module.args = {
        inherit node clusterBoot;
        nodeName = name;
      };
      imports = clusterModules ++ hostModule name ++ extraModules;

      nixpkgs.hostPlatform = "x86_64-linux";

      cluster.secrets = {
        inherit directory masterIdentities;
        machine = name;
        extraEncryptionPubkeys = extraRecipients;
        # A node of a site does not build while a secret it reads is not in the
        # repository (modules/secrets.nix), so the merge gate's build of every node
        # refuses the change that needs it.
        requireProvisioned = true;
        inherit cloudIssued;
      };
    }
  ) topology.nodes;

  nixosConfigurations = lib.mapAttrs (
    _: module:
    nixpkgs.lib.nixosSystem {
      inherit specialArgs;
      modules = [ module ];
    }
  ) machineModules;
  # ── installing a node ──────────────────────────────────────────────────────
  # One nixos-install-helper project per node, all through this one call, which holds
  # what they share. Of the project, a site uses the `deploy` app and nothing else:
  # nixos-anywhere to a rescue system, with `avc boot stage` between the kexec and
  # the partitioning (tools/avc/avc/flows/boot.py). `avc boot install` is what runs it.
  #
  #   hostAttr       the node's own name: what is installed is the site's
  #                  nixosConfigurations.<node>, the same system the pull loop builds,
  #                  not a variant of it made for installing.
  #   diskName       null: the layout names both disks (lib/mk-disk-layout.nix).
  #   questionnaire  false: the topology is the answer to every question.
  #   lifecycle      false: a node follows the site's repository by its own pull loop
  #                  (modules/pull-deploy.nix); the installer's auto-upgrade would be a
  #                  second one.
  #   guided         false, and with diskName = null no ISO either: a node is installed
  #                  from its provider's rescue system.
  #
  # The hook is `avc`, from the PATH or as `avc boot install` names itself ($AVC): the
  # tool the operator is already running, not a second copy built from this library.
  system = "x86_64-linux";
  installHelper =
    libraryInputs.nixos-install-helper
      or (throw "mkCluster: installers need the library's nixos-install-helper input");
  installers = lib.mapAttrs (
    name: _:
    let
      pkgs = nixpkgs.legacyPackages.${system};
    in
    installHelper.lib.mkProject {
      inherit
        nixpkgs
        system
        self
        specialArgs
        ;
      installModules = [ machineModules.${name} ];
      hostAttr = name;
      diskName = null;
      questionnaire = false;
      lifecycle = false;
      guided = false;
      # The operators' keys are YubiKeys: for an asset a site adds of its own.
      agePlugins = [ (import ./age.nix { inherit pkgs; }).age-plugin-yubikey ];
      preInstall = pkgs.writeShellScriptBin "cluster-pre-install" ''
        exec "''${AVC:-avc}" boot stage ${lib.escapeShellArg name}
      '';
    }
  ) topology.nodes;
in
{
  inherit nixosConfigurations machineModules;

  # `nix run .#install-<node> -- root@<rescue address>`: what `avc boot install` runs,
  # after its preflight and its question. A site's flake exports `apps`.
  inherit installers;
  apps.${system} = lib.mapAttrs' (
    name: installer: lib.nameValuePair "install-${name}" installer.apps.${system}.deploy
  ) installers;

  # What `agenix rekey`, `edit` and `view` read: a site's flake exports it as its own
  # `agenix-rekey` output, and `nix run .#agenix -- rekey` (this library's
  # `packages.agenix`, which a site re-exports) finds it there.
  #
  # Go age, not agenix-rekey's default rage: rage 0.12 cannot encrypt to a post-quantum
  # recipient (`age1pq1`, `age1tagpq1`), and avc encrypts with Go age too (lib/age.nix).
  # `p` is the package set agenix-rekey builds each system's app from.
  agenix-rekey = libraryInputs.agenix-rekey.configure {
    userFlake = self;
    inherit nixosConfigurations;
    agePackage = p: (import ./age.nix { pkgs = p; }).rekey;
  };

  # Every machine's generators as data (modules/secrets.nix, `cluster.secrets.export`),
  # for the tool that runs them. A site's flake exports it as `clusterSecrets`.
  secrets = lib.mapAttrs (_: s: s.config.cluster.secrets.export) nixosConfigurations;

  # The GitHub repositories the site fetches that its flake.lock does not name, which
  # the committed github-repos.json must list for the nodes to be given read access to
  # them (lib/github-repos.nix). `checks.<system>.github-repos` fails when it does not:
  # a site's flake exports it among its checks, and its merge gate builds it.
  githubRepos = clusterLib.githubRepos.collect nixosConfigurations;

  # The flake inputs that apps/*.json declare (lib/app-sources.nix), as the text `avc app
  # inputs` writes into the site's flake.nix, which cannot read them itself. It evaluates
  # no node, so it can be read while an input is still missing.
  # `checks.<system>.app-inputs` fails when flake.nix says anything else.
  appInputs = clusterLib.appSources.render appsDir;

  checks.${system} = {
    github-repos = clusterLib.githubRepos.check {
      pkgs = nixpkgs.legacyPackages.${system};
      inherit directory;
      repos = clusterLib.githubRepos.collect nixosConfigurations;
    };
    app-inputs = clusterLib.appSources.check {
      pkgs = nixpkgs.legacyPackages.${system};
      inherit directory appsDir;
    };
  };
}
