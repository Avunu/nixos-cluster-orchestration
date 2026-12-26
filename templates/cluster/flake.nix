# A private cluster: everything that is yours, on top of the public library.
# See README.md in this directory for what goes where.
{
  description = "My cluster";

  inputs = {
    # The library's release branch: it moves only to a release that passed the
    # library's CI, and flake.lock pins the release this site runs. flake-update.yml
    # proposes each new one as a pull request of its own, which merges only once the
    # merge gate passes on it. To stay on a release, pin its tag (`/v1.2.3`) or hold
    # `cluster` in .github/flake-update-hold.
    cluster.url = "github:Avunu/nixos-cluster-orchestration/release";
    # Build on the nixpkgs the library was tested against.
    nixpkgs.follows = "cluster/nixpkgs";

    # The source repositories of the apps in apps/*.json (each one's `source`). Nix takes
    # only literals here, so `avc app inputs` writes them; the merge gate holds them to
    # the JSON (checks.app-inputs). Edit the JSON, not these lines.
    # BEGIN app inputs
    # END app inputs

    # What a .nix app is built from goes here by hand, and app files see it as
    # `inputs.<name>`. Follow the library's payload flake so both halves agree on one
    # version:
    #
    # my-odoo-project = {
    #   url = "git+https://github.com/OWNER/my-odoo-project.git?ref=main&submodules=1";
    #   inputs.nixpkgs.follows = "nixpkgs";
    #   inputs.odoo-nix.follows = "cluster/odoo-nix";
    # };
    #
    # A WordPress site has no nixpkgs input of its own; it comes with wordpress-nix:
    #
    # site-acme = {
    #   url = "git+https://github.com/OWNER/site-acme.git?ref=main";
    #   inputs.wordpress-nix.follows = "cluster/wordpress-nix";
    # };
    #
    # checks.project-inputs-follow below refuses a project that does not follow.
  };

  outputs =
    inputs@{ self, cluster, ... }:
    let
      topology = import ./topology.nix;

      site = cluster.lib.mkCluster {
        inherit self inputs topology;
        directory = ./.;
        meta = {
          name = "my-cluster";
          domain = "example.com";
        };
        # The operators' age identities: every secret in this repository is encrypted
        # to them, and `agenix rekey` decrypts with one of them. For a YubiKey, the
        # identity file `age-plugin-yubikey --identity` prints (it holds no private
        # key, so it is committed) and the recipient beside it. Replace this example
        # with your own.
        masterIdentities = [
          {
            identity = ./secrets/master/operator.pub;
            pubkey = "age1d4xvnzk8ukfgsawg7alhva2lzp9cuztygzwpwdgvgtepzvv44e0qgvt7ar";
          }
        ];
        # Recipients nothing decrypts with day to day: the offline one.
        #   extraRecipients = [ "age1…" ];
        # The operators' SSH public keys, for root and `admin` on every node.
        # Replace this example with your own, or you cannot log in.
        admins = [
          "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBzjhNlT3jB/hrz7YezwFvYss2fpK43h3qX2P2Aj9edN replace-me"
        ];
        appsDir = ./apps;
        hostsDir = ./hosts;
        # Optional:
        #   grafanaDashboards = ./dashboards;   # defaults to the library's
        #   extraModules = [ ./common.nix ];    # imported on every node
      };
    in
    {
      # `nixos-rebuild --flake .#<node>` (the pull loop) reads the first,
      # `nix run .#agenix -- rekey` the second, and `avc boot install <node>` runs the
      # third's `install-<node>`: the node's installer.
      inherit (site) nixosConfigurations agenix-rekey apps;
      # Every machine's secret generators, as data.
      clusterSecrets = site.secrets;

      # What `avc` reads.
      opsIndex = cluster.lib.mkOpsIndex { inherit site topology; };
      # What `avc app inputs` writes above, from apps/*.json.
      inherit (site) appInputs;
      # What `avc cloud` hands to OpenTofu: the buckets, tunnels and DNS records the
      # topology and the apps call for (topology.nix, `cloud`).
      cloud = cluster.lib.mkCloud { inherit site topology; };

      # avc, agenix, nomad and friends: `nix develop`, `nix run .#avc`, `nix run .#agenix`.
      inherit (cluster) packages devShells;

      # What .github/workflows/merge-gate.yml builds before anything reaches `main`. The
      # library's boot tests, re-exported, so they run at THIS flake.lock, which is what
      # the nodes run, not at the library's own. Build one at a time (the library's docs, "Testing"); a plain
      # `nix flake check` here evaluates every node too.
      checks.x86_64-linux = {
        inherit (cluster.checks.x86_64-linux) boot-install boot-fallback;

        # One Bedrock site booted by the wordpress kind, with THIS lock's wordpress-nix:
        # the one every site here is built with, whatever the site's own lock says. A
        # wordpress-nix release reaches the sites only once this passes. Drop it if this
        # site runs no WordPress.
        inherit (cluster.checks.x86_64-linux) wordpress-site-smoke;

        # Every project input follows the library's payload flake and brings no
        # nixpkgs of its own (the library's lib/project-inputs.nix): one PHP, one
        # MariaDB, one nixpkgs on the nodes, and a module that matches its package.
        project-inputs-follow = cluster.lib.projectInputs.check {
          pkgs = inputs.nixpkgs.legacyPackages.x86_64-linux;
          lockFile = ./flake.lock;
        };

        # github-repos.json names what this site fetches from GitHub outside flake.lock
        # (a preview's repository, a private submodule). The cluster-ci Worker
        # gives the nodes read access to what that file names, so it is held to the
        # configuration here: `avc ci repos` writes it.
        # app-inputs: the inputs above are the ones apps/*.json declare.
        inherit (site.checks.x86_64-linux) app-inputs github-repos;

        # The boot tests ran on the library's nixpkgs; the nodes build on this flake's
        # (mkCluster takes the site's). They prove the nodes' boot only if those are one source,
        # which `nixpkgs.follows = "cluster/nixpkgs"` above makes them.
        nixpkgs-follows-library =
          inputs.nixpkgs.legacyPackages.x86_64-linux.runCommand "nixpkgs-follows-library" { }
            (
              if inputs.nixpkgs.outPath == cluster.inputs.nixpkgs.outPath then
                "touch $out"
              else
                ''
                  echo "this flake's nixpkgs is not the library's: the boot tests prove a different nixpkgs from the one the nodes build on. Set nixpkgs.follows = \"cluster/nixpkgs\"." >&2
                  exit 1
                ''
            );
      };
    };
}
