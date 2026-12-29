# Eval-level check of the consumer interface (lib/mk-cluster.nix), with mkCluster
# called the way a private flake calls it.
#
# `self` here exports NOTHING: mkCluster builds a consumer's machines from its
# arguments, never from the calling flake's outputs.
#
# The second half runs the template's own flake.nix `outputs` function, so the
# template cannot drift from the interface it documents. The template does not opt
# out of boot security, and must not evaluate until a site has done that work
# (modules/boot-security.nix): the wrapper below opts out only to check the rest, and
# the last check here proves the template's own refusal.
#
# Run: nix build .#checks.<system>.mk-cluster
{
  pkgs,
  lib,
  mkCluster,
  mkOpsIndex,
}:
let
  topology = import ./fixtures/topology.nix;

  privatePayload = pkgs.runCommand "private-marker" { } "touch $out";
  dashboards = pkgs.writeTextDir "custom.json" "{}";

  # What `inputs` looks like in a consumer flake.
  consumerInputs = {
    private-flake.marker = privatePayload;
    frappe-nix = {
      marker = "the consumer's frappe-nix";
    };
  };

  # An app file that fails to evaluate unless the consumer's input reached it.
  appsDir = ./fixtures/mk-cluster/apps;

  site = mkCluster {
    self = {
      inputs = { };
      outPath = ./fixtures;
    };
    inputs = consumerInputs;
    directory = toString ./fixtures/mk-cluster; # see tests/fixtures/default.nix
    inherit topology appsDir;
    meta = {
      name = "consumer";
      domain = "example.org";
    };
    masterIdentities = import ./fixtures/master-identities.nix;
    admins = [ "ssh-ed25519 AAAA-consumer-test-key" ];
    hostsDir = ./fixtures/mk-cluster/hosts;
    grafanaDashboards = dashboards;
    extraModules = [ { environment.etc."consumer-extra-module".text = "yes"; } ];
  };

  node1 = site.nixosConfigurations.node1;
  node2 = site.nixosConfigurations.node2;
  c = node1.config;
  args = node1._module.specialArgs;

  bare = mkCluster {
    self = {
      inputs = { };
      outPath = ./fixtures;
    };
    directory = toString ./fixtures/mk-cluster; # see tests/fixtures/default.nix
    inherit topology;
    meta.name = "bare";
    masterIdentities = import ./fixtures/master-identities.nix;
    admins = [ "ssh-ed25519 AAAA-consumer-test-key" ];
  };

  # A site with the cluster-ci Worker: its nodes read GitHub through it
  # (modules/github-access.nix).
  withWorker = mkCluster {
    self = {
      inputs = { };
      outPath = ./fixtures;
    };
    directory = toString ./fixtures/mk-cluster; # see tests/fixtures/default.nix
    topology = topology // {
      ci.url = "https://cluster-ci.example.org/";
    };
    meta.name = "with-worker";
    masterIdentities = import ./fixtures/master-identities.nix;
    admins = [ "ssh-ed25519 AAAA-consumer-test-key" ];
    extraModules = [ { cluster.github.repositories = [ "customer/private-addons" ]; } ];
  };
  w = withWorker.nixosConfigurations.node1.config;

  # Apps whose source repositories are in their JSON (lib/app-sources.nix).
  shopPackage = pkgs.runCommand "shop" { } "touch $out";
  benchPackage = pkgs.runCommand "bench" { } "touch $out";
  sourced = mkCluster {
    self = {
      inputs = { };
      outPath = ./fixtures;
    };
    inputs = {
      odoo-shop.packages.x86_64-linux.default = shopPackage;
      bench-acme.packages.x86_64-linux.default = benchPackage;
    };
    directory = toString ./fixtures/mk-cluster; # see tests/fixtures/default.nix
    inherit topology;
    meta.name = "sourced";
    masterIdentities = import ./fixtures/master-identities.nix;
    admins = [ "ssh-ed25519 AAAA-consumer-test-key" ];
    appsDir = ./fixtures/app-sources;
  };
  sourcedApps = sourced.nixosConfigurations.node1.config.clusterApps;

  # The template's own flake outputs, over a stand-in for the library input.
  mkTemplate = mkTemplateWith { };
  mkTemplateWith =
    {
      libraryNixpkgs ? "/nix/store/00000000000000000000000000000000-source",
    }:
    wrapTopology:
    (import ../templates/cluster/flake.nix).outputs {
      self = {
        inputs = { };
        outPath = ../templates/cluster;
      };
      nixpkgs = {
        outPath = "/nix/store/00000000000000000000000000000000-source";
        legacyPackages.x86_64-linux = pkgs;
      };
      cluster = {
        # Stand-ins: the template only re-exports these.
        checks.x86_64-linux = {
          boot-install = "the library's boot-install";
          boot-fallback = "the library's boot-fallback";
          wordpress-site-smoke = "the library's wordpress-site-smoke";
          boot-closure = "not re-exported";
        };
        inputs.nixpkgs.outPath = libraryNixpkgs;
        lib = {
          inherit mkOpsIndex;
          inherit (import ../lib { inherit lib; }) projectInputs;
          # The template's `directory = ./.` is its flake's root in real use, and a
          # path below this flake's root here (see tests/fixtures/default.nix).
          mkCluster =
            args:
            mkCluster (
              args
              // {
                directory = toString args.directory;
                topology = wrapTopology args.topology;
              }
            );
        };
        packages = { };
        devShells = { };
      };
    };
  template = mkTemplate (
    t:
    lib.recursiveUpdate t {
      nodes.node1.insecurePlaintextBoot = "mk-cluster test wrapper";
      insecureFleetKeysOnPlaintextDisk = "mk-cluster test wrapper";
      # The template ships REPLACE-ME, which modules/backup.nix refuses (see the last check).
      backup.repoSalt = "mk-cluster-test-wrapper-salt";
    }
  );
  templateNode = template.nixosConfigurations.node1;

  # As shipped. See the last check.
  shippedTemplateNode = (mkTemplate (t: t)).nixosConfigurations.node1;
  shippedFailedAssertions = map (a: a.message) (
    lib.filter (a: !a.assertion) shippedTemplateNode.config.assertions
  );

  checks = [
    {
      # app25 and app389 hash to the same 16-bit identifier, b34f.
      name = "two apps whose derived IPv6 identifiers collide are refused, and two that don't are not";
      ok =
        let
          net = import ../lib/net.nix { inherit lib; };
          failing = names: lib.filter (x: !x.assertion) (net.guaAssertions names);
        in
        net.gua6Iid "app25" == net.gua6Iid "app389"
        && lib.any (x: lib.hasInfix "collide (b34f)" x.message) (failing [
          "app25"
          "app389"
        ])
        &&
          failing [
            "app25"
            "app26"
          ] == [ ];
    }
    {
      name = "every node runs the whole of it: no service is one tagged node's";
      ok =
        c.systemd.services ? juicefs-format
        && c.systemd.services ? nomad-bootstrap
        && c.services.prometheus.enable
        && node2.config.systemd.services ? juicefs-format
        && node2.config.services.haproxy.enable;
    }
    {
      name = "meta.name reaches the modules";
      ok = args.clusterSite.name == "consumer" && c.cluster.alerting.clusterName == "consumer";
    }
    {
      name = "the consumer's master identities are what agenix-rekey encrypts to";
      ok =
        map (i: i.pubkey) c.age.rekey.masterIdentities
        == map (i: i.pubkey) (import ./fixtures/master-identities.nix)
        && c.age.rekey.storageMode == "local";
    }
    {
      name = "the consumer's directory holds its secrets, each machine's under its own name";
      ok =
        c.cluster.secrets.directory == toString ./fixtures/mk-cluster
        && c.cluster.secrets.machine == "node1"
        && node2.config.cluster.secrets.machine == "node2"
        &&
          toString c.age.rekey.localStorageDir == toString ./fixtures/mk-cluster + "/secrets/rekeyed/node1";
    }
    {
      name = "mkCluster returns what a site's flake exports: the machines, agenix-rekey's apps, the generators";
      ok =
        site ? machineModules
        && site.agenix-rekey.x86_64-linux ? rekey
        && site.agenix-rekey.x86_64-linux ? edit-view
        && site.secrets.node1.generators ? nomad-tls
        &&
          site.secrets.node1.generators.nomad-tls.files."agent.key".storedAs
          == "secrets/per-machine/node1/nomad-tls/agent.key.age";
    }
    {
      # One installer per node, each nixos-install-helper's `deploy` for the site's own
      # system of that name, and nothing of the installer a cluster does not use.
      name = "mkCluster returns an installer per node: its deploy app, for the node's own system, with avc's step as its hook";
      ok =
        let
          apps = site.apps.x86_64-linux;
          installer = site.installers.node1;
          program = builtins.unsafeDiscardStringContext apps.install-node1.program;
          hook = installer.apps.x86_64-linux.deploy.program;
        in
        lib.attrNames apps == map (n: "install-${n}") (lib.attrNames topology.nodes)
        && lib.all (a: a.type == "app") (lib.attrValues apps)
        && lib.hasSuffix "/bin/deploy" program
        && hook == apps.install-node1.program
        # No ISO, no questionnaire: a node is installed over the network, from its topology.
        && !(installer.packages.x86_64-linux ? installerIso)
        && !(installer.packages.x86_64-linux ? guidedIso)
        && !(installer.apps.x86_64-linux ? configure)
        && installer.resolvedRoots == [ ]
        && installer.checks.x86_64-linux == { };
    }
    {
      name = "admins reach root and admin";
      ok =
        c.users.users.root.openssh.authorizedKeys.keys == [ "ssh-ed25519 AAAA-consumer-test-key" ]
        && c.users.users.admin.openssh.authorizedKeys.keys == [ "ssh-ed25519 AAAA-consumer-test-key" ];
    }
    {
      name = "inputs: a consumer input reaches app files, and `self` is the consumer's";
      ok =
        c.clusterApps.probe.resources.memoryMB == 256
        && args.inputs ? private-flake
        && args.inputs.self.outPath == ./fixtures;
    }
    {
      name = "inputs: the consumer's payload flake wins";
      ok = args.inputs.frappe-nix.marker or null == "the consumer's frappe-nix";
    }
    {
      name = "inputs: the library's payload flakes fill in what the consumer did not set";
      ok =
        args.inputs ? wordpress-nix
        && args.inputs ? odoo-nix
        && bare.nixosConfigurations.node1._module.specialArgs.inputs.frappe-nix ? nixosModules;
    }
    {
      name = "hostsDir: a node's file is imported, and a missing one is fine";
      ok =
        c.environment.etc ? "consumer-host-node1"
        && !(node2.config.environment.etc ? "consumer-host-node1");
    }
    {
      name = "extraModules reach every machine";
      ok =
        c.environment.etc ? "consumer-extra-module"
        && node2.config.environment.etc ? "consumer-extra-module";
    }
    # A worker that is no Nomad server registers no jobs, so nothing a job names reaches
    # its closure that way: the runner has to be there for itself. And a job that named a
    # store path would change with every bash or systemd in nixpkgs, and re-registering
    # it restarts the app (lib/nomad.nix appRunner).
    {
      name = "every node, a Nomad server or not, has the app runner, and a job names it by a path no package bump changes";
      ok =
        let
          hasRunner =
            n:
            lib.any (p: (p.meta.mainProgram or null) == "cluster-app-run") n.config.environment.systemPackages;
          spec = n: n.config.system.build.nomadJobSpecs.probe;
          task = (lib.head (spec node1).Job.TaskGroups).Tasks;
          json = n: builtins.unsafeDiscardStringContext (builtins.toJSON (spec n));
        in
        !(lib.elem "nomad-server" topology.nodes.node2.tags)
        && hasRunner node1
        && hasRunner node2
        &&
          map (t: t.Config) task == [
            {
              command = "/run/current-system/sw/bin/cluster-app-run";
              args = [ "probe" ];
            }
          ]
        && !(lib.hasInfix "/nix/store/" (json node1))
        && json node1 == json node2;
    }
    # One supervisor (lib/mk-app-container.nix): a failed container is the runner's exit,
    # and Nomad's policies, written down, decide. This overrides nixos-containers' own
    # unit, so a nixpkgs bump that moves it shows here.
    {
      name = "container@ restarts only for a guest reboot, and a job says how Nomad restarts, reschedules and updates it";
      ok =
        let
          unit = c.systemd.services."container@probe".serviceConfig;
          group = n: lib.head (n.config.system.build.nomadJobSpecs.probe.Job.TaskGroups);
          stateless = group node1;
          stateful = group (
            node1.extendModules {
              modules = [ { clusterApps.probe.localState."/var/lib/probe" = "/state/clients/probe"; } ];
            }
          );
          s = x: x * 1000000000;
        in
        unit.Restart == "no"
        && unit.RestartMode == "direct"
        # Beside it, and still the app's own limit (R8).
        && unit.MemoryMax == "256M"
        && unit.RestartForceExitStatus == "133"
        && unit.SuccessExitStatus == "133"
        &&
          stateless.RestartPolicy == {
            Attempts = 2;
            Interval = s 1800;
            Delay = s 15;
            Mode = "fail";
          }
        # Not "delay": a start refused where it is (its state elsewhere) has to move.
        && stateful.RestartPolicy.Mode == "fail"
        && stateful.RestartPolicy.Delay > s (import ../lib/nomad.nix).stopOnClientAfterSeconds
        && stateful.ReschedulePolicy.Unlimited
        && stateless.Update.HealthCheck == "task_states"
        && stateless.Update.ProgressDeadline > stateless.Update.HealthyDeadline
        && stateless.Update.MaxParallel == 1;
    }
    {
      name = "grafanaDashboards overrides the default";
      ok = args.clusterSite.grafanaDashboards == dashboards;
    }
    {
      name = "with no appsDir or hostsDir the catalogue is empty and the node still evaluates";
      ok = bare.nixosConfigurations.node1.config.clusterApps == { };
    }
    {
      name = "the operations index reads the consumer's topology and apps";
      ok =
        let
          index = mkOpsIndex { inherit site topology; };
        in
        index.reference == "node1"
        && index.flakeUrl == topology.deploy.flakeUrl
        && index.apps ? probe
        # `avc node connect` finds the operator's key by these.
        &&
          index.nodes.node1.sshKeys
          == site.nixosConfigurations.node1.config.users.users.root.openssh.authorizedKeys.keys
        && index.nodes.node1.sshKeys != [ ];
    }
    {
      name = "the template's flake evaluates, and enable = false leaves its example app out";
      ok =
        templateNode.config.clusterApps == { }
        && template ? agenix-rekey
        && template ? clusterSecrets
        && template ? opsIndex
        # `avc boot install node1` runs this.
        && template.apps.x86_64-linux ? install-node1;
    }
    # .github/workflows/merge-gate.yml builds these at the site's own lock (WS17).
    {
      name = "the template re-exports the library's boot-install, boot-fallback and wordpress-site-smoke, and holds nixpkgs and its projects to the library's";
      ok =
        let
          checks = template.checks.x86_64-linux;
          diverged =
            ((mkTemplateWith { libraryNixpkgs = "/nix/store/11111111111111111111111111111111-source"; }) (t: t))
            .checks.x86_64-linux.nixpkgs-follows-library;
        in
        lib.attrNames checks == [
          "app-inputs"
          "boot-fallback"
          "boot-install"
          "github-repos"
          "nixpkgs-follows-library"
          "project-inputs-follow"
          "wordpress-site-smoke"
        ]
        && checks.boot-install == "the library's boot-install"
        && checks.boot-fallback == "the library's boot-fallback"
        && checks.wordpress-site-smoke == "the library's wordpress-site-smoke"
        # The template has no lock: nothing to hold to anything.
        && checks.project-inputs-follow.buildCommand == "touch $out"
        && checks.nixpkgs-follows-library.buildCommand == "touch $out"
        && lib.hasInfix "exit 1" diverged.buildCommand;
    }
    # A site's project inputs, read from its flake.lock (lib/project-inputs.nix).
    {
      name = "project-inputs-follow: a project must follow the library's payload flake and bring no nixpkgs of its own";
      ok =
        let
          pi = (import ../lib { inherit lib; }).projectInputs;
          node = inputs: {
            inherit inputs;
            locked.rev = "0";
            original.ref = "main";
          };
          lockWith = nodes: {
            root = "root";
            version = 7;
            nodes = {
              root.inputs = {
                cluster = "cluster";
                nixpkgs = [
                  "cluster"
                  "nixpkgs"
                ];
                site-good = "site-good";
              }
              // lib.mapAttrs (n: _: n) nodes;
              cluster = node {
                nixpkgs = "nixpkgs";
                wordpress-nix = "wordpress-nix";
              };
              nixpkgs = node { };
              wordpress-nix = node {
                nixpkgs = [
                  "cluster"
                  "nixpkgs"
                ];
              };
              # As the template's comment writes it.
              site-good = node {
                wordpress-nix = [
                  "cluster"
                  "wordpress-nix"
                ];
              };
            }
            // nodes;
          };
          found = nodes: pi.problems (lockWith nodes);
          own = found {
            site-own = node { wordpress-nix = "wordpress-nix_2"; };
            wordpress-nix_2 = node {
              nixpkgs = [
                "cluster"
                "nixpkgs"
              ];
            };
          };
          ownNixpkgs = found {
            erp = node {
              frappe-nix = [
                "cluster"
                "frappe-nix"
              ];
              # Two levels down, through an input that is the project's own.
              helper = "helper";
            };
            helper = node { nixpkgs = "nixpkgs_2"; };
            nixpkgs_2 = node { };
          };
          # Not a project: it takes no payload flake, whatever else it brings.
          tool = found {
            tool = node { nixpkgs = "nixpkgs_3"; };
            nixpkgs_3 = node { };
          };
          lockFile = pkgs.writeText "flake.lock" (
            builtins.toJSON (lockWith {
              site-own = node { wordpress-nix = "wordpress-nix"; };
            })
          );
        in
        found { } == [ ]
        && lib.length own == 1
        && lib.hasInfix "site-own: its wordpress-nix is its own" (lib.head own)
        && lib.length ownNixpkgs == 1
        && lib.hasInfix "erp: it brings a nixpkgs of its own (flake.lock node nixpkgs_2)" (
          lib.head ownNixpkgs
        )
        && tool == [ ]
        && lib.hasInfix "exit 1" (pi.check { inherit pkgs lockFile; }).buildCommand
        &&
          (pi.check {
            inherit pkgs;
            lockFile = ./fixtures/no-such-lock;
          }).buildCommand == "touch $out";
    }
    # What the nodes may read at GitHub besides the lock's inputs (lib/github-repos.nix).
    {
      name = "github-repos.json is held to what the site fetches outside its lock: absent for nothing, refused when it differs";
      ok =
        let
          gh = (import ../lib { inherit lib; }).githubRepos;
          check =
            directory: repos:
            (gh.check {
              inherit pkgs directory repos;
            }).buildCommand;
          listed = pkgs.writeTextDir "github-repos.json" (
            builtins.toJSON [
              "customer/content"
              "acme/addons"
            ]
          );
        in
        site.githubRepos == [ ]
        && site.checks.x86_64-linux.github-repos.buildCommand == "touch $out"
        && template.checks.x86_64-linux.github-repos.buildCommand == "touch $out"
        && lib.hasInfix "avc ci repos" (check ./fixtures/mk-cluster [ "customer/content" ])
        && lib.hasInfix "exit 1" (check ./fixtures/mk-cluster [ "customer/content" ])
        # Order is not part of it; one name more or less is.
        &&
          check listed [
            "acme/addons"
            "customer/content"
          ] == "touch $out"
        && lib.hasInfix "exit 1" (check listed [ "acme/addons" ])
        && lib.hasInfix "exit 1" (
          check listed [
            "acme/addons"
            "customer/content"
            "customer/more"
          ]
        );
    }
    # An app's source repository, in its JSON (lib/app-sources.nix).
    {
      name = "apps/*.json declare flake inputs: once for a shared one, none for an app that is off, following what the kind's payload takes";
      ok =
        sourced.appInputs == lib.concatStringsSep "\n" [
          "    bench-acme = {"
          "      url = \"git+https://github.com/acme/bench.git?ref=main&submodules=1\";"
          "      inputs.frappe-nix.follows = \"cluster/frappe-nix\";"
          "      inputs.nixpkgs.follows = \"nixpkgs\";"
          "    };"
          ""
          "    odoo-shop = {"
          "      url = \"git+https://github.com/acme/shop.git?ref=main&submodules=1\";"
          "      inputs.nixpkgs.follows = \"nixpkgs\";"
          "      inputs.odoo-nix.follows = \"cluster/odoo-nix\";"
          "    };"
          ""
        ]
        && site.appInputs == ""
        && bare.appInputs == "";
    }
    {
      name = "an app's package and preview settings follow from its source, and a .nix beside the JSON adds to the app and overrides them";
      ok =
        let
          a = sourcedApps;
        in
        a.odoo-shop.odoo.package == shopPackage
        && a.odoo-shop.preview.input == "odoo-shop"
        && a.odoo-shop.preview.repo == "acme/shop"
        &&
          a.odoo-shop.preview.inputUrl
          == "git+https://github.com/acme/shop.git?ref={ref}&rev={rev}&submodules=1"
        && a.odoo-shop.preview.healthPath == "/from-nix"
        # The one that names the shared input without its url.
        && a.frappe-acme.frappe.package == benchPackage
        && a.frappe-acme-old.frappe.package == benchPackage
        && a.frappe-acme-old.preview.repo == "acme/bench";
    }
    {
      name = "an app in two files is one app: a preview slot has both files' settings, and either file's enable = false switches it off";
      ok =
        sourcedApps ? odoo-shop-pv2
        && !(sourcedApps ? odoo-shop-pv3)
        && sourcedApps.odoo-shop-pv1.odoo.hostname == "shop.example.com"
        && sourcedApps.odoo-shop-pv1.preview.healthPath == "/from-nix"
        && sourcedApps.odoo-shop-pv1.preview.of == "odoo-shop"
        && !(sourcedApps ? odoo-off)
        && !(sourcedApps ? odoo-half);
    }
    {
      name = "flake.nix is held to the inputs apps/*.json declare, between its markers";
      ok =
        let
          as = (import ../lib { inherit lib; }).appSources;
          check =
            text: dir:
            (as.check {
              inherit pkgs;
              directory = pkgs.writeTextDir "flake.nix" text;
              appsDir = dir;
            }).buildCommand;
          flake =
            block: "{\n  inputs = {\n    # BEGIN app inputs (x)\n${block}    # END app inputs\n  };\n}\n";
          good = flake sourced.appInputs;
          dir = ./fixtures/app-sources;
          none = ./fixtures/mk-cluster/apps;
        in
        check good dir == "touch $out"
        && lib.hasInfix "avc app inputs" (check (flake "") dir)
        && lib.hasInfix "exit 1" (check (lib.replaceStrings [ "ref=main" ] [ "ref=dev" ] good) dir)
        && lib.hasInfix "exit 1" (check "{ }" dir)
        # Nothing declared: no markers needed, and nothing may be left between them.
        && check "{ }" none == "touch $out"
        && check (flake "") none == "touch $out"
        && lib.hasInfix "exit 1" (check good none)
        && template.checks.x86_64-linux.app-inputs.buildCommand == "touch $out"
        && template.appInputs == "";
    }
    {
      name = "a source that cannot be an input is refused: an unknown key, a bad name, no kind to follow, two apps that disagree";
      ok =
        let
          as = (import ../lib { inherit lib; }).appSources;
          refused = app: !(builtins.tryEval (builtins.deepSeq (as.sourceOf "x" app) true)).success;
          src = source: {
            inherit source;
            odoo = { };
          };
          url = "github:acme/shop";
          disagree = as.render ./fixtures/app-sources-conflict;
        in
        !(refused (src {
          inherit url;
        }))
        && refused (src {
          inherit url;
          ref = "main";
        })
        && refused (src {
          inherit url;
          input = "no spaces";
        })
        && refused (src {
          inherit url;
          input = "cluster";
        })
        && refused { source = { inherit url; }; }
        && !(refused {
          source = {
            inherit url;
            follows = { };
          };
        })
        && as.previewUrl "github:acme/shop/main" == null
        && as.previewUrl "github:acme/shop?dir=nix" == "github:acme/shop/{rev}?dir=nix"
        && !(builtins.tryEval disagree).success;
    }
    {
      name = "with ci.url a node asks the Worker for its GitHub tokens: on a timer and before each pull, never as part of boot";
      ok =
        let
          svc = w.systemd.services.cluster-github-token;
          timer = w.systemd.timers.cluster-github-token;
          up = w.systemd.services.cluster-upgrade;
          helper = (lib.head w.programs.git.config).credential."https://github.com";
        in
        w.cluster.github.enable
        && svc.environment.GITHUB_ACCESS_URL == "https://cluster-ci.example.org/agent/token"
        && svc.serviceConfig.LoadCredential == [ "token:/run/secrets/per-machine/node1/ci/token" ]
        # A oneshot nothing at boot waits for, and that systemd never holds a start job
        # of: no Restart=, and a bound on how long one run may take.
        && svc.serviceConfig.Type == "oneshot"
        && !(svc.serviceConfig ? Restart)
        && svc.serviceConfig ? TimeoutStartSec
        && svc.wantedBy == [ ]
        && svc.requiredBy == [ ]
        && timer.wantedBy == [ "timers.target" ]
        # Wanted, so a Worker that is away does not stop a pull; after, so the pull
        # reads what the refresh wrote.
        && lib.elem "cluster-github-token.service" up.wants
        && lib.elem "cluster-github-token.service" up.after
        && !(lib.elem "cluster-github-token.service" (up.requires or [ ]))
        && lib.hasInfix "!include /run/cluster-github/nix.conf" w.nix.extraOptions
        && helper.useHttpPath
        && lib.hasSuffix " credential" helper.helper
        && withWorker.githubRepos == [ "customer/private-addons" ]
        &&
          (mkOpsIndex {
            site = withWorker;
            inherit topology;
          }).githubRepos == [ "customer/private-addons" ];
    }
    {
      name = "the App's key is the operators' and the Worker's: no node is given it, and no node holds a GitHub token of its own";
      ok =
        let
          gens = w.cluster.secrets.generators;
          app = gens.github-app.files;
        in
        !app.private-key.deploy
        && !app.webhook-secret.deploy
        && !app.app-id.secret
        && !(lib.any (f: f.generator == "github-app") w.cluster.secrets.deployed)
        && !(gens ? github-token)
        && !(c.cluster.secrets.generators ? github-token)
        && !(w.nix.settings ? netrc-file)
        && !(lib.any (lib.hasInfix "netrc") w.systemd.tmpfiles.rules);
    }
    {
      name = "without ci.url a node has no tokens and nothing that asks for them: public repositories only";
      ok =
        !c.cluster.github.enable
        && !(c.systemd.services ? cluster-github-token)
        && !(c.systemd.timers ? cluster-github-token)
        && !(lib.hasInfix "!include" c.nix.extraOptions)
        && !(c.nix.settings ? netrc-file)
        && !(c.cluster.secrets.generators ? github-app)
        && !(lib.elem "cluster-github-token.service" c.systemd.services.cluster-upgrade.wants);
    }
    {
      name = "a github.com URL is its repository, over https, ssh or git's scp form, and nothing else is";
      ok =
        let
          inherit ((import ../lib { inherit lib; }).githubRepos) repoOf;
        in
        repoOf "https://github.com/acme/shop.git" == "acme/shop"
        && repoOf "https://github.com/Acme/shop" == "Acme/shop"
        && repoOf "git+https://github.com/acme/shop.git?ref=main&submodules=1" == "acme/shop"
        && repoOf "ssh://git@github.com/acme/shop.git" == "acme/shop"
        && repoOf "git@github.com:acme/shop.git" == "acme/shop"
        && repoOf "github:acme/shop" == "acme/shop"
        && repoOf "github:acme/shop/release?dir=nix" == "acme/shop"
        && repoOf "github:acme/shop?host=git.example.net" == null
        && repoOf "https://git.example.net/demo/site.git" == null
        && repoOf "https://github.com.example.net/acme/shop.git" == null
        && repoOf "https://example.net/github.com/acme/shop" == null
        && repoOf "https://github.com/acme" == null
        && repoOf "" == null;
    }
    {
      name = "the template, without the wrapper's opt-out, fails closed and names the opt-out";
      ok =
        !(builtins.tryEval shippedTemplateNode.config.system.build.toplevel.drvPath).success
        && lib.any (lib.hasInfix "insecurePlaintextBoot") shippedFailedAssertions;
    }
    {
      name = "the template's placeholder backup salt is refused, and the wrapper's own salt is not";
      ok =
        lib.any (lib.hasInfix "topology.backup.repoSalt") shippedFailedAssertions
        && !lib.any (lib.hasInfix "topology.backup.repoSalt") (
          map (a: a.message) (lib.filter (a: !a.assertion) templateNode.config.assertions)
        );
    }
  ];

  failed = lib.filter (x: !x.ok) checks;
in
# Forcing the toplevels' drvPaths is what proves the sites evaluate through their
# assertions, which fire there. Discarding the context keeps this an eval-level
# check: nothing is built.
pkgs.runCommand "mk-cluster-checks"
  {
    toplevels = map builtins.unsafeDiscardStringContext [
      node1.config.system.build.toplevel.drvPath
      bare.nixosConfigurations.node1.config.system.build.toplevel.drvPath
      templateNode.config.system.build.toplevel.drvPath
    ];
  }
  (
    if failed == [ ] then
      ''
        echo "${toString (builtins.length checks)} mkCluster checks passed"
        touch $out
      ''
    else
      ''
        echo "FAILED:" >&2
        ${lib.concatMapStringsSep "\n" (x: ''echo "  - ${x.name}" >&2'') failed}
        exit 1
      ''
  )
