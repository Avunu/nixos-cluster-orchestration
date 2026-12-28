# modules/kinds/github-runner.nix — clusterApps.<name>.githubRunner: GitHub Actions
# runners for one repository, the site's own above all, so that its merge gate runs on
# the cluster.
#
#   githubRunner = { repository; runners; labels; cacheGB; builds = { memoryMB; cpuWeight; }; };
#
# nixpkgs' services.github-runners in one container, on whichever node Nomad picks. It
# has no tunnel, no state and no backup: GitHub holds the queue.
#
# ── where a job's work happens ──────────────────────────────────────────────
# A job runs in the container: its shell, git, and Nix's evaluation, which is where the
# memory goes: about 21 GB for one node of a site with 60 apps (measured 2026-12-28), and
# no garbage collector setting made it less. `resources.memoryMB` is for one of those, so
# there is one runner, and jobs take turns. For two at once, run the app on two nodes
# (`nomad.count = 2`), rather than two runners in one container. Nix's builds do not: nixos-containers binds
# the node's store and its Nix daemon's socket into every container, so a build runs on
# the node, in the daemon's sandbox, with the node's caches and its /dev/kvm. What a job
# built is then in that node's store, where the next deploy finds it.
#
# The node's own deploys and previews build as root, without the daemon
# (modules/pull-deploy.nix, modules/ci-agent.nix). So the daemon serves these jobs alone,
# and `builds` bounds it on every node without slowing a deploy: a slice of its own
# beside system.slice and machine.slice, with a small share of the CPU and of the disks
# and a ceiling on memory. A build over the ceiling is killed, and the daemon is not
# (OOMPolicy=continue, Nix's own unit). A node that runs out of memory all the same, as
# when it evaluates its own deploy beside a job, kills a job or a build before an app.
#
# ── what a job is trusted with ──────────────────────────────────────────────
# A workflow of `repository`, from any branch someone can push, runs here. Each runner is a
# systemd dynamic user of its own, with no capability and no way to gain one, and the
# daemon does not trust it: it cannot turn the build sandbox off, add a substituter or
# import an unsigned path. It is given none of the site's secrets but what the workflow
# itself names. The token that registers runners is read by the container's root before a
# job starts, and no job can open it.
#
# It is still a repository's code beside production, in a container with no user
# namespace: a kernel bug, or one in the Nix daemon, is a way out. `userNamespace.enable`
# is refused, since it hides the daemon's socket. Name a repository whose writers may
# deploy this site anyway, which the site's own is, and never a public one.
#
# ── each job starts clean ───────────────────────────────────────────────────
# The runners are ephemeral: one job, then the registration, the checkout and HOME are
# gone, and the unit registers again. What stays is Nix's cache of fetched inputs, per
# runner (a git input's whole history, minutes to fetch), until it passes `cacheGB`.
#
# ── first start ─────────────────────────────────────────────────────────────
#   apps/ci-runner.nix with githubRunner.repository
#   avc secrets provision        # asks for the token, <name>-token
#   -> deploy, then set the repository variable CI_RUNS_ON (docs/reference/kinds.md)
{
  config,
  lib,
  nodeName,
  ...
}:
let
  inherit (lib) mkOption types;
  hostApps = config.clusterApps;
  apps = lib.filterAttrs (_: a: a.githubRunner != null) hostApps;
  tokenFile = "/run/secrets/github-token";
  cacheRoot = "/var/cache/github-runner-nix";

  githubRunnerType = types.submodule {
    options = {
      repository = mkOption {
        type = types.strMatching "[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+";
        example = "acme/cluster";
        description = "The one repository (`owner/name`) whose jobs run here. Anyone who can push a branch to it runs code on the nodes: a private one, and best the site's own.";
      };
      runners = mkOption {
        type = types.ints.positive;
        default = 1;
        description = "How many jobs run at once in the container. They share `resources.memoryMB`, which by default holds one evaluation of a large site.";
      };
      labels = mkOption {
        type = types.nonEmptyListOf (types.strMatching "[A-Za-z0-9_.-]+");
        default = [ "cluster" ];
        description = "What a workflow's `runs-on` names, beside `self-hosted`. None that another of the repository's runners has, or a job lands on either.";
      };
      cacheGB = mkOption {
        type = types.ints.positive;
        default = 20;
        description = "The size of one runner's cache of fetched flake inputs at which it is emptied, before a job.";
      };
      builds = {
        memoryMB = mkOption {
          type = types.ints.positive;
          default = 16384;
          description = "The most memory that all of a node's Nix daemon builds may use together, VM tests included. Not taken from the app's `resources.memoryMB`.";
        };
        cpuWeight = mkOption {
          type = types.ints.between 1 100;
          default = 20;
          description = "The builds' share of a busy node's CPU and disks, against 100 for all the apps and 100 for the system's services.";
        };
      };
    };
  };

  hostNix = config.nix;

  guestModule =
    name: o:
    { pkgs, ... }:
    {
      nix.settings = {
        experimental-features = [
          "nix-command"
          "flakes"
        ];
        # What the node's daemon can build, as a job's `nix config show` tells it.
        inherit (hostNix.settings) system-features;
      };

      services.github-runners.${name} = {
        enable = true;
        url = "https://github.com/${o.repository}";
        inherit tokenFile;
        tokenType = "access";
        # One name per node: GitHub replaces a registration of the same name.
        name = "${name}-${nodeName}";
        count = o.runners;
        extraLabels = o.labels;
        ephemeral = true;
        replace = true;
        extraPackages = with pkgs; [
          curl
          findutils
          gawk
          gnugrep
          gnused
          jq
          zstd
        ];
        serviceOverrides = {
          OOMScoreAdjust = 900;
          CacheDirectory = "github-runner-nix/%N";
          CacheDirectoryMode = "0700";
          # A failed registration (GitHub away, a token just replaced) is tried again.
          Restart = lib.mkForce "always";
          RestartSec = 10;
          # After the unit's own steps: the first of them makes the token file that the
          # others' sandbox hides, and no sandbox starts without it.
          ExecStartPre = lib.mkAfter [
            "${pkgs.writeShellScript "github-runner-cache" ''
              size=$(du -sm "$CACHE_DIRECTORY" | cut -f1)
              if [ "$size" -gt ${toString (o.cacheGB * 1024)} ]; then
                echo "the cache of fetched inputs is $size MB: emptying it"
                find "$CACHE_DIRECTORY" -mindepth 1 -delete
              fi
            ''}"
          ];
        };
        extraEnvironment.NIX_CACHE_HOME = "${cacheRoot}/%N";
      };

      # A deploy that changes the unit leaves the running job alone: the next one starts
      # under the new unit.
      systemd.services = lib.genAttrs (runnerUnits name o) (_: {
        restartIfChanged = false;
      });
    };

  runnerUnits =
    name: o:
    if o.runners == 1 then
      [ "github-runner-${name}" ]
    else
      map (i: "github-runner-${name}-${toString i}") (lib.range 1 o.runners);

  builds = map (a: a.githubRunner.builds) (lib.attrValues apps);
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        {
          options.githubRunner = mkOption {
            type = types.nullOr githubRunnerType;
            default = null;
            description = "GitHub Actions runners for one repository (modules/kinds/github-runner.nix).";
          };

          config = lib.mkIf (config.githubRunner != null) {
            tier = lib.mkDefault "monolith";
            resources = {
              cpu = lib.mkDefault 4000;
              memoryMB = lib.mkDefault 24576;
              # The rest is borrowed: reserved for good, it could keep a lost node's apps from
              # fitting on the others.
              reserveMB = lib.mkDefault 4096;
            };
            # With `nomad.count`, a node each: a second on one node has no container.
            nomad.distinctHosts = lib.mkDefault true;
            # GitHub holds the queue, and a cache is fetched again.
            backup.enable = lib.mkDefault false;
            secrets.github-token = {
              generator = "${name}-token";
              file = "github-token";
            };
            module = guestModule name config.githubRunner;
          };
        }
      )
    );
  };

  config = lib.mkIf (apps != { }) {
    # A token of the operators', to register the runners with.
    cluster.secrets.generators = lib.mapAttrs' (
      name: a:
      lib.nameValuePair "${name}-token" {
        share = true;
        prompts.github-token = {
          description = "${name}: a GitHub token that registers runners (fine-grained, on ${a.githubRunner.repository} alone, read and write Administration)";
          type = "hidden";
          persist = true;
        };
      }
    ) apps;

    # The daemon's builds, on every node, since Nomad may put the app on any. The largest
    # figures, should there be more than one such app.
    systemd.slices.nixbuilds = {
      description = "Builds of the Nix daemon, for the GitHub runners";
      sliceConfig = {
        CPUWeight = lib.foldl' lib.max 1 (map (b: b.cpuWeight) builds);
        IOWeight = lib.foldl' lib.max 1 (map (b: b.cpuWeight) builds);
        MemoryMax = "${toString (lib.foldl' lib.max 1 (map (b: b.memoryMB) builds))}M";
      };
    };
    systemd.services.nix-daemon.serviceConfig = {
      Slice = "nixbuilds.slice";
      OOMScoreAdjust = lib.mkForce 900;
    };

    assertions = lib.concatLists (
      lib.mapAttrsToList (n: a: [
        {
          assertion = !a.userNamespace.enable;
          message = "clusterApps.${n}: the githubRunner kind does not go with userNamespace.enable, which hides the node's Nix daemon from the container: no job could build.";
        }
        {
          assertion = a.preview.slots == 0;
          message = "clusterApps.${n}: the githubRunner kind has no previews (preview.slots must be 0).";
        }
      ]) apps
    );
  };
}
