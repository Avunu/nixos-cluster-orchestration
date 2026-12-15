# modules/ci-agent.nix — this node's half of the pipeline: deploys the moment the site's
# branch moves, and a preview per pull request of an app's project.
#
# The other half is the cluster-ci Worker (workers/cluster-ci), a GitHub App's endpoint.
# A node accepts nothing inbound, so the agent (modules/ci-agent.py) asks the Worker,
# with a token of this node's own, and the Worker holds the request until it has
# something to say. `topology.ci.url` turns it on, on every node.
#
#   deploy    GitHub tells the Worker of a push to the branch `deploy.flakeUrl` names,
#             the Worker answers every node's held request, and each starts
#             cluster-upgrade.service: the same tick, with every gate it has
#             (modules/pull-deploy.nix), minutes sooner. The timer stays, for a
#             push the Worker never heard of.
#
#   preview   `preview.slots` on an app declares that many more containers,
#             `<app>-pv<k>` (modules/apps.nix), dormant like every container and with
#             everything the host decides about one fixed at evaluation. Every node
#             offers its slots, and the Worker gives a pull request to the node with the
#             fewest previews. That node's agent builds this site's flake with the app's
#             project input at the pull request's commit, for one slot's guest; gives
#             the slot a ZFS clone of the node's copy of the app's state, the live one
#             or a replica at most a minute behind it (modules/app-state.nix), and a
#             JuiceFS clone of the app's files; and starts it, whose own units migrate
#             the copy. The Worker made the preview's tunnel and hostname, and writes
#             the result on the pull request.
#
# What a preview is trusted with: the app's own secrets and a copy of its data, like the
# app. It runs a branch of the app's repository, which takes write access to push; the
# Worker gives a fork nothing. Its outgoing mail and scheduled jobs are off
# (modules/kinds/). It is still production's data on a hostname of its own: keep the
# preview zone behind Cloudflare Access if the app's own sign-in is not enough.
#
# A preview stays on the node that seeded it: its copy is a clone on that node's disks,
# and is not replicated. Not a Nomad job: a slot is started by the agent, as root, and
# the fence and the registrar read `cluster.nomadApps`, which leaves slots out.
{
  config,
  lib,
  pkgs,
  topology,
  node,
  nodeName,
  clusterLib,
  ...
}:
let
  url = topology.ci.url or null;
  enabled = url != null;
  apps = config.clusterApps;

  previewed = lib.filterAttrs (_: a: a.preview.slots > 0) apps;
  slotsOf = name: lib.filterAttrs (_: a: a.preview.of == name) apps;

  agentConfig = {
    node = nodeName;
    host = node.hostName;
    url = "${lib.removeSuffix "/" (toString url)}/agent/sync";
    flake = topology.deploy.flakeUrl;
    stateMount = "/state";
    cloneRoot = "/state-preview";
    # What a built preview is pushed with, when the site has a binary cache
    # (modules/kinds/niks3.nix, or the deprecated attic.nix).
    cachePush = config.cluster.cache.pushCommand or null;
    # Started, and waited for, before a preview is built: the build fetches the site
    # and the pull request's commit with this node's GitHub tokens
    # (modules/github-access.nix), which last an hour.
    tokenUnit = "cluster-github-token.service";
    apps = lib.mapAttrs (name: a: {
      inherit (a.preview) repo input healthPath;
      # The app's JuiceFS volume, where a slot's copy of its files is made: mounted
      # only while something needs it (modules/storage-juicefs.nix).
      volume =
        if a.juicefsPaths == { } then
          null
        else
          let
            v = clusterLib.juicefs.appVolume topology.objectStorage a.juicefsVolume;
          in
          {
            mount = v.mountPoint;
            unit = "juicefs-mount${v.suffix}.service";
          };
      inputUrl =
        if a.preview.inputUrl != null then a.preview.inputUrl else "github:${a.preview.repo}/{rev}";
      slots = lib.mapAttrsToList (slot: s: {
        name = slot;
        inherit (s.preview) origin;
      }) (slotsOf name);
    }) previewed;
  };

  agent = pkgs.writeScript "cluster-ci-agent" (
    "#!${pkgs.python3}/bin/python3\n" + builtins.readFile ./ci-agent.py
  );
in
{
  options.cluster.ci.enable = lib.mkOption {
    type = lib.types.bool;
    readOnly = true;
    default = enabled;
    description = "Whether this node's agent talks to the cluster-ci Worker (topology.ci.url).";
  };

  config = lib.mkMerge [
    {
      assertions = lib.concatLists (
        lib.mapAttrsToList (n: a: [
          {
            assertion = enabled;
            message = "clusterApps.${n}: preview.slots needs topology.ci.url, the cluster-ci Worker that says which pull requests want a preview.";
          }
          {
            assertion = a.preview.input != null && a.preview.repo != null;
            message = "clusterApps.${n}: preview.slots needs preview.input, the site flake's input this app's package comes from, and preview.repo, that input's GitHub repository (\"OWNER/name\").";
          }
          {
            assertion = a.preview.origin != null;
            message = "clusterApps.${n}: this app's kind has no previews. The odoo and frappe kinds do.";
          }
          {
            assertion = config.cluster.state.enable or false;
            message = "clusterApps.${n}: preview.slots needs cluster.state (modules/app-state.nix): a preview's database is a clone of the app's dataset.";
          }
        ]) previewed
      );
    }

    {
      # A preview is built from the pull request's commit of `preview.repo`: the
      # Worker gives the nodes read access to it (lib/github-repos.nix).
      cluster.github.repositories = lib.concatLists (
        lib.mapAttrsToList (_: a: lib.optional (a.preview.repo != null) a.preview.repo) previewed
      );
    }

    (lib.mkIf enabled {
      # Its token is the `ci` generator, with every node's own in modules/vars.nix.
      systemd.tmpfiles.rules = [
        "d /run/cluster-preview 0700 root root -"
        "d ${agentConfig.cloneRoot} 0755 root root -"
      ];

      systemd.services.cluster-ci-agent = {
        description = "Deploys and previews, as the cluster-ci Worker asks";
        wantedBy = [ "multi-user.target" ];
        wants = [ "network-online.target" ];
        after = [
          "network-online.target"
          "nix-daemon.service"
        ];
        path = [
          config.nix.package
          config.systemd.package
          config.boot.zfs.package
          pkgs.nixos-container
          pkgs.juicefs
          pkgs.git
          pkgs.util-linux
          pkgs.coreutils
        ];
        environment = {
          CI_CONFIG = pkgs.writeText "cluster-ci-agent.json" (builtins.toJSON agentConfig);
          STATE_DIR = "/var/lib/cluster-ci";
          RUN_DIR = "/run/cluster-preview";
          METRICS_DIR = "/var/lib/prometheus-node-exporter-text";
        };
        serviceConfig = {
          ExecStart = agent;
          LoadCredential = [ "token:${config.cluster.secrets.generators.ci.files.token.path}" ];
          StateDirectory = "cluster-ci";
          StateDirectoryMode = "0700";
          # The Worker being away is a wait, not a failure; a crash is restarted.
          Restart = "always";
          RestartSec = 10;
        };
        # It starts the switch that may change it (cluster-upgrade, not as a child), and a
        # restart only costs the build it was in the middle of.
        startLimitIntervalSec = 0;
      };
    })
  ];
}
