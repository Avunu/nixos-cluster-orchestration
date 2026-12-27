# modules/kinds/autocraft.nix — clusterApps.<name>.autocraft: an AutoCraft server.
#
#   autocraft = { hostname; homeOwner; operators; trackedRepos; defaultSwitches;
#                 repoSwitches; pipeline; mention; settings; package; jev;
#                 pods = { enable; cpus; memoryMB; workspaceSlots; };
#                 repoStatus = { hostname; repos; firstPartyOwners; categories;
#                                intervalMinutes; settings; }; };
#
# A Tier-0 monolith: autocraft-nix's services.autocraft (the dashboard, which also takes
# the GitHub webhooks, the pipeline runner and the periodic sync) over one SQLite
# database, in one container on whichever node Nomad picks. autocraft-nix builds the
# server from its pinned upstream commit, so the app takes no package from a project
# flake; `package` is only there to replace it (the tests' stand-in).
#
# AutoCraft triages and reviews a GitHub organization's issues and pull requests. Model
# calls do not run here: the server queues them for Task Runners on its operators'
# machines (autocraft-nix's nixosModules.task-runner). The switches default to review only, so
# nothing pushes or merges.
#
# Where it differs from the other kinds:
#
#   - The tunnel's origin is the dashboard's loopback port. Upstream listens on TCP only,
#     and the container's network is its own (privateNetwork), so nothing outside it
#     reaches the port; as samba-dc's authentik. The hostname is public: the dashboard has
#     its own GitHub sign-in, and GitHub must reach /webhooks/github, which checks each
#     delivery's signature. `probePath` is `/`, which answers 401 without a session.
#   - Two generators. `<name>` makes the session key, which seals the GitHub App's keys
#     in the database and so must never change. `<name>-github-app` holds what GitHub
#     issues when the operator registers the App (id, slug, private key, client id and
#     secret) and the webhook secret the operator gives it, all prompted, so the App can
#     be re-registered without touching the session key.
#   - Optionally (`jev`) TypeSafe's Jev model for the first pass of triage, with a
#     TypeSafe API key (`<name>-jev`, asked for). Off by default, because the text of the
#     issues and pull requests then goes to TypeSafe.
#   - Optionally (`pods`) the workspaces that reviews, fixes and builds run in, as crun
#     containers inside this one (autocraft-nix's services.autocraft.pods, which stands in
#     for the Kubernetes cluster upstream wants). Off, AutoCraft only triages. On, the
#     container has /dev/net/tun and the pods' memory on top of the server's. Their volumes
#     are not state: AutoCraft makes a workspace again when its volume is gone.
#   - No database dump: the state is SQLite. The backup is a snapshot of the app's
#     dataset, after autocraft-backup has written a consistent copy into it.
#   - No preview. A preview's database is a clone of the app's, and its processes would
#     act on GitHub as the same App.
#   - Optionally (`repoStatus`) a second page in the same container: Craft Repo Status, a
#     read-only dashboard of the repos' releases, issues and graded PRs, fetched hourly
#     with a read-only token (`<name>-repo-status`, asked for) and served by nginx on
#     loopback. Unlike the dashboard it has no sign-in and shows private repos' titles, so
#     its hostname is in tunnel.accessProtected: Cloudflare Access must guard it. Its
#     cache is not state; a move fetches again.
#
# What this asks of autocraft-nix: nixosModules.default, with services.autocraft's
# baseUrl, listen, trustProxy, secretFiles, identity, homeOwner, operators, pipeline,
# mention, trackedRepos, defaultSwitches, repoSwitches, environment, jev.apiKeyFile,
# package and pods (enable, cpus, memoryMB, workspaceSlots); and
# nixosModules.repo-status, with services.craft-repo-status's repos, firstPartyOwners,
# categories, tokenFile, intervalMinutes, settings and listen.
{
  inputs,
  lib,
  pkgs,
  config,
  ...
}:
let
  inherit (lib) mkOption types;

  # The dashboard, on the container's own loopback (services.autocraft.listen).
  port = 3005;
  # The repo status page's nginx, beside it (services.craft-repo-status.listen).
  statusPort = 3006;

  # The secrets JSON's fields (services.autocraft.secretFiles), and the generator file
  # each comes from.
  sessionField = {
    session_key = "session-key";
  };
  appFields = {
    github_app_id = "app-id";
    github_app_slug = "app-slug";
    github_app_private_key = "private-key";
    github_app_client_id = "client-id";
    github_app_client_secret = "client-secret";
    github_app_webhook_secret = "webhook-secret";
  };

  switchesType = types.attrsOf (types.nullOr types.bool);

  repoStatusType = types.submodule {
    options = {
      hostname = mkOption {
        type = types.str;
        example = "status.example.com";
        description = ''
          Hostname of the status page, served on the app's tunnel and listed in
          `tunnel.accessProtected`. The page has no sign-in of its own and shows private
          repos' issue and PR titles: put a Cloudflare Access application on it before the
          tunnel serves it.
        '';
      };
      repos = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
        description = "owner/name of each repo on the page. null = `trackedRepos`.";
      };
      firstPartyOwners = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
        description = "Owners whose PRs are graded; anyone else's repos are tagged third party. null = `[ homeOwner ]`.";
      };
      categories = mkOption {
        type = types.attrsOf types.str;
        default = { };
        example = {
          "example-org/one" = "library";
        };
        description = "What each repo is (app, library, assets, ci or tooling), for the page's Type column and filters.";
      };
      intervalMinutes = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        description = "Minutes between fetches. null = autocraft-nix's default (60).";
      };
      settings = mkOption {
        type = types.attrs;
        default = { };
        description = "More of upstream's config file (services.craft-repo-status.settings). Never secrets.";
      };
    };
  };

  autocraftType = types.submodule {
    options = {
      hostname = mkOption {
        type = types.str;
        example = "autocraft.example.com";
        description = ''
          Public hostname, served on the app's tunnel. The server's `baseUrl` is
          `https://<hostname>`: the GitHub App's sign-in callback is
          `https://<hostname>/auth/callback` and its webhook `https://<hostname>/webhooks/github`.
        '';
      };
      homeOwner = mkOption {
        type = types.str;
        example = "Avunu";
        description = "The GitHub organization (or user) AutoCraft is for, and where the App is installed.";
      };
      operators = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "GitHub logins with the operator role on the dashboard. Only added: remove one with `autocraft-server access remove`.";
      };
      trackedRepos = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "Avunu/nixos-cluster-orchestration" ];
        description = ''
          owner/name of each repo to track. Tracking needs the App installed on the repo;
          one it does not cover yet is retried every 5 minutes. Only added: untrack one
          with `autocraft-server repos untrack`.
        '';
      };
      defaultSwitches = mkOption {
        type = types.nullOr switchesType;
        default = null;
        example = {
          review = true;
          fix = false;
        };
        description = ''
          The review, fix, merge and mainfix switches of a tracked repo without an entry in
          `repoSwitches`. null = autocraft-nix's default: review on, the rest off.
        '';
      };
      repoSwitches = mkOption {
        type = types.attrsOf switchesType;
        default = { };
        description = "Switches per repo (owner/name, also in trackedRepos).";
      };
      pipeline = mkOption {
        type = types.enum [
          "on"
          "off"
        ];
        default = "on";
        description = "The instance-wide pipeline switch. Each repo's switches decide what the pipeline does there.";
      };
      mention = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "The name people type after @ to address the app in comments. null = the App's slug.";
      };
      settings = mkOption {
        type = types.attrsOf types.str;
        default = { };
        example = {
          AUTOCRAFT_REVIEW_BOTS = "coderabbitai";
        };
        description = ''
          More environment for the server (services.autocraft.environment), in upstream's
          names. Never secrets: this is a Nix value and lands in the store.
        '';
      };
      package = mkOption {
        type = types.nullOr types.package;
        default = null;
        description = "Replaces the server autocraft-nix builds (its packages.autocraft). null = autocraft-nix's own.";
      };
      jev = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Whether TypeSafe's Jev model does the first pass of classify, priority and
          duplicates, with the TypeSafe API key `<name>-jev` asks for. The text of the
          tracked issues and pull requests, private repos' included, is then sent to
          TypeSafe. false = Claude Haiku does that work through the Task Runners.
        '';
      };
      pods = {
        enable = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Run the workspaces that AutoCraft reviews, fixes and builds in, as containers
            inside the app's own. Without them it only triages. Turning this on also
            switches on upstream's item core, which migrates the live items in the database
            and cannot be undone from here: take a backup first. Not with
            `userNamespace.enable`.
          '';
        };
        cpus = mkOption {
          type = types.ints.positive;
          default = 4;
          description = "CPUs all workspaces and builds may ask for together, and the most one may use.";
        };
        memoryMB = mkOption {
          type = types.ints.positive;
          default = 8192;
          description = "Memory for all workspaces and builds together, added to the app's `resources.memoryMB`.";
        };
        workspaceSlots = mkOption {
          type = types.ints.positive;
          default = 2;
          description = "Workspaces at once: one for each review, fix or question at work.";
        };
      };
      repoStatus = mkOption {
        type = types.nullOr repoStatusType;
        default = null;
        description = "Craft Repo Status, a read-only page of the repos' releases, issues and graded PRs. null = none.";
      };
    };
  };

  # Not the preview slots (which the kind refuses anyway).
  apps = lib.filterAttrs (_: a: a.autocraft != null && a.preview.of == null) config.clusterApps;
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        let
          o = config.autocraft;
          rs = o.repoStatus;
          pv = config.preview;
          secretMounts =
            gen: fields:
            lib.mapAttrs (_: file: {
              generator = gen;
              inherit file;
            }) fields;
        in
        {
          options.autocraft = mkOption {
            type = types.nullOr autocraftType;
            default = null;
            description = "An AutoCraft server (modules/kinds/autocraft.nix).";
          };

          config = lib.mkIf (config.autocraft != null) {
            tier = lib.mkDefault "monolith";

            module = {
              imports = [
                inputs.autocraft-nix.nixosModules.default
                inputs.autocraft-nix.nixosModules.repo-status
              ];
              # Only names here: mkIf reads them even when rs is null.
              services.craft-repo-status = lib.mkIf (rs != null) {
                enable = true;
                repos = if rs.repos != null then rs.repos else o.trackedRepos;
                firstPartyOwners = if rs.firstPartyOwners != null then rs.firstPartyOwners else [ o.homeOwner ];
                inherit (rs) categories settings;
                intervalMinutes = lib.mkIf (rs.intervalMinutes != null) rs.intervalMinutes;
                tokenFile = "/run/secrets/github-token";
                listen = {
                  address = "127.0.0.1";
                  port = statusPort;
                };
              };
              services.autocraft = {
                enable = true;
                baseUrl = "https://${o.hostname}";
                listen = "127.0.0.1:${toString port}";
                # cloudflared, the one proxy in front of it.
                trustProxy = 1;
                # One file per field, each the app's secret of that name.
                secretFiles = lib.mapAttrs (field: _: "/run/secrets/${field}") (sessionField // appFields);
                identity = "app";
                inherit (o)
                  homeOwner
                  operators
                  trackedRepos
                  repoSwitches
                  pipeline
                  mention
                  ;
                environment = o.settings;
                jev.apiKeyFile = lib.mkIf o.jev "/run/secrets/typesafe-api-key";
                pods = lib.mkIf o.pods.enable {
                  inherit (o.pods)
                    enable
                    cpus
                    memoryMB
                    workspaceSlots
                    ;
                };
              }
              // lib.optionalAttrs (o.defaultSwitches != null) { inherit (o) defaultSwitches; }
              // lib.optionalAttrs (o.package != null) { inherit (o) package; };
            };

            # The database, its daily copies and the task artifacts. The caches (checkouts,
            # diffs, the embedding model) stay in the container and are made again.
            localState."/var/lib/autocraft" = "${pv.stateRoot}/clients/${pv.base}/autocraft";

            secrets =
              secretMounts pv.base sessionField
              // secretMounts "${pv.base}-github-app" appFields
              // lib.optionalAttrs o.jev (
                secretMounts "${pv.base}-jev" { typesafe-api-key = "typesafe-api-key"; }
              )
              // lib.optionalAttrs (rs != null) (
                secretMounts "${pv.base}-repo-status" { github-token = "github-token"; }
              );

            backup = {
              engine = "none";
              localSnapshot = lib.mkDefault true;
              # A consistent copy into the dataset first (VACUUM INTO, which the services
              # need not stop for); the snapshot then holds it beside the live file.
              preCommand = lib.mkDefault "systemctl start autocraft-backup.service";
              appUnits = lib.mkDefault [
                "autocraft-dashboard.service"
                "autocraft-runner.service"
                "autocraft-periodic.service"
              ];
              verifyCommand = lib.mkDefault ''
                ls "$ROOT"/var/lib/autocraft/backups/daily-*.db.* >/dev/null
              '';
            };

            # The build pods' network (pasta).
            tun.enable = lib.mkIf o.pods.enable (lib.mkDefault true);

            # Three Node processes, the local embedding model, and checkouts for reviews;
            # and the workspaces, whose memory is the container's.
            resources = {
              cpu = lib.mkDefault 2000;
              memoryMB = lib.mkDefault (4096 + (if o.pods.enable then o.pods.memoryMB else 0));
            };

            # The runner and the periodic process each get 30 s to end their work.
            stopTimeoutSeconds = lib.mkDefault 60;
            nomad.killTimeoutSeconds = lib.mkDefault 60;

            # Conditions on the leaves, not on `tunnel` (see kinds/odoo.nix).
            tunnel = {
              ingress = lib.mkIf (config.tunnel.id != "") (
                {
                  ${o.hostname} = "http://127.0.0.1:${toString port}";
                }
                // lib.optionalAttrs (rs != null) {
                  ${rs.hostname} = "http://127.0.0.1:${toString statusPort}";
                }
              );
              accessProtected = lib.mkIf (rs != null) [ rs.hostname ];
              probePath = lib.mkDefault "/";
            };

            service = {
              inherit name port;
            };
          };
        }
      )
    );
  };

  config = {
    cluster.secrets.generators =
      # share = true: one value for the fleet, so the server opens its stored App keys
      # wherever it runs. The session key must never change: the App's keys in the
      # database are sealed with it.
      lib.mapAttrs (_: _: {
        share = true;
        files.session-key = { };
        runtimeInputs = [ pkgs.openssl ];
        script = ''
          openssl rand -hex 32 > "$out/session-key"
        '';
      }) apps
      # What GitHub issues for the App, and the webhook secret the operator gave it.
      // lib.mapAttrs' (
        name: a:
        lib.nameValuePair "${name}-github-app" {
          share = true;
          prompts = {
            app-id = {
              description = "${name}: the GitHub App's App ID (a number)";
              persist = true;
            };
            app-slug = {
              description = "${name}: the GitHub App's slug (from its URL, github.com/apps/<slug>)";
              persist = true;
            };
            private-key = {
              description = "${name}: the GitHub App's private key (PEM)";
              type = "multiline-hidden";
              persist = true;
            };
            client-id = {
              description = "${name}: the GitHub App's client ID";
              persist = true;
            };
            client-secret = {
              description = "${name}: a client secret of the GitHub App";
              type = "hidden";
              persist = true;
            };
            webhook-secret = {
              description = "${name}: the GitHub App's webhook secret (the one entered for https://${a.autocraft.hostname}/webhooks/github)";
              type = "hidden";
              persist = true;
            };
          };
        }
      ) apps
      # TypeSafe's key, for its Jev model.
      // lib.mapAttrs' (
        name: _:
        lib.nameValuePair "${name}-jev" {
          share = true;
          prompts.typesafe-api-key = {
            description = "${name}: a TypeSafe API key, for the Jev model";
            type = "hidden";
            persist = true;
          };
        }
      ) (lib.filterAttrs (_: a: a.autocraft.jev) apps)
      # The repo status page's GitHub token: read-only, its own rate limit.
      // lib.mapAttrs' (
        name: _:
        lib.nameValuePair "${name}-repo-status" {
          share = true;
          prompts.github-token = {
            description = "${name}: a GitHub token for the repo status page (fine-grained, read-only Contents, Issues, Pull requests and Metadata on the repos)";
            type = "hidden";
            persist = true;
          };
        }
      ) (lib.filterAttrs (_: a: a.autocraft.repoStatus != null) apps);

    assertions = lib.concatLists (
      lib.mapAttrsToList (n: a: [
        {
          assertion = a.autocraft.pods.enable -> !a.userNamespace.enable;
          message = "clusterApps.${n}: autocraft.pods.enable does not go with userNamespace.enable: its containers need a cgroup tree and a /proc of their own, which nobody has made work in one.";
        }
        {
          assertion = a.autocraft.pods.enable -> a.tun.enable;
          message = "clusterApps.${n}: autocraft.pods.enable needs tun.enable: without /dev/net/tun no build starts.";
        }
        {
          assertion = a.preview.slots == 0;
          message = "clusterApps.${n}: the autocraft kind has no previews (preview.slots must be 0). A preview's database is a clone of the app's, and it would act on GitHub as the same App.";
        }
      ]) apps
    );
  };
}
