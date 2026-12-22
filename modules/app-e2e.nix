# modules/app-e2e.nix — clusterApps.<name>.e2e: the app's browser tests, on a timer,
# inside its container.
#
#   e2e = { enable = true; package = inputs.<project>.packages.x86_64-linux.e2e; };
#
# The suite is the project's own (nix-devops's lib.playwright.mkSuite, exported by
# the project flake as packages.e2e). It runs where the app runs, against the
# app's public name, which the kind points at a loopback listener in the
# container: no request goes through the tunnel. Only the tests tagged `grep`
# (`@prod`) run, signed in as the user whose sign-in is the secret
# `<app>-e2e/env` (`avc secrets set <app>-e2e/env`).
#
# The kind runs the suite (it knows the service and its hostname) and says so in
# `e2eSupported`; this module does what is the same for every kind:
#
#   - the secret, at /run/secrets/e2e-env in the container;
#   - the metrics: the guest's /var/lib/e2e-metrics is the host's
#     /var/lib/cluster-e2e/<app>. Every minute the host copies what is there
#     into node_exporter's textfile directory as cluster_e2e_<app>.prom. The
#     names become cluster_e2e_* (cluster_e2e_last_run_success,
#     cluster_e2e_last_run_timestamp_seconds, cluster_e2e_last_run_duration_seconds,
#     cluster_e2e_tests{result}) and the lines gain an `app` label. Only lines
#     of that shape pass: the container cannot write another metric. The file
#     is removed on a node the app does not run on, so the app has one set.
#
# The alerts (lib/alert-rules.nix, the e2e group): E2EFailing, E2EStale and
# E2ENeverRan. Grafana: configs/grafana-dashboards/e2e.json.
#
# Not on a preview slot: the copy's run is the pipeline's (modules/ci-agent.nix).
{
  lib,
  pkgs,
  config,
  ...
}:
let
  inherit (lib) mkOption types;

  textDir = "/var/lib/prometheus-node-exporter-text";
  hostDir = app: "/var/lib/cluster-e2e/${app}";
  guestDir = "/var/lib/e2e-metrics";

  e2eType = types.submodule {
    options = {
      enable = lib.mkEnableOption "the app's browser tests on a timer, in its container";
      package = mkOption {
        type = types.package;
        description = "The suite: the project flake's packages.<system>.e2e (nix-devops lib.playwright.mkSuite).";
      };
      schedule = mkOption {
        type = types.str;
        default = "*:0/30";
        description = "When it runs, as systemd.time(7) OnCalendar.";
      };
      grep = mkOption {
        type = types.str;
        default = "@prod";
        description = "The tag of the tests that run on production.";
      };
      block = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "www.googletagmanager.com" ];
        description = "Hosts the browser never reaches: analytics a run would otherwise count.";
      };
      secret = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Whether the suite gets `<app>-e2e/env`: VAR=value lines for its sign-in,
          set with `avc secrets set <app>-e2e/env`.
        '';
      };
      failingFor = mkOption {
        type = types.str;
        default = "35m";
        description = "How long the last run may have failed before E2EFailing: a little more than one interval of `schedule`, so two runs.";
      };
      staleAfter = mkOption {
        type = types.ints.positive;
        default = 2 * 3600;
        description = "Seconds without a run before E2EStale: a few intervals of `schedule`.";
      };
    };
  };

  # Production apps only: a slot copies the app's options, not its schedule.
  apps = lib.filterAttrs (
    _: a: a.e2e != null && a.e2e.enable && a.preview.of == null
  ) config.clusterApps;

  # Lines the run writes (nix-devops lib/playwright/kit/prometheus.mjs): comments,
  # and e2e_<name>{labels} <number>. Anything else is dropped.
  bridge = pkgs.writeShellApplication {
    name = "cluster-e2e-metrics";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnused
      pkgs.systemd
    ];
    text = ''
      mkdir -p ${textDir}
      apps=(${lib.escapeShellArgs (lib.attrNames apps)})
      for app in "''${apps[@]}"; do
        src=/var/lib/cluster-e2e/$app/$app.prom
        dst=${textDir}/cluster_e2e_$app.prom
        if ! systemctl is-active --quiet "container@$app" || [ ! -f "$src" ]; then
          rm -f "$dst"
          continue
        fi
        sed -nE \
          -e 's/^# (HELP|TYPE) e2e_([a-z_]+)( .*)$/# \1 cluster_e2e_\2\3/p' \
          -e 's/^e2e_([a-z_]+)\{([a-zA-Z_]+="[^"\\]*"(,[a-zA-Z_]+="[^"\\]*")*)\} ([0-9.eE+-]+)$/cluster_e2e_\1{app="'"$app"'",\2} \4/p' \
          "$src" > "$dst.tmp"
        mv -f "$dst.tmp" "$dst"
      done
    '';
  };

  # The last failed run's report and traces, out of the container to look at:
  # `npx playwright show-report <dir>/playwright-report`, or a trace.zip at
  # trace.playwright.dev. Run it on the node the app runs on.
  report = pkgs.writeShellApplication {
    name = "cluster-e2e-report";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnutar
      pkgs.nixos-container
      pkgs.systemd
    ];
    text = ''
      if [ $# -lt 1 ]; then
        echo "usage: cluster-e2e-report <app> [directory]" >&2
        echo "apps: ${lib.concatStringsSep " " (lib.attrNames apps)}" >&2
        exit 2
      fi
      app=$1
      dest=''${2:-./$app-e2e-$(date -u +%Y%m%dT%H%M%SZ)}
      case " ${lib.concatStringsSep " " (lib.attrNames apps)} " in
        *" $app "*) ;;
        *) echo "cluster-e2e-report: $app has no browser tests here" >&2; exit 2 ;;
      esac
      if ! systemctl is-active --quiet "container@$app"; then
        echo "cluster-e2e-report: $app does not run on this node (cluster-state status)" >&2
        exit 1
      fi
      runs=/var/lib/e2e/$app/runs
      if ! nixos-container run "$app" -- test -e "$runs/latest-failure"; then
        echo "cluster-e2e-report: $app has no failed run kept (they are kept 7 days)" >&2
        exit 1
      fi
      mkdir -p "$dest"
      nixos-container run "$app" -- tar -C "$runs" -chf - latest-failure | tar -C "$dest" -xf -
      echo "$dest/latest-failure"
      echo "open: npx playwright show-report $dest/latest-failure/playwright-report"
    '';
  };
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        {
          options.e2e = mkOption {
            type = types.nullOr e2eType;
            default = null;
            description = "The app's browser tests, on a timer in its container (modules/app-e2e.nix).";
          };
          # Beside `e2e`, not in it: a definition in it would make it non-null.
          options.e2eSupported = mkOption {
            type = types.bool;
            default = false;
            internal = true;
            description = "Set by the app's kind when it runs `e2e`'s suite.";
          };

          config = lib.mkIf (config.e2e != null && config.e2e.enable && config.preview.of == null) {
            extraBindMounts.${guestDir} = {
              hostPath = hostDir name;
              isReadOnly = false;
            };
            secrets = lib.mkIf config.e2e.secret {
              e2e-env = {
                generator = "${name}-e2e";
                file = "env";
              };
            };
          };
        }
      )
    );
  };

  config = lib.mkIf (apps != { }) {
    assertions = lib.mapAttrsToList (n: a: {
      assertion = a.e2eSupported;
      message = "clusterApps.${n}.e2e: its kind does not run browser tests yet (modules/app-e2e.nix; the odoo kind does).";
    }) apps;

    # Issued by hand: the synthetic user's sign-in, which the project's suite
    # reads (for odoo-nix: E2E_SYNTHETIC_LOGIN, _PASSWORD and _TOTP).
    cluster.secrets.generators = lib.mapAttrs' (
      n: _:
      lib.nameValuePair "${n}-e2e" {
        share = true;
        prompts.env = {
          description = "${n}: env file for the browser tests' sign-in (E2E_SYNTHETIC_LOGIN, E2E_SYNTHETIC_PASSWORD, E2E_SYNTHETIC_TOTP)";
          type = "multiline-hidden";
          persist = true;
        };
      }
    ) (lib.filterAttrs (_: a: a.e2e.secret) apps);

    environment.systemPackages = [ report ];

    # Before nspawn binds it.
    systemd.tmpfiles.rules = lib.mapAttrsToList (n: _: "d ${hostDir n} 0755 root root -") apps;

    systemd.services.cluster-e2e-metrics = {
      description = "Browser tests' metrics, from the apps' containers to node_exporter";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = lib.getExe bridge;
      };
    };
    systemd.timers.cluster-e2e-metrics = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "2min";
        OnUnitActiveSec = "1min";
      };
    };
  };
}
