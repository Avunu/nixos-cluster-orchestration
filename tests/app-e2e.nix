# Eval-level checks for modules/app-e2e.nix and the odoo kind's half of it, on the
# fixture node1 with demo-odoo's browser tests on. What a run does is nix-devops's
# and odoo-nix's to prove (their VM tests run a suite through the loopback
# listener); what can regress here is the wiring, and the metrics bridge, which
# runs below against files shaped as a run writes them.
#
# Run: nix build .#checks.<system>.app-e2e
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  suite = pkgs.writeShellScriptBin "demo-odoo-e2e" "exit 0";

  withE2e =
    extra:
    (nodeSystem.extendModules {
      modules = [
        {
          clusterApps.demo-odoo.e2e = {
            enable = true;
            package = suite;
            block = [ "tracker.example" ];
          };
        }
        extra
      ];
    }).config;

  c = withE2e { };
  app = c.clusterApps.demo-odoo;
  guest = c.containers.demo-odoo.config;
  e = guest.services.odoo-nix.e2e;
  run = guest.services.e2e.suites.demo-odoo;
  gens = c.cluster.secrets.generators;
  alerts = c.cluster.alerting.e2eApps;

  # The same app as a preview slot: the copy has no schedule of its own.
  slotted = withE2e {
    clusterApps.demo-odoo-pv1 = {
      inherit (app) odoo e2e;
      preview.of = "demo-odoo";
      backup.enable = false;
    };
  };
  slot = slotted.clusterApps.demo-odoo-pv1;
  slotGuest = slotted.containers.demo-odoo-pv1.config;

  # A kind that does not run suites yet: refused, by name.
  unwired = withE2e (
    { lib, ... }:
    {
      clusterApps.demo-odoo.e2eSupported = lib.mkForce false;
    }
  );

  bridge = lib.head (
    lib.filter (lib.hasInfix "cluster-e2e-metrics") (
      lib.splitString " " c.systemd.services.cluster-e2e-metrics.serviceConfig.ExecStart
    )
  );

  checks = [
    {
      name = "the odoo kind runs the suite in the container, under the app's public name";
      ok =
        e.enable
        && e.package == suite
        && e.name == "demo-odoo"
        && e.hostname == "odoo.example.com"
        && e.grep == "@prod"
        && e.schedule == "*:0/30"
        && e.block == [ "tracker.example" ]
        && e.environmentFile == "/run/secrets/e2e-env"
        && e.metricsDir == "/var/lib/e2e-metrics";
    }
    {
      name = "which resolves to the container's loopback, over TLS";
      ok =
        run.baseURL == "https://odoo.example.com"
        && run.resolve == [ "odoo.example.com=127.0.0.1" ]
        && guest.services.nginx.virtualHosts ? "odoo-e2e"
        &&
          map (l: { inherit (l) addr port ssl; }) guest.services.nginx.virtualHosts."odoo-e2e".listen == [
            {
              addr = "127.0.0.1";
              port = 443;
              ssl = true;
            }
          ]
        && guest.systemd.timers ? e2e-demo-odoo;
    }
    {
      name = "the metrics directory is the host's, bound into the container";
      ok =
        app.extraBindMounts."/var/lib/e2e-metrics" == {
          hostPath = "/var/lib/cluster-e2e/demo-odoo";
          isReadOnly = false;
        }
        && lib.elem "d /var/lib/cluster-e2e/demo-odoo 0755 root root -" c.systemd.tmpfiles.rules
        && c.systemd.timers ? cluster-e2e-metrics
        && lib.any (p: (p.meta.mainProgram or "") == "cluster-e2e-report") c.environment.systemPackages;
    }
    {
      name = "the sign-in is a prompted secret of its own, mounted as e2e-env";
      ok =
        app.secrets.e2e-env == {
          generator = "demo-odoo-e2e";
          file = "env";
        }
        && gens.demo-odoo-e2e.prompts.env.persist
        && gens.demo-odoo-e2e.share;
    }
    {
      name = "the alerts know the app, with its thresholds";
      ok =
        alerts == [
          {
            app = "demo-odoo";
            failingFor = "35m";
            staleAfter = 7200;
          }
        ];
    }
    {
      name = "a preview slot copies the option but not the schedule, the secret or the alerts";
      ok =
        slot.e2e.enable
        && !(slot.extraBindMounts ? "/var/lib/e2e-metrics")
        && !(slot.secrets ? e2e-env)
        && !(slotGuest.services.e2e.suites ? demo-odoo-pv1)
        && slotGuest.services.e2e.suites == { }
        && !(slotted.cluster.secrets.generators ? demo-odoo-pv1-e2e)
        && map (a: a.app) slotted.cluster.alerting.e2eApps == [ "demo-odoo" ];
    }
    {
      name = "a kind that does not run suites is refused";
      ok = lib.any (
        a: !a.assertion && lib.hasInfix "its kind does not run browser tests" a.message
      ) unwired.assertions;
    }
    {
      name = "off by default: no bridge, no secret";
      ok =
        nodeSystem.config.clusterApps.demo-odoo.e2e == null
        && !(nodeSystem.config.systemd.services ? cluster-e2e-metrics)
        && !(nodeSystem.config.cluster.secrets.generators ? demo-odoo-e2e);
    }
  ];

  failed = lib.filter (x: !x.ok) checks;
in
pkgs.runCommand "app-e2e-checks" { inherit bridge; } (
  if failed == [ ] then
    ''
      echo "${toString (builtins.length checks)} app-e2e checks passed"

      # The bridge, against a fake root: systemctl answers for the container, and
      # the directories are the script's own, rewritten under $PWD.
      mkdir -p bin root/var/lib/cluster-e2e/demo-odoo root/var/lib/prometheus-node-exporter-text
      printf '#!/bin/sh\n[ "$STATE" = up ]\n' > bin/systemctl
      chmod +x bin/systemctl
      sed -e "s|/var/lib/|$PWD/root/var/lib/|g" \
        -e "s|export PATH=\"|export PATH=\"$PWD/bin:|" "$bridge" > bridge
      chmod +x bridge
      cat > root/var/lib/cluster-e2e/demo-odoo/demo-odoo.prom <<'EOF'
      # HELP e2e_last_run_success 1 when the suite's last run had no failed test.
      # TYPE e2e_last_run_success gauge
      e2e_last_run_success{suite="demo-odoo"} 1
      e2e_tests{suite="demo-odoo",project="chromium",result="passed"} 5
      node_load1 99
      e2e_last_run_success{suite="demo-odoo"} 1 1797874705
      e2e_evil{suite="x"} 1
      cluster_backup_last_success_timestamp_seconds{app="demo-odoo"} 1
      EOF
      sed -i 's/^      //' root/var/lib/cluster-e2e/demo-odoo/demo-odoo.prom
      dst=root/var/lib/prometheus-node-exporter-text/cluster_e2e_demo-odoo.prom

      STATE=up ./bridge
      cat $dst
      grep -qxF 'cluster_e2e_last_run_success{app="demo-odoo",suite="demo-odoo"} 1' $dst
      grep -qxF 'cluster_e2e_tests{app="demo-odoo",suite="demo-odoo",project="chromium",result="passed"} 5' $dst
      grep -qxF '# TYPE cluster_e2e_last_run_success gauge' $dst
      # Another metric, a timestamped sample, or a name of the host's: dropped.
      test "$(grep -vc '^#' $dst)" = 3
      ! grep -q 'node_load1\|cluster_backup\|1797874705' $dst
      echo "the bridge relabels the run's lines and passes nothing else"

      STATE=down ./bridge
      test ! -e $dst
      echo "on a node the app does not run on, the file is removed"
      touch $out
    ''
  else
    ''
      echo "FAILED:" >&2
      ${lib.concatMapStringsSep "\n" (x: ''echo "  - ${x.name}" >&2'') failed}
      exit 1
    ''
)
