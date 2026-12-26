# A deploy whose migration fails puts the app's previous version back
# (lib/container-reload.nix): a real nixos-container, the real reload script, and the
# host's own switch, with a file standing in for the database.
#
# Why it matters: an app is stopped before its migration and started after it, so a
# migration that failed left the app down until someone noticed, with a database that was
# as good as before (ab.*, 2026-12-22: eleven hours).
#
# The app serves the version it was built as, and refuses to start on a database a later
# version migrated, as real ones do when they are lucky.
{ pkgs, lib }:
let
  app =
    {
      version,
      migration ? "echo ${toString version} > /var/lib/probe/schema",
      start ? "",
    }:
    { ... }:
    {
      system.stateVersion = "26.05";
      systemd.services.probe-migrate = {
        restartTriggers = [ version ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          StateDirectory = "probe";
        };
        script = migration;
      };
      systemd.services.probe = {
        wantedBy = [ "multi-user.target" ];
        requires = [ "probe-migrate.service" ];
        after = [ "probe-migrate.service" ];
        serviceConfig.Type = "notify";
        serviceConfig.NotifyAccess = "all";
        script = ''
          [ "$(cat /var/lib/probe/schema)" -le ${toString version} ]
          ${start}
          echo ${toString version} > /run/probe-version
          systemd-notify --ready
          exec sleep infinity
        '';
      };
    };
  metric = pkgs.writeShellScript "metric" ''echo "$1" > /run/degraded'';
  marker = "/run/cluster-app-deploy-failed/probe";
in
pkgs.testers.runNixOSTest {
  name = "app-revert";

  nodes.machine =
    { config, lib, ... }:
    {
      virtualisation.memorySize = 2048;
      system.switch.enable = true;
      boot.loader.grub.enable = false;
      containers.probe = {
        autoStart = false;
        config = app { version = 1; };
      };
      # As lib/mk-app-container.nix wires it.
      systemd.services."container@probe" = {
        restartIfChanged = false;
        reloadTriggers = [
          config.containers.probe.path
          config.environment.etc."nixos-containers/probe.conf".source
        ];
        serviceConfig.TimeoutStartSec = lib.mkForce "5min";
        serviceConfig.ExecReload = lib.mkForce (
          import ../lib/container-reload.nix {
            inherit
              lib
              pkgs
              metric
              marker
              ;
            name = "probe";
            systemd = config.systemd.package;
            revertOnFailed = [ "probe-migrate.service" ];
          }
        );
      };
      # The unit that carries its ExecStop there, too.
      systemd.services."cluster-app-secrets@probe" = {
        wantedBy = [ "container@probe.service" ];
        before = [ "container@probe.service" ];
        partOf = [ "container@probe.service" ];
        restartIfChanged = false;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.coreutils}/bin/true";
          ExecStop = import ../lib/container-gone.nix {
            inherit pkgs metric marker;
            name = "probe";
            systemd = config.systemd.package;
          };
        };
      };
      system.activationScripts.prune-app-metrics = import ../lib/prune-app-metrics.nix {
        inherit lib;
        systemd = config.systemd.package;
        textDir = "/var/lib/metrics";
        known = [
          "probe"
          "moved"
        ];
      };
      specialisation =
        lib.mapAttrs (_: v: { configuration.containers.probe.config = lib.mkForce (app v); })
          {
            # Fails, having restored the database it found.
            badmigration = {
              version = 2;
              migration = "exit 1";
            };
            good.version = 3;
            # Migrates, and then does not start.
            badapp = {
              version = 4;
              start = "exit 1";
            };
          };
    };

  testScript = ''
    machine.wait_for_unit("multi-user.target")
    base = machine.succeed("readlink -f /run/current-system").strip()
    machine.succeed("systemctl start container@probe.service")


    def guest(cmd):
        return machine.execute(f"nixos-container run probe -- {cmd}")[1].strip()


    def runs():
        """The version that serves, or "" when none does."""
        return guest("cat /run/probe-version") if guest("systemctl is-active probe.service") == "active" else ""


    def deploy(name):
        """The host's switch, which must succeed whatever the app does."""
        machine.succeed(f"{base}/specialisation/{name}/bin/switch-to-configuration switch" if name else f"{base}/bin/switch-to-configuration switch")
        return machine.succeed("cat /run/degraded").strip()


    machine.wait_until_succeeds("nixos-container run probe -- systemctl is-active probe.service")
    assert runs() == "1", runs()

    with subtest("a failed migration puts the version that ran back, and says so"):
        was = guest("readlink -f /run/current-system")
        assert deploy("badmigration") == "1"
        assert runs() == "1", f"down after a migration that failed: {runs()!r}"
        assert guest("readlink -f /run/current-system") == was
        assert guest("systemctl --failed --no-legend") == ""
        assert was in machine.succeed("cat ${marker}")
        # And it is safe from a garbage collection.
        assert machine.succeed("readlink /nix/var/nix/gcroots/cluster-app-reverted-probe").strip() == was

    with subtest("the next version that migrates is deployed as ever"):
        assert deploy("good") == "0"
        assert runs() == "3", runs()
        machine.fail("test -e ${marker}")
        machine.fail("test -L /nix/var/nix/gcroots/cluster-app-reverted-probe")

    with subtest("an app that fails on a database already migrated is left as it is"):
        assert deploy("badapp") == "1"
        assert runs() == "", "an old version was started on a new database"
        assert guest("cat /var/lib/probe/schema") == "4"
        machine.fail("test -L /nix/var/nix/gcroots/cluster-app-reverted-probe")

    with subtest("a degraded app stays marked while it runs, and no longer once it stops"):
        machine.succeed("systemctl restart cluster-app-secrets@probe.service")
        assert machine.succeed("cat /run/degraded").strip() == "1"
        machine.succeed("test -e ${marker}")
        # The clearing unit stops after the container, which is all this waits for.
        machine.succeed("systemctl stop container@probe.service")
        machine.wait_until_succeeds("test \"$(systemctl show -p ActiveState --value cluster-app-secrets@probe.service)\" = inactive")
        assert machine.succeed("cat /run/degraded").strip() == "0"
        machine.fail("test -e ${marker}")
        machine.succeed("systemctl start container@probe.service")
        machine.wait_until_succeeds("nixos-container run probe -- true")

    with subtest("a switch drops the deploy metric of an app that does not run here"):
        machine.succeed(
            "mkdir -p /var/lib/metrics ${builtins.dirOf marker}",
            "cd /var/lib/metrics && touch cluster_app_deploy_{probe,moved,gone}.prom cluster_backup_moved_db.prom cluster_backup_gone_db.prom",
            "touch ${builtins.dirOf marker}/moved",
        )
        deploy("good")
        left = machine.succeed("ls /var/lib/metrics").split()
        assert left == ["cluster_app_deploy_probe.prom", "cluster_backup_moved_db.prom"], left
        machine.fail("test -e ${builtins.dirOf marker}/moved")

    with subtest("a container that starts runs what was deployed"):
        deploy("good")
        machine.succeed("echo 1 > /var/lib/nixos-containers/probe/var/lib/probe/schema")
        machine.succeed("systemctl restart container@probe.service")
        machine.wait_until_succeeds("nixos-container run probe -- systemctl is-active probe.service")
        assert runs() == "3", runs()
  '';
}
