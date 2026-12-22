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

    with subtest("a container that starts runs what was deployed"):
        deploy("good")
        machine.succeed("echo 1 > /var/lib/nixos-containers/probe/var/lib/probe/schema")
        machine.succeed("systemctl restart container@probe.service")
        machine.wait_until_succeeds("nixos-container run probe -- systemctl is-active probe.service")
        assert runs() == "3", runs()
  '';
}
