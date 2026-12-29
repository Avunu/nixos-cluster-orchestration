# frappe.nix — the frappe kind's wiring on the fixture node1 (demo-erp): what follows the
# app when it moves, and what a preview slot is not given.
#
# Run: nix build .#checks.x86_64-linux.frappe -L
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  # demo-erp as a preview slot too (modules/apps.nix makes these from preview.slots, which
  # needs the cluster-ci Worker the fixture has not got).
  c =
    (nodeSystem.extendModules {
      modules = [
        {
          clusterApps.demo-erp-pv1 = {
            inherit (nodeSystem.config.clusterApps.demo-erp) frappe;
            preview.of = "demo-erp";
            backup.enable = false;
          };
        }
      ];
    }).config;
  app = c.clusterApps.demo-erp;
  slot = c.clusterApps.demo-erp-pv1;
  redisOf = name: c.containers.${name}.config.systemd.services.redis-frappe;
  redisDir = "/var/lib/${(redisOf "demo-erp").serviceConfig.StateDirectory}";

  cases = [
    {
      name = "MariaDB and Redis are in the app's dataset: a cache left on a node is of the build and records of when the app last ran there";
      ok =
        app.localState == {
          "/var/lib/mysql" = "/state/clients/demo-erp/mysql";
          ${redisDir} = "/state/clients/demo-erp/redis";
        };
    }
    {
      name = "and Redis's directory is mounted in the container from there";
      ok = c.containers.demo-erp.bindMounts.${redisDir}.hostPath == "/state/clients/demo-erp/redis";
    }
    {
      name = "the app's own Redis keeps its dump across a restart";
      ok = !(lib.hasInfix "dump.rdb" (redisOf "demo-erp").preStart);
    }
    {
      name = "a preview slot has production's database and not its Redis, whose queue holds production's jobs";
      ok =
        slot.localState == {
          "/var/lib/mysql" = "/state-preview/demo-erp-pv1/clients/demo-erp/mysql";
        };
    }
    {
      name = "and starts with an empty one, not the last preview's";
      ok = lib.hasInfix "rm -f ${redisDir}/dump.rdb" (redisOf "demo-erp-pv1").preStart;
    }
  ];
  failed = lib.filter (x: !x.ok) cases;
in
if failed != [ ] then
  throw "frappe: ${lib.concatMapStringsSep "; " (x: x.name) failed}"
else
  # Built, so that the slot's added start step is one systemd is given.
  pkgs.runCommand "frappe-kind" { } ''
    unit=${
      c.containers.demo-erp-pv1.config.systemd.units."redis-frappe.service".unit
    }/redis-frappe.service
    test "$(grep -c '^ExecStartPre=' "$unit")" = 2 || { cat "$unit"; exit 1; }
    echo ${toString (lib.length cases)} cases > $out
  ''
