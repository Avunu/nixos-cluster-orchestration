# Eval-level checks for the odoo kind's `databases`, on the fixture node1 with
# demo-odoo serving two: what the guest is given, the second generated password, and
# that a preview neutralizes every database. What the service does with them is
# odoo-nix's to prove (its multi-db VM test).
#
# Run: nix build .#checks.<system>.odoo-databases
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  withDatabases =
    extra:
    (nodeSystem.extendModules {
      modules = [
        {
          clusterApps.demo-odoo.odoo.databases = {
            acme = { };
            globex.modules = [ "sale" ];
          };
        }
        extra
      ];
    }).config;

  c = withDatabases { };
  app = c.clusterApps.demo-odoo;
  guest = c.containers.demo-odoo.config;
  odoo = guest.services.odoo-nix;
  gens = c.cluster.secrets.generators;

  slotted = withDatabases {
    clusterApps.demo-odoo-pv1 = {
      inherit (app) odoo;
      preview.of = "demo-odoo";
      backup.enable = false;
    };
  };
  slotGuest = slotted.containers.demo-odoo-pv1.config;
  neutralize = (lib.head slotGuest.systemd.services.odoo-migrate.serviceConfig.ExecStartPre).text;

  both = withDatabases { clusterApps.demo-odoo.odoo.dbName = "acme"; };
  copied = withDatabases { clusterApps.demo-odoo.devData.groups = [ "dev-demo" ]; };

  checks = [
    {
      name = "the guest serves the declared databases, and no single one";
      ok =
        odoo.dbName == null
        &&
          lib.attrNames odoo.databases == [
            "acme"
            "globex"
          ];
    }
    {
      name = "they are offered on the sign-in screen and provisioned";
      ok = odoo.databaseSelector.enable && odoo.autoInit;
    }
    {
      name = "a new database gets a generated password, apart from the master password";
      ok =
        odoo.initialPasswordFile == "/run/secrets/initial-passwd"
        && app.secrets.initial-passwd.generator == "demo-odoo-initial"
        && gens ? demo-odoo-initial
        && gens.demo-odoo-initial.files ? initial-passwd
        && gens.demo-odoo.files ? admin-passwd;
    }
    {
      name = "a preview neutralizes every database in its copy";
      ok = lib.hasInfix "for db in $names" neutralize && lib.hasInfix "pg_database" neutralize;
    }
    {
      name = "dbName beside databases is refused";
      ok = lib.any (a: !a.assertion && lib.hasInfix "not both" a.message) both.assertions;
    }
    {
      name = "development copies beside databases are refused";
      ok = lib.any (a: !a.assertion && lib.hasInfix "copies one database" a.message) copied.assertions;
    }
    {
      name = "an app without databases is unchanged";
      ok =
        !(nodeSystem.config.clusterApps.demo-odoo.secrets ? initial-passwd)
        && !(nodeSystem.config.cluster.secrets.generators ? demo-odoo-initial)
        && nodeSystem.config.containers.demo-odoo.config.services.odoo-nix.dbName == "demo-odoo";
    }
  ];
  failed = map (x: x.name) (lib.filter (x: !x.ok) checks);
in
pkgs.runCommand "odoo-databases-check" { } (
  if failed == [ ] then
    "touch $out"
  else
    "printf 'FAILED: %s\\n' ${lib.escapeShellArgs failed} >&2; exit 1"
)
