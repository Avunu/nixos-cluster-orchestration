# The development copies' wiring (modules/dev-data.nix, modules/kinds/dev-data-server.nix) on
# the fixture node1, with the service and an app's groups added to the fixture's. What the
# copies' unit does is checks.dev-data-vm's to prove, and the sign-in nix-devops's
# (its lib.devData.check).
#
# Run: nix build .#checks.<system>.dev-data
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  extended = modules: (nodeSystem.extendModules { inherit modules; }).config;
  server = {
    clusterApps.demo-dev-data = {
      devDataServer.hostname = "dev-data.example.com";
      oidc.idp = "demo-idm";
      tunnel.id = "00000000-0000-4000-8000-000000000009";
    };
  };
  groups = {
    clusterApps.demo-odoo.devData.groups = [
      "dev-odoo"
      "dev-odoo-external"
    ];
  };
  c = extended [
    server
    groups
  ];
  app = c.clusterApps.demo-dev-data;
  unit = c.containers.demo-dev-data.config.systemd.services.dev-data-server;
  settings = builtins.fromJSON (
    builtins.unsafeDiscardStringContext
      c.containers.demo-dev-data.config.environment.etc."dev-data-server.json".text
  );
  odoo = c.clusterApps.demo-odoo;
  # The apps this node makes copies of: one unit each.
  copied =
    cfg:
    map (lib.removePrefix "dev-data-copy-") (
      lib.filter (lib.hasPrefix "dev-data-copy-") (lib.attrNames cfg.systemd.services)
    );
  mounts = c.containers.demo-dev-data.bindMounts;
  gens = c.cluster.secrets.generators;

  refusals = cfg: map (a: a.message) (lib.filter (a: !a.assertion) cfg.assertions);
  refuses = modules: needle: lib.any (lib.hasInfix needle) (refusals (extended modules));

  checks = [
    {
      name = "nothing without the service, though an app names its groups";
      ok =
        let
          alone = extended [ groups ];
        in
        copied alone == [ ]
        && !(alone.systemd.sockets ? dev-data-ask)
        && !(alone.cluster.secrets.generators ? dev-data-key);
    }
    {
      name = "with it, the app that names groups has a unit that makes its copy, and no other app";
      ok =
        copied c == [ "demo-odoo" ]
        # Only when it is asked for.
        && c.systemd.services.dev-data-copy-demo-odoo.wantedBy == [ ]
        && odoo.backup.hostPostCommand == null
        && lib.attrNames settings.projects == [ "demo-odoo" ]
        &&
          settings.projects.demo-odoo.groups == [
            "dev-odoo"
            "dev-odoo-external"
          ];
    }
    {
      name = "the service asks at the node's socket, which is all of the node's that it has for it";
      ok =
        settings.make == "/run/dev-data/make.sock"
        && mounts."/run/dev-data".hostPath == "/run/cluster-dev-data/ask"
        && mounts."/run/dev-data".isReadOnly
        && c.systemd.sockets.dev-data-ask.listenStreams == [ "/run/cluster-dev-data/ask/make.sock" ];
    }
    {
      name = "without an app that names groups it has nothing to ask for";
      ok =
        let
          idle = extended [ server ];
          said = builtins.fromJSON (
            builtins.unsafeDiscardStringContext
              idle.containers.demo-dev-data.config.environment.etc."dev-data-server.json".text
          );
        in
        said.make == null && copied idle == [ ] && !(idle.systemd.sockets ? dev-data-ask);
    }
    {
      name = "a node is not built before the recipient exists";
      ok = lib.any (d: d.name == "dev-data-unprovisioned") (
        (extended [
          server
          { cluster.secrets.requireProvisioned = lib.mkForce true; }
        ]).system.checks
      );
    }
    {
      name = "the Odoo copy is neutralized, then sanitized, in the app's own database name";
      ok =
        odoo.devData.database == "demo-odoo"
        &&
          builtins.match ".*neutralize -d demo-odoo.*db sanitize demo-odoo --yes.*" (
            lib.replaceStrings [ "\n" ] [ " " ] odoo.devData.sanitize
          ) != null;
    }
    {
      name = "the Frappe copy is made by frappe-nix's sanitizer, in the site's own database";
      ok =
        let
          cfg = extended [
            server
            { clusterApps.demo-erp.devData.groups = [ "dev-erp" ]; }
          ];
          erp = cfg.clusterApps.demo-erp;
        in
        copied cfg == [ "demo-erp" ]
        && erp.devData.database == "erp_example_com"
        &&
          erp.devData.database
          == cfg.containers.demo-erp.config.services.frappe-nix.sites."erp.example.com".database.name
        && lib.hasInfix "/bin/frappe-sanitize-copy erp_example_com --socket \"$MYSQL_UNIX_PORT\" --user devdata --yes" erp.devData.sanitize
        && !(lib.any (lib.hasInfix "devData") (refusals cfg));
    }
    {
      name = "the site's own provider has the client and lets everyone through to the service, which decides";
      ok =
        let
          client = c.containers.demo-idm.config.services.samba-dc.authentik.oidcApplications.demo-dev-data;
        in
        client.redirectUris == [ "https://dev-data.example.com/callback" ]
        && client.allowGroups == [ ]
        && settings.issuer == "https://auth.example.com/application/o/demo-dev-data/"
        && settings.client_id == "demo-dev-data";
    }
    {
      name = "or any other provider, by its issuer, with a client secret that is asked for";
      ok =
        let
          other = extended [
            groups
            {
              clusterApps.demo-dev-data = {
                devDataServer = {
                  hostname = "dev-data.example.com";
                  oidc = {
                    issuer = "https://id.example.com/realms/staff";
                    clientId = "copies";
                    groupsClaim = "roles";
                    scopes = [
                      "openid"
                      "roles"
                    ];
                  };
                };
                tunnel.id = "00000000-0000-4000-8000-000000000009";
              };
            }
          ];
          said = builtins.fromJSON (
            builtins.unsafeDiscardStringContext
              other.containers.demo-dev-data.config.environment.etc."dev-data-server.json".text
          );
        in
        said.issuer == "https://id.example.com/realms/staff"
        && said.client_id == "copies"
        && said.groups_claim == "roles"
        &&
          said.scopes == [
            "openid"
            "roles"
          ]
        && other.clusterApps.demo-dev-data.secrets.oidc-client-secret.generator == "demo-dev-data-oidc"
        && other.cluster.secrets.generators.demo-dev-data-oidc.prompts ? secret
        && !(c.cluster.secrets.generators ? demo-dev-data-oidc)
        && !(other.containers.demo-idm.config.services.samba-dc.authentik.oidcApplications ? demo-dev-data)
        # Only that the fixture has none of these secrets.
        && lib.all (lib.hasInfix "have no generated value") (refusals other);
    }
    {
      name = "refused: two providers, and one that is not https";
      ok =
        refuses [
          server
          { clusterApps.demo-dev-data.devDataServer.oidc.issuer = "https://id.example.com"; }
        ] "needs one OpenID Connect provider"
        && refuses [
          {
            clusterApps.demo-dev-data.devDataServer = {
              hostname = "dev-data.example.com";
              oidc.issuer = "http://id.example.com";
            };
          }
        ] "needs one OpenID Connect provider";
    }
    {
      name = "the service has its secrets as credentials, and none is in its settings";
      ok =
        settings.identity_file == "/run/credentials/dev-data-server.service/identity"
        && lib.length unit.serviceConfig.LoadCredential == 4
        && app.secrets.identity.generator == "dev-data-key"
        && !gens.dev-data-key.files.recipient.secret
        && gens.dev-data-key.files.identity.secret;
    }
    {
      name = "loopback only, behind the tunnel, with nothing to back up";
      ok =
        app.tunnel.ingress."dev-data.example.com" == "http://127.0.0.1:${toString settings.listen_port}"
        && !app.backup.enable;
    }
    {
      name = "refused: groups on an app nothing can sanitize";
      ok = refuses [
        server
        { clusterApps.demo-site.devData.groups = [ "dev-site" ]; }
      ] "nothing can sanitize this app's database";
    }
    {
      name = "a MariaDB app's copy can be made, once something can sanitize it";
      ok =
        let
          site = extended [
            server
            {
              clusterApps.demo-site.devData = {
                groups = [ "dev-site" ];
                sanitize = "true";
              };
            }
          ];
        in
        copied site == [ "demo-site" ] && !(lib.any (lib.hasInfix "devData") (refusals site));
    }
    {
      name = "refused: an app whose database is not in its localState";
      ok = refuses [
        server
        {
          clusterApps.demo-rakazo = {
            devData = {
              groups = [ "dev-rakazo" ];
              sanitize = "true";
            };
            localState = lib.mkForce { };
          };
        }
      ] "needs a PostgreSQL or MariaDB database in the app's localState";
    }
    {
      name = "refused: two services, and a preview of one";
      ok =
        refuses [
          server
          {
            clusterApps.demo-dev-data2 = {
              devDataServer.hostname = "dev-data2.example.com";
              oidc.idp = "demo-idm";
            };
          }
        ] "One devDataServer app per site"
        && refuses [
          server
          { clusterApps.demo-dev-data.preview.slots = 1; }
        ] "has no previews";
    }
    {
      name = "the bucket is among those `avc cloud` makes, and no fixture has it without the service";
      ok =
        let
          dd = (import ../lib { inherit lib; }).devData;
        in
        dd.servers nodeSystem.config.clusterApps == { }
        && settings.source == "devdata:fixture-juicefs-dev-data"
        && settings.source == "devdata:${dd.bucket (import ./fixtures/topology.nix).objectStorage}";
    }
  ];
  failed = map (x: x.name) (lib.filter (x: !x.ok) checks);
in
if failed != [ ] then
  throw "dev-data: ${lib.concatStringsSep "; " failed}"
else
  pkgs.runCommand "dev-data" { } "touch $out"
