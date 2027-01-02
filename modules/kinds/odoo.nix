# modules/kinds/odoo.nix — clusterApps.<name>.odoo: an Odoo project.
#
#   odoo = { package; hostname; workers; … };
#
# A Tier-0 monolith: Odoo (odoo-nix) + nginx over a unix socket + a local
# PostgreSQL with socket peer auth, in one container, on whichever node Nomad picks.
# The filestore and runtime odoo.conf are on JuiceFS (they follow the app);
# PostgreSQL's data is on the node's local ZFS, never JuiceFS.
#
# The database is not initialised (autoInit stays off): it is restored once
# from the development instance after the first start -- docs/reference/kinds.md, "Adding an
# app". Deploys migrate it (odoo-nix's odoo-migrate, changed modules only).
#
# With `databases`, one app serves several separate databases, chosen on the sign-in
# screen: each is provisioned when first declared (with a generated admin password),
# and a deploy migrates all of them or none (docs/reference/kinds.md, "Several
# databases").
{
  inputs,
  lib,
  pkgs,
  config,
  ...
}:
let
  inherit (lib) mkOption types;

  # A generated password, one value for the fleet, so it follows the app to any node.
  password = file: {
    share = true;
    files.${file} = { };
    runtimeInputs = [
      pkgs.coreutils
      pkgs.openssl
    ];
    script = ''
      openssl rand -base64 30 | tr -d '\n=/+' > "$out/${file}"
    '';
  };

  odooType = types.submodule {
    options = {
      package = mkOption {
        type = types.package;
        description = "The project's built Odoo (OCB + its addons + Python env), e.g. inputs.<project>.packages.x86_64-linux.default.";
      };
      hostname = mkOption {
        type = types.str;
        description = "Public hostname, served on the app's tunnel.";
      };
      dbName = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "The one database Odoo serves (no manager listing). null = the app's name.";
      };
      databases = mkOption {
        type = types.nullOr (
          types.attrsOf (
            types.submodule {
              options.modules = mkOption {
                type = types.nullOr (types.listOf types.str);
                default = null;
                description = "What provisioning this database installs besides base. null: <stateDir>/modules.txt, if a deployment writes one.";
              };
            }
          )
        );
        default = null;
        example = {
          acme = { };
          globex.modules = [ "sale_management" ];
        };
        description = ''
          Several separate databases served by this app, instead of dbName, each
          provisioned when first declared and offered on the sign-in screen
          (services.odoo-nix.databases).
        '';
      };
      workers = mkOption {
        type = types.int;
        default = 4;
      };
      maxCronThreads = mkOption {
        type = types.int;
        default = 2;
      };
      serverWideModules = mkOption {
        type = types.listOf types.str;
        default = [
          "base"
          "web"
        ];
        description = "queue_job's runner only starts as a server-wide module; a dev shell's dev_mailcatch must not be one.";
      };
      clientMaxBodySize = mkOption {
        type = types.str;
        default = "128m";
      };
    };
  };

  # Not the preview slots: a slot reads the secrets of the app it copies.
  apps = lib.filterAttrs (_: a: a.odoo != null && a.preview.of == null) config.clusterApps;
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        let
          o = config.odoo;
          socket = "/run/odoo-${name}/nginx.sock";
          e2e = config.e2e;
          e2eOn = e2e != null && e2e.enable;
          # On a preview slot these name the app it copies (modules/app-container.nix).
          pv = config.preview;
          isPreview = pv.of != null;
          dbName = if o.dbName != null then o.dbName else pv.base;
          multi = o.databases != null;
          neutralize = "${o.package}/bin/odoo neutralize -d";
        in
        {
          options.odoo = mkOption {
            type = types.nullOr odooType;
            default = null;
            description = "An Odoo project (modules/kinds/odoo.nix).";
          };

          config = lib.mkIf (config.odoo != null) {
            tier = lib.mkDefault "monolith";

            # A slot's database is production's, a moment ago: its mail servers, its
            # scheduled actions, its payment providers and webhooks. Odoo's own
            # `neutralize` switches those off, each module for what it added. Before
            # the migration, which is before the app: a failure here leaves the
            # preview stopped, never running with them on. Once per copy: the marker
            # is in the copy's files, and a new copy has none. Odoo 16 and later;
            # earlier has no such command, and so no preview.
            module = lib.mkMerge [
              (lib.mkIf isPreview (
                { pkgs, ... }:
                {
                  systemd.services.odoo-migrate.serviceConfig.ExecStartPre = [
                    (pkgs.writeShellScript "preview-neutralize" ''
                      set -eu
                      marker=/var/lib/odoo/.preview-neutralized
                      [ -e "$marker" ] && exit 0
                      ${
                        if multi then
                          ''
                            # Every database the copy holds, not only the declared ones:
                            # one dropped from the list is still a copy of production's.
                            # A database this preview adds is not here yet, and is
                            # provisioned after, with nothing of production's in it. Any
                            # failed query stops the preview.
                            query() { psql -XtAc "$2" -d "$1"; }
                            names=$(query postgres "select datname from pg_database where not datistemplate and datname <> 'postgres'")
                            for db in $names; do
                              schema=$(query "$db" "select to_regclass('ir_module_module') is not null")
                              if [ "$schema" = t ]; then ${neutralize} "$db"; fi
                            done
                          ''
                        else
                          "${neutralize} ${lib.escapeShellArg dbName}"
                      }
                      ${pkgs.coreutils}/bin/touch "$marker"
                    '')
                  ];
                }
              ))
              # Absent, not empty, on a single-database app: an odoo-nix
              # release before `databases` has no such option.
              (lib.optionalAttrs multi {
                services.odoo-nix = {
                  inherit (o) databases;
                  initialPasswordFile = "/run/secrets/initial-passwd";
                };
              })
              {
                imports = [ inputs.odoo-nix.nixosModules.default ];
                services.odoo-nix = {
                  enable = true;
                  inherit (o) package workers maxCronThreads;
                  dbName = if multi then null else dbName;
                  # Pinned database, no manager listing; the master password
                  # still guards backup/restore/drop through the manager.
                  # With `databases`, odoo-nix switches list_db on for the
                  # selector and refuses the rest of the manager at nginx.
                  listDb = false;
                  withoutDemo = true;
                  database.createLocally = true;
                  adminPasswordFile = "/run/secrets/admin-passwd";
                  settings.options.server_wide_modules = lib.concatStringsSep "," o.serverWideModules;
                  # To the journal, not a file: modules/logging.nix ships it to
                  # Loki from there, labelled with the app's name.
                  logging.level = "info";
                  # nginx serves the public side over a unix socket -- the
                  # tunnel's origin; Odoo itself stays on loopback TCP behind it.
                  nginx = {
                    enable = true;
                    socketPath = socket;
                    inherit (o) clientMaxBodySize;
                  };
                };
                # DB-on-ZFS: 8k records match PostgreSQL pages; full-page writes
                # are then redundant (ZFS record writes are atomic).
                services.postgresql.settings.full_page_writes = false;
              }
              # The browser tests (modules/app-e2e.nix), through odoo-nix's
              # services.odoo-nix.e2e: https://<hostname> reaches the vhost's
              # loopback TLS listener in this container, not the tunnel.
              (lib.mkIf (e2eOn && !isPreview) {
                services.odoo-nix.e2e = {
                  enable = true;
                  inherit name;
                  inherit (e2e)
                    package
                    schedule
                    grep
                    block
                    ;
                  inherit (o) hostname;
                  environmentFile = lib.mkIf e2e.secret "/run/secrets/e2e-env";
                  metricsDir = "/var/lib/e2e-metrics";
                };
              })
            ];
            # `odoo db migrate --rollback` restores its pre-migrate snapshot before it exits
            # with an error (odoo-nix, services.odoo-nix.migrate).
            # A development copy (modules/dev-data.nix): switched off as a preview's is, then
            # the real values out (odoo-nix, "Fork and sanitize a database"), by the rules of
            # the modules this package has.
            devData = {
              database = dbName;
              sanitize = ''
                cat > odoo.conf <<EOF
                [options]
                addons_path = ${o.package.passthru.addonsPath "${o.package}"}
                data_dir = $PWD/data-dir
                EOF
                export ODOO_RC=$PWD/odoo.conf
                ${o.package}/bin/odoo neutralize -d ${lib.escapeShellArg dbName}
                ${o.package}/bin/odoo db sanitize ${lib.escapeShellArg dbName} --yes
              '';
            };
            revertOnFailed = lib.optional (!isPreview) "odoo-migrate.service";
            e2eSupported = true;

            preview.origin = "unix:${socket}";
            preview.socketGroups = [ "odoo" ];
            preview.healthPath = lib.mkDefault "/web/health";

            # Runtime odoo.conf + the filestore -- shared, follows the app.
            juicefsPaths."/var/lib/odoo" = "${pv.jfsRoot}/odoo";
            # PostgreSQL data -- local disk, in the app's own dataset, never JuiceFS.
            localState."/var/lib/postgresql" = "${pv.stateRoot}/clients/${pv.base}/postgresql";

            secrets.admin-passwd = {
              generator = pv.base;
              file = "admin-passwd";
            };
            secrets.initial-passwd = lib.mkIf multi {
              generator = "${pv.base}-initial";
              file = "initial-passwd";
            };

            # Conditions on the leaves, not on `tunnel`: a condition on the
            # whole option would need tunnel.id to decide tunnel.id.
            tunnel = {
              ingress = lib.mkIf (config.tunnel.id != "") { ${o.hostname} = "unix:${socket}"; };
              # The socket dir is 0770 odoo:odoo.
              socketGroups = lib.mkIf (config.tunnel.id != "") [ "odoo" ];
            };

            service = {
              inherit name;
              port = 80;
            };
          };
        }
      )
    );
  };

  # The database manager's master password. Not a database password: the
  # local PostgreSQL uses socket peer auth, so there is none. share = true:
  # one value for the fleet, so it follows the app to any node.
  config.cluster.secrets.generators =
    lib.mapAttrs (_: _: password "admin-passwd") apps
    # The `admin` password of a database provisioned from `databases`, so that
    # none is ever public as admin/admin.
    // lib.mapAttrs' (n: _: lib.nameValuePair "${n}-initial" (password "initial-passwd")) (
      lib.filterAttrs (_: a: a.odoo.databases != null) apps
    );

  config.assertions = lib.mapAttrsToList (n: a: {
    assertion = a.odoo.databases == null || (a.odoo.dbName == null && a.odoo.databases != { });
    message = "clusterApps.${n}.odoo: set dbName (one database) or a non-empty databases (several), not both.";
  }) apps
  # A development copy is of one database (modules/dev-data.nix).
  ++ lib.mapAttrsToList (n: a: {
    assertion = a.odoo.databases == null || a.devData.groups == [ ];
    message = "clusterApps.${n}: devData.groups copies one database, and this app serves several (odoo.databases): leave one of the two unset.";
  }) apps;
}
