# modules/dev-data.nix — clusterApps.<name>.devData: a sanitized copy of the app's database,
# made each night for its developers.
#
#   devData.groups = [ "dev-shop" ];
#
# After the app's nightly backup, the node that made it restores the dump into a throwaway
# database server, runs the kind's sanitizer there, and puts the result, encrypted, in the
# cluster's dev-data bucket (lib/dev-data.nix). The devDataServer app hands it to whoever is
# in one of the groups. Without such an app nothing is made.
#
# ── what the sanitizer can reach ────────────────────────────────────────────
# It runs the app's own code over real data, so it gets the dump on its standard input and
# nothing else: a transient unit with a user of its own, no network, no secret, no view of
# the node's other apps, and a disk that is gone when it ends. What it writes to its standard
# output is the copy. It fails when it finds a real value in what it was told to keep
# (odoo-nix's `odoo db sanitize`), and then nothing is uploaded, the copies from before stay,
# and the run is marked partial, which alerts (BackupPartial).
{
  config,
  lib,
  pkgs,
  topology,
  clusterLib,
  ...
}:
let
  inherit (lib) mkOption types;
  dd = clusterLib.devData;
  os = topology.objectStorage;
  hostApps = config.clusterApps;
  sources = dd.sources hostApps;
  servers = dd.servers hostApps;
  guest = n: config.containers.${n}.config;
  secretPath = g: f: config.cluster.secrets.generators.${g}.files.${f}.path;

  # As the WordPress dev-restore dumps' (modules/kinds/wordpress.nix): null before
  # `avc secrets provision` has made it, and then the node is not built.
  recipientFile = config.cluster.secrets.generators.${dd.keyGenerator}.files.recipient;
  recipient = if recipientFile.exists then lib.trim recipientFile.value else null;
  unprovisioned = "${recipientFile.storedAs} is not in the repository (${dd.keyGenerator}/recipient, what each development copy is encrypted to): `avc secrets provision`";

  # Inside the unit: the dump in, the sanitized dump out, with a database server from the
  # container's own package, so that whatever dumped it restores it.
  sanitize =
    name: a:
    let
      pg = (guest name).services.postgresql;
      db = lib.escapeShellArg a.devData.database;
    in
    pkgs.writeShellScript "dev-data-sanitize-${name}" ''
      set -euo pipefail
      umask 077
      export PATH=${
        lib.makeBinPath [
          (pg.finalPackage or pg.package)
          pkgs.coreutils
        ]
      }
      # Standard output is the copy's alone: what the tools say goes to the journal.
      exec 3>&1 1>&2
      work=$(mktemp -d /var/tmp/dev-data.XXXXXX)
      cd "$work"
      mkdir home sock
      export HOME=$work/home LC_ALL=C.UTF-8
      # Not `postgres`: Odoo refuses to run as it.
      initdb -D data -U devdata -A trust -E UTF8 --locale=C.UTF-8 --no-sync > /dev/null
      # The log can quote rows, so it stays here.
      pg_ctl -D data -w -l server.log -o "-c listen_addresses= -k $work/sock -F" start > /dev/null
      trap 'pg_ctl -D "$work/data" -m immediate stop > /dev/null 2>&1 || true' EXIT
      export PGHOST=$work/sock PGUSER=devdata
      createdb --maintenance-db=postgres -T template0 ${db}
      pg_restore --no-owner --no-acl --exit-on-error -d ${db}
      ${a.devData.sanitize}
      pg_dump -Fc --no-owner --no-acl ${db} >&3
    '';

  # One argument of systemd-run per line, for the backup's shell.
  sandbox = lib.escapeShellArgs (
    map (p: "--property=${p}") [
      "DynamicUser=yes"
      "PrivateNetwork=yes"
      "PrivateTmp=yes"
      "PrivateDevices=yes"
      "PrivateIPC=yes"
      "ProtectSystem=strict"
      "ProtectHome=yes"
      "ProtectProc=invisible"
      "ProtectKernelTunables=yes"
      "ProtectKernelModules=yes"
      "ProtectKernelLogs=yes"
      "ProtectControlGroups=yes"
      "ProtectClock=yes"
      "ProtectHostname=yes"
      "RestrictAddressFamilies=AF_UNIX"
      "RestrictNamespaces=yes"
      "RestrictSUIDSGID=yes"
      "LockPersonality=yes"
      "CapabilityBoundingSet="
      "SystemCallArchitectures=native"
      "SystemCallFilter=@system-service"
      "InaccessiblePaths=-/mnt -/run/secrets -/var/lib/nixos-containers -/var/lib/cluster-backup"
      # Behind everything the node serves.
      "Nice=19"
      "CPUWeight=10"
      "IOWeight=10"
      "MemoryMax=4G"
      "OOMScoreAdjust=900"
      "RuntimeMaxSec=3h"
    ]
  );

  publish =
    name: a:
    pkgs.writeShellScript "dev-data-publish-${name}" ''
      set -euo pipefail
      umask 077
      export PATH=${
        lib.makeBinPath [
          pkgs.age
          pkgs.coreutils
          pkgs.rclone
          config.systemd.package
        ]
      }
      dump="$BACKUP_STAGING"/${lib.escapeShellArg "${a.devData.database}.dump"}
      if [ ! -s "$dump" ]; then
        echo "$APP: no dump of database ${a.devData.database} in this backup; no development copy made" >&2
        exit 1
      fi
      work=$(mktemp -d /var/lib/cluster-backup/dev-data.XXXXXX)
      trap 'rm -rf "$work"' EXIT
      # What it says goes through a pipe, so that the journal has it as this unit's.
      systemd-run --quiet --collect --wait --pipe --unit="dev-data-sanitize-$APP" ${sandbox} \
        -- ${sanitize name a} < "$dump" 2>&1 > "$work/copy" | cat >&2
      [ -s "$work/copy" ]
      sum=$(sha256sum "$work/copy")
      object="$(date -u +%Y%m%d-%H%M%S).$(stat -c %s "$work/copy").''${sum%% *}.dump.age"
      # To a file first: a failure half way leaves no object.
      age -r ${lib.escapeShellArg recipient} -o "$work/$object" "$work/copy"
      export RCLONE_CONFIG=/dev/null RCLONE_CONFIG_DEVDATA_TYPE=s3 RCLONE_CONFIG_DEVDATA_PROVIDER=Other
      export RCLONE_CONFIG_DEVDATA_NO_CHECK_BUCKET=true
      export RCLONE_CONFIG_DEVDATA_ENDPOINT=${lib.escapeShellArg os.endpoint} RCLONE_CONFIG_DEVDATA_REGION=${lib.escapeShellArg os.region}
      RCLONE_CONFIG_DEVDATA_ACCESS_KEY_ID=$(cat ${secretPath dd.bucketGenerator "access-key"})
      RCLONE_CONFIG_DEVDATA_SECRET_ACCESS_KEY=$(cat ${secretPath dd.bucketGenerator "secret-key"})
      export RCLONE_CONFIG_DEVDATA_ACCESS_KEY_ID RCLONE_CONFIG_DEVDATA_SECRET_ACCESS_KEY
      dest=devdata:${lib.escapeShellArg "${dd.bucket os}/${name}"}
      rclone copyto "$work/$object" "$dest/$object"
      # After a new one only, so a sanitizer that keeps refusing never empties the folder.
      rclone delete --min-age 14d "$dest"
      echo "$APP: development copy uploaded, sanitized and encrypted"
    '';
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, ... }:
        {
          options.devData = {
            groups = mkOption {
              type = types.listOf types.str;
              default = [ ];
              example = [
                "dev-shop"
                "dev-shop-external"
              ];
              description = ''
                Who may download a sanitized copy of the app's database: the members of any
                of these authentik groups, by name. The directory's groups are among them;
                one for people outside the directory is made in authentik. Naming a group
                is what has a copy made each night, where the site has a `devDataServer`
                app (docs/reference/kinds.md, "Development data").
              '';
            };
            database = mkOption {
              type = types.str;
              default = name;
              description = "The database copied. Set by the kind.";
            };
            sanitize = mkOption {
              type = types.nullOr types.lines;
              default = null;
              description = ''
                Shell that takes every real value out of the database named by `database`,
                in place, on the throwaway PostgreSQL that $PGHOST and $PGUSER reach, or
                fails. The working directory is its own. Set by the kind, where the product
                has a sanitizer.
              '';
            };
          };
          config = lib.mkIf (sources ? ${name}) {
            backup.hostPostCommand = lib.mkAfter (
              if recipient == null then
                ''
                  echo ${lib.escapeShellArg "${name}: no development copy made: ${unprovisioned}"} >&2
                  exit 1
                ''
              else
                "${publish name hostApps.${name}}"
            );
          };
        }
      )
    );
  };

  config = lib.mkIf (servers != { }) {
    cluster.secrets.generators.dev-data-bucket = {
      share = true;
      prompts.access-key = {
        description = "S3 access key id for the development copies' bucket (${dd.bucket os})";
        persist = true;
      };
      prompts.secret-key = {
        description = "Its secret";
        type = "hidden";
        persist = true;
      };
    };
    # Rotating it leaves the copies already uploaded unreadable: the next night's are not.
    cluster.secrets.generators.dev-data-key = {
      share = true;
      files.identity = { };
      files.recipient.secret = false;
      runtimeInputs = [ pkgs.age ];
      script = ''
        age-keygen -pq -o "$out/identity" 2>/dev/null
        age-keygen -y "$out/identity" | tr -d '\n' > "$out/recipient"
      '';
    };

    system.checks = lib.mkIf (config.cluster.secrets.requireProvisioned && recipient == null) [
      (pkgs.runCommand "dev-data-unprovisioned" { } ''
        echo ${lib.escapeShellArg "dev-data: ${unprovisioned}"} >&2
        exit 1
      '')
    ];

    assertions =
      lib.mapAttrsToList (n: a: {
        assertion = a.devData.sanitize != null;
        message = "clusterApps.${n}: devData.groups is set, and nothing can sanitize this app's database: only the odoo kind can (devData.sanitize).";
      }) sources
      ++ lib.mapAttrsToList (n: a: {
        assertion = a.backup.enable && (guest n).services.postgresql.enable;
        message = "clusterApps.${n}: devData.groups needs the app's nightly backup, of a PostgreSQL database: the copy is made from its dump.";
      }) sources
      ++ [
        {
          assertion = lib.length (lib.attrNames servers) == 1;
          message = "One devDataServer app per site, not ${lib.concatStringsSep ", " (lib.attrNames servers)}: they would share a bucket and a key.";
        }
        {
          assertion = recipient == null || builtins.match "age1pq1[02-9ac-hj-np-z]+" recipient != null;
          message = "${recipientFile.storedAs} must be one post-quantum age recipient (age1pq1..., from `age-keygen -pq`): the development copies are encrypted to it.";
        }
        {
          assertion = !(lib.elem dd.bucketName (clusterLib.juicefs.volumeApps hostApps));
          message = "A JuiceFS volume named ${dd.bucketName} would have the bucket of the development copies (lib/dev-data.nix): rename its app, or set its juicefsVolume.";
        }
      ];
  };
}
