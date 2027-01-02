# modules/dev-data.nix — clusterApps.<name>.devData: a sanitized copy of the app's database as
# it is now, for its developers.
#
#   devData.groups = [ "dev-shop" ];
#
# A developer asks the devDataServer app for one, and it asks the node it is on, whichever
# that is: every node has each app's state, a minute or two behind at most
# (modules/app-state.nix). The node clones the newest snapshot, starts a throwaway database
# server on the clone, runs the kind's sanitizer there, and puts the result, encrypted, in the
# cluster's dev-data bucket (lib/dev-data.nix), where the service reads it. The app's own
# server does nothing for it, and a clone shares its blocks with the snapshot until one side
# writes, so what there is to wait for is the sanitizer and the dump. Without a devDataServer
# app none of this exists.
#
#   dev-data-copy-<app>.service   makes one. `systemctl start` on any node does too.
#   dev-data-ask.socket           starts that for the service: an app's name in, and once the
#                                 unit has ended, {"name": …} or {"error": …} out. That is all
#                                 the service can say to the node, and of these apps only. One
#                                 copy per app is made at a time: a second start waits for
#                                 the first.
#
# ── what the sanitizer can reach ────────────────────────────────────────────
# It runs the app's own code over real data, so it gets the database's files and nothing
# else: a transient unit with a user of its own, no network, no secret, no view of the node's
# other apps, and a disk that is gone when it ends. What it writes to its standard output is
# the copy. It fails when it finds a real value in what it was told to keep (odoo-nix's
# `odoo db sanitize`), and then nothing is uploaded, the copies from before stay, the
# developer is told, and the unit is left failed, which alerts (UnitFailed).
#
# ── what is left on the node ────────────────────────────────────────────────
# Nothing. All that is written, the plain copy too, is in the clone, and the clone is
# destroyed however the unit ends.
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

  runDir = dirOf dd.askDir;
  resultsDir = "${runDir}/results";
  # Beside /state, as the previews' clones are. Nothing is there but copies being made.
  cloneRoot = "/state-dev-data";

  # Each engine: where the guest has its data; what starts a server on it, from the guest's
  # own package, and lets the sanitizer reach it; and the dump, and what it is called. The
  # files are as the snapshot caught them, so the server recovers as after a power cut.
  engines = {
    postgresql =
      n:
      let
        pg = (guest n).services.postgresql;
        preload = pg.settings.shared_preload_libraries or null;
      in
      {
        inherit (pg) dataDir;
        package = pg.finalPackage or pg.package;
        suffix = "dump";
        start = ''
          # The app's server's own: its lock, its standby's marks, its changed settings.
          (cd ${pg.dataDir} && rm -f postmaster.pid standby.signal recovery.signal && : > postgresql.auto.conf)
          echo "local all all trust" > hba.conf
          : > ident.conf
          # wal_level: a replication slot the app has must not keep this one from starting.
          cat > server.conf <<EOF
          hba_file = '$work/hba.conf'
          ident_file = '$work/ident.conf'
          listen_addresses = '''
          unix_socket_directories = '$work/sock'
          wal_level = logical
          fsync = off
          full_page_writes = off
          ${lib.optionalString (preload != null) "shared_preload_libraries = '${preload}'"}
          EOF
          # The databases are in a locale of the guest's.
          export LOCALE_ARCHIVE=${(guest n).i18n.glibcLocales}/lib/locale/locale-archive
          pg_ctl -D ${pg.dataDir} -w -t 900 -l server.log -o "-c config_file=$work/server.conf" start > /dev/null \
            || down
          trap 'pg_ctl -D ${pg.dataDir} -m immediate stop > /dev/null 2>&1 || true' EXIT
          export PGHOST=$work/sock
          # Not `postgres`: Odoo refuses to run as it.
          psql -XAtq -v ON_ERROR_STOP=1 -U ${pg.superUser or "postgres"} -d postgres \
            -c 'create role devdata superuser login'
          export PGUSER=devdata
        '';
        dump = db: "pg_dump -Fc --no-owner --no-acl ${db}";
      };
    mariadb =
      n:
      let
        my = (guest n).services.mysql;
      in
      {
        inherit (my) dataDir package;
        suffix = "sql.gz";
        start = ''
          cat > init.sql <<EOF
          create or replace user devdata@localhost identified by ''';
          grant all on *.* to devdata@localhost with grant option;
          EOF
          # The guest's configuration, for what its files depend on, and over it what is this
          # server's own. Neither the app's scheduled events nor its replication runs.
          mariadbd --defaults-file=${my.configFile} --basedir=${my.package} --datadir=${my.dataDir} \
            --init-file="$work/init.sql" --socket="$work/sock/db.sock" --pid-file="$work/server.pid" \
            --log-error="$work/server.log" --skip-networking --skip-slave-start --event-scheduler=OFF \
            --innodb-buffer-pool-size=1G --innodb-flush-log-at-trx-commit=0 --sync-binlog=0 > /dev/null 2>&1 &
          server=$!
          trap 'kill -9 "$server" 2> /dev/null || true' EXIT
          export MYSQL_UNIX_PORT=$work/sock/db.sock
          printf '[client]\nuser = devdata\nsocket = %s\n' "$MYSQL_UNIX_PORT" > "$HOME/.my.cnf"
          for _ in $(seq 900); do
            if mariadb -e 'select 1' > /dev/null 2>&1; then break; fi
            kill -0 "$server" 2> /dev/null || down
            sleep 1
          done
          mariadb -e 'select 1' > /dev/null || down
        '';
        # Without --databases it names none, and goes into whichever it is restored to.
        dump =
          db: "mariadb-dump --single-transaction --quick --routines --triggers --events ${db} | gzip -c";
      };
  };
  engineOf =
    n:
    if (guest n).services.postgresql.enable then
      engines.postgresql n
    else if (guest n).services.mysql.enable then
      engines.mariadb n
    else
      null;

  # The one of the app's state directories that its database is in, { guest; sub; }: where
  # the guest has it, and where it is in the app's dataset.
  dataOf =
    n:
    let
      engine = engineOf n;
      inside = lib.filterAttrs (
        at: _: engine != null && lib.hasPrefix "/var/lib/" at && lib.hasPrefix "${at}/" "${engine.dataDir}/"
      ) hostApps.${n}.localState;
      at = lib.head (lib.attrNames inside);
    in
    if inside == { } then
      null
    else
      {
        guest = at;
        sub = lib.removePrefix "/state/clients/${n}/" inside.${at};
      };

  # Inside the unit: the server up, the sanitizer, the dump out.
  sanitize =
    name: a:
    let
      engine = engineOf name;
    in
    pkgs.writeShellScript "dev-data-sanitize-${name}" ''
      set -euo pipefail
      umask 077
      export PATH=${
        lib.makeBinPath [
          engine.package
          pkgs.coreutils
          pkgs.gzip
        ]
      }
      # Standard output is the copy's alone: what the tools say goes to the journal.
      exec 3>&1 1>&2
      work=$(mktemp -d /var/tmp/dev-data.XXXXXX)
      cd "$work"
      mkdir home sock
      export HOME=$work/home LC_ALL=C.UTF-8
      # The server's log says why it did not start. Later it can quote rows, and stays here.
      down() {
        echo "the database server did not start on the snapshot's files" >&2
        tail -n 20 server.log >&2 || true
        exit 1
      }
      ${engine.start}
      # In a shell of its own: whatever it does to this one, the dump is not skipped.
      (
      ${a.devData.sanitize}
      )
      ${engine.dump (lib.escapeShellArg a.devData.database)} >&3
    '';

  # One argument of systemd-run per line, for the shell.
  sandbox =
    name:
    let
      data = dataOf name;
      files = "${cloneRoot}/${name}/${data.sub}";
      # A user per app: two copies being made at once are strangers to each other.
      user = "dev-data-${builtins.substring 0 12 (builtins.hashString "sha256" name)}";
    in
    lib.escapeShellArgs (
      map (p: "--property=${p}") [
        "DynamicUser=yes"
        "User=${user}"
        # The files are the guest's server's. As root (+), outside the sandbox.
        "ExecStartPre=+${pkgs.coreutils}/bin/chown -hR ${user}:${user} ${files}"
        # Nothing of /var/lib but the data, which is where the guest has it.
        "TemporaryFileSystem=/var/lib:ro"
        "BindPaths=${files}:${data.guest}"
        "InaccessiblePaths=-/mnt -/run/secrets -/state -/state-preview -${cloneRoot} -${runDir}"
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
        # Behind everything the node serves.
        "Nice=19"
        "CPUWeight=10"
        "IOWeight=10"
        "MemoryMax=4G"
        "OOMScoreAdjust=900"
        "RuntimeMaxSec=3h"
      ]
    );

  hostPath = lib.makeBinPath [
    pkgs.age
    pkgs.coreutils
    pkgs.rclone
    config.boot.zfs.package
    config.systemd.package
    config.cluster.state.package
  ];

  make =
    name: a:
    pkgs.writeShellScript "dev-data-copy-${name}" ''
      set -euo pipefail
      umask 077
      export PATH=${hostPath}
      APP=${name}
      # What the service is told, and tells the developer: a sentence of this script's own,
      # never what a tool said.
      say() {
        mkdir -p ${resultsDir}
        printf '%s\n' "$1" > ${resultsDir}/${name}.new
        mv ${resultsDir}/${name}.new ${resultsDir}/${name}
      }
      told() { say "{\"error\": \"$1. The cluster's operators have the log (dev-data-copy-$APP).\"}"; }
      fail() {
        told "$1"
        echo "$APP: $1" >&2
        exit 1
      }
      told "the copy could not be made"
      ${lib.optionalString (recipient == null) ''
        echo ${lib.escapeShellArg "${name}: ${unprovisioned}"} >&2
        fail "there is nothing to encrypt a copy to yet"
      ''}
      src=$(cluster-state newest "$APP") || fail "there is no snapshot of the app's data yet"
      stamp=$(date -u -d "@$(zfs get -H -p -o value creation "$src")" +%Y%m%d-%H%M%S)

      export RCLONE_CONFIG=/dev/null RCLONE_CONFIG_DEVDATA_TYPE=s3 RCLONE_CONFIG_DEVDATA_PROVIDER=Other
      export RCLONE_CONFIG_DEVDATA_NO_CHECK_BUCKET=true
      export RCLONE_CONFIG_DEVDATA_ENDPOINT=${lib.escapeShellArg os.endpoint} RCLONE_CONFIG_DEVDATA_REGION=${lib.escapeShellArg os.region}
      RCLONE_CONFIG_DEVDATA_ACCESS_KEY_ID=$(cat ${secretPath dd.bucketGenerator "access-key"})
      RCLONE_CONFIG_DEVDATA_SECRET_ACCESS_KEY=$(cat ${secretPath dd.bucketGenerator "secret-key"})
      export RCLONE_CONFIG_DEVDATA_ACCESS_KEY_ID RCLONE_CONFIG_DEVDATA_SECRET_ACCESS_KEY
      dest=devdata:${lib.escapeShellArg "${dd.bucket os}/${name}"}
      # A snapshot is taken only if something was written, so this one can have a copy.
      if [ -n "$(rclone lsf --files-only --include "$stamp.*" "$dest" 2> /dev/null || true)" ]; then
        say "{\"name\": \"$stamp\"}"
        echo "$APP: nothing was written since the copy of $stamp; none made"
        exit 0
      fi

      clone=''${src%%/*}/dev-data/$APP
      parent=''${clone%/*}
      # Two apps' first copies at once: one of them finds it made.
      zfs create -o mountpoint=none -o canmount=off -o com.sun:auto-snapshot=false "$parent" 2> /dev/null \
        || zfs list -H -o name "$parent" > /dev/null
      # What is written to it is on the disk the apps are on. A sanitizer writes each row
      # again, a few times at most, and one gone wrong stops here.
      held=$(zfs get -H -p -o value logicalreferenced "$src")
      zfs clone -o mountpoint=${cloneRoot}/${name} -o readonly=off -o devices=off -o setuid=off -o exec=off \
        -o com.sun:auto-snapshot=false -o quota=$((held * 4 + (4 << 30))) "$src" "$clone"
      [ -d ${cloneRoot}/${name}/${(dataOf name).sub} ] || fail "there is no database in the app's newest snapshot yet"
      # The sandbox is given one directory of the clone, and not this one.
      work=${cloneRoot}/${name}/.dev-data
      mkdir "$work"

      # What it says goes through a pipe, so that the journal has it as this unit's.
      systemd-run --quiet --collect --wait --pipe --unit="dev-data-sanitize-$APP" ${sandbox name} \
        -- ${sanitize name a} 2>&1 > "$work/copy" < /dev/null | cat >&2 \
        || fail "sanitizing it failed, so there is no new copy"
      [ -s "$work/copy" ] || fail "sanitizing it left nothing"
      sum=$(sha256sum "$work/copy")
      object="$stamp.$(stat -c %s "$work/copy").''${sum%% *}.${(engineOf name).suffix}.age"
      # To a file first: a failure half way leaves no object.
      age -r ${lib.escapeShellArg (toString recipient)} -o "$work/$object" "$work/copy"
      rclone copyto "$work/$object" "$dest/$object" || fail "the copy could not be stored"
      say "{\"name\": \"$stamp\"}"
      echo "$APP: development copy of $stamp uploaded, sanitized and encrypted"
      # After a new one only, so a sanitizer that keeps refusing never empties the folder.
      rclone delete --min-age 14d "$dest" || echo "$APP: warning: could not delete the old copies" >&2
    '';

  # Before and after, however it ended: a unit that was killed, or a node that went down,
  # leaves the clone behind, and maybe the sandbox.
  clean =
    name:
    pkgs.writeShellScript "dev-data-clean-${name}" ''
      export PATH=${hostPath}
      systemctl stop dev-data-sanitize-${name}.service 2> /dev/null
      state=$(cluster-state dataset ${name}) || exit 0
      clone=''${state%%/*}/dev-data/${name}
      for _ in $(seq 10); do
        zfs list -H -o name "$clone" > /dev/null 2>&1 || exit 0
        zfs destroy "$clone" && exit 0
        sleep 1
      done
      echo "${name}: $clone could not be destroyed" >&2
      exit 1
    '';

  ask = pkgs.writeShellScript "dev-data-ask" ''
    export PATH=${hostPath}
    IFS= read -r -t 5 -n 64 app
    case "$app" in
      ${lib.concatStringsSep " | " (lib.attrNames sources)}) ;;
      *) echo '{"error": "no copies are made of that app"}'; exit 0 ;;
    esac
    # Until it has ended. One under way is waited for, not begun again.
    systemctl start "dev-data-copy-$app.service"
    cat "${resultsDir}/$app" || echo '{"error": "the copy could not be made"}'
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
                Who may have a sanitized copy of the app's database: the members of any of
                these groups, by the names the identity provider gives them in the ID
                token. A copy is made when one of them asks for it, where the site has a
                `devDataServer` app (docs/reference/kinds.md, "Development data").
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
                in place, or fails. It runs beside a throwaway server on a clone of the
                app's data: PostgreSQL, which $PGHOST and $PGUSER reach, or MariaDB, which
                ~/.my.cnf (the user `devdata`, without a password) and $MYSQL_UNIX_PORT do.
                The working directory is its own. Set by the kind, where the product has a
                sanitizer.
              '';
            };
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
    # Rotating it leaves the copies already uploaded unreadable: the next one is not.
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

    systemd.tmpfiles.rules = [
      # Nobody else on the node reaches the socket in it: only the service's container
      # has the inner directory, which must be there before it starts.
      "d ${runDir} 0700 root root -"
      "d ${dd.askDir} 0755 root root -"
      "d ${cloneRoot} 0700 root root -"
    ];
    systemd.sockets.dev-data-ask = lib.mkIf (sources != { }) {
      description = "Asked for development copies, by the service that hands them out";
      wantedBy = [ "sockets.target" ];
      listenStreams = [ "${dd.askDir}/${dd.askSocket}" ];
      socketConfig = {
        Accept = true;
        SocketMode = "0666";
        MaxConnections = 16;
      };
    };
    systemd.services = lib.optionalAttrs (sources != { }) (
      {
        "dev-data-ask@" = {
          description = "One request for a development copy";
          serviceConfig = {
            ExecStart = ask;
            StandardInput = "socket";
            StandardOutput = "socket";
            StandardError = "journal";
          };
        };
      }
      // lib.mapAttrs' (
        name: a:
        lib.nameValuePair "dev-data-copy-${name}" {
          description = "A sanitized copy of ${name}'s database, for its developers";
          wants = [ "network-online.target" ];
          after = [ "network-online.target" ];
          # Somebody waits for it: a deploy lets it end.
          restartIfChanged = false;
          # Asked for again right after a failure, it runs again.
          startLimitIntervalSec = 0;
          serviceConfig = {
            Type = "oneshot";
            ExecStartPre = [
              # Or what the last one said would be this one's answer, should it not get to it.
              "${pkgs.coreutils}/bin/rm -f ${resultsDir}/${name}"
              (clean name)
            ];
            ExecStart = make name a;
            ExecStopPost = clean name;
            TimeoutStartSec = "4h";
          };
        }
      ) sources
    );

    system.checks = lib.mkIf (config.cluster.secrets.requireProvisioned && recipient == null) [
      (pkgs.runCommand "dev-data-unprovisioned" { } ''
        echo ${lib.escapeShellArg "dev-data: ${unprovisioned}"} >&2
        exit 1
      '')
    ];

    assertions =
      lib.mapAttrsToList (n: a: {
        assertion = a.devData.sanitize != null;
        message = "clusterApps.${n}: devData.groups is set, and nothing can sanitize this app's database: only the odoo and frappe kinds can (devData.sanitize), and frappe needs a frappe-nix that has lib.sanitizeCopy.";
      }) sources
      ++ lib.mapAttrsToList (n: _: {
        assertion = config.cluster.state.enable && dataOf n != null;
        message = "clusterApps.${n}: devData.groups needs a PostgreSQL or MariaDB database in the app's localState, and cluster.state (modules/app-state.nix): the copy is made of a snapshot of it.";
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
