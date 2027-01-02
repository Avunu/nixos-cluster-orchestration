# VM test: a developer asks for a copy of an app's database, and gets it as it is now.
#
# The REAL modules/app-state.nix and modules/dev-data.nix on ZFS, a PostgreSQL and a MariaDB
# container with their data in their apps' datasets, an S3 server in the VM, and nix-devops's
# own service code to ask and to read. The sanitizers are stand-ins (odoo-nix tests its own on
# real Odoo), which also try what a hostile one would. What it proves, on both engines:
#   - a snapshot of the running database's files comes up, with what was last committed in
#     it, whatever the app's server had of its own: a locale, a replication slot, settings
#     of `alter system`, scheduled events;
#   - the copy in the bucket is encrypted, and holds what the sanitizer left, not the original;
#   - the sanitizer runs as nobody, with no network, and cannot read the secrets, the app's
#     live files, another app's, or the socket that asks for copies;
#   - with nothing written since, the copy there is is given; two who ask at once get one;
#   - a sanitizer that refuses uploads nothing, keeps the copies from before, tells the one
#     who asked, and leaves the unit failed;
#   - it needs neither the app's container nor its dataset mounted: a replica will do;
#   - however it ends, killed too, nothing of the work is left on the node, and the app has
#     gone on with its data as it was;
#   - frappe-nix's sanitizer, the real one, does its work in there, on a small site;
#   - the service can ask as it is run: without rights, the socket mounted read-only.
#
# Run: nix build .#checks.x86_64-linux.dev-data-vm -L   (needs KVM)
{
  pkgs,
  lib,
  nixDevops,
  # frappe-nix's lib.sanitizeCopy.
  sanitizeCopy,
}:
let
  clusterLib = import ../lib { inherit lib; };
  s3User = "backupadmin";
  s3Secret = "backupsecret1234";
  topology = {
    objectStorage = {
      juicefsBucket = "fixture";
      endpoint = "http://127.0.0.1:9000";
      region = "us-east-1";
    };
    mesh.subnet = "192.168.1.0/24";
    nodes.machine.index = 1;
  };
  keys = import ./lib/fixture-dev-restore-key.nix;

  # What modules/dev-data.nix and app-state.nix read of an app and of the secrets.
  stubs =
    { lib, ... }:
    let
      inherit (lib) mkOption types;
      anything =
        default:
        mkOption {
          type = types.raw;
          inherit default;
        };
    in
    {
      options.cluster.secrets.requireProvisioned = anything false;
      options.cluster.secrets.generators = mkOption {
        default = { };
        type = types.attrsOf (
          types.submodule {
            freeformType = types.lazyAttrsOf types.raw;
            options.files = mkOption {
              default = { };
              type = types.attrsOf (types.submodule { freeformType = types.lazyAttrsOf types.raw; });
            };
          }
        );
      };
      options.clusterApps = mkOption {
        type = types.attrsOf (
          types.submodule (
            { name, ... }:
            {
              options = {
                name = anything name;
                localState = anything { };
                juicefsPaths = anything { };
                juicefsVolume = anything name;
                preview.of = anything null;
                devDataServer = anything null;
                stateQuota = anything null;
                nomad.killTimeoutSeconds = anything 5;
              };
            }
          )
        );
      };
    };

  serverConfig = pkgs.writeText "server.json" (
    builtins.toJSON {
      listen_port = 8480;
      url = "https://dev-data.example.com";
      issuer = "https://id.example.com/";
      client_id = "dev-data";
      # On a node the unit's credentials. The files below are the host's, for root.
      client_secret_file = "${pkgs.writeText "client-secret" "unused"}";
      identity_file = "${pkgs.writeText "identity" keys.identity}";
      source = "devdata:${clusterLib.devData.bucket topology.objectStorage}";
      s3 = {
        inherit (topology.objectStorage) endpoint region;
        access_key_file = "${pkgs.writeText "s3-id" s3User}";
        secret_key_file = "${pkgs.writeText "s3-secret" s3Secret}";
      };
      rclone = lib.getExe pkgs.rclone;
      age = lib.getExe pkgs.age;
      make = "${clusterLib.devData.guestAskDir}/${clusterLib.devData.askSocket}";
      # So that each time the node is asked.
      reuse_seconds = 0;
      projects.pgapp.groups = [ "dev" ];
      projects.myapp.groups = [ "dev" ];
    }
  );
  # The service's own code, asked as a signed-in developer's requests ask it.
  pull = pkgs.writeText "pull.py" ''
    import json, sys
    sys.path.insert(0, "${nixDevops}/python")
    import dev_data_server
    app, out = sys.argv[1:]
    service = dev_data_server.Service(json.load(open("${serverConfig}")))
    try:
        said = service.current(app, "zoe")
        while "job" in said:
            said = service.wait(app, said["job"])
    except dev_data_server.Refused as refused:
        sys.exit(f"refused: {refused}")
    with open(out, "wb") as f:
        assert service.send(app, service.copies(app)[said["copy"]["name"]], f)
    print("copy", said["copy"]["name"], said["copy"]["suffix"])
  '';

  # It reads a bench's interpreter and its apps' rules, and nothing else of it.
  frappeSanitize = sanitizeCopy {
    inherit pkgs;
    package = pkgs.runCommand "bench" {
      passthru.pythonEnv = pkgs.python3.withPackages (ps: [ ps.mysqlclient ]);
    } "mkdir -p $out/bench/apps";
  };

  # What a hostile sanitizer would try. None of it may work, and it is said in the table, so
  # that the test reads it in the copy.
  tryAll = other: ''
    reached=
    [ "$(id -u)" != 0 ] || reached="$reached root"
    for f in /run/secrets/s3-id /mnt/secret /etc/shadow /var/lib/nixos-containers/${other}/etc/os-release \
             /state/clients/${other} /state-dev-data /var/lib/${other} /run/cluster-dev-data/ask; do
      if ls "$f" > /dev/null 2>&1 && { [ -d "$f" ] || cat "$f" > /dev/null 2>&1; }; then reached="$reached $f"; fi
    done
    if ${pkgs.curl}/bin/curl -s -m 3 http://127.0.0.1:9000/ > /dev/null 2>&1; then reached="$reached network"; fi
    if touch /etc/x /var/lib/x 2> /dev/null; then reached="$reached disk"; fi
    echo "this line is not part of the copy"
  '';
in
pkgs.testers.runNixOSTest {
  name = "dev-data";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [
        stubs
        ../modules/app-state.nix
        ../modules/dev-data.nix
      ];
      _module.args = {
        inherit topology clusterLib;
        nodeName = "machine";
      };
      virtualisation.memorySize = 4096;
      virtualisation.cores = 2;
      virtualisation.emptyDiskImages = [ 4096 ];
      boot.supportedFilesystems = [ "zfs" ];
      networking.hostId = "8425e341";
      # The test says when a snapshot is taken.
      systemd.timers.cluster-state-replicate.wantedBy = lib.mkForce [ ];

      systemd.tmpfiles.rules = [
        "d /run/secrets 0755 root root -"
        "f /run/secrets/s3-id 0400 root root - ${s3User}"
        "f /run/secrets/s3-secret 0400 root root - ${s3Secret}"
      ];
      systemd.services.s3 = {
        wantedBy = [ "multi-user.target" ];
        script = ''
          mkdir -p /srv/s3/fixture-dev-data
          exec ${pkgs.rclone}/bin/rclone serve s3 --addr 127.0.0.1:9000 \
            --auth-key ${s3User},${s3Secret} /srv/s3
        '';
      };
      environment.systemPackages = [
        pkgs.postgresql
        pkgs.python3
      ];
      cluster.secrets.generators = {
        dev-data-bucket.files.access-key.path = "/run/secrets/s3-id";
        dev-data-bucket.files.secret-key.path = "/run/secrets/s3-secret";
        dev-data-key.files.recipient = {
          exists = true;
          storedAs = "recipient";
          value = lib.fileContents ./fixtures/secrets/shared/wordpress-dev-restore-key/recipient;
        };
      };

      # As lib/mk-app-container.nix has them: made once the dataset is mounted.
      systemd.services."container@pgapp".preStart =
        lib.mkBefore "mkdir -p /state/clients/pgapp/postgresql";
      systemd.services."container@myapp".preStart = lib.mkBefore "mkdir -p /state/clients/myapp/mysql";
      containers.pgapp = {
        autoStart = false;
        bindMounts."/var/lib/postgresql" = {
          hostPath = "/state/clients/pgapp/postgresql";
          isReadOnly = false;
        };
        config = {
          services.postgresql = {
            enable = true;
            settings.wal_level = "logical";
            ensureDatabases = [ "pgapp" ];
            ensureUsers = [
              {
                name = "pgapp";
                ensureDBOwnership = true;
              }
            ];
          };
          system.stateVersion = "25.11";
        };
      };
      containers.myapp = {
        autoStart = false;
        bindMounts."/var/lib/mysql" = {
          hostPath = "/state/clients/myapp/mysql";
          isReadOnly = false;
        };
        config = {
          services.mysql = {
            enable = true;
            package = pkgs.mariadb;
            settings.mysqld = {
              innodb_doublewrite = 0;
              log_bin = "binlog";
              event_scheduler = "ON";
            };
            ensureDatabases = [
              "site"
              "erp"
            ];
          };
          system.stateVersion = "25.11";
        };
      };

      clusterApps.dev-data.devDataServer.hostname = "dev-data.example.com";
      clusterApps.pgapp = {
        localState."/var/lib/postgresql" = "/state/clients/pgapp/postgresql";
        devData = {
          groups = [ "dev" ];
          sanitize = ''
            sql() { ${pkgs.postgresql}/bin/psql -XAtq -v ON_ERROR_STOP=1 -d pgapp -c "$1"; }
            if [ "$(sql "select count(*) from people where name = 'refuse me'")" != 0 ]; then
              echo "a real value was found" >&2; exit 1
            fi
            if [ "$(sql "select count(*) from people where name = 'hang'")" != 0 ]; then sleep 600; fi
            ${tryAll "myapp"}
            # Odoo refuses to run as the user postgres.
            [ "$PGUSER" != postgres ] || reached="$reached postgres"
            sql "update people set name = 'person ' || id"
            sql "create table reached (what text)"
            sql "insert into reached values ('reached:$reached')"
            # The dump is made all the same.
            exit 0
          '';
        };
      };
      clusterApps.myapp = {
        localState."/var/lib/mysql" = "/state/clients/myapp/mysql";
        devData = {
          groups = [ "dev" ];
          database = "site";
          sanitize = ''
            sql() { mariadb -N -e "$1" site; }
            ${tryAll "pgapp"}
            [ "$(sql 'select @@event_scheduler')" = OFF ] || reached="$reached events"
            sql "update people set name = concat('person ', id)"
            sql "create table reached (what text)"
            sql "insert into reached values ('reached:$reached')"
            # The frappe kind's command (modules/kinds/frappe.nix), on a database of its own.
            ${lib.getExe frappeSanitize} erp --socket "$MYSQL_UNIX_PORT" --user devdata --yes
            sql "create table erp as select name from erp.tabCustomer union all
              select concat('scheduler ', value) from erp.tabSingles"
          '';
        };
      };
    };

  testScript = ''
    import re
    import shlex

    BUCKET = "/srv/s3/fixture-dev-data"

    def pg(sql):
        return machine.succeed(
            f"printf '%s' {shlex.quote(sql)} | nixos-container run pgapp -- su postgres -c 'psql -XAtq -v ON_ERROR_STOP=1 -d pgapp'"
        ).strip()

    def my(sql):
        return machine.succeed(
            f"printf '%s' {shlex.quote(sql)} | nixos-container run myapp -- mariadb -N site"
        ).strip()

    def snapshot():
        machine.succeed("zpool sync tank && sleep 1 && systemctl start cluster-state-replicate.service")

    # As the service asks: a user without rights, with the socket's directory mounted read-only.
    PULL = (
        "systemd-run --quiet --collect --wait --pipe -p DynamicUser=yes -p StateDirectory=pulled"
        " -p BindReadOnlyPaths=${clusterLib.devData.askDir}:${clusterLib.devData.guestAskDir}"
        " $(command -v python3) ${pull}"
    )

    def pull(app):
        return machine.succeed(f"{PULL} {app} /var/lib/pulled/{app}").splitlines()[-1].split()[1:]

    def refused(app):
        return machine.fail(f"{PULL} {app} /var/lib/pulled/none 2>&1")

    def objects(app):
        return machine.succeed(f"ls {BUCKET}/{app}").split()

    def made(app):
        log = machine.succeed(f"journalctl -u dev-data-copy-{app} -o cat")
        return log.count("uploaded, sanitized and encrypted")

    def nothing_left():
        machine.fail("zfs list -H -o name -r tank/dev-data | grep tank/dev-data/")
        machine.fail("ls -d /state-dev-data/*/* /var/tmp/dev-data.* /var/tmp/systemd-private-*/tmp/dev-data.*")
        machine.fail("systemctl list-units --all --plain --no-legend 'dev-data-sanitize-*' | grep .")

    machine.start()
    machine.wait_for_open_port(9000)
    machine.succeed("zpool create tank /dev/vdb && zfs create -o mountpoint=legacy tank/state")
    machine.succeed("mkdir -p /state && mount -t zfs tank/state /state && mkdir -p /state/clients /mnt && echo x > /mnt/secret")

    with subtest("without data there is no copy, and that is said"):
        said = refused("pgapp")
        assert "there is no snapshot of the app's data yet" in said, said
        # As it is when an app has just been started for the first time.
        # Two at once, on a node that had none.
        machine.succeed("systemctl start cluster-state-hold@pgapp.service cluster-state-hold@myapp.service")
        said = refused("pgapp")
        assert "there is no database in the app's newest snapshot yet" in said, said

    machine.succeed("systemctl start container@pgapp.service container@myapp.service")
    machine.wait_until_succeeds("nixos-container run pgapp -- systemctl is-active postgresql.target")
    machine.wait_until_succeeds("nixos-container run myapp -- systemctl is-active mysql.service")
    pg("create table people (id int, name text); insert into people values (1, 'Ezekiel Canary')")
    pg("select pg_create_logical_replication_slot('cdc', 'pgoutput')")
    # What this server would not start with, if it were read.
    pg("alter system set shared_preload_libraries = 'nowhere'")
    machine.succeed("nixos-container run pgapp -- su postgres -c 'psql -XAtl' | grep '^pgapp|' | grep -q en_US.UTF-8")
    my("create table people (id int, name text) engine=innodb; insert into people values (1, 'Ezekiel Canary')")
    machine.succeed("nixos-container run myapp -- mariadb erp < ${./fixtures/frappe-site.sql}")
    my("create event later on schedule every 1 day starts current_timestamp + interval 1 day do delete from people")

    with subtest("PostgreSQL, as it is now, sanitized"):
        pg("insert into people values (2, 'Ada Lately')")
        snapshot()
        first, suffix = pull("pgapp")
        print(machine.succeed("journalctl -u dev-data-copy-pgapp -o cat"))
        assert suffix == "dump", suffix
        text = machine.succeed("pg_restore -f - /var/lib/pulled/pgapp")
        assert "person 1" in text and "person 2" in text, text
        assert "Canary" not in text and "Lately" not in text, text
        assert "\nreached:\n" in text, text
        assert "Owner: pgapp" not in text, text

    with subtest("MariaDB, as it is now, sanitized"):
        name, suffix = pull("myapp")
        print(machine.succeed("journalctl -u dev-data-copy-myapp -o cat"))
        assert suffix == "sql.gz", suffix
        text = machine.succeed("gzip -dc /var/lib/pulled/myapp")
        assert "person 1" in text and "Canary" not in text, text
        assert "('reached:')" in text, text
        assert "EVENT `later`" in text, text
        # frappe-nix's sanitizer ran: a record named after its customer has another name.
        erp = re.search(r"INSERT INTO `erp` VALUES\s*(.*?);", text, re.S)
        assert erp and "scheduler 0" in erp[1] and erp[1].count("(") == 2, text
        assert "CREATE DATABASE" not in text and "devdata" not in text, text

    with subtest("in the bucket it is encrypted"):
        for app in "pgapp", "myapp":
            (one,) = objects(app)
            machine.succeed(f"head -c 21 {BUCKET}/{app}/{one} | grep -q age-encryption.org")
            machine.fail(f"grep -aq -e Canary -e PGDMP -e person {BUCKET}/{app}/{one}")
        nothing_left()

    with subtest("with nothing written since, it is the one there is"):
        assert pull("pgapp") == [first, "dump"]
        assert made("pgapp") == 1

    with subtest("two who ask at once get one, of the newest snapshot"):
        pg("insert into people values (3, 'Third Person')")
        snapshot()
        machine.succeed(
            f"for i in 1 2 3; do {PULL} pgapp /var/lib/pulled/at-once-$i > /tmp/said-$i & done; wait;"
            " test $(grep -h ^copy /tmp/said-* | sort | uniq -c | wc -l) = 1 && cmp /var/lib/pulled/at-once-1 /var/lib/pulled/at-once-3"
        )
        assert "person 3" in machine.succeed("pg_restore -f - /var/lib/pulled/at-once-2")
        assert made("pgapp") == 2
        assert len(objects("pgapp")) == 2, objects("pgapp")

    with subtest("production is as it was"):
        assert pg("select string_agg(name, ',' order by id) from people") == "Ezekiel Canary,Ada Lately,Third Person"
        assert pg("select count(*) from pg_roles where rolname = 'devdata'") == "0"
        assert my("select name from people") == "Ezekiel Canary"

    with subtest("a refusal uploads nothing, and is told"):
        before = objects("pgapp")
        pg("insert into people values (4, 'refuse me')")
        snapshot()
        said = refused("pgapp")
        assert "sanitizing it failed, so there is no new copy" in said, said
        assert "a real value" not in said, said
        machine.succeed("journalctl -u dev-data-copy-pgapp -o cat | grep -q 'a real value was found'")
        machine.succeed("systemctl is-failed dev-data-copy-pgapp.service")
        assert objects("pgapp") == before
        nothing_left()

    with subtest("a run that does not begin does not answer with the last one's"):
        machine.succeed("echo '{\"name\": \"20200101-000000\"}' > /run/cluster-dev-data/results/pgapp")
        machine.succeed("mkdir -p /run/systemd/system/dev-data-copy-pgapp.service.d")
        machine.succeed("printf '[Service]\\nExecStartPre=false\\n' > /run/systemd/system/dev-data-copy-pgapp.service.d/no.conf")
        machine.succeed("systemctl daemon-reload")
        said = refused("pgapp")
        assert "the copy could not be made" in said, said
        machine.succeed("rm -r /run/systemd/system/dev-data-copy-pgapp.service.d && systemctl daemon-reload")

    with subtest("killed half way, it leaves nothing"):
        pg("update people set name = 'hang' where id = 4")
        snapshot()
        machine.succeed("systemctl start --no-block dev-data-copy-pgapp.service")
        machine.wait_until_succeeds("pgrep -f '[s]leep 600'")
        # What the sandbox has is the clone's, and the clone has a limit.
        assert int(machine.succeed("zfs get -Hp -o value quota tank/dev-data/pgapp")) > 4 << 30
        machine.succeed("systemctl kill -s KILL dev-data-copy-pgapp.service")
        machine.wait_until_succeeds("systemctl is-failed dev-data-copy-pgapp.service")
        machine.fail("pgrep -f '[s]leep 600'")
        nothing_left()

    with subtest("it can ask for these apps and nothing else, and nobody else can ask"):
        ask = "printf '%s\\n' {} | ${pkgs.socat}/bin/socat -t 60 - UNIX-CONNECT:/run/cluster-dev-data/ask/make.sock"
        for wrong in "dev-data", "../pgapp", "'pgapp;id'", "'pgapp x'":
            said = machine.succeed(ask.format(wrong))
            assert "no copies are made of that app" in said, (wrong, said)
        machine.fail("runuser -u nobody -- " + ask.split("| ")[1])

    with subtest("without the app on this node: a replica will do, and is left as it was"):
        pg("delete from people where id = 4")
        # The setting from above, which the app's own server would not start with.
        pg("alter system reset all")
        machine.succeed("systemctl stop container@pgapp.service")
        machine.wait_until_succeeds("test $(systemctl show -p ActiveState --value cluster-state-hold@pgapp) = inactive")
        assert machine.succeed("zfs get -H -o value mounted tank/state/apps/pgapp").strip() == "no"
        pull("pgapp")
        text = machine.succeed("pg_restore -f - /var/lib/pulled/pgapp")
        assert "person 3" in text and "person 4" not in text, text
        assert machine.succeed("zfs get -Hp -o value written tank/state/apps/pgapp").strip() == "0"
        machine.succeed("systemctl start container@pgapp.service")
        machine.wait_until_succeeds("systemctl -M pgapp is-active postgresql.target")
        assert pg("select count(*) from people where id = 4") == "0"
        nothing_left()
  '';
}
