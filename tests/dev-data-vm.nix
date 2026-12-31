# VM test: an app's nightly backup, then its development copy, as the service reads it.
#
# The REAL modules/backup-core.nix and modules/dev-data.nix, a PostgreSQL container, and an S3
# server in the VM. The sanitizer is a stand-in (odoo-nix tests its own on real Odoo), which
# also tries what a hostile one would. What it proves:
#   - the copy in the bucket is encrypted, and holds what the sanitizer left, not the original;
#   - the sanitizer runs as nobody, with no network, and cannot read the dumps, the secrets,
#     or another app's files;
#   - nix-devops's service lists the object and decrypts it, by the name the step gave it;
#   - a sanitizer that refuses uploads nothing, keeps the copy from before, and marks the
#     backup partial, with the backup itself written;
#   - nothing of the work is left on the node.
#
# Run: nix build .#checks.x86_64-linux.dev-data-vm -L   (needs KVM)
{
  pkgs,
  lib,
  nixDevops,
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
    backup = {
      target = {
        type = "s3";
        endpoint = "http://127.0.0.1:9000";
        bucket = "backups";
        region = "us-east-1";
      };
      schedule = "2099-01-01";
      maintenance = "2099-01-01";
      verify = "2099-01-01";
      retention = {
        daily = 7;
        weekly = 4;
        monthly = 12;
      };
      uploadLimitKiB = 0;
    };
  };
  keys = import ./lib/fixture-dev-restore-key.nix;

  # What modules/dev-data.nix and backup-core read of an app and of the secrets.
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
                backup = mkOption {
                  type = import ../lib/app-backup-type.nix { inherit lib; };
                  default = { };
                };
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
      issuer = "";
      authorize_url = "";
      token_url = "";
      client_id = "dev-data";
      client_secret_file = "/run/secrets/s3-secret";
      identity_file = "${pkgs.writeText "identity" keys.identity}";
      source = "devdata:${clusterLib.devData.bucket topology.objectStorage}";
      s3 = {
        inherit (topology.objectStorage) endpoint region;
        access_key_file = "/run/secrets/s3-id";
        secret_key_file = "/run/secrets/s3-secret";
      };
      rclone = lib.getExe pkgs.rclone;
      age = lib.getExe pkgs.age;
      projects.pgapp.groups = [ "dev" ];
    }
  );
  # The service's own code, asked as a signed-in developer's request asks it.
  read = pkgs.writeText "read.py" ''
    import json, sys
    sys.path.insert(0, "${nixDevops}/python")
    import dev_data_server
    service = dev_data_server.Service(json.load(open("${serverConfig}")))
    copies = service.copies("pgapp")
    newest = copies[max(copies)]
    with open(sys.argv[1], "wb") as out:
        assert service.send("pgapp", newest, out)
    print(len(copies))
  '';
in
pkgs.testers.runNixOSTest {
  name = "dev-data";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [
        stubs
        ../modules/backup-core.nix
        ../modules/dev-data.nix
      ];
      _module.args = {
        inherit topology clusterLib;
        node.tags = [ ];
        nodeName = "machine";
      };
      virtualisation.memorySize = 3072;
      virtualisation.cores = 2;

      systemd.tmpfiles.rules = [
        "d /run/secrets 0755 root root -"
        "f /run/secrets/s3-id 0400 root root - ${s3User}"
        "f /run/secrets/s3-secret 0400 root root - ${s3Secret}"
      ];
      systemd.services.s3 = {
        wantedBy = [ "multi-user.target" ];
        script = ''
          mkdir -p /srv/s3/backups /srv/s3/fixture-dev-data
          exec ${pkgs.rclone}/bin/rclone serve s3 --addr 127.0.0.1:9000 \
            --auth-key ${s3User},${s3Secret} /srv/s3
        '';
      };
      environment.systemPackages = [
        pkgs.postgresql
        pkgs.python3
      ];
      cluster.backup.credentialFiles = {
        password = "${pkgs.writeText "restic-password" "correct horse battery staple"}";
        id = "/run/secrets/s3-id";
        secret = "/run/secrets/s3-secret";
      };
      cluster.secrets.generators = {
        dev-data-bucket.files.access-key.path = "/run/secrets/s3-id";
        dev-data-bucket.files.secret-key.path = "/run/secrets/s3-secret";
        dev-data-key.files.recipient = {
          exists = true;
          storedAs = "recipient";
          value = lib.fileContents ./fixtures/secrets/shared/wordpress-dev-restore-key/recipient;
        };
      };

      containers.pgapp = {
        autoStart = true;
        config = {
          services.postgresql = {
            enable = true;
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

      clusterApps.dev-data = {
        devDataServer.hostname = "dev-data.example.com";
        backup.enable = false;
      };
      clusterApps.pgapp.devData = {
        groups = [ "dev" ];
        sanitize = ''
          psql=${pkgs.postgresql}/bin/psql
          refuse=$($psql -XAt -d pgapp -c "select count(*) from people where name = 'refuse me'")
          if [ "$refuse" != 0 ]; then echo "a real value was found" >&2; exit 1; fi
          # None of this may work. Said in the table, so that the test reads it in the copy.
          reached=
          [ "$(id -u)" != 0 ] || reached="$reached root"
          # Odoo refuses to run as the user postgres.
          [ "$PGUSER" != postgres ] || reached="$reached postgres"
          for f in /run/secrets/s3-id /var/lib/cluster-backup/staging/pgapp/pgapp.dump \
                   /var/lib/nixos-containers/pgapp/etc/os-release /mnt/secret; do
            if cat "$f" > /dev/null 2>&1; then reached="$reached $f"; fi
          done
          if ${pkgs.curl}/bin/curl -s -m 3 http://127.0.0.1:9000/ > /dev/null 2>&1; then reached="$reached network"; fi
          if touch /etc/x /var/lib/x 2> /dev/null; then reached="$reached disk"; fi
          echo "this line is not part of the copy"
          $psql -q -d pgapp -c "update people set name = 'person ' || id" \
            -c "create table reached (what text)" -c "insert into reached values ('$reached')"
        '';
      };
    };

  testScript = ''
    import shlex

    def pg(sql):
        return machine.succeed(
            f"printf '%s' {shlex.quote(sql)} | nixos-container run pgapp -- su postgres -c 'psql -XAtq -d pgapp'"
        ).strip()

    def status():
        return machine.succeed(
            "grep -h '^cluster_backup_last_status{app=\"pgapp\"}' /var/lib/prometheus-node-exporter-text/*.prom | awk '{print $2}'"
        ).strip()

    def objects():
        return machine.succeed("ls /srv/s3/fixture-dev-data/pgapp").split()

    bucket = "/srv/s3/fixture-dev-data/pgapp"
    machine.start()
    machine.wait_for_open_port(9000)
    machine.wait_for_unit("container@pgapp.service")
    machine.wait_until_succeeds("nixos-container run pgapp -- systemctl is-active postgresql.target")
    pg("create table people (id int, name text); insert into people values (1, 'Ezekiel Canary')")
    machine.succeed("mkdir -p /mnt && echo x > /mnt/secret")

    with subtest("the copy is made, encrypted, by the backup's run"):
        machine.succeed("systemctl start cluster-backup-pgapp.service")
        print(machine.succeed("journalctl -u cluster-backup-pgapp -o cat"))
        assert status() == "1", status()
        made = objects()
        assert len(made) == 1, made
        machine.succeed(f"head -c 21 {bucket}/{made[0]} | grep -q age-encryption.org")
        machine.fail(f"grep -aq -e Canary -e PGDMP {bucket}/{made[0]}")

    with subtest("the service reads it, and it holds what the sanitizer left"):
        machine.succeed("python3 ${read} /tmp/copy | grep -qx 1")
        text = machine.succeed("pg_restore -f - /tmp/copy")
        assert "person 1" in text and "Canary" not in text, text
        reached = text.split("COPY public.reached")[1].splitlines()[1]
        assert reached == "", f"the sanitizer reached:{reached}"
        assert "Owner: pgapp" not in text, text

    with subtest("production is as it was"):
        assert pg("select name from people") == "Ezekiel Canary"

    with subtest("a refusal uploads nothing, and says so"):
        pg("update people set name = 'refuse me'")
        machine.succeed("systemctl start cluster-backup-pgapp.service")
        assert status() == "2", status()
        machine.succeed("journalctl -u cluster-backup-pgapp -o cat | grep -q 'a real value was found'")
        machine.succeed("journalctl -u cluster-backup-pgapp -o cat | grep -q 'the snapshot was still written'")
        assert objects() == made

    with subtest("nothing of the work is left"):
        machine.fail("ls -d /var/lib/cluster-backup/dev-data.*")
        machine.fail("ls -d /var/tmp/dev-data.* /var/tmp/systemd-private-*/tmp/dev-data.*")
  '';
}
