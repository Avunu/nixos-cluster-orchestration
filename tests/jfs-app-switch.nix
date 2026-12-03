# VM test: a deploy that changes an app's JuiceFS units does not bounce the app.
#
# container@<app> is bound to the app's mount (lib/mk-app-container.nix), and the mount
# requires nothing a switch may stop (modules/storage-juicefs.nix). Before that, a
# switch that changed the mount unit (a JuiceFS update, an edit to its script) stopped
# it, systemd passed the stop on to the container, and the app was down until Nomad
# noticed its task gone and started it again: the deploy bounced every app on JuiceFS
# behind Nomad's back.
#
# One machine, node1: the REAL modules/storage-juicefs.nix and
# modules/storage-juicefs-format.nix over the fixture's secrets (as tests/jfs-encrypted.nix),
# a plain PostgreSQL for the metadata (tests/lib/jfs-plain-pg.nix) and `rclone serve s3`
# for the bucket, on the same machine. The app is the fixture's first app on JuiceFS,
# and its container is a stand-in with the real container@'s bindings (BindsTo, After,
# restartIfChanged) read from the fixture's node1: what the switch does to the
# container follows from those and from the mount and format units, which are
# production's. The specialisation `changed` is the next deploy: the mount and format
# scripts edited, so both units change, and the app's S3 pair rotated, which is what
# re-running the format on a switch is for.
#
# Subtests (controls, for the mutants):
#
#   switch-keeps-app        the switch leaves the container and its mount running,
#                           the same invocations, still mounted
#   format-reruns-on-switch ...and runs the volume's format again
#   rotation-reaches-running-mount
#                           ...which puts the new S3 pair into the volume's settings,
#                           where the running mount picks it up: it still writes once
#                           the old pair is revoked. Before, the bounce was what
#                           brought a new pair to an app's mount.
#   no-restore-under-live-mount
#                           a format run again under the live mount, finding the
#                           volume's metadata gone, refuses and leaves JuiceFS's tables
#                           as they are, instead of dropping them under the client
#   change-at-next-start    the app stopped and started, as Nomad does: the changed
#                           mount script is the one that runs
#   failed-format-blocks-mount
#                           a format that did not succeed keeps the mount, and so
#                           the app, from starting, as Requires did
#
# Mutants (flake.nix legacyPackages.mutants):
#   jfs-app-mount-restarts    the mount restartIfChanged again   -> switch-keeps-app
#   jfs-app-format-required   the mount requires its format       -> switch-keeps-app
#   jfs-app-format-no-rerun   the format restartIfChanged = false -> format-reruns-on-switch
#   jfs-app-rotation-dropped  the format never puts a new pair in -> rotation-reaches-running-mount
#   jfs-app-restore-under-mount  no look at the mount first        -> no-restore-under-live-mount
#   jfs-app-format-unchecked  no check that the format succeeded  -> failed-format-blocks-mount
#
# Run: nix build .#checks.x86_64-linux.jfs-app-switch -L   (needs KVM; about 2 GB RAM)
{
  pkgs,
  lib,
  topology,
  harnessFor,
  secretsModule,
  # The fixture site: which app, and how its container is bound.
  fixtureNode,
  mutant ? "",
  extraModule ? { },
  # An edit to the app volume's format script, in the system and in the deploy alike:
  # how a mutant removes one of its steps.
  formatEdit ? (text: text),
}:
let
  s3Port = 8333;
  testTopology = lib.recursiveUpdate topology {
    objectStorage.endpoint = "http://127.0.0.1:${toString s3Port}";
  };
  harness = harnessFor testTopology;
  clusterLib = import ../lib { inherit lib; };
  net = clusterLib.net;
  jfs = clusterLib.juicefs;
  os = testTopology.objectStorage;
  node = testTopology.nodes.node1;
  meshIp = net.meshIp testTopology node;

  fixtureApps = fixtureNode.config.clusterApps;
  app = lib.findFirst (
    n: fixtureApps.${n}.juicefsPaths != { }
  ) (throw "jfs-app-switch: no fixture app has files on JuiceFS") (lib.attrNames fixtureApps);
  realApp = fixtureApps.${app};
  realContainer = fixtureNode.config.systemd.services."container@${app}";
  v = jfs.appVolume os realApp.juicefsVolume;
  mountUnit = "juicefs-mount${v.suffix}.service";
  formatUnit = "juicefs-format${v.suffix}.service";
  # The real container is bound to the mount: what this test is about.
  bound =
    assert lib.elem mountUnit realContainer.bindsTo;
    realContainer.bindsTo;

  s3ak = harness.fixtureFor "ovh-s3" "access-key";
  s3sk = harness.fixtureFor "ovh-s3" "secret-key";

  # A mutant's edit, to this volume's format script only (the cluster volume's has the
  # same name, and is not under test).
  edit =
    name: text:
    if name == "juicefs-format" && lib.hasInfix "-U ${v.db} " text then formatEdit text else text;
  # What the next deploy changes: a line at the top of both scripts, which also says
  # which script ran.
  changed = name: text: "echo 'jfs-app-switch: changed ${name}' >&2\n" + edit name text;
  # ...and the app's S3 pair, rotated: the issuer has given a new one, and the old one
  # still works until the test revokes it.
  rotatedAk = "ci-rotated-app";
  rotatedSk = "0123456789abcdef0123456789abcdef01234567";
in
pkgs.testers.runNixOSTest {
  name = "jfs-app-switch";

  node.specialArgs = {
    topology = testTopology;
    inherit clusterLib;
  };

  nodes.node1 =
    { config, pkgs, ... }:
    let
      vars = config.cluster.secrets.generators;
    in
    {
      imports = [
        secretsModule
        ../modules/vars.nix
        ../modules/storage-juicefs.nix
        ../modules/storage-juicefs-format.nix
        ./lib/jfs-plain-pg.nix
        (harness.secretsModuleFor (
          gen:
          lib.elem gen [
            "ovh-s3"
            "juicefs-pg"
            "juicefs-rsa"
            (jfs.appKeyGenerator v.app)
            (jfs.appS3Generator v.app)
          ]
        ))
        extraModule
      ];
      # The part of the catalogue the JuiceFS modules read: which volumes there are.
      options.clusterApps = lib.mkOption { type = lib.types.raw; };

      config = {
        _module.args = {
          inherit node;
          nodeName = "node1";
        };

        clusterApps.${app} = { inherit (realApp) juicefsPaths juicefsVolume; };

        virtualisation.memorySize = 2048;
        virtualisation.cores = 2;
        system.stateVersion = testTopology.stateVersion;

        cluster.secrets = {
          machine = "node1";
          directory = toString ./fixtures;
          masterIdentities = import ./fixtures/master-identities.nix;
        };

        # The mesh address, under the unit name the mount waits for (as tests/jfs-encrypted.nix).
        systemd.services."${net.meshIf}-ready" = {
          wantedBy = [ "multi-user.target" ];
          path = [ pkgs.iproute2 ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          script = ''
            ip link add ${net.meshIf} type dummy 2>/dev/null || true
            ip addr replace ${meshIp}/24 dev ${net.meshIf}
            ip link set ${net.meshIf} up
          '';
        };

        # The app's bucket.
        systemd.services.s3 = {
          wantedBy = [ "multi-user.target" ];
          before = [ formatUnit ];
          serviceConfig.Restart = "on-failure";
          # The fixture's pair, or the pairs in /run/s3-auth, one a line: how the rotation
          # issues a new key and then revokes the old one (as tests/jfs-encrypted.nix).
          script = ''
            mkdir -p /srv/s3/${v.bucket}
            keys=()
            if [ -s /run/s3-auth ]; then
              while read -r k; do keys+=(--auth-key "$k"); done < /run/s3-auth
            else
              keys=(--auth-key ${s3ak},${s3sk})
            fi
            exec ${pkgs.rclone}/bin/rclone serve s3 --addr 127.0.0.1:${toString s3Port} \
              "''${keys[@]}" /srv/s3
          '';
        };

        # The app's database and role, as modules/storage-juicefs-pg.nix makes them.
        services.postgresql.authentication = lib.mkAfter ''
          host ${v.db} ${v.db} 0.0.0.0/0 scram-sha-256
        '';
        systemd.services.jfs-app-pg-setup = {
          after = [ "juicefs-pg-setup.service" ];
          requires = [ "juicefs-pg-setup.service" ];
          before = [ formatUnit ];
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            User = "postgres";
            LoadCredential = [ "pw:${jfs.volumeCredPath vars v "pgpass"}" ];
          };
          script = ''
            pw=$(cat "$CREDENTIALS_DIRECTORY/pw")
            ${config.services.postgresql.package}/bin/psql -v ON_ERROR_STOP=1 --no-psqlrc -v pw="$pw" <<'EOF'
            CREATE ROLE ${v.db} LOGIN;
            ALTER ROLE ${v.db} WITH PASSWORD :'pw';
            CREATE DATABASE ${v.db} OWNER ${v.db};
            EOF
          '';
        };

        # The cluster's own volume is not under test here.
        systemd.services.juicefs-mount.enable = lib.mkForce false;
        systemd.services.jfs-health.enable = lib.mkForce false;
        systemd.services.jfs-nomad-meta.enable = lib.mkForce false;
        systemd.timers.jfs-nomad-meta.enable = lib.mkForce false;
        systemd.timers.jfs-probe.enable = lib.mkForce false;
        systemd.timers.juicefs-format.enable = lib.mkForce false;
        systemd.timers.jfs-meta-dump-age.enable = lib.mkForce false;

        # The stand-in container: the real one's bindings, and a process that needs
        # the mount.
        systemd.services."container@${app}" = {
          inherit (realContainer) after restartIfChanged;
          bindsTo = bound;
          serviceConfig = {
            ExecStartPre = "${pkgs.util-linux}/bin/mountpoint -q ${v.mountPoint}";
            ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
          };
        };

        cluster.juicefs.scriptEdit = lib.mkDefault edit;

        specialisation.changed.configuration = {
          cluster.juicefs.scriptEdit = changed;
          # The rotated pair, where the secrets land, after the fixtures are written.
          system.activationScripts.rotatedAppS3 = lib.stringAfter [ "fixtureSecrets" ] ''
            printf %s ${rotatedAk} > ${jfs.volumeCredPath vars v "s3ak"}
            printf %s ${rotatedSk} > ${jfs.volumeCredPath vars v "s3sk"}
          '';
          # As a rotation changes it in production: the ciphertext's hash.
          systemd.services."juicefs-format${v.suffix}".restartTriggers = [ "rotated" ];
        };

        environment.systemPackages = [
          pkgs.util-linux
          # The app's metadata database, as its owner sees it.
          (pkgs.writeShellScriptBin "appdb" ''
            exec ${pkgs.util-linux}/bin/runuser -u postgres -- ${config.services.postgresql.package}/bin/psql \
              -X -q -t -A -v ON_ERROR_STOP=1 -d ${v.db} -c "$1"
          '')
        ];
      };
    };

  testScript = ''
    import time

    MUTANT = "${mutant}"
    ${builtins.readFile ./lib/control.py}

    CONTAINER = "container@${app}.service"
    MOUNT = "${mountUnit}"
    FORMAT = "${formatUnit}"
    MNT = "${v.mountPoint}"
    OLD_PAIR = "${s3ak},${s3sk}"
    NEW_PAIR = "${rotatedAk},${rotatedSk}"

    def prop(unit, p):
        return node1.succeed(f"systemctl show -p {p} --value {unit}").strip()

    def state():
        return {u: (prop(u, "ActiveState"), prop(u, "InvocationID")) for u in (CONTAINER, MOUNT, FORMAT)}

    def since():
        return node1.succeed("date +%s").strip()

    def journal(unit, ts):
        return node1.succeed(f"journalctl -u {unit} --since @{ts} --no-pager -o cat")

    def s3_auth(*pairs):
        node1.succeed("printf '%s\\n' " + " ".join(f"'{p}'" for p in pairs) + " > /run/s3-auth && systemctl restart s3.service")
        node1.wait_for_open_port(${toString s3Port})

    def jfs_tables():
        return node1.succeed("appdb \"SELECT count(*) FROM information_schema.tables WHERE table_name LIKE 'jfs\\_%'\"").strip()

    def main():
        node1.wait_for_unit("multi-user.target")
        node1.wait_for_unit("jfs-app-pg-setup.service")
        node1.wait_for_unit("s3.service")

        with subtest("the app starts, and with it its volume"):
            node1.succeed(f"systemctl start {CONTAINER}")
            node1.succeed(f"mountpoint -q {MNT}")
            before = state()
            print(f"before the switch: {before}")
            assert all(s == "active" for s, _ in before.values()), before

        with subtest("a switch that changes the mount and the format leaves the app running"):
            # The issuer has made the new pair; the old one still works.
            s3_auth(OLD_PAIR, NEW_PAIR)
            ts = since()
            rc, out = node1.execute("/run/current-system/specialisation/changed/bin/switch-to-configuration test 2>&1")
            print(out)
            after = state()
            mounted = node1.execute(f"mountpoint -q {MNT}")[0] == 0
            detail = f"switch rc {rc}, before {before}, after {after}, mounted {mounted}"
            print(detail)
            control(
                "switch-keeps-app",
                rc == 0 and after[CONTAINER] == before[CONTAINER] and after[MOUNT] == before[MOUNT] and mounted,
                detail,
            )
            control(
                "format-reruns-on-switch",
                after[FORMAT][0] == "active"
                and after[FORMAT][1] != before[FORMAT][1]
                and "jfs-app-switch: changed juicefs-format" in journal(FORMAT, ts),
                detail,
            )

        with subtest("the switch brings the new S3 pair to the running mount"):
            reloaded = False
            for _ in range(90):
                if "${rotatedAk}" in journal(MOUNT, ts):
                    reloaded = True
                    break
                time.sleep(2)
            applied = "vars not yet applied" in journal(FORMAT, ts)
            # The old pair revoked at the issuer.
            s3_auth(NEW_PAIR)
            wrote = node1.execute(f"timeout 120 dd if=/dev/urandom of={MNT}/rotated bs=1M count=2 conv=fsync status=none")[0]
            node1.execute(f"rm -f {MNT}/rotated")
            still = state()
            detail = f"format applied the new pair {applied}, the mount reloaded it {reloaded}, write with the old pair revoked rc {wrote}, {still}"
            print(detail)
            control(
                "rotation-reaches-running-mount",
                applied and reloaded and wrote == 0 and still[CONTAINER] == before[CONTAINER] and still[MOUNT] == before[MOUNT],
                detail,
            )

        with subtest("a format run again under the live mount never restores or formats"):
            # The volume's metadata gone while its client runs (every copy of the database
            # lost), and a switch running the format again: the format row moved aside, so
            # the engine says "not formatted" and the tables are still JuiceFS's own.
            node1.succeed("appdb \"UPDATE jfs_setting SET name = 'format-aside' WHERE name = 'format'\"")
            tables_before = jfs_tables()
            ts = since()
            node1.execute(f"systemctl restart {FORMAT}")
            rc = prop(FORMAT, "ExecMainStatus")
            log = journal(FORMAT, ts)
            tables_after = jfs_tables()
            mount_state = prop(MOUNT, "ActiveState")
            detail = f"format rc {rc}, tables {tables_before} -> {tables_after}, mount {mount_state}; log tail {log[-300:]!r}"
            print(detail)
            control(
                "no-restore-under-live-mount",
                rc == "5" and "refusing to restore or format" in log and tables_after == tables_before and mount_state == "active",
                detail,
            )
            node1.succeed("appdb \"UPDATE jfs_setting SET name = 'format' WHERE name = 'format-aside'\"")
            node1.succeed(f"systemctl reset-failed {FORMAT}; systemctl restart {FORMAT}")

        with subtest("the changed mount takes effect at the app's next start"):
            node1.succeed(f"systemctl stop {CONTAINER}")
            node1.wait_until_succeeds(f"! systemctl is-active --quiet {MOUNT}", timeout=60)
            ts = since()
            node1.succeed(f"systemctl start {CONTAINER}")
            log = journal(MOUNT, ts)
            control("change-at-next-start", "jfs-app-switch: changed juicefs-mount" in log, log)
            node1.succeed(f"mountpoint -q {MNT}")

        with subtest("a format that did not succeed keeps the mount, and the app, from starting"):
            node1.succeed(f"systemctl stop {CONTAINER}")
            node1.wait_until_succeeds(f"! systemctl is-active --quiet {MOUNT}", timeout=60)
            node1.wait_until_succeeds(f"! systemctl is-active --quiet {FORMAT}", timeout=60)
            # A drop-in in /run: the unit's own file is in /etc, which a runtime mask
            # cannot cover. The format then fails as a refusal does, without a retry.
            node1.succeed(
                f"mkdir -p /run/systemd/system/{FORMAT}.d"
                f" && printf '[Service]\\nExecStartPre=${pkgs.coreutils}/bin/false\\n' > /run/systemd/system/{FORMAT}.d/fail.conf"
                " && systemctl daemon-reload"
            )
            rc, _ = node1.execute(f"systemctl start {CONTAINER}")
            mounted = node1.execute(f"mountpoint -q {MNT}")[0] == 0
            detail = f"start rc {rc}, mount {prop(MOUNT, 'ActiveState')}, mounted {mounted}"
            print(detail)
            control("failed-format-blocks-mount", rc != 0 and not mounted, detail)
            node1.succeed(f"rm -r /run/systemd/system/{FORMAT}.d && systemctl daemon-reload")
            node1.succeed("systemctl reset-failed")
            node1.succeed(f"systemctl start {CONTAINER}")
            node1.succeed(f"mountpoint -q {MNT}")

    run_main(main)
  '';
}
