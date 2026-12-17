# VM test: `topology.cloud.minio`'s OpenTofu configuration (lib/cloud.nix), applied to a
# real MinIO-compatible server, and the key it hands the nodes, used the way a node uses it.
#
# The server is PGSTY Silo, the maintained fork of the MinIO server, from its release
# tarball: nixpkgs no longer ships MinIO (`minio` and `minio_legacy_fs` are removed, as
# abandoned upstream), and Silo keeps MinIO's admin API, which is what the provider
# speaks, with the stricter policy checks of its 2026 releases. OpenTofu and the
# provider are the ones avc runs, from Nix, with no network.
#
# What it proves:
#   - a bucket that exists already, with an object in it, is adopted with
#     `tofu import`, as docs/operations/providers.md says, and keeps what it holds;
#   - the configuration applies with an admin account, and a second plan changes
#     nothing; a second apply does not change the nodes' secret;
#   - the outputs are exactly what writeback.vars names, the nightly target's pair and
#     the state target's;
#   - the bucket is versioned, with hidden versions expired after noncurrentDays and
#     lone delete markers removed;
#   - restic works with the nodes' key: init, backup, forget --prune, check, and
#     unlock of a lock left by a killed backup;
#   - that key cannot delete an object version, change versioning, lifecycle or the
#     bucket's policy, or read the other bucket: what a prune deleted is hidden, and
#     still there;
#   - an operator account that is not the server's admin fails the plan, at the check
#     that names it, before anything is made.
#
# Run: nix build .#checks.x86_64-linux.cloud-minio -L   (needs KVM)
{
  pkgs,
  lib,
  clusterLib,
}:
let
  rootUser = "siloadmin";
  rootSecret = "silo-admin-secret-0123456789";
  endpoint = "http://127.0.0.1:9000";

  silo = pkgs.stdenvNoCC.mkDerivation rec {
    pname = "silo";
    version = "2026-12-07T07-00-00Z";
    src = pkgs.fetchurl {
      url = "https://github.com/pgsty/silo/releases/download/RELEASE.${version}/silo_20261207070000.0.0_linux_amd64.tar.gz";
      hash = "sha256-hmeiBOGYqPX6CNGgBt1QFq56ROSDB8UOtNy1YVPl6e0=";
    };
    sourceRoot = ".";
    # A static Go binary: nothing to patch.
    installPhase = ''
      install -Dm755 silo $out/bin/silo
    '';
  };

  target = bucket: {
    type = "s3";
    inherit endpoint bucket;
    region = "us-east-1";
  };
  topology = {
    nodes.node1 = {
      index = 1;
      tags = [ "nomad-server" ];
    };
    backup = {
      target = target "nightly-backups";
      state.target = target "state-backups";
    };
    cloud.minio.noncurrentDays = 30;
  };
  cloud = import ../lib/cloud.nix {
    inherit lib topology clusterLib;
    nixosConfigurations.node1 = {
      config.cluster.nomadApps = { };
      _module.specialArgs.clusterSite.name = "silotest";
    };
  };

  tofu = pkgs.opentofu.withPlugins (ps: [ ps.aminueza_minio ]);
in
pkgs.testers.runNixOSTest {
  name = "cloud-minio";

  nodes.machine = {
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;

    systemd.services.silo = {
      wantedBy = [ "multi-user.target" ];
      environment = {
        MINIO_ROOT_USER = rootUser;
        MINIO_ROOT_PASSWORD = rootSecret;
        # Where it keeps its client configuration; without HOME it asks getent.
        HOME = "/var/lib/silo";
      };
      script = ''
        mkdir -p "$HOME"

        mkdir -p /srv/silo
        exec ${silo}/bin/silo server /srv/silo --address 127.0.0.1:9000 --console-address 127.0.0.1:9001
      '';
    };

    environment.systemPackages = [
      tofu
      pkgs.restic
      pkgs.awscli2
      pkgs.jq
      pkgs.procps
      pkgs.curl
    ];
    environment.etc."cloud/main.tf.json".text = builtins.toJSON cloud.config;
    environment.etc."cloud/writeback.json".text = builtins.toJSON cloud.writeback;
    environment.variables = {
      TF_IN_AUTOMATION = "1";
      AWS_DEFAULT_REGION = "us-east-1";
      AWS_REQUEST_CHECKSUM_CALCULATION = "when_required";
      AWS_RESPONSE_CHECKSUM_VALIDATION = "when_required";
      AWS_PAGER = "";
    };
  };

  testScript = ''
    import json
    import shlex

    def aws(creds, args):
        ak, sk = creds
        return (
            f"AWS_ACCESS_KEY_ID={shlex.quote(ak)} AWS_SECRET_ACCESS_KEY={shlex.quote(sk)} "
            f"aws --endpoint-url ${endpoint} {args}"
        )

    admin = ("${rootUser}", "${rootSecret}")

    def tofu(args, user=admin, cwd="/root/cloud"):
        return (
            f"cd {cwd} && MINIO_USER={shlex.quote(user[0])} MINIO_PASSWORD={shlex.quote(user[1])} "
            f"tofu {args}"
        )

    def outputs():
        return json.loads(machine.succeed(tofu("output -json")))

    machine.start()
    machine.wait_for_unit("silo.service")
    machine.wait_for_open_port(9000, timeout=120)
    machine.wait_until_succeeds("curl -sf ${endpoint}/minio/health/live")

    with subtest("an existing bucket is adopted with tofu import, and keeps what it holds"):
        machine.succeed(aws(admin, "s3api create-bucket --bucket nightly-backups"))
        machine.succeed("echo before > /tmp/keep.txt")
        machine.succeed(aws(admin, "s3 cp /tmp/keep.txt s3://nightly-backups/old/keep.txt"))
        machine.succeed("mkdir -p /root/cloud && cp /etc/cloud/main.tf.json /root/cloud/")
        machine.succeed(tofu("init -input=false"))
        machine.succeed(tofu("import -input=false minio_s3_bucket.backup nightly-backups"))

    with subtest("the configuration applies with an admin account"):
        machine.succeed(tofu("apply -input=false -auto-approve"))
        assert machine.succeed(aws(admin, "s3 cp s3://nightly-backups/old/keep.txt -")).strip() == "before"

    with subtest("a second plan changes nothing, and a second apply keeps the nodes' secret"):
        first = outputs()
        rc, out = machine.execute(tofu("plan -input=false -detailed-exitcode -no-color"))
        assert rc == 0, f"the second plan is not empty ({rc}):\n{out}"
        machine.succeed(tofu("apply -input=false -auto-approve"))
        assert outputs() == first, "a later apply changed an output"

    with subtest("the outputs are what the write-back map names"):
        wb = json.loads(machine.succeed("cat /etc/cloud/writeback.json"))["vars"]
        assert wb == {
            "minio_backup_access_key": "backup-target/access-key",
            "minio_backup_secret_key": "backup-target/secret-key",
            "minio_state_backup_access_key": "backup-state-target/access-key",
            "minio_state_backup_secret_key": "backup-state-target/secret-key",
        }, wb
        out = outputs()
        assert set(wb) <= set(out), sorted(out)
        values = {var: out[name]["value"] for name, var in wb.items()}
        assert values["backup-target/access-key"] == "silotest-backup", values["backup-target/access-key"]
        assert values["backup-state-target/access-key"] == "silotest-state-backup"
        assert len(values["backup-target/secret-key"]) >= 16
        node = (values["backup-target/access-key"], values["backup-target/secret-key"])
        state_node = (values["backup-state-target/access-key"], values["backup-state-target/secret-key"])

    with subtest("both buckets are versioned, with hidden versions expired"):
        for bucket in ["nightly-backups", "state-backups"]:
            v = json.loads(machine.succeed(aws(admin, f"s3api get-bucket-versioning --bucket {bucket}")))
            assert v.get("Status") == "Enabled", v
            rules = json.loads(
                machine.succeed(aws(admin, f"s3api get-bucket-lifecycle-configuration --bucket {bucket}"))
            )["Rules"]
            assert len(rules) == 1, rules
            r = rules[0]
            assert r["Status"] == "Enabled", r
            assert r["NoncurrentVersionExpiration"]["NoncurrentDays"] == 30, r
            assert r["Expiration"]["ExpiredObjectDeleteMarker"] is True, r

    def restic(args, creds=None):
        ak, sk = creds or node
        return (
            f"AWS_ACCESS_KEY_ID={shlex.quote(ak)} AWS_SECRET_ACCESS_KEY={shlex.quote(sk)} "
            "RESTIC_PASSWORD=fixture-restic-password "
            "RESTIC_REPOSITORY=s3:${endpoint}/nightly-backups/apps/probe "
            f"restic -o s3.bucket-lookup=path {args}"
        )

    with subtest("restic works with the nodes' key: backup, prune, check, unlock"):
        machine.succeed("mkdir -p /srv/app && echo one > /srv/app/a.txt && head -c 2000000 /dev/urandom > /srv/app/blob")
        machine.succeed(restic("init"))
        machine.succeed(restic("backup /srv/app"))
        machine.succeed("echo two > /srv/app/a.txt && head -c 2000000 /dev/urandom > /srv/app/blob")
        machine.succeed(restic("backup /srv/app"))
        machine.succeed(restic("forget --keep-last 1 --prune"))
        machine.succeed(restic("check"))
        assert len(json.loads(machine.succeed(restic("snapshots --json")))) == 1

        # A backup killed while it holds its lock leaves the lock behind.
        machine.succeed(
            "(sleep 600 | " + restic("backup --stdin --stdin-filename held") + " &) >/dev/null 2>&1"
        )
        machine.wait_until_succeeds(restic("list locks --no-lock") + " | grep -q .")
        # restic from nixpkgs runs as a wrapper's child, so it is found by its arguments.
        machine.succeed("pkill -9 -f -- '--stdin-filename held'")
        machine.succeed(restic("unlock"))
        assert machine.succeed(restic("list locks --no-lock")).strip() == ""

    with subtest("what a prune deleted is hidden, not destroyed"):
        versions = json.loads(
            machine.succeed(aws(admin, "s3api list-object-versions --bucket nightly-backups --prefix apps/probe/"))
        )
        assert len(versions.get("DeleteMarkers", [])) > 0, "the prune deleted nothing"
        hidden = {m["Key"] for m in versions["DeleteMarkers"] if m["IsLatest"]}
        kept = {v["Key"] for v in versions["Versions"]}
        assert hidden <= kept, sorted(hidden - kept)

    with subtest("the nodes' key cannot destroy a version or change the bucket"):
        machine.succeed("echo v1 > /tmp/p && " + aws(node, "s3 cp /tmp/p s3://nightly-backups/probe.txt"))
        machine.succeed("echo v2 > /tmp/p && " + aws(node, "s3 cp /tmp/p s3://nightly-backups/probe.txt"))
        versions = json.loads(
            machine.succeed(aws(admin, "s3api list-object-versions --bucket nightly-backups --prefix probe.txt"))
        )["Versions"]
        assert len(versions) == 2, versions
        old = next(v["VersionId"] for v in versions if not v["IsLatest"])

        def refused(cmd, what):
            rc, out = machine.execute(cmd + " 2>&1")
            assert rc != 0 and "AccessDenied" in out, f"{what}: {rc}\n{out}"

        refused(aws(node, f"s3api delete-object --bucket nightly-backups --key probe.txt --version-id {old}"), "a version deleted")
        refused(
            aws(node, "s3api put-bucket-versioning --bucket nightly-backups --versioning-configuration Status=Suspended"),
            "versioning suspended",
        )
        refused(aws(node, "s3api delete-bucket-lifecycle --bucket nightly-backups"), "the lifecycle removed")
        refused(
            aws(node, "s3api put-bucket-policy --bucket nightly-backups --policy "
                + shlex.quote(json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]},
                    "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::nightly-backups/*"]}]}))),
            "a bucket policy set",
        )
        refused(aws(node, "s3 ls s3://state-backups/"), "the other bucket read")
        refused(aws(state_node, "s3 ls s3://nightly-backups/"), "the nightly bucket read with the state key")

        # A plain delete is allowed, and only hides.
        machine.succeed(aws(node, "s3api delete-object --bucket nightly-backups --key probe.txt"))
        versions = json.loads(
            machine.succeed(aws(admin, "s3api list-object-versions --bucket nightly-backups --prefix probe.txt"))
        )
        assert {v["VersionId"] for v in versions["Versions"]} >= {old}, versions
        v = json.loads(machine.succeed(aws(admin, "s3api get-bucket-versioning --bucket nightly-backups")))
        assert v.get("Status") == "Enabled", v

    with subtest("an operator account that is not the server's admin fails the plan, before anything is made"):
        machine.succeed("mkdir -p /root/cloud-user && cp /etc/cloud/main.tf.json /root/cloud-user/")
        machine.succeed(tofu("init -input=false", user=node, cwd="/root/cloud-user"))
        rc, out = machine.execute(tofu("plan -input=false -no-color", user=node, cwd="/root/cloud-user") + " 2>&1")
        assert rc != 0, out
        assert "data.minio_iam_users.admin_rights" in out, out
        assert "Access Denied" in out or "AccessDenied" in out, out
  '';
}
