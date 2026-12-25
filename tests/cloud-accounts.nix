# Eval-level check of tunnel.accountId (lib/cloud.nix, modules/app-container.nix): what
# `avc cloud` makes for an app whose tunnel is in the cluster's Cloudflare account, and
# what it leaves alone for one whose tunnel is in another (a client zone's, made by
# `wordpress-nix edge provision`). And which backup buckets `topology.cloud.minio` makes:
# the ones on its server, none without it (tests/cloud-minio.nix runs the configuration
# against a server).
#
# lib/cloud.nix reads only the reference node's `cluster.nomadApps` and the site's name,
# so the apps here are plain attribute sets of the fields it reads: no node is
# evaluated. The assertion that keeps such an app's hostnames out of the cluster's zones
# lives in modules/app-container.nix and is checked by tests/container-tunnel.nix.
#
# Run: nix build .#checks.<system>.cloud-accounts
{
  pkgs,
  lib,
  clusterLib,
}:
let
  own = "00000000000000000000000000000000";
  client = "11111111111111111111111111111111";

  topology = {
    nodes.node1 = {
      index = 1;
      tags = [ "nomad-server" ];
    };
    cloud.cloudflare = {
      accountId = own;
      zones."example.com" = "zone-example-com";
    };
  };

  app = accountId: id: hosts: {
    tunnel = {
      inherit id accountId;
      ingress = lib.genAttrs hosts (_: "unix:/run/app/app.sock");
      credentials = null;
    };
  };

  cloudWith =
    topology: apps:
    import ../lib/cloud.nix {
      inherit lib topology clusterLib;
      nixosConfigurations.node1 = {
        config.cluster.nomadApps = apps;
        _module.specialArgs.clusterSite.name = "accounts";
      };
    };
  cloudFor = cloudWith topology;

  # ── topology.cloud.minio ──
  backupOn = endpoint: bucket: {
    type = "s3";
    inherit endpoint bucket;
    region = "us-east-1";
  };
  minioTopology =
    backup: minio:
    {
      inherit (topology) nodes;
      inherit backup;
    }
    // lib.optionalAttrs (minio != null) { cloud.minio = minio; };
  # Both targets on the one server (the state one's endpoint with a trailing slash), and
  # the endpoint taken from the nightly one's.
  both = cloudWith (minioTopology {
    target = backupOn "http://backup.example.net:9000" "nightly";
    state.target = backupOn "http://backup.example.net:9000/" "hourly";
  } { }) { };
  # Only the state target there: the nightly one is a rest-server.
  stateOnly = cloudWith (minioTopology
    {
      target = {
        type = "rest";
        url = "https://rest.example.net";
      };
      state.target = backupOn "https://backup.example.net" "hourly";
    }
    {
      endpoint = "https://backup.example.net";
      noncurrentDays = 14;
    }
  ) { };
  # No cloud.minio: nothing of it, though the target is the same server.
  without = cloudWith (minioTopology {
    target = backupOn "https://backup.example.net" "nightly";
  } null) { };
  # A server neither target is on.
  elsewhere = cloudWith (minioTopology {
    target = backupOn "https://backup.example.net" "nightly";
  } { endpoint = "https://other.example.net"; }) { };
  fails = x: !(builtins.tryEval (builtins.deepSeq x x)).success;
  policyOf = c: k: builtins.fromJSON c.config.resource.minio_iam_policy.${k}.policy;

  c = cloudFor {
    # The cluster's account, by default and by name: made here.
    default = app null "" [ "default.example.com" ];
    named = app own "00000000-0000-4000-8000-000000000020" [ "named.example.com" ];
    # Another account, with an id and without: nothing made here.
    client = app client "00000000-0000-4000-8000-000000000021" [
      "client.example.org"
      "www.client.example.org"
    ];
    unprovisioned = app client "" [ "pending.example.org" ];
  };
  res = c.config.resource;
  tunnels = res.cloudflare_zero_trust_tunnel_cloudflared;
  records = res.cloudflare_dns_record;
  imports = map (i: i.to) c.config."import";

  # Only apps in another account: no tunnel or DNS resource at all, nothing to import.
  onlyClients = cloudFor {
    client = app client "00000000-0000-4000-8000-000000000021" [ "client.example.org" ];
  };

  checks = [
    {
      name = "an app with no accountId gets its tunnel and its record in a listed zone";
      ok =
        tunnels ? default
        && tunnels.default.account_id == own
        && records ? default_example_com
        && c.writeback.tunnels ? default
        && !c.writeback.tunnels.default.known;
    }
    {
      name = "an app whose accountId is the cluster's is treated as one with none: made, and its id imported";
      ok =
        tunnels ? named
        && records ? named_example_com
        && lib.elem "cloudflare_zero_trust_tunnel_cloudflared.named" imports
        && c.writeback.tunnels.named.known;
    }
    {
      name = "an app in another account gets no tunnel, no import and no record";
      ok =
        !(tunnels ? client)
        && !(tunnels ? unprovisioned)
        && !(res.random_bytes ? tunnel_client)
        && !(lib.any (lib.hasSuffix "client") imports)
        && !(records ? client_example_org)
        && !(records ? www_client_example_org)
        && !(records ? pending_example_org);
    }
    {
      name = "an app in another account has nothing written back, and no output";
      ok =
        !(c.writeback.tunnels ? client)
        && !(c.writeback.tunnels ? unprovisioned)
        && !(c.config.output ? tunnel_client)
        && !(c.config.output ? tunnel_unprovisioned);
    }
    {
      name = "its hostnames are reported as someone else's to make";
      ok =
        lib.sort lib.lessThan c.writeback.unmanagedHosts == [
          "client.example.org"
          "pending.example.org"
          "www.client.example.org"
        ];
    }
    {
      name = "a site whose only tunnels are in other accounts asks OpenTofu for no Cloudflare resource";
      ok =
        !(onlyClients.config ? resource)
        && !(onlyClients.config ? "import")
        && onlyClients.writeback.tunnels == { }
        && onlyClients.writeback.unmanagedHosts == [ "client.example.org" ];
    }
    {
      name = "the MinIO provider is absent from a site without cloud.minio";
      ok =
        !(c.config.terraform.required_providers ? minio)
        && !(c.config.provider ? minio)
        && !((c.config.data or { }) ? minio_iam_users)
        && !(without.enabled)
        && !(without.config ? resource)
        && without.writeback.vars == { };
    }
    {
      name = "cloud.minio makes both backup buckets on its server, the endpoint the nightly target's";
      ok =
        both.enabled
        &&
          both.config.provider.minio == {
            minio_server = "backup.example.net:9000";
            minio_ssl = false;
            minio_region = "us-east-1";
          }
        && both.config.resource.minio_s3_bucket.backup.bucket == "nightly"
        && both.config.resource.minio_s3_bucket.state_backup.bucket == "hourly"
        && both.config.resource.minio_iam_user.backup.name == "accounts-backup"
        && both.config.resource.minio_iam_user.state_backup.name == "accounts-state-backup"
        && both.config.resource.minio_iam_policy.state_backup.name == "accounts-state-backup"
        &&
          both.config.resource.minio_ilm_policy.backup.rule == [
            {
              id = "expire-hidden-versions";
              status = "Enabled";
              noncurrent_expiration = [ { days = "30d"; } ];
              expired_object_delete_marker = true;
            }
          ];
    }
    {
      name = "each MinIO user's policy names its own bucket, bare and its objects, and nothing that destroys a version";
      ok =
        lib.all
          (
            k:
            let
              p = policyOf both k;
              st = lib.head p.Statement;
              bucket = both.config.resource.minio_s3_bucket.${k}.bucket;
            in
            p.Version == "2012-10-17"
            && lib.length p.Statement == 1
            && st.Effect == "Allow"
            &&
              st.Resource == [
                "arn:aws:s3:::${bucket}"
                "arn:aws:s3:::${bucket}/*"
              ]
            &&
              lib.sort lib.lessThan st.Action == [
                "s3:AbortMultipartUpload"
                "s3:DeleteObject"
                "s3:GetBucketLocation"
                "s3:GetObject"
                "s3:ListBucket"
                "s3:ListBucketMultipartUploads"
                "s3:ListMultipartUploadParts"
                "s3:PutObject"
              ]
            && !(lib.elem "s3:DeleteObjectVersion" st.Action)
            && !(lib.any (
              a: lib.hasPrefix "s3:PutBucket" a || lib.hasPrefix "s3:DeleteBucket" a || a == "s3:*"
            ) st.Action)
          )
          [
            "backup"
            "state_backup"
          ];
    }
    {
      name = "the MinIO users' key pairs are written into the backup targets' vars";
      ok =
        both.writeback.vars == {
          minio_backup_access_key = "backup-target/access-key";
          minio_backup_secret_key = "backup-target/secret-key";
          minio_state_backup_access_key = "backup-state-target/access-key";
          minio_state_backup_secret_key = "backup-state-target/secret-key";
        }
        &&
          both.config.output.minio_state_backup_secret_key == {
            value = "\${minio_iam_user.state_backup.secret}";
            sensitive = true;
          };
    }
    {
      name = "a target elsewhere gets nothing on the MinIO server, and noncurrentDays is the topology's";
      ok =
        !(stateOnly.config.resource.minio_s3_bucket ? backup)
        && stateOnly.config.provider.minio.minio_ssl
        && stateOnly.config.resource.minio_ilm_policy.state_backup.rule != [ ]
        &&
          (lib.head stateOnly.config.resource.minio_ilm_policy.state_backup.rule).noncurrent_expiration == [
            { days = "14d"; }
          ]
        &&
          lib.attrNames stateOnly.writeback.vars == [
            "minio_state_backup_access_key"
            "minio_state_backup_secret_key"
          ];
    }
    {
      name = "cloud.minio on a server neither target is on is refused, not silently empty";
      ok = fails elsewhere.config;
    }
  ];

  failed = lib.filter (x: !x.ok) checks;
in
pkgs.runCommand "cloud-accounts-checks" { } (
  if failed == [ ] then
    ''
      echo "${toString (builtins.length checks)} tunnel.accountId and cloud.minio checks passed"
      touch $out
    ''
  else
    ''
      echo "FAILED:" >&2
      ${lib.concatMapStringsSep "\n" (x: ''echo "  - ${x.name}" >&2'') failed}
      exit 1
    ''
)
