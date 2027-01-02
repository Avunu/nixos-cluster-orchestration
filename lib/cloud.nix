# lib/cloud.nix — what the site needs from its providers, as one OpenTofu configuration.
#
#   nix eval --json .#cloud.config    the configuration (main.tf.json)
#   nix eval --json .#cloud.writeback where each output goes in the repository
#
# Derived, never edited: the buckets are the ones the topology names, the tunnels and
# DNS records are the ones the apps' hostnames need. `avc cloud plan` and `apply`
# (tools/avc/avc/flows/cloud.py) run OpenTofu over it on the operator's machine, with
# the providers' credentials from vars that no node holds, and put what the providers
# hand back where the rest of the site reads it: S3 key pairs into the site's secrets, a new
# tunnel's id into `apps/<app>.json`, its credentials into the app's own secret.
#
# What it makes, where `topology.cloud` names the provider:
#
#   OVH          per bucket (JuiceFS's, the binary cache's when an app is one, the
#                WordPress media mirror and dev-restore buckets when a site wants them,
#                and the state backup's when it is on the same endpoint): the bucket, a user of its own, that user's S3 key pair, and a
#                policy that reaches this bucket and no other. No user may delete an
#                object VERSION, and the state backup's bucket is versioned, with
#                versions past `noncurrentDays` expired: a node taken over can hide what
#                is there, not destroy it.
#                And the reverse name of an app's public address, where its block names
#                the OVH block it is in (publicBlocks.<b>.ovhBlock).
#   MinIO        the nightly backup's bucket (`backup.target`), and the state backup's
#                when it is on the same server: a MinIO-compatible one (MinIO itself,
#                PGSTY Silo), reached with its admin API. Per bucket: the bucket,
#                versioned, hidden versions expired after `noncurrentDays`; a user of
#                its own, whose name and secret are the nodes' key pair; and a policy
#                that reaches this bucket and no other, without
#                `s3:DeleteObjectVersion` or any change to the bucket's own settings.
#   Cloudflare   per app with a hostname: its tunnel (locally configured, as the
#                container expects), a proxied CNAME per hostname in a zone the
#                topology lists, and for a Samba DC the private route to its address.
#                An app's public addresses under their names, and the records an app, its
#                kind (a mail server's MX, SPF, DKIM and DMARC) or the topology asks for,
#                in those zones (lib/dns.nix). The
#                audit trail's R2 bucket, locked, when the topology names one. Not for
#                an app whose tunnel.accountId is another account: that tunnel and its
#                records are made where the zone is (a WordPress site's, by
#                `wordpress-nix edge provision`).
#
# Beside it, in `workers`: the email relay and the sign-in service (lib/workers.nix), which
# avc deploys with wrangler.
#
# Not here: the cluster's own two Workers (workers/cluster-ci, workers/cluster-watchdog:
# `wrangler deploy`), API tokens (the
# permission groups are the account's to name), Access policies (who may sign in is not
# in the topology), and a WordPress site's R2 bucket (the site provisioner's).
#
# A tunnel made by hand before this existed is adopted, not replaced: an app that has a
# `tunnel.id` gets an `import` block for it, which is a no-op once it is in the state,
# and its secret and name are left as they are. An OVH bucket that exists already is
# adopted too: the provider lists the project's buckets at every plan, and each one it
# lists is imported (below, "From ovh_cloud_project_storage"). So is a DNS record that says
# what ours would; one that says something else is left alone, with a warning, until the
# topology adopts it (lib/dns.nix). Not so the backup's bucket on a MinIO server: an `import` block for one
# would fail the plan where the bucket does not exist yet, so adopting one is
# `avc cloud tofu "import minio_s3_bucket.backup <bucket>"`, once.
#
# Buckets and tunnels carry `prevent_destroy`: removing one from the topology fails the
# plan instead of deleting client data.
{
  lib,
  topology,
  clusterLib,
  nixosConfigurations,
}:
let
  cloud = topology.cloud or { };
  ovh = cloud.ovh or null;
  minio = cloud.minio or null;
  cf = cloud.cloudflare or null;

  reference = clusterLib.net.referenceNode topology;
  cfg = nixosConfigurations.${reference}.config;
  apps = cfg.cluster.nomadApps;
  clusterName = nixosConfigurations.${reference}._module.specialArgs.clusterSite.name;

  # A resource name: letters, digits and underscores.
  slug = s: lib.replaceStrings [ "." "-" "/" ":" ] [ "_" "_" "_" "_" ] s;
  ref =
    type: name: attr:
    "\${${type}.${name}.${attr}}";

  # ── OVH object storage ─────────────────────────────────────────────────────
  os = topology.objectStorage;
  state = topology.backup.state or null;
  wp = clusterLib.wordpress;
  dd = clusterLib.devData;
  buckets = lib.optionalAttrs (ovh != null) (
    {
      juicefs = {
        name = os.juicefsBucket;
        versioned = false;
        # JuiceFS's own key pair, on every node (modules/storage-juicefs.nix).
        vars = {
          access = "ovh-s3/access-key";
          secret = "ovh-s3/secret-key";
        };
        description = "${clusterName}: the cluster's own JuiceFS volume";
      };
    }
    # Each app's own volume (lib/juicefs.nix, "Volumes"): a bucket, and a pair that
    # opens that bucket and no other.
    // lib.listToAttrs (
      map (
        volume:
        lib.nameValuePair "jfs_${slug volume}" {
          name = clusterLib.juicefs.appBucket os volume;
          versioned = false;
          vars = {
            access = "${clusterLib.juicefs.appS3Generator volume}/access-key";
            secret = "${clusterLib.juicefs.appS3Generator volume}/secret-key";
          };
          description = "${clusterName}: ${volume}'s JuiceFS volume";
        }
      ) (clusterLib.juicefs.volumeApps cfg.clusterApps)
    )
    # The state backup's, when it is on this provider. One elsewhere is not ours to make.
    //
      lib.optionalAttrs
        (state != null && (state.target.type or "") == "s3" && state.target.endpoint == os.endpoint)
        {
          state_backup = {
            name = state.target.bucket;
            versioned = true;
            vars = {
              access = "backup-state-target/access-key";
              secret = "backup-state-target/secret-key";
            };
            description = "${clusterName}: the state backup";
          };
        }
    # The binary caches' (modules/kinds/niks3.nix): one bucket per cache, each with a
    # key pair of its own, never shared (each cache's GC would delete what another's holds).
    // lib.concatMapAttrs (
      _: a:
      lib.optionalAttrs ((a.niks3 or null) != null && a.niks3.s3.publicUrl == os.endpoint) (
        lib.mapAttrs' (
          c: cc:
          lib.nameValuePair "cache_${lib.replaceStrings [ "-" "." ] [ "_" "_" ] c}" {
            name = cc.bucket;
            versioned = false;
            vars = {
              access = "cache-${c}-s3/access-key";
              secret = "cache-${c}-s3/secret-key";
            };
            description = "${clusterName}: binary cache ${c}";
          }
        ) a.niks3.caches
      )
    ) apps
    # A WordPress site's nightly copies (modules/kinds/wordpress.nix, lib/wordpress.nix):
    # the sites' media, versioned, so what a site deletes in R2 is kept here; and their
    # dumps for a developer's restore.
    // lib.optionalAttrs (wp.mirroredApps apps != { }) {
      wordpress_media = {
        name = wp.mediaMirrorBucket os;
        versioned = true;
        vars = {
          access = "${wp.mediaMirrorGenerator}/access-key";
          secret = "${wp.mediaMirrorGenerator}/secret-key";
        };
        description = "${clusterName}: the WordPress sites' media mirror";
      };
    }
    // lib.optionalAttrs (wp.devRestoreApps apps != { }) {
      wordpress_dev_restore = {
        name = wp.devRestoreBucket os;
        versioned = false;
        vars = {
          access = "${wp.devRestoreGenerator}/access-key";
          secret = "${wp.devRestoreGenerator}/secret-key";
        };
        description = "${clusterName}: the WordPress sites' dumps for dev restores";
      };
    }
    # The developers' sanitized copies (modules/dev-data.nix).
    // lib.optionalAttrs (dd.servers apps != { }) {
      dev_data = {
        name = dd.bucket os;
        versioned = false;
        vars = {
          access = "${dd.bucketGenerator}/access-key";
          secret = "${dd.bucketGenerator}/secret-key";
        };
        description = "${clusterName}: sanitized database copies for developers";
      };
    }
  );

  # What a user may do, in its one bucket. Everything restic and JuiceFS need, deleting
  # an object included (a prune, a lock removed, a file removed), and not
  # `s3:DeleteObjectVersion`: on a versioned bucket a delete then hides, and nothing of
  # this user's destroys. Nor anything that changes the bucket itself (its versioning,
  # lifecycle or policy), which would undo that.
  bucketActions = [
    "s3:GetObject"
    "s3:PutObject"
    "s3:DeleteObject"
    "s3:ListBucket"
    "s3:GetBucketLocation"
    "s3:ListBucketMultipartUploads"
    "s3:ListMultipartUploadParts"
    "s3:AbortMultipartUpload"
  ];
  # The bucket and its objects: the bucket-level actions are checked against the bare
  # ARN, the object-level ones against `<bucket>/*`.
  bucketResources = name: [
    "arn:aws:s3:::${name}"
    "arn:aws:s3:::${name}/*"
  ];
  policyFor =
    name:
    builtins.toJSON {
      Statement = [
        {
          Sid = "ThisBucketOnly";
          Effect = "Allow";
          Action = bucketActions;
          Resource = bucketResources name;
        }
      ];
    };

  # The provider's own region name for a bucket, which it wants upper-case.
  ovhRegion = lib.toUpper ovh.region;
  # What the project's buckets are at the provider, by name, read at every plan
  # (`data.ovh_cloud_storage_object_buckets.live`). A bucket that is there already is
  # imported, and what this configuration never chose for it (its encryption, owner and
  # tags, and an unversioned one's versioning) is taken as it is, so adopting it changes
  # nothing. A bucket that is not there is made, with none of those set.
  live = name: attr: "\${try(local.ovh_buckets[\"${name}\"].${attr}, null)}";

  ovhResources = lib.optionalAttrs (buckets != { }) {
    ovh_cloud_storage_object_bucket = lib.mapAttrs (_: b: {
      service_name = ovh.project;
      region = ovhRegion;
      inherit (b) name;
      owner_user_id = live b.name "owner_user_id";
      encryption = live b.name "encryption";
      tags = live b.name "tags";
      versioning = if b.versioned then { status = "ENABLED"; } else live b.name "versioning";
      lifecycle.prevent_destroy = true;
    }) buckets;
    ovh_cloud_project_user = lib.mapAttrs (_: b: {
      service_name = ovh.project;
      inherit (b) description;
      role_name = "objectstore_operator";
    }) buckets;
    ovh_cloud_project_user_s3_credential = lib.mapAttrs (k: _: {
      service_name = ovh.project;
      user_id = ref "ovh_cloud_project_user" k "id";
    }) buckets;
    ovh_cloud_project_user_s3_policy = lib.mapAttrs (k: b: {
      service_name = ovh.project;
      user_id = ref "ovh_cloud_project_user" k "id";
      policy = policyFor b.name;
    }) buckets;
  };
  versioned = lib.filterAttrs (_: b: b.versioned) buckets;
  ovhLifecycle = lib.optionalAttrs (versioned != { }) {
    # The whole lifecycle configuration of the bucket: making it puts these rules,
    # replacing whatever rules the bucket had.
    ovh_cloud_storage_object_bucket_lifecycle = lib.mapAttrs (k: _: {
      service_name = ovh.project;
      bucket_id = ref "ovh_cloud_storage_object_bucket" k "id";
      rules = [
        {
          id = "expire-hidden-versions";
          status = "ENABLED";
          noncurrent_version_expiration.noncurrent_days = ovh.noncurrentDays or 30;
          abort_incomplete_multipart_upload.days_after_initiation = 7;
        }
      ];
    }) versioned;
  };
  ovhData = lib.optionalAttrs (buckets != { }) {
    ovh_cloud_storage_object_buckets.live = {
      service_name = ovh.project;
      region = ovhRegion;
    };
  };
  ovhLocals = lib.optionalAttrs (buckets != { }) {
    # Only what is read here: the whole object would carry `location`, which the provider has
    # deprecated, and tofu warns of it once for every bucket.
    ovh_buckets = "\${{ for b in data.ovh_cloud_storage_object_buckets.live.buckets : b.name => { id = b.id, owner_user_id = b.owner_user_id, encryption = b.encryption, tags = b.tags, versioning = b.versioning } }}";
  };

  # ── From ovh_cloud_project_storage to ovh_cloud_storage_object_bucket ───────
  # The provider's legacy bucket and lifecycle resources (its API v1) are deprecated for
  # these (its API v2), and it cannot move a resource from one type to the other. So a
  # site whose state holds the legacy ones has them adopted, in one plan, as nothing
  # but a change of the state:
  #
  #   - each bucket that exists is imported under its new address: an `import` with a
  #     `for_each` of one when the provider lists the bucket and of none when it does
  #     not, so a new bucket is made, and the import is a no-op once it is in the state;
  #   - each legacy address is forgotten (`removed`, `destroy = false`): the state lets
  #     go of it and nothing is asked of the provider. Without this block, the address
  #     gone from the configuration would be a delete.
  #   - the lifecycle configuration is made again under its new resource: the same rule,
  #     put in place of itself.
  #
  # The users, their key pairs and policies are not deprecated, and do not move: no key
  # a node holds changes. The `removed` blocks stay: they are nothing once the legacy
  # addresses are gone, and a site that has not run `avc cloud apply` since still needs
  # them.
  ovhImports = lib.mapAttrsToList (k: b: {
    for_each = "\${{ for n, b in local.ovh_buckets : n => b.id if n == \"${b.name}\" }}";
    to = "ovh_cloud_storage_object_bucket.${k}";
    id = "${ovh.project}/\${each.value}";
  }) buckets;
  ovhRemoved =
    lib.mapAttrsToList (k: _: {
      from = "ovh_cloud_project_storage.${k}";
      lifecycle.destroy = false;
    }) buckets
    ++ lib.mapAttrsToList (k: _: {
      from = "ovh_cloud_project_storage_object_bucket_lifecycle_configuration.${k}";
      lifecycle.destroy = false;
    }) versioned;

  # ── A MinIO-compatible server ──────────────────────────────────────────────
  # The backup buckets, where the server is the backup target's: the nightly one is
  # meant to be away from the nodes and their provider, and a MinIO server of the
  # operator's own is a usual such place. JuiceFS's buckets stay where they are.
  target = topology.backup.target or null;
  minioEndpoint = lib.removeSuffix "/" (
    minio.endpoint or (
      if target != null && target ? endpoint then
        target.endpoint
      else
        throw "topology.cloud.minio.endpoint: not set, and backup.target has no endpoint to default to"
    )
  );
  # http(s)://host[:port], which the provider takes as a host and a flag.
  minioUrl =
    let
      m = builtins.match "(https?)://([^/]+)" minioEndpoint;
    in
    if m == null then
      throw "topology.cloud.minio.endpoint: \"${minioEndpoint}\" is not http(s)://host[:port]"
    else
      {
        ssl = lib.head m == "https";
        server = lib.elemAt m 1;
      };
  onMinio =
    t: t != null && (t.type or "") == "s3" && lib.removeSuffix "/" (t.endpoint or "") == minioEndpoint;
  minioTargets = lib.filter onMinio [
    target
    (state.target or null)
  ];
  minioBuckets =
    if minio == null then
      { }
    else if minioTargets == [ ] then
      throw "topology.cloud.minio: neither backup.target nor backup.state.target is an s3 target on ${minioEndpoint}, so there is nothing to make there"
    else
      lib.optionalAttrs (onMinio target) {
        backup = {
          name = target.bucket;
          user = "${clusterName}-backup";
          vars = {
            access = "backup-target/access-key";
            secret = "backup-target/secret-key";
          };
        };
      }
      // lib.optionalAttrs (state != null && onMinio state.target) {
        state_backup = {
          name = state.target.bucket;
          user = "${clusterName}-state-backup";
          vars = {
            access = "backup-state-target/access-key";
            secret = "backup-state-target/secret-key";
          };
        };
      };

  # The same actions as above. MinIO (and Silo, which refuses a policy MinIO would let
  # pass) checks a bucket-level action against the bare bucket ARN, and wants the
  # policy language's version named.
  minioPolicyFor =
    name:
    builtins.toJSON {
      Version = "2012-10-17";
      Statement = [
        {
          Sid = "ThisBucketOnly";
          Effect = "Allow";
          Action = bucketActions;
          Resource = bucketResources name;
        }
      ];
    };

  minioResources = lib.optionalAttrs (minioBuckets != { }) {
    minio_s3_bucket = lib.mapAttrs (_: b: {
      bucket = b.name;
      lifecycle.prevent_destroy = true;
    }) minioBuckets;
    # Removing this would suspend versioning, and the next prune would destroy.
    minio_s3_bucket_versioning = lib.mapAttrs (k: _: {
      bucket = ref "minio_s3_bucket" k "bucket";
      versioning_configuration = [ { status = "Enabled"; } ];
      lifecycle.prevent_destroy = true;
    }) minioBuckets;
    # A hidden version is kept `noncurrentDays`, then expired. A delete marker left with
    # no version behind it (every pack a prune removed, once its version has expired)
    # is removed. No rule aborts an upload abandoned halfway: MinIO's lifecycle has no
    # such action (the server drops the element; `minio_ilm_policy` keeps it only in
    # the state), and the server removes those uploads itself, by its
    # `api stale_uploads_expiry` (a day by default).
    minio_ilm_policy = lib.mapAttrs (k: _: {
      bucket = ref "minio_s3_bucket" k "bucket";
      rule = [
        {
          id = "expire-hidden-versions";
          status = "Enabled";
          noncurrent_expiration = [ { days = "${toString (minio.noncurrentDays or 30)}d"; } ];
          expired_object_delete_marker = true;
        }
      ];
      depends_on = [ "minio_s3_bucket_versioning.${k}" ];
    }) minioBuckets;
    # The nodes' user. MinIO's user is a key pair itself: its name is the access key,
    # and the secret the provider makes for it is kept in the state and never changed
    # by a later plan (only `update_secret` would).
    minio_iam_user = lib.mapAttrs (_: b: { name = b.user; }) minioBuckets;
    minio_iam_policy = lib.mapAttrs (_: b: {
      name = b.user;
      policy = minioPolicyFor b.name;
    }) minioBuckets;
    minio_iam_user_policy_attachment = lib.mapAttrs (k: _: {
      user_name = ref "minio_iam_user" k "name";
      policy_name = ref "minio_iam_policy" k "name";
    }) minioBuckets;
  };
  # Read at every plan: only an admin may list the server's users, and an operator
  # account that cannot fails here, before anything is made, rather than halfway
  # through an apply with a bucket made and no user for it.
  minioData = lib.optionalAttrs (minio != null) {
    minio_iam_users.admin_rights.name_prefix = clusterName;
  };

  # ── Cloudflare ─────────────────────────────────────────────────────────────
  zones = cf.zones or { };
  # The zone a hostname is in: the longest listed name it ends with.
  zoneOf =
    host:
    let
      fits = lib.filter (z: host == z || lib.hasSuffix ".${z}" host) (lib.attrNames zones);
    in
    if fits == [ ] then
      null
    else
      lib.foldl' (a: z: if lib.stringLength z > lib.stringLength a then z else a) (lib.head fits) fits;

  # A tunnel in another account (tunnel.accountId) is made and kept outside OpenTofu,
  # with its DNS: a client zone in its own account, whose CNAME resolves only to a
  # tunnel in that account. Nothing here is made for it, and its hostnames are
  # someone else's (modules/app-container.nix keeps them out of `zones`).
  external = a: a.tunnel.accountId != null && a.tunnel.accountId != cf.accountId;
  withTunnel = lib.optionalAttrs (cf != null) (
    lib.filterAttrs (_: a: a.tunnel.ingress != { } || a.tunnel.id != "") apps
  );
  tunneled = lib.filterAttrs (_: a: !external a) withTunnel;
  externalHosts = lib.concatLists (
    lib.mapAttrsToList (_: a: lib.attrNames a.tunnel.ingress) (lib.filterAttrs (_: external) withTunnel)
  );
  hostnames = lib.concatLists (
    lib.mapAttrsToList (
      app: a:
      map (host: {
        inherit app host;
        zone = zoneOf host;
      }) (lib.attrNames a.tunnel.ingress)
    ) tunneled
  );
  # ── DNS records (lib/dns.nix) ─────────────────────────────────────────────
  inherit (clusterLib) dns net;
  publicHosts = lib.concatLists (
    lib.mapAttrsToList (
      app: a:
      let
        n = a.network or { };
      in
      map (host: {
        inherit app host;
        v4 = n.publicIPv4 or null;
        v6 = n.publicIPv6 or null;
      }) (n.publicHostnames or [ ])
    ) apps
  );
  wanted =
    map (h: {
      inherit (h) app;
      name = h.host;
      type = "CNAME";
      content = "${ref "cloudflare_zero_trust_tunnel_cloudflared" (slug h.app) "id"}.cfargotunnel.com";
      # What the content is before OpenTofu has made anything: a new tunnel's is unknown.
      known =
        if apps.${h.app}.tunnel.id == "" then null else "${apps.${h.app}.tunnel.id}.cfargotunnel.com";
      key = slug h.host;
      proxied = true;
    }) hostnames
    ++ lib.concatMap (
      h:
      lib.optional (h.v4 != null) {
        inherit (h) app;
        name = h.host;
        type = "A";
        content = h.v4;
      }
      ++ lib.optional (h.v6 != null) {
        inherit (h) app;
        name = h.host;
        type = "AAAA";
        content = h.v6;
      }
    ) publicHosts
    ++ lib.concatLists (lib.mapAttrsToList (app: a: map (r: r // { inherit app; }) (a.dns or [ ])) apps)
    ++ map (r: r // { app = null; }) (cf.records or [ ]);
  zoned = map (r: dns.full r // { zone = zoneOf (lib.toLower r.name); }) wanted;
  dnsParts = lib.optionalAttrs (cf != null) (
    dns.render {
      records = lib.filter (r: r.zone != null) zoned;
      inherit zoneIds;
      owner = clusterName;
      adopt = cf.adopt or [ ];
    }
  );
  # A zone with no id in the topology is looked up by its name, in the site's account.
  zoneIds = lib.mapAttrs (
    z: id: if id == null then ref "data.cloudflare_zone" (slug z) "zone_id" else id
  ) zones;
  zoneData =
    let
      unnamed = lib.filterAttrs (_: id: id == null) zones;
    in
    lib.optionalAttrs (unnamed != { }) {
      cloudflare_zone = lib.mapAttrs' (
        z: _:
        lib.nameValuePair (slug z) {
          filter = {
            name = z;
            account.id = cf.accountId;
          };
        }
      ) unnamed;
    };

  # ── Reverse names, at OVH ─────────────────────────────────────────────────
  # An address's PTR belongs to whoever has the block. The first of the app's names, and
  # only once that name leads back to the address: OVH refuses one that does not.
  blocks = net.publicBlocks topology;
  blockOf =
    ip:
    lib.findFirst (
      b:
      let
        c = blocks.${b}.cidr;
      in
      if net.isCidr6 ip then
        net.isCidr6 c && net.cidr6Contains c ip
      else
        !(net.isCidr6 c) && net.cidrContains c ip
    ) null (lib.attrNames blocks);
  reverses = lib.optionals (ovh != null) (
    lib.concatLists (
      lib.mapAttrsToList (
        app: a:
        let
          n = a.network or { };
          names = n.publicHostnames or [ ];
          name = lib.head names;
          one =
            ip: type:
            let
              b = blockOf ip;
              key = dns.keyOf (
                dns.full {
                  inherit name type;
                  content = ip;
                }
              );
              made = cf != null && zoneOf (lib.toLower name) != null;
            in
            lib.optional (ip != null && b != null && (blocks.${b}.ovhBlock or null) != null) (
              lib.nameValuePair "${slug app}_${lib.toLower type}" (
                {
                  ip = blocks.${b}.ovhBlock;
                  ip_reverse = ip;
                  reverse = "${name}.";
                }
                // lib.optionalAttrs made {
                  count = "\${local.dns_made[\"${key}\"] ? 1 : 0}";
                  depends_on = [ "cloudflare_dns_record.${key}" ];
                }
              )
            );
        in
        lib.optionals (names != [ ]) (one (n.publicIPv4 or null) "A" ++ one (n.publicIPv6 or null) "AAAA")
      ) apps
    )
  );
  ovhReverse = lib.optionalAttrs (reverses != [ ]) { ovh_ip_reverse = lib.listToAttrs reverses; };
  privateRoutes = lib.filterAttrs (_: a: (a.sambaDc or null) != null) tunneled;

  cfResources =
    lib.optionalAttrs (tunneled != { }) {
      # A new tunnel's secret. One made by hand keeps its own: see ignore_changes.
      random_bytes = lib.mapAttrs' (
        app: _: lib.nameValuePair "tunnel_${slug app}" { length = 32; }
      ) tunneled;
      cloudflare_zero_trust_tunnel_cloudflared = lib.mapAttrs' (
        app: _:
        lib.nameValuePair (slug app) {
          account_id = cf.accountId;
          name = "${clusterName}-${app}";
          # The ingress rules are in the container's own configuration
          # (lib/mk-app-container.nix), not at Cloudflare.
          config_src = "local";
          tunnel_secret = ref "random_bytes" "tunnel_${slug app}" "base64";
          lifecycle = {
            prevent_destroy = true;
            ignore_changes = [
              "tunnel_secret"
              "name"
            ];
          };
        }
      ) tunneled;
    }
    // (dnsParts.resource or { })
    // lib.optionalAttrs (privateRoutes != { }) {
      # WARP clients reach the DC's private address through its tunnel
      # (modules/kinds/samba-dc.nix).
      cloudflare_zero_trust_tunnel_cloudflared_route = lib.mapAttrs' (
        app: a:
        lib.nameValuePair (slug app) {
          account_id = cf.accountId;
          tunnel_id = ref "cloudflare_zero_trust_tunnel_cloudflared" (slug app) "id";
          network = "${a.sambaDc.privateIp4}/32";
          comment = "${clusterName}: ${app}";
        }
      ) privateRoutes;
    }
    // lib.optionalAttrs (cf != null && (cf.auditBucket or null) != null) {
      cloudflare_r2_bucket.audit = {
        account_id = cf.accountId;
        name = cf.auditBucket;
        lifecycle.prevent_destroy = true;
      };
      # Nothing in the trail can be deleted or overwritten before its time, by anyone.
      cloudflare_r2_bucket_lock.audit = {
        account_id = cf.accountId;
        bucket_name = ref "cloudflare_r2_bucket" "audit" "name";
        rules = [
          {
            id = "audit-retention";
            enabled = true;
            condition = {
              type = "Age";
              max_age_seconds = (cf.auditLockDays or 365) * 86400;
            };
          }
        ];
      };
    };

  resources = lib.foldl' lib.recursiveUpdate { } [
    ovhResources
    ovhLifecycle
    ovhReverse
    minioResources
    cfResources
  ];
  data = ovhData // minioData // zoneData // (dnsParts.data or { });
  locals = ovhLocals // (dnsParts.locals or { });
  imports =
    ovhImports
    # Adopt the tunnel an app already names. Nothing happens for one already adopted.
    ++ lib.mapAttrsToList (app: a: {
      to = "cloudflare_zero_trust_tunnel_cloudflared.${slug app}";
      id = "${cf.accountId}/${a.tunnel.id}";
    }) (lib.filterAttrs (_: a: a.tunnel.id != "") tunneled)
    ++ dnsParts.imports or [ ];
in
{
  # Whether there is anything to run OpenTofu for.
  enabled = ovh != null || minio != null || cf != null;

  config = {
    terraform = {
      required_providers =
        lib.optionalAttrs (ovh != null) { ovh.source = "ovh/ovh"; }
        // lib.optionalAttrs (minio != null) { minio.source = "aminueza/minio"; }
        // lib.optionalAttrs (cf != null) {
          cloudflare.source = "cloudflare/cloudflare";
          random.source = "hashicorp/random";
        };
      # Beside this file, in the site's repository, encrypted (the key is not here:
      # avc passes it in TF_ENCRYPTION).
      backend.local.path = "terraform.tfstate";
    };
    provider =
      lib.optionalAttrs (ovh != null) { ovh.endpoint = ovh.endpoint; }
      // lib.optionalAttrs (minio != null) {
        # The operator's account is not here: avc passes it in MINIO_USER and
        # MINIO_PASSWORD.
        minio = {
          minio_server = minioUrl.server;
          minio_ssl = minioUrl.ssl;
          minio_region = (lib.head minioTargets).region or "us-east-1";
        };
      }
      // lib.optionalAttrs (cf != null) { cloudflare = { }; };
  }
  // lib.optionalAttrs (resources != { }) { resource = resources; }
  // lib.optionalAttrs (data != { }) { inherit data; }
  // lib.optionalAttrs (locals != { }) { inherit locals; }
  // lib.optionalAttrs (dnsParts ? check) { inherit (dnsParts) check; }
  // lib.optionalAttrs (imports != [ ]) { "import" = imports; }
  // lib.optionalAttrs (ovhRemoved != [ ]) { removed = ovhRemoved; }
  // {
    output =
      lib.concatMapAttrs (k: _: {
        "s3_${k}_access_key" = {
          value = ref "ovh_cloud_project_user_s3_credential" k "access_key_id";
          sensitive = true;
        };
        "s3_${k}_secret_key" = {
          value = ref "ovh_cloud_project_user_s3_credential" k "secret_access_key";
          sensitive = true;
        };
      }) buckets
      // lib.concatMapAttrs (k: _: {
        "minio_${k}_access_key" = {
          value = ref "minio_iam_user" k "name";
          sensitive = true;
        };
        "minio_${k}_secret_key" = {
          value = ref "minio_iam_user" k "secret";
          sensitive = true;
        };
      }) minioBuckets
      // lib.mapAttrs' (
        app: _:
        lib.nameValuePair "tunnel_${slug app}" {
          value = {
            id = ref "cloudflare_zero_trust_tunnel_cloudflared" (slug app) "id";
            secret = ref "random_bytes" "tunnel_${slug app}" "base64";
          };
          sensitive = true;
        }
      ) tunneled;
  };

  workers = clusterLib.workers.deployments { inherit topology apps; };

  # Where each output belongs. avc reads this, never the configuration.
  writeback = {
    # output name -> secret (generator/file), written when the value differs.
    vars =
      lib.concatMapAttrs (k: b: {
        "s3_${k}_access_key" = b.vars.access;
        "s3_${k}_secret_key" = b.vars.secret;
      }) buckets
      // lib.concatMapAttrs (k: b: {
        "minio_${k}_access_key" = b.vars.access;
        "minio_${k}_secret_key" = b.vars.secret;
      }) minioBuckets;
    # A tunnel made here, for an app that named none: its id into apps/<app>.json, and
    # the connector's credentials file into the app's var. One that was adopted has
    # both already, and the secret in the state is not its own.
    tunnels = lib.mapAttrs (app: a: {
      output = "tunnel_${slug app}";
      known = a.tunnel.id != "";
      accountId = cf.accountId;
      # The app's own, or the default it gets once it has an id (modules/apps.nix).
      credentials =
        if a.tunnel.credentials == null then
          "${app}-cf/cloudflared"
        else
          "${a.tunnel.credentials.generator}/${a.tunnel.credentials.file}";
    }) tunneled;
    # Hostnames in no zone the topology lists, and those of a tunnel in another
    # account: their records are someone else's to make.
    unmanagedHosts =
      lib.unique (map (r: r.name) (lib.filter (r: r.zone == null) zoned)) ++ externalHosts;
    # A machine to name when reading and writing vars: any holds the shared ones.
    machine = reference;
  };
}
