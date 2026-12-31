# lib/dev-data.nix — sanitized database copies for developers: the names that the nightly
# step (modules/dev-data.nix), the service (modules/kinds/dev-data-server.nix) and the
# providers' configuration (lib/cloud.nix) must agree on.
#
#   <prefix>-dev-data/<app>/<YYYYMMDD-HHMMSS>.<size>.<sha256>.dump.age
#
# One bucket for the cluster, a folder per app. Every object is encrypted with age to one
# post-quantum recipient, whose identity the service alone is given: neither the provider nor
# whoever holds the bucket's key reads a copy.
{ lib }:
let
  prefix = os: os.appBucketPrefix or os.juicefsBucket;
  self = {
    bucketName = "dev-data";
    bucket = os: "${prefix os}-${self.bucketName}";
    # Prompted (`avc cloud apply` writes it where the topology has `cloud.ovh`): on every
    # node, since the backup runs where the app does, and in the service's container.
    bucketGenerator = "dev-data-bucket";
    # `age-keygen -pq`: the recipient is public, in the repository.
    keyGenerator = "dev-data-key";

    servers = apps: lib.filterAttrs (_: a: (a.devDataServer or null) != null) apps;
    # The apps whose copies are made: those that name who may have them, once there is a
    # service to hand them out. A preview slot is a copy already.
    sources =
      apps:
      lib.optionalAttrs (self.servers apps != { }) (
        lib.filterAttrs (_: a: (a.devData.groups or [ ]) != [ ] && a.preview.of == null) apps
      );
  };
in
self
