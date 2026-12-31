# lib/dev-data.nix — sanitized database copies for developers: the names that what makes
# them (modules/dev-data.nix), the service (modules/kinds/dev-data-server.nix) and the
# providers' configuration (lib/cloud.nix) must agree on.
#
#   <prefix>-dev-data/<app>/<YYYYMMDD-HHMMSS>.<size>.<sha256>.<dump|sql.gz>.age
#
# One bucket for the cluster, a folder per app. The time is that of the snapshot the copy was
# made of. Every object is encrypted with age to one post-quantum recipient, whose identity
# the service alone is given: neither the provider nor whoever holds the bucket's key reads
# a copy.
{ lib }:
let
  prefix = os: os.appBucketPrefix or os.juicefsBucket;
  self = {
    bucketName = "dev-data";
    bucket = os: "${prefix os}-${self.bucketName}";
    # Prompted (`avc cloud apply` writes it where the topology has `cloud.ovh`): on every
    # node, since the one the service is on makes the copies, and in the service's container.
    bucketGenerator = "dev-data-bucket";
    # `age-keygen -pq`: the recipient is public, in the repository.
    keyGenerator = "dev-data-key";
    # Where the service asks its node for a copy. The directory is all of the node's that is
    # mounted in its container for it, at `guestAskDir`.
    askDir = "/run/cluster-dev-data/ask";
    guestAskDir = "/run/dev-data";
    askSocket = "make.sock";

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
