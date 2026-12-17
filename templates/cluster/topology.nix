# The single source of truth for the cluster, as pure data. Every module derives
# its networkd units, nftables ruleset, Nomad settings, Prometheus targets and
# quorum membership from it. The library's docs have the full schema.
#
# Replace every example value: the addresses here are documentation-only.
{
  datacenter = "dc1";
  region = "region-1";

  internalDomain = "svc.cluster.local";

  # Tagged VLANs on each node's private trunk NIC. The app VLAN's addressing is
  # fixed: nodes take 10.20.0.<index>, containers 10.20.<index>.0/24.
  #
  # Jumbo frames. The MTU has to be one value across a VLAN, which is why it lives
  # here and not per node. A private network that doesn't really carry 9000 is a
  # silent blackhole: pings, handshakes and small requests work while transfers hang.
  # So before any data, between every pair of nodes on every VLAN:
  #   ping -M do -s 8972 <peer>
  # Not every provider or server range carries it. If that fails, set all three to
  # 1500, and the mesh below follows to 1420.
  vlans = {
    control = {
      id = 10;
      subnet = "10.10.0.0/24";
      mtu = 9000;
    };
    app = {
      id = 20;
      subnet = "10.20.0.0/16";
      mtu = 9000;
    };
    storage = {
      id = 30;
      subnet = "10.30.0.0/24";
      mtu = 9000;
    };
  };

  # Addresses inside containers, reached only through their tunnel.
  privateServices = "10.21.0.0/24";

  # Public IPv4 blocks routed to the vRack, for apps that must reach an API from an
  # address registered with it (clusterApps.<n>.network.egressIPv4): whichever node runs
  # such an app holds its address. As the provider gave the block; OVH's gateway is its
  # penultimate address. `vlan`: null when it arrives untagged on the trunk.
  # egressBlocks.vrack = {
  #   cidr = "203.0.113.0/29";
  #   gateway = "203.0.113.6";
  # };
  # An IPv6 block, for an app's AAAA address (clusterApps.<n>.network.egressIPv6), is
  # the part of it on the vRack segment: of OVH's /56, the first /64, gateway ::1.
  # egressBlocks.vrack6 = {
  #   cidr = "2001:db8:e::/64";
  #   gateway = "2001:db8:e::1";
  # };

  # WireGuard control mesh: every service but Nomad runs over it. A node takes
  # <subnet base>.<index>. Must not overlap anything above.
  mesh = {
    subnet = "10.25.0.0/24";
    # port = 51820;
    # mtu = 8920;    # the default: vlans.control.mtu - 80, WireGuard's largest overhead.
  };

  # Disk encryption and unattended unlock need nothing here: each node's disks unlock
  # from its own TPM, and its boot fields are under `nodes` below.
  security = {
    # initrdSshPort = 2222;    # not 22: the initrd host key is a different key.
    # nomadTlsRotation = 0;    # bump to reissue every Nomad agent certificate.
    # nomadCaRollover = null;  # "trust", then "issue", then null: a new Nomad CA
    #                          # with no hard cut (the library's docs).
  };

  # Every node rebuilds itself from this flake on this timer.
  deploy = {
    flakeUrl = "github:OWNER/my-cluster";
    pullInterval = "*:0/10";
    # A site with more than one node needs a canary (`canary = true` on node1 below).
    # Going without one takes a reason:
    # withoutCanary = "<reason>";
  };

  # The cluster-ci Worker, a GitHub App's endpoint (the library's docs, "Previews
  # and continuous deployment"). With it set, every node deploys the moment this
  # repository's branch moves, an app with `preview.slots` gets a container per
  # pull request of its project, and the nodes read this repository and its private
  # inputs with short-lived tokens the Worker hands them. Without it a node reads
  # public repositories only.
  # ci.url = "https://cluster-ci.example.workers.dev";
  # The merge gate's runners read the private inputs through the same Worker, with a
  # token of their own (`avc ci reader`; the library's docs, "GitHub access").
  # ci.reader = true;

  # S3-compatible storage for JuiceFS. Credentials: the `ovh-s3` secret. Loki keeps its logs
  # on each node's own encrypted disk, not here.
  objectStorage = {
    endpoint = "https://s3.example.net";
    region = "region-1";
    juicefsBucket = "my-cluster-juicefs";
  };

  logging.retention = "720h";

  # Alert emails, through the Cloudflare Email Sending API.
  alerting = {
    cloudflareAccountId = "00000000000000000000000000000000";
    from = "alerts@example.com";
    to = [ "ops@example.com" ];
    heartbeatUrl = null;
    # The watchdog Worker's /event URL, for the off-host audit trail. Only an
    # opted-out node may leave this null.
    auditUrl = "https://watchdog.example.com/event";
  };

  # One restic repository per app, on a target away from the object storage.
  backup = {
    # Salts the repository paths on the target. Not a secret, but private to the
    # site: `openssl rand -hex 16`.
    repoSalt = "REPLACE-ME";
    target = {
      type = "s3"; # s3 | rest | b2 | local
      endpoint = "https://backup.example.net";
      bucket = "my-cluster-backups";
      region = "us-east-1";
    };
    schedule = "*-*-* 07:15:00";
    maintenance = "Sun *-*-* 09:00:00";
    verify = "Sun *-*-* 10:00:00";
    retention = {
      daily = 7;
      weekly = 4;
      monthly = 12;
    };
    uploadLimitKiB = 0;
    # A second, frequent backup to a second place: each app's local state (its
    # database directory), from a replica, with credentials of its own
    # (`backup-state-target`). The nightly backup above is the long history and can
    # be far away; this one wants to be near the nodes. Leave it out for none.
    # state = {
    #   target = {
    #     type = "s3";
    #     endpoint = "https://s3.example.net";
    #     bucket = "my-cluster-state-backups";
    #     region = "region-1";
    #   };
    #   schedule = "hourly";
    #   retention = { hourly = 48; daily = 14; };
    # };
  };

  # The key is the machine name everywhere, and must equal hostName. One node
  # carries every singleton role until more exist. A single voter has no HA, and no
  # etcd: etcd is created once, from its tags, and never grows. To form a quorum, tag
  # two more nodes `nomad-server` and all three `etcd` in ONE commit, the commit that
  # fills in their real addressing (the library's docs, the tags under "Topology schema").
  # Nomad grows from one voter safely; etcd tagged a node at a time would split or
  # never form, and modules/storage-etcd.nix refuses any count but 0 or an odd
  # number from 3.
  # What `avc cloud` provisions at the providers, from the rest of this file and the
  # apps (the library's lib/cloud.nix). Leave a provider out and nothing of its is
  # touched. The credentials are vars no node holds: `cloud-ovh`, `cloud-minio`,
  # `cloudflare/provision-token`.
  # cloud = {
  #   ovh = {
  #     # The API's name for where the account is: ovh-us, ovh-eu or ovh-ca.
  #     endpoint = "ovh-us";
  #     # The Public Cloud project's id, and the region its buckets are made in.
  #     project = "00000000000000000000000000000000";
  #     region = "US-EAST-VA";
  #     # How long a deleted or overwritten object stays recoverable in a versioned bucket.
  #     noncurrentDays = 30;
  #   };
  #   # A MinIO-compatible server (MinIO, PGSTY Silo) where the nightly backup goes: its
  #   # bucket, versioned, and a user for the nodes that cannot delete a version. The
  #   # operator's account on it needs consoleAdmin.
  #   minio = {
  #     # The server's S3 endpoint; backup.target.endpoint unless set.
  #     endpoint = "https://backup.example.net";
  #     noncurrentDays = 30;
  #   };
  #   cloudflare = {
  #     accountId = "00000000000000000000000000000000";
  #     # Zones whose records are made here, by zone id. A hostname in none of them is left alone.
  #     zones."example.com" = "00000000000000000000000000000000";
  #     # The audit trail's R2 bucket (workers/cluster-watchdog), locked for this long.
  #     auditBucket = "my-cluster-audit";
  #     auditLockDays = 365;
  #   };
  # };

  nodes = {
    node1 = {
      index = 1;
      hostName = "node1";
      fqdn = "node1.example.com";
      # The canary: each new boot stack (a new kernel, initrd, bootloader or mount, from
      # whichever bump) activates here first, and every other node waits until this one has been
      # rebooted into it, with someone watching, and unlocked from its TPM on its own. A new app
      # (the site's first aside) or secret is not a new boot stack and waits for nothing.
      # Exactly one node, a real one with boot security. The library's docs, "Deploying".
      canary = true;
      deployHost = "192.0.2.11"; # SSH target
      roleTag = "worker";
      tags = [
        "worker"
        "nomad-server"
      ];
      hostId = "00000000"; # ZFS: head -c4 /dev/urandom | od -A none -t x4

      publicIp4 = "192.0.2.11";
      publicGw4 = "192.0.2.254";
      # The node's routed prefix (OVH delivers a /56). Containers take derived
      # addresses from it.
      public6Prefix = "2001:db8:0:1";
      publicIp6 = "2001:db8:0:1::1";
      publicPrefix6 = 64;
      # OVH's IPv6 gateway is fe80::1, on-link.
      publicGw6 = "fe80::1";
      # The gateway's MAC, which every app container pins as a permanent neighbour so
      # another container's forged advert can't move its gateway. Read it on the
      # running node: `ip -6 neigh show dev br-wan` (OVH's has been fe:ed:de:ad:be:ef).
      # Unset, nothing is pinned.
      # publicGw6Mac = "fe:ed:de:ad:be:ef";

      wanInterface = "eth0";
      vrackInterface = "eth1"; # the private VLAN trunk
      # The WAN NIC's MAC (the rescue system's `ip link`, or its kernel command line's
      # BOOTMAC). br-wan takes it: a provider that filters by source MAC drops every
      # frame from any other, and the node is off the network. `avc boot install`
      # refuses a machine without it.
      wanMac = "02:00:00:00:00:01";

      # Kernel modules for the WAN NIC in the initrd. Hardware-specific and not
      # detectable at evaluation, so this node refuses to evaluate until you fill it
      # in, e.g. [ "igb" "mlx5_core" ]. `lspci -k` on the node names them.
      initrdNicModules = [ ];
      # disks = { a = "/dev/nvme0n1"; b = "/dev/nvme1n1"; };  # the default. Use
      # /dev/disk/by-id/... on hardware whose enumeration swaps.
      # swapPerDiskGiB = 32;  # the default: a swap partition this size on each disk,
      # so twice this in all. Fixed at install.

      # There is one opt-out from disk encryption and Secure Boot, per node, and it
      # takes a reason. Such a node gets plaintext disks and warns at every
      # evaluation. Keeping apps off it is not enough: like every node it holds the
      # fleet's shared keys (the JuiceFS volume key, S3, restic, the backup target),
      # so its disk alone reads every client's data. The site must also set
      # `insecureFleetKeysOnPlaintextDisk = "<reason>";` at the top level, saying so.
      # insecurePlaintextBoot = "lab machine";

      controlIp = "10.10.0.11";
      storageIp = "10.30.0.11";
      appBridgeIp = "10.20.1.1";
      appSubnet = "10.20.1.0/24";
      appDhcpPoolOffset = 10;
      appDhcpPoolSize = 200;
    };
  };

  stateVersion = "25.11";
}
