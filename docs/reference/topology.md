---
title: "Topology schema"
description: "Every field of the topology attrset: nodes, VLANs, addressing, object storage, roles and security settings."
order: 2
---

# Topology schema

The topology is pure data. [`templates/cluster/topology.nix`](../../templates/cluster/topology.nix) is a skeleton with every field.

| Field | Meaning |
| --- | --- |
| `datacenter` | Nomad datacenter. |
| `region` | The site's region, for reference. |
| `internalDomain` | Internal DNS domain. |
| `vlans.{control,app,storage}` | `{ id; subnet; mtu; }`, tagged on each node's trunk NIC. The app VLAN's addressing is fixed by `modules/overlay-network.nix`: nodes take `10.20.0.<index>`, containers a `10.20.<index>.0/24`. One `mtu` per VLAN for the whole site; see the jumbo frame test in the [checklist](../nodes/hardware-checklist.md). |
| `publicBlocks` | Optional: one `{ cidr; gateway; vlan; ovhBlock; }` per block, under a name of your choosing (`v4`, `v6`): a public block the provider routes to the vRack, which every node can hold an address of. An IPv4 block (at least a /30) is for apps with `network.publicIPv4` ([An app's public addresses](../architecture.md#an-apps-public-addresses)); OVH's gateway is the block's penultimate address. An IPv6 block (a /64 to a /126: the part on the vRack segment, OVH's first /64 of the /56, gateway `::1`) is for apps with `network.publicIPv6` ([A public IPv6 address](../architecture.md#a-public-ipv6-address)). `vlan` is null when the block arrives untagged on the trunk, or its VLAN id. `ovhBlock` is the block as OVH's API names it (`"203.0.113.0/29"`, for IPv6 the whole /56): set, `avc cloud` makes the reverse name of each app's address in it. Blocks of one family must not overlap. (`egressBlocks` is the old name, with a warning.) |
| `privateServices` | CIDR for addresses inside containers, reached only through their tunnel, such as a Samba DC's Kerberos and LDAPS. Asserted not to overlap the VLANs or app subnets. |
| `mesh.subnet` | Required. A /24 for the WireGuard control mesh; a node takes `<subnet base>.<index>`. |
| `mesh.port` | UDP port on the control VLAN. Default 51820. |
| `mesh.mtu` | Default `vlans.control.mtu - 80`: 8920 at 9000, 1420 at 1500. Asserted to fit. |
| `security.initrdSshPort` | The initrd's SSH port. Default 2222, deliberately not 22, so its host key never meets the running system's in `known_hosts`. |
| `security.nomadTlsRotation` | Bump to reissue every Nomad agent certificate. Default 0. |
| `security.nomadCaRollover` | Moves Nomad to a new CA without a hard cut: `"trust"`, then `"issue"`, then unset, each deployed to every node before the next ([Upgrading a running cluster](../operations/upgrading.md) has the steps). Default unset. |
| `deploy.flakeUrl` | What nodes rebuild from, as `github:owner/repo`. Also how `avc` finds the deploy remote. |
| `deploy.pullInterval` | systemd `OnCalendar` for the pull loop. |
| `deploy.withoutCanary` | `"<reason>"` to run a site of more than one node without a canary node (see `canary` below, and [Deploying](../operations/deploying.md)). Leave it out otherwise. |
| `ci.url` | The cluster-ci Worker's URL. Set, every node asks it for read access to the site's GitHub repositories (short-lived tokens; without it a node reads public repositories only) and runs the pipeline's agent: deploys the moment the deploy branch moves, and previews for apps with `preview.slots` ([Previews and continuous deployment](../operations/previews.md)). Leave it out for none of that. |
| `cloud` | Optional: what `avc cloud` makes at the providers ([Providers](../operations/providers.md)). `cloud.ovh` is `{ endpoint; project; region; noncurrentDays; }`: the API endpoint (`ovh-us`, `ovh-eu`, `ovh-ca`), the Public Cloud project's id, the region its buckets are made in, and how long a hidden object version is kept (30). `cloud.minio` is `{ endpoint; noncurrentDays; }`: a MinIO-compatible server (MinIO, PGSTY Silo) whose S3 endpoint is `endpoint` (`backup.target.endpoint` unless set), where the nightly backup's bucket is made, and the state backup's when its target is there too, each versioned with hidden versions kept `noncurrentDays` (30). `cloud.cloudflare` is `{ accountId; zones; records; adopt; auditBucket; auditLockDays; }`: `zones` maps a zone's name to its id, or to `null` to have it looked up by name (`zones."example.com" = null`), and only names in one of them get DNS records; `records` is a list of the site's own (`{ name; type; content; }`), and `adopt` names records already there that ours may replace (`[ "example.com MX" ]`; [DNS](../operations/providers.md#dns)); `auditBucket` is the audit trail's R2 bucket, locked for `auditLockDays` (365). Leave a provider out and nothing of its is touched. |
| `cloud.workers` | Optional: the two Workers the apps share, which `avc workers deploy` deploys to the account `accountId` ([The shared Workers](../operations/providers.md#the-shared-workers)). `emailRelay` is `{ hostname; name; bucket; tenants; }`: the Worker is called `email-relay` and its bucket `email-relay-inbox` unless set. `signIn` is `{ hostname; from; turnstileSiteKey; name; database; migrations; rateLimits; sessionIdleDays; sessionAbsoluteDays; tenants; }`: `from` sends the sign-in codes, `turnstileSiteKey` is the public key of a Turnstile widget for the hostname, the Worker and its database are called `sign-in` unless set, `rateLimits` is `{ email; ip; }` (the account's namespace ids, `1001` and `1002`), and a session lasts 14 days unused and 90 in all. `tenants` in each lists who is no app of this site. `accounts.<name>` (`accounts.client`, say) is `{ accountId; emailRelay; signIn; }`, the same Workers in another Cloudflare account, for the apps whose `mail.account` or `signIn.account` is that name; `emailRelay.bucket = null` is a relay that only sends and needs no R2 |
| `objectStorage` | `{ endpoint; region; juicefsBucket; appBucketPrefix; }`. `juicefsBucket` is the cluster's own volume; each app's bucket is `<appBucketPrefix>-<app>`, and the prefix is `juicefsBucket` unless set. Credentials come from the `ovh-s3` vars generator, whichever provider you use. Loki does not use it: each node's store is its own encrypted disk (`/var/lib/loki`). |
| `logging.retention` | Loki retention, one number and one unit (`m`, `h`, `d`, `w`, `y`), such as `"720h"`. Older lines are deleted from the store, and a node that no longer runs Loki deletes what is left in its `/var/lib/loki` once it is this old. |
| `alerting` | `{ cloudflareAccountId; from; to; heartbeatUrl; auditUrl; }`. `heartbeatUrl` is the watchdog Worker's `/heartbeat`; `auditUrl` its `/event`, for the [audit trail](../operations/monitoring.md#audit-trail). Only an opted-out node may leave `auditUrl` null. |
| `backup.repoSalt` | This site's own string, at least 16 characters (`openssl rand -hex 16`). It salts each app's repository path (see [Backups and restore](../operations/backups.md)). Set it once, before the first backup, and never change it: a new salt moves every app to a new, empty repository, which is wanted only in [A node left your control](../nodes/recovery.md#a-node-left-your-control). |
| `backup.target` | `{ type; ... }`, where `type` is `s3`, `rest`, `b2` or `local` (`lib/backup-target.nix`), with `endpoint`, `bucket` and `region` for S3. The nightly backup's: the long history. Keep it away from the object storage it protects, and from the nodes. |
| `backup.state` | Optional: `{ target; schedule; retention; staleHours; }`, a second, frequent backup of each app's local state to a second target, which must not be `backup.target` ([Backups and restore](../operations/backups.md)). `target` is `{ type; endpoint; bucket; region; }` as above, with credentials from `backup-state-target`; `schedule` is `hourly` unless set; `retention` is `{ hourly = 48; daily = 14; }`; `staleHours` (4) is when `StateBackupStale` fires. |
| `backup.{schedule,maintenance,verify}` | systemd `OnCalendar`, in the node's clock (UTC). |
| `backup.retention` | `{ daily; weekly; monthly; }`. |
| `backup.uploadLimitKiB` | restic upload limit. `0` means unlimited. |
| `stateVersion` | `system.stateVersion` for the whole fleet. |
| `insecureFleetKeysOnPlaintextDisk` | Required, as `"<reason>"`, once any node sets `nodes.<n>.insecurePlaintextBoot`. Every node holds the fleet's shared keys (`juicefs-rsa`, `ovh-s3`, `restic`, `backup-target`) as ciphertext its TPM decrypts for whatever is booted on the machine, so a rescue boot of one opted-out node reads every client's files and backups, whatever runs on it. Test fixtures only. |
| `insecureSingleMemberEtcd` | Test fixtures only: `"<reason>"` lets exactly one node carry `etcd`. Such an etcd can never grow (see the tag table below). Leave it out of a real site. |
| `nodes.<name>` | One per machine. See below. |

The attribute key under `nodes` is the machine name everywhere: the directory its secrets are kept under, the `--flake .#<key>` target, the name Nomad knows the node by. It must equal `hostName`.

| Node field | Meaning |
| --- | --- |
| `index` | Small unique integer. Selects the node's app-VLAN address, app subnet and mesh address. |
| `hostName`, `fqdn` | Host name (equal to the key under `nodes`), and the fully qualified name. |
| `deployHost` | SSH target, and the address `avc boot unlock` reaches the initrd on. |
| `roleTag` | Nomad client `meta.role`, a scheduling label. Not a cluster role. |
| `tags` | Cluster roles, below. |
| `hostId` | ZFS machine ID, 8 hex digits. |
| `publicIp4`, `publicGw4` | Public address (configured as a /32) and its on-link gateway. The initrd uses them too. |
| `public6Prefix`, `publicIp6`, `publicPrefix6`, `publicGw6` | The node's routed IPv6 prefix, the host's address in it (never the bare `::`), and its on-link gateway (`fe80::1` at OVH). |
| `publicGw6Mac` | The IPv6 gateway's MAC, which every container pins as a permanent neighbour so another container can't redirect its gateway ([Container networking](../architecture.md#container-networking)). Read it on a running node with `ip -6 neigh show dev br-wan`. Optional: null pins nothing. |
| `wanInterface`, `vrackInterface` | NIC names: the WAN port and the private VLAN trunk. |
| `wanMac` | The WAN NIC's MAC, which `br-wan` takes: without it networkd makes one up, and a provider that filters by source MAC (OVH does) drops every frame from the node. `avc boot install` refuses a node without it, or a machine with no NIC that has it. |
| `controlIp`, `storageIp` | Addresses on the control and storage VLANs. |
| `appBridgeIp`, `appSubnet` | `br-app`'s address and the containers' subnet. |
| `appDhcpPoolOffset`, `appDhcpPoolSize` | The containers' DHCP pool. Addresses below the offset are free for static use, such as an app's `network.hostOctet`. |
| `initrdNicModules` | Kernel modules for the WAN NIC in the initrd, such as `[ "igb" ]`, so the recovery key can be typed over SSH. Not detectable at evaluation; `lspci -k` on the node names them. Required unless opted out. |
| `disks` | `{ a; b; }`, the two disk devices. Default `/dev/nvme0n1` and `/dev/nvme1n1`. Use `/dev/disk/by-id/...` on hardware whose enumeration swaps. |
| `swapPerDiskGiB` | The swap partition on each disk, in GiB; the node's swap is twice this. Default 32. Fixed at install: a new value takes a reinstall. |
| `insecurePlaintextBoot` | `"<reason>"`: the one opt-out from disk encryption and Secure Boot. See [Opting out](../security/encryption.md#opting-out). |
| `provisioned` | `false` for a placeholder: not scraped or alerted on. Delete the line when the machine exists. A node added to `nodes`, placeholder or not, gives every other node a mesh link to it with a preshared key (`wg-ctrl-psk-<a>-<b>`), and no node builds until those keys are in the repository: run `avc secrets provision` in the same change. |
| `canary` | `true` on exactly one real node once the site has more than one: it takes each new boot stack first, and the others wait until it has rebooted into it (see [Deploying](../operations/deploying.md)). Not a placeholder, and not an opted-out node while any node has boot security. |

What an unlock depends on (the node's `initrdNicModules`, `wanInterface`, `publicIp4`, `publicGw4`, the disks, how each leg is opened (its unlock options and the initrd's TPM support), the required mounts, the initrd SSH port, and a hash of `admins`) is the node's **boot contract**. A change to any of them waits for approval on each node (see [Deploying](../operations/deploying.md)).

| Tag | What it does |
| --- | --- |
| `worker` | Runs application containers (Nomad client). |
| `nomad-server` | Votes in the Nomad raft. `bootstrap_expect` is asserted to be the number of nodes with this tag. Holds the gossip key, the management token, and every ACL token in raft state. Registers the rendered jobspecs and applies the ACL policies; every server does, so none of them has to be up for either. |
| `etcd` | Votes in the etcd raft, which is also where the JuiceFS metadata database elects its primary. |

Quorum size is derived from the tags, so a placeholder listed as a voter makes Nomad and etcd wait for a machine that does not exist. Add `nomad-server` and `etcd` in the same commit that fills in a node's real addressing. A cluster with fewer than three voters has no HA.

## Growing to three voters

Go from one voter to three in a single commit: `nomad-server` on the two new nodes, and `etcd` on all three. etcd has no member add. It is created once, from the tags, so it is either absent or has an odd number of at least three members, and evaluation refuses anything else. A one-member etcd can't grow: its data directory makes it ignore the new member list, and the two new members would form a second cluster of their own. Nomad tolerates one voter growing, but two voters means no leader while either is down, so don't stop at two.

The switch is safe for the running voter: Nomad ignores `bootstrap_expect` once it has raft state, and its allocations keep running. The JuiceFS metadata database changes hands in the same commit, from the one server's PostgreSQL to a member on every node that starts from that server's data, and `/mnt/jfs` is stalled from the moment the first node switches until etcd has formed and the old server's member is up. `checks.voter-growth` covers both orders (the first voter switching before or after the new ones start, a worker promoted, a fresh voter).

**Before reinstalling a server that died, remove it from raft and wait.** Autopilot removes a failed server by itself a moment after serf marks it failed; a reinstall seconds later can be pulled back into the old cluster under its old identity. And never reinstall a node from a topology commit in which it is the only voter while the others still run: it would bootstrap a cluster of its own.

**A reinstalled etcd member rejoins by `member remove` and `member add`.** Every member starts with `initial-cluster-state` `new` and the member list from the tags, peering on the mesh (`modules/storage-etcd.nix`), and a member's ID is derived from its peer URL and the cluster token alone, the cluster's ID from its members' IDs. A reinstalled node, same address, comes up with an empty data directory as the member it was, and its etcd, finding from the survivors that this member already belongs to their cluster, refuses to start (`member … has already been bootstrapped`): its `etcd` fails and restarts, and `patroni` there waits on it. Until it is back, two of three members are a quorum with nothing to spare: one more down and there is no primary for the JuiceFS metadata database. So rejoin it before any other planned work.

The library has no option for `existing`; the state is fixed at `new` so that a cluster is only ever made from the tags. etcd reads it only when the data directory is empty, so the first start of the reinstalled member takes it from a runtime drop-in, and the flake doesn't change. The data stays.

1. On a surviving member, replace the old member (`etcdctl` talks to `127.0.0.1:2379` there). Removing it first leaves two of two; adding it back makes three, of which the two survivors are a quorum. Give `member add` the node's name and the peer URL `member list` showed for the old member; it then prints a member list identical to the one from the tags.

   ```sh
   etcdctl member list
   etcdctl member remove <old member id>
   etcdctl member add <node> --peer-urls=<the old member's peer URL>
   ```

2. On the reinstalled node, start etcd once as a member joining an existing cluster, then remove the drop-in (it is in `/run`, so a reboot would too) and start Patroni:

   ```sh
   systemctl stop patroni etcd
   rm -rf /var/lib/etcd/member
   mkdir -p /run/systemd/system/etcd.service.d
   printf '[Service]\nEnvironment=ETCD_INITIAL_CLUSTER_STATE=existing\n' \
     > /run/systemd/system/etcd.service.d/existing.conf
   systemctl daemon-reload && systemctl start etcd
   etcdctl endpoint health --cluster      # three healthy endpoints
   rm /run/systemd/system/etcd.service.d/existing.conf && systemctl daemon-reload
   systemctl start patroni
   ```

   `patronictl list` then shows the node's member streaming from the primary (a member with no data copies it first).

**Starting etcd afresh instead**, only when its keyspace holds nothing but Patroni's: `etcdctl get --prefix --keys-only ""` on a survivor lists only keys under `/patroni/jfs-meta/`. Those are rewritten: the members and the leader lock by the running members, the `initialize` key by a member that has data, and the settings by `juicefs-pg-setup`. It is also the way out when the survivors have no quorum to run `member remove` with. Every `/mnt/jfs` stalls from the first step to the last. Note which member is the primary (`patronictl list`), then on every node tagged `etcd` that is up:

1. `systemctl stop patroni etcd`, then `mv /var/lib/etcd/member /var/lib/etcd/member.old` where there is one.
2. `systemctl start etcd` on all of them. Each starts `new` with the member list from the tags, and they form one new cluster as soon as a majority of the tagged members are up; a member started alone waits for the others.
3. `systemctl start patroni` on the node that was the primary first, then on the others; then `systemctl restart juicefs-pg-setup` on any one node, which writes Patroni's settings back.

Delete `member.old` once `patronictl list` shows every member.

A member that was down during all of this must not come back as it was. The new cluster has the same tags, token and peer URLs as the old one, so the same cluster ID and the same member IDs: nothing tells the down member's old data directory apart from the new cluster, and when its node boots, its etcd rejoins with a log and a term the new cluster never had, which can panic the others or win an election underneath Patroni's leader lock. So before it is back, on a running member, remove it (`etcdctl member list` shows it as `unstarted`); a removed ID is refused for good, and its etcd stops instead of rejoining. Then rejoin it by the first procedure, skipping the `member remove`: its step 2 clears the old data.

```sh
etcdctl member remove <the down member's id>
```
