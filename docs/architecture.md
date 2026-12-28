---
title: "Architecture"
description: "How the cluster is built: containers, placement, ingress, networking, the control plane and the hardware it assumes."
order: 1
---

# Architecture

- **The topology is the single source of truth.** Nodes, VLANs, addressing, object storage and role tags are one plain Nix attrset. Every module derives its networkd units, nftables ruleset, Nomad settings, quorum membership and Prometheus targets from it.
- **Bootstrap is push, steady state is pull.** `avc boot install` installs a node from its provider's rescue system, with [nixos-install-helper](https://github.com/Avunu/nixos-install-helper) and nixos-anywhere underneath (see [Installing a node](nodes/installing.md)). After that, every node rebuilds itself from your flake on a timer (`modules/pull-deploy.nix`), so deploying means pushing a commit.
- **Every node is encrypted unless it says why not.** Both disks are LUKS2 under the ZFS mirror, the boot is signed with keys made on the node, and the TPM releases the disk key only to that signed boot. A node that sets nothing fails to evaluate. See [Encryption](security/encryption.md).
- **Apps are one short file each.** `apps/<name>.nix` is one `clusterApps.<name>` entry, and its [kind](reference/kinds.md) fills in the container, paths, sockets, secrets, backups and ingress. Each entry becomes a dormant container on every node, plus a Nomad job that starts and stops it. No entry names a node: Nomad places every app, and an app's data is where Nomad puts it ([Where an app runs](#where-an-app-runs)).
- **Ingress is a tunnel per app, over a unix socket.** Each container runs its own `cloudflared` against a unix socket. See [Ingress](#ingress).
- **Storage has two tiers, and both follow the app.** Local ZFS (`modules/zfs-host.nix`) holds anything latency-sensitive, such as database directories: each app's is a dataset of its own, replicated to every node (`modules/app-state.nix`). JuiceFS over S3 (`modules/storage-juicefs.nix`) holds files: each app has a volume of its own, in a bucket of its own, mounted on the node the app runs on ([An app's files](reference/kinds.md#an-apps-files)). Its metadata is a PostgreSQL database with a member on every node, which survives the loss of the node holding its primary ([The JuiceFS metadata database](reference/kinds.md#the-juicefs-metadata-database)). The volume is encrypted, and every mount refuses one that is not.
- **Secrets are age files, rekeyed per node.** Each is committed encrypted to the operators' master identities (YubiKeys), and [agenix-rekey](https://github.com/oddlama/agenix-rekey) re-encrypts what a node reads to that node's own recipient, whose private half is in the node's TPM. The rekeyed files are committed too, so a node decrypts at activation from its own closure, with no operator and no operator key. A node whose secrets did not all decrypt does not start Nomad, and says so (`SecretsMissing`). Containers never hold a key: the plaintext is bind-mounted in. See [Secrets](operations/secrets.md).
- **No service belongs to one node.** A tag says what a node votes in (`nomad-server`, `etcd`) or that it runs apps (`worker`). Everything else, the JuiceFS metadata database, job registration, Prometheus, Alertmanager and Loki included, runs on every node or every Nomad server.
- **The private network is not trusted.** Nomad speaks mTLS with a gossip key on the control VLAN. Everything else between nodes (etcd, Loki, Prometheus and its exporters, Vector, the JuiceFS metadata database) listens only on a WireGuard mesh, `wg-ctrl`, over that VLAN. See [The control plane](#the-control-plane).

## How a container runs

1. Every node has every app pre-built in its `/nix/store`. Nothing ships a root filesystem around the network.
2. Each app's Nomad job is one `raw_exec` task in the `apps` namespace: `cluster-app-run <name>`, which every node has in `/run/current-system/sw/bin`, a worker that is no Nomad server too. It queues the start of `container@<name>` (`systemctl start --no-block`), stays while systemd is doing anything with the unit (starting it, reloading it, restarting it after a guest reboot), and stops it cleanly on `SIGTERM`, a start still under way included: the stop cancels it. It exits 0 when Nomad stopped it, 3 when something else stopped the container cleanly (an operator, another node taking the app's state, the fence, a guest poweroff) and 1 when the container failed, never started (a unit it needs failed) or systemd refused to start it, and before it exits it writes the unit's state and result, those of any unit it needed that failed, and the `journalctl` line that has the rest into the node's journal (`journalctl -t cluster-app-run@<name>`). Nomad keeps no log of the task (`LogConfig.Disabled`), which spares every app a `nomad logmon` process, so `nomad alloc logs` shows nothing; the app's own output is its container's journal (`avc app logs <name>`). A jobspec names that path rather than a store path, so a nixpkgs bump changes no job and restarts no app: a job changes only when what the app asks of Nomad does. The task runs as the unprivileged `nomad-apps` user (uid 4096) with no network, and a polkit rule lets that user start and stop the declared containers and nothing else. "Task alive" and "container running" are the same thing by construction.
3. `nomad-bootstrap.service`, on every Nomad server, registers every rendered job after raft leadership, with the scoped `registrar` token. An unchanged job is a no-op, so the first server to switch to a generation registers its jobs and the others change nothing. A server registers a generation once: restarted on the same generation, it registers only a job the cluster no longer has or has dead, so a server still on an older generation does not put its jobspecs back at each boot. A job stopped with `nomad job stop` stays stopped: no restart starts it again, and a deploy gives it its new jobspec, still stopped, for `nomad job start` to start. The servers keep a stopped job for a year (`job_gc_threshold`; Nomad's default is 4h, after which the job would be gone and registered running again); `nomad system gc` collects it at once, so don't run that while an app is held down.
4. `nomad-fence` runs on every node every 30 seconds and stops any managed container Nomad no longer claims, running or still starting (a start whose runner was killed, a start queued behind its state's acquire, and, where an app's state is held by a unit of its own, that unit still up for no allocation: an acquire that outlived its cancelled start, or the state a failed container left held), after asking Nomad a second time. A failed one it resets once Nomad runs the app on another node, so `AppUnitFailed` does not page for an app that has moved; one Nomad runs nowhere stays failed, and the alert says so. If the local API is unreachable or answers with an error, it does nothing rather than guess.
5. Nomad is the one supervisor. A container that fails stays failed (`container@<name>` has `Restart=no`), its runner exits 1, and the job's restart policy decides: it is restarted twice in 30 minutes, and then placed again, on another node if one will take it. An app without local state waits 15 seconds before each restart. An app with local state waits longer than `stopOnClientAfterSeconds` (90 seconds), so a node cut off from the servers cannot take it back from the node it moved to; that wait is also every crash's outage. Placed again, its state follows it, and a start refused because of where it is (its state a legacy directory on another node) moves on. A guest's own reboot is not a failure: systemd starts it again in place, and Nomad does not see it. A changed job replaces one allocation at a time, but an app has no health checks: an allocation counts as healthy 10 seconds after its runner starts, which may be before its container is up, so an app with several allocations can have more than one starting at once.
6. Moving an app is a clean stop on one node and a cold start on another, with its local state handed over in between. Its tunnel travels with it and its socket path does not change, so nothing moves on the Cloudflare side.
7. A deploy reaches a running container by reload, not restart. Only the guest units whose definition changed restart. What a reload cannot apply (bind mounts, network interfaces, capabilities) needs `nomad job restart app-<name>`. So does a change to the app's JuiceFS mount (a JuiceFS update, an edit to the mount script): a deploy leaves a running app's mount as it is, because the container is bound to it and would go down with it, and the change takes effect at the app's next start. There are two exceptions, where the deploy restarts the app by itself: a change to its secrets (item 9), and a container that started while its node was switching, as when the same deploy makes Nomad move the app. The switch reloads only what ran when it began, so that container would stay on the old version. `cluster-app-secrets-follow` finds it after the switch: its guest runs another closure than `/etc/nixos-containers/<name>.conf` names, it came up after the switch began, and it is not marked degraded. A container that ran before the switch and was not reloaded is left running and named in that unit's log (`journalctl -u cluster-app-secrets-follow`). That is every app after a nixpkgs bump, and one whose `container@<name>` unit changed (`userNamespace.enable`, say): `avc app restart <name>` applies the new version when it suits.
8. One app's failure is not the node's. A guest that fails its reload is reported (`cluster_app_deploy_degraded`, alert `AppDeployDegraded`) instead of failing the host's switch and every other app's deploy. Where the failure is a database migration that restored its own snapshot (Odoo's), the version that was running is put back and serves again (`lib/container-reload.nix`); the app stays marked degraded, since what was deployed is not what runs, and the container's next start tries the new version again.
9. A deploy that changes a secret an app mounts restarts that app, on whichever node runs it, and no other app. A container's bind mount of a secret keeps the file it was started with: agenix decrypts each activation into a new directory and points `/run/secrets` at it, so the host's path has the new value and the guest's mount the old one, and a reload cannot change a mount. So each start of `container@<name>` first records a digest of what it mounts (`cluster-app-secrets@<name>`: each guest path, its host path and a hash of its content, in `/run/cluster-app-secrets/`, readable by root only), and after every switch `cluster-app-secrets-follow` compares the record of every running container with what the node now has and restarts the ones that differ (`systemctl restart`, in place: the runner stays through it, Nomad counts no restart, and an app with local state releases and acquires it on the same node, as `nomad job restart` does). It waits until `switch-to-configuration` has released its lock, so a container that fails to start again cannot fail the node's switch, and it reads that lock from `/proc/locks` without taking it. The digest is of the value, so `avc secrets fix`, which re-encrypts every source and changes no value, restarts nothing, and a secret newly mounted (an app's first tunnel credentials) is a change like a new value. A container still starting, stopping or reloading when the switch ends is looked at again once it is not, and the follower runs until then: Nomad replaces an allocation as soon as one server registers a changed job, so a container can be booting with the old value when its node switches. A container whose secret is missing on the node is left as it is; an app that is stopped starts with what the node has; a preview slot, which mounts its app's secrets, restarts the same way. Each node restarts its own containers when it switches, not when the first server registers a new jobspec: a node that is not deployed yet keeps the old value until it is, and an app with several allocations restarts one node at a time only as far as the nodes switch at different times. Implemented in [`lib/mk-app-container.nix`](../lib/mk-app-container.nix) and [`modules/app-container.nix`](../modules/app-container.nix).

## Where an app runs

Nomad decides, each time an app starts: the emptiest node that can run it (`scheduler_algorithm = "spread"`), by the `resources` its entry declares. Nothing in an entry names a node, and one thing only narrows the choice: an app with files on JuiceFS needs a node whose mount is ready. `nomad.constraints` takes anything else in Nomad's own terms.

An app with local state (a database directory, a Samba DC's data) runs as one allocation, and its state goes where it goes:

- **A dataset per app.** `<pool>/state/apps/<app>`, mounted at `/state/clients/<app>` on the node running the app and kept unmounted and read-only on every other node.
- **Replicated every minute.** The node running the app snapshots the dataset if anything was written (`cluster.state.intervalSeconds`, 60), and every other node pulls what it lacks, incrementally, over the mesh. Each node thins its own copy by its own clock: every snapshot for four hours, then one an hour for a day, then one a day for a week (`cluster.state.keep`). A replica never drops history because the running node did, so that node, taken over, cannot erase what the others hold; asked to, a replica sets its copy aside like an orphan.
- **A move loses nothing.** When Nomad starts the app on another node while the first is reachable (a drain, as `avc boot reboot` makes before it reboots a node; a job restart that lands elsewhere), the new node stops it on the old one, takes a last snapshot of the stopped database, receives it, and starts.
- **A node's death loses at most the interval.** Nomad marks the node down and starts the app on another, from the newest snapshot any surviving node holds. The new node first waits until the dead one, if it is only cut off, has stopped its own copy: a node that cannot reach a Nomad server stops its stateful apps 60 seconds after its last heartbeat (Nomad's `disconnect.stop_on_client_after`). An unplanned failover therefore takes about three minutes, and what the dead node wrote after its last replicated snapshot is not in the app any more.
- **Those writes are kept, on the node that made them.** When it returns, its copy is renamed to `<pool>/state/orphans/<app>-<time>`, whole, and it receives the app's new history as a replica. `StateOrphaned` fires. Nothing deletes an orphan: mount it, take what is needed, and remove it yourself.

```sh
cluster-state status                      # per app: which node runs it, each replica's age, orphans
cluster-state orphans                     # copies set aside on this node
zfs set mountpoint=/mnt/orphan <orphan> && zfs mount <orphan>   # read one
cluster-state drop-orphan <orphan> --yes  # delete it
cluster-state init <app>                  # a new app's empty dataset, when a node cannot be asked
```

A new app's first start makes its dataset, once every node has answered that none holds one. With a node silent, the start is refused instead of beginning an empty database beside one that may exist; `cluster-state init <app>` says it is new.

What this does not do. Replication is asynchronous, so a failover is to a slightly earlier database, never to the same one. Every node holds a copy of every app's local state, so the pool is sized for all of them, not for a share. Nomad places an app when it starts and does not move a running one to even out load: `nomad node drain` and `nomad job restart` are how load is moved by hand. And the fence above relies on the cut-off node's Nomad agent running: a node whose agent is dead while its containers live, and which no peer can reach on the mesh, would keep writing to a copy that is then orphaned.

## Ingress

```
Cloudflare edge ──TLS──┐
                       │ (per-app tunnel, outbound only)
  ┌────────────────────┴─────────────────────────────────┐
  │ nspawn container            no inbound reachability  │
  │                                                      │
  │  cloudflared ──unix:/run/<app>/<app>.sock──> Caddy   │
  │      ▲                                       or nginx│
  │      └── /run/secrets/cloudflared                    │
  │                                                      │
  │  iv-br-wan ── GUA (ipvlan) ──> br-wan ──> WAN NIC    │
  │  eth0 ── DHCPv4 private ───────> br-app ──> NAT      │
  └──────────────────────────────────────────────────────┘
```

The route is a socket path rather than an address, so it is correct on every node under any scheduling decision. WAN input is SSH, mosh (UDP 60000-61000) and ICMP only.

The connector dials Cloudflare's edge over IPv6, from the container's own address, so a tunnel's traffic goes through no NAT on the node. That is `tunnel.edgeIPVersion = "6"`, the default; cloudflared's own default is IPv4, which would send it through the node's masquerade. Set `"4"`, or `"auto"` (whichever family the edge's DNS answers first, falling back to the other), on a site whose nodes have no working IPv6.

The connector's key exchange with the edge prefers post-quantum: cloudflared offers X25519MLKEM768 first, which covers traffic recorded now to be decrypted later. `tunnel.postQuantum = true` (cloudflared's `--post-quantum`) makes it post-quantum only, taking away the classical fallback so someone on the path can't force one. It is off by default: turn it on for one canary app, check its tunnel over QUIC and over HTTP/2 (`--protocol http2`), then for the rest. If something on the path speaks no post-quantum group, the tunnel goes down. cloudflared 2026.5.0 and later does this over QUIC and HTTP/2 alike; with an older one the setting is left off, since it would hold the connector to QUIC.

The tunnel belongs to the app, not the container. Cloudflare requires every connector on a tunnel to serve identical routes, and steers each request to the closest connector with no route awareness, so two different apps on one tunnel would silently serve each other's traffic. Each hostname therefore needs its own `CNAME` to `<tunnel-id>.cfargotunnel.com`.

## Container networking

| Interface | Host side | Addressing | Purpose |
| --- | --- | --- | --- |
| `eth0` | a veth on `br-app` | DHCPv4, private, masqueraded | IPv4-only destinations |
| `iv-br-wan` | an ipvlan slave of `br-wan`, L2 mode | static IPv6 GUA from the node's prefix, and a fixed link-local address | IPv6 egress, not NATted |

Container addresses are derived, never assigned: a hash of the app name against the node's prefix, `<prefix>::<iid>`, and `fe80::<iid>` beside it (`lib/net.nix`). Collisions and reserved identifiers are evaluation errors.

**The WAN link is ipvlan, so every container has the server's MAC.** nspawn makes each container's `iv-br-wan` with `--network-ipvlan=br-wan` (`lib/mk-app-container.nix`). Every slave carries `br-wan`'s MAC, which is the WAN NIC's (`wanMac`), and the driver hands each inbound frame to the slave that holds its destination address. OVH's IPv6 gateway, `fe80::1`, answers neighbour solicitations from the server's own MAC and from nothing else. Containers used to have a bridged veth with a MAC of their own, and the gateway never answered them: every outbound connection from an app tried IPv6 first and stalled before it fell back to IPv4. The stand-in gateway of the cluster VM tests behaves the same way (`tests/lib/cluster-harness.nix`), and `gateway-is-ovh-faithful` in `checks.container-isolation` shows such a veth getting nothing from it. The slave cannot sit on the NIC itself: a bridge port takes no ipvlan.

The host does four things on this link, in `modules/overlay-network.nix`:

- **It keeps its own addresses.** Before any container starts, and again whenever `br-wan` is made, `wan-reserve.service` makes `wan-rsv`: an ipvlan slave of the host's own, kept down, that holds the host's public IPv4 and IPv6 and its link-local address. The driver refuses an address one slave holds to any other ("Address already assigned to an ipvlan device"), so no container can take the host's addresses, and with them its inbound traffic. Being down, `wan-rsv` changes nothing for the host's own traffic. `container@` is ordered after it and will not start unless it succeeded.
- **The port is `private`.** `wan-rsv` sets the flag, nspawn's slaves leave it as it is, and the driver then passes no unicast between two containers on this link.
- **`br-wan` has one port, the WAN NIC.** The bridge table drops a frame from any other port before the bridge learns its source. A container started before the ipvlan link came in keeps its old bridged veth there until it next starts, and without this it could send as the gateway's MAC and take the host's own traffic to the gateway. A deploy reloads running apps rather than restarting them, so each app moves to the ipvlan link, and gets working IPv6, at its next start.
- **It hears nothing from its containers there.** A container's frame addressed to `br-wan`'s own MAC goes up the host's receive path. A `tc` filter on `br-wan`'s ingress drops every frame whose source is `br-wan`'s own MAC or a multicast address, which nothing from outside ever is. Without it a container could reach the node's SSH on its public address, and override the node's neighbour entry for its gateway with one forged advert, cutting the node off.

**Each container pins its gateway.** With `nodes.<n>.publicGw6Mac` set, the container's networkd holds a permanent neighbour entry for the gateway at that MAC, which no neighbour advert changes. A container's root can send any advert it likes, and the driver delivers multicast between slaves whatever the port's flags, so without the pin one forged advert for `fe80::1` sends another container's egress to a MAC of the attacker's choosing. Read the value on a running node with `ip -6 neigh show dev br-wan` (OVH's is `fe:ed:de:ad:be:ef` on the servers seen so far). Left null, nothing is pinned.

**What is knowingly not protected on this link.** There is no anti-spoofing filter on it, by choice: simplicity, and nothing added to every app's packets. A container's root holds `CAP_NET_ADMIN` in its own namespace and the containers are not user-namespaced, so it can:

- send to the internet from any source address it likes, another app's GUA or the node's included, and send the gateway neighbour adverts for addresses that are not its own, which can turn the node's or another app's inbound IPv6 away;
- add an unused address of the node's prefix to its slave and receive what is sent to it, a stopped app's GUA among them;
- reconfigure the shared ipvlan port: clear `private`, after which it reaches its sibling containers on this link and they it, or switch the whole port to L3 mode, which cuts every container's IPv6 on the node until `wan-reserve` runs again.

The ipvlan driver delivers inbound traffic for a container's GUA before the host's IP stack sees it, so each container firewalls its own WAN interface.

**Container to host and container to container are default-deny.** A container reaches the internet, its node's DHCP and DNS, and nothing else, unless its app declares it:

```nix
# apps/<name>.nix
network.hostAccess = [ 3100 ];                             # TCP ports on the mesh address of the node it runs on
network.peerAccess = [ { app = "shared-db"; port = 3306; } ];   # another app, one TCP port
```

- `hostAccess` is for Loki and Prometheus, which every node runs: the app reaches them on the node Nomad put it on. Its name must be at most 12 characters, because its identity is nspawn's veth `vb-<name>` (asserted).
- `peerAccess` reaches another app on the same node over the bridge, or on any other node over the app VLAN, on one TCP port, and nothing comes back but replies. Both ends get an extra `br-app` veth named `vp-<iid>`, so any name length works (D23 under [Defaults awaiting a decision](decisions.md)). Between nodes the flow is routed over the app VLAN as it is, not through the WireGuard mesh, so it is cleartext on the provider's network unless the apps speak TLS; the evaluation warns, naming each flow.
- Identity is the bridge port a frame arrives on, never the address: a container holds `CAP_NET_ADMIN` and can take any address and MAC it likes.
- A container's IPv4 egress excludes RFC 1918, CGNAT, link-local and every node's public address. An S3 endpoint on a private address would need a rule of its own.
- ICMP between containers is not allowed.
- The `grafana` kind declares its own `hostAccess`. The other kinds keep their database in their own container and declare nothing.

Refused traffic is logged, rate-limited, with the prefixes `container-to-host-drop` and `container-forward-drop`.

## An app's public addresses

Some APIs answer only addresses registered with them in advance (a bank's, for payments). An app leaves for the internet from its node's address, and Nomad moves it between nodes, so no address of the cluster's is stable for it. A mail server or a telephone system is also reached at an address, which has to be the one it sends from. `network.publicIPv4` gives the app one that is stable, in both directions: an address of a public block the provider routes to the vRack rather than to a server, held by whichever node runs the app.

```nix
# topology.nix: the block, as the provider gave it (OVH: an IP block added to the vRack)
publicBlocks.vrack = { cidr = "203.0.113.0/29"; gateway = "203.0.113.6"; };

# apps/<name>.nix
network.publicIPv4 = "203.0.113.1";
```

- **The block.** At OVH, the smallest block a vRack takes is a /30, and its first, penultimate and last addresses are the network, gateway and broadcast addresses: a /30 has one address an app can hold, a /29 five. `vlan` is null (the default) when the block's traffic arrives untagged on the trunk, as OVH's guide sets it up; set it to the VLAN id if the block is on a tagged VLAN instead, and the node makes that VLAN on the trunk.
- **On every node** (`modules/overlay-network.nix`): the app's packets are marked by its bridge port, as for `hostAccess`, and three policy rules send them past main's default route to a routing table of the app's own; its traffic to the cluster still takes main's routes. An SNAT rewrites them to the address on their way out of the block's interface.
- **On the node that runs it**, `cluster-egress@<name>` starts with its container and stops with it. It asks the block's segment whether anyone holds the address (ARP duplicate address detection), waits while someone does (20 tries, about two minutes, for the node the app last ran on to let go), then holds it on `eg-<iid>`, an ipvlan link on the block's interface that networkd does not manage, adds the table's default route via the block's gateway, and sends an unsolicited ARP so the gateway sends the address's traffic to the new node at once. A node that died holding the address answers nothing, so the next node takes it.
- **Fail-open.** Where nothing holds the address, the app's table is empty, the rule falls through, and its packets take the node's default route and masquerade as any app's do. A node that can't take the address (another still answers for it) fails the unit, so `UnitFailed` fires, and costs the app the API that wants the address, not the rest of its internet. A deploy that gives a running app its address takes it at once (`cluster-egress-sync`).
- **IPv4 only.** The app's IPv6 still leaves from its GUA, which depends on the node, and an API published on both families is reached over IPv6 first wherever the app has it. Make the app reach such an API over IPv4 (in its own HTTP client), rather than turning off its IPv6: its tunnel's connector dials Cloudflare over IPv6 (`tunnel.edgeIPVersion`).
- Preview slots don't take the address; one address names one app to whoever registered it. The address must be in a block, not the block's network, gateway or broadcast address, and no other app's, and the app's name at most 12 characters unless it is in a `peerAccess` flow (all asserted). `checks.app-egress` covers the claim, the refusal while another node holds the address, the move, and a holder that dies.

### Inbound ports

What a Cloudflare tunnel can't carry, such as a mail server's ports or a telephone's SIP and sound, can be opened on the app's public address, the only address that follows it between nodes. This is the one exception to "nothing inbound", and every part of it is asserted.

```nix
# apps/<name>.nix
network.publicIPv4 = "203.0.113.1";
network.publicHostnames = [ "mail.example.com" ];  # its A and AAAA records
network.ingressPorts = [ 25 465 993 ];             # TCP
network.ingressUDPPorts = [ ];                     # UDP, and ranges of it:
network.ingressUDPPortRanges = [ { from = 16384; to = 16583; } ];
network.hostOctet = 5;                             # the container's fixed address: 10.20.<node>.5
```

- **The container's fixed address.** `hostOctet` replaces the container's DHCP lease with a fixed address in the app subnet of whichever node runs it, which is where the ports are forwarded to. It must be below every node's DHCP pool (`appDhcpPoolOffset`) and belong to no other app, including the binary cache's `attic.hostOctet`. The bridge lets only the app's own port send from that address or answer ARP for it, so another container that takes the address receives nothing addressed to it.
- **On the node holding the address**, while it holds it: a DNAT of the listed ports of the address to the fixed address, a forward accept for exactly those ports, and a bridge rule that delivers such a connection only to the app's own port. The container's firewall opens the same ports on its br-app side. The rules are rendered on every node but match on the holder link, so they take effect and lapse with `cluster-egress@<name>`. The replies need nothing more: they carry the app's bridge mark, so they leave by the app's table, and conntrack undoes the DNAT, so they come from the address.
- **No fallback.** Where no node holds the address, connections to it time out: unlike what the app sends, inbound has nothing to fall back to. An app that takes mail on port 25 loses the fallback for what it sends there too: mail from the node's own address would fail SPF, and cost that address its reputation, so it waits in the queue until a node holds the app's (mutant `no-mail-guard`). The ports open on the app's public IPv6 address too, if it has one ([below](#a-public-ipv6-address)), and never on its WAN GUA. Preview slots get neither the ports nor the fixed address.

### A public IPv6 address

An AAAA record needs an address that stays put when Nomad moves the app, as the IPv4 address above does. `network.publicIPv6` gives the app one from an IPv6 block on the vRack segment. OVH delivers an IPv6 block as a /56, bridges its first /64 to the vRack with the gateway at `::1` of it, and routes the rest only to a fixed next hop, which can't follow an app. So the block in the topology is that first /64:

```nix
# topology.nix
publicBlocks.vrack6 = { cidr = "2001:db8:e::/64"; gateway = "2001:db8:e::1"; };
# apps/<name>.nix
network.publicIPv6 = "2001:db8:e::5";
network.ingressPorts = [ 25 465 993 ];  # on both addresses; hostOctet only for the IPv4 one
```

- **The container's IPv6 goes through the host.** A container's IPv6 otherwise leaves from its WAN link, which the host doesn't route. An app with this address gets a ULA on br-app as well (`fd00:a14:<node>::<iid>`, from the node's app bridge address and the app's interface identifier, with the host at `::1`), and its IPv6 default route through the host, ahead of its WAN link's. The bridge lets only the app's own port send from that ULA or answer neighbour solicitations for it, no port at all for the host's, and no container advertise itself as a router.
- **On the node that runs it**, `cluster-egress6@<name>` holds the address on `e6-<iid>`, an ipvlan link on the block's interface with no link-local address of its own. The kernel's duplicate address detection is the claim: an address another node still holds comes up `dadfailed`, and the unit retries as the IPv4 one does. On success the kernel sends the unsolicited neighbour advert (`ndisc_notify`), so the gateway moves the address at once. Then come the table's default route via the block's gateway, three IPv6 policy rules to the same table number as the IPv4 ones, an SNAT to the address, and the DNAT of `ingressPorts` to the ULA.
- **Fail-open.** Where no node holds the address, the host masquerades the app's IPv6 behind the node's own address, as it does its IPv4. Inbound has no fallback.
- The address must be in an IPv6 block, not the block's own address (Subnet-Router anycast) or its gateway, and no other app's, compared as an address and not as text. The block must be a network address from a /64 to a /126. All of it is asserted. Preview slots don't take the address. `checks.app-egress` runs every IPv4 subtest for IPv6 as well (mutant `no-egress6-snat`).

### Names

`network.publicHostnames` are the app's names on its public addresses. Where Cloudflare has the zone, `avc cloud apply` makes their A and AAAA records, not proxied, and the addresses' reverse names at OVH ([DNS](operations/providers.md#dns)).

The options were called `egressIPv4`, `egressIPv6` and `egressBlocks` while they were for outbound only. The old names still work, with a warning, and will be refused in a later release. On the nodes the units and links keep their names (`cluster-egress@<name>`, `eg-<iid>`), so a rename in the configuration changes nothing on a running node.

## The control plane

- **Nomad** listens on the control VLAN with mutual TLS (`nomad-ca`, `nomad-tls`) and a gossip key (`nomad-gossip`, servers only), and verifies server names. The CA and every certificate are P-384 ECDSA, signed with SHA-384; a cluster made before that has a P-256 CA until it is moved ([Upgrading a running cluster](operations/upgrading.md)). Not Ed25519: Nomad refuses any agent key that is not RSA or ECDSA. ACLs are on. Apps run in the `apps` namespace; `default` can run nothing.
- **Every machine logs in with scoped tokens.** Each node holds pre-signed JWTs (`nomad-login`, signed offline by `nomad-jwt`) for its roles: `fence`, `node-meta` and `avc` everywhere, `registrar` on the Nomad servers. `nomad-login@<role>` exchanges them for tokens in `/run/nomad-tokens/<role>`. The management token (`nomad-acl`) is on the Nomad servers and on no worker, read only by `nomad-acl-init` and the audit trail's ACL stream. **Every voter still holds every ACL token, management included, in its raft state**, and root on a server can always mint one.
- **Everything else is on the WireGuard mesh**, `wg-ctrl`, one key per machine (`wg-ctrl`), each node at `<mesh.subnet base>.<index>`. Each link also has a preshared key of its own, one per pair of nodes (`wg-ctrl-psk-<a>-<b>`), held by those two nodes only, so a recording of the VLAN is not readable by breaking X25519 alone (the public keys are in the repository). Evaluation refuses a peer without one. A machine on the VLAN without a key reaches only Nomad's port and the mesh's UDP port. The mesh authenticates the machine, not the process: any process on a node can use it (D1, accepted). SSH no longer answers on the VLANs.
- **etcd** is created once, from the tags, with three or more members (see the tag table).
- **Jumbo frames.** The VLANs take `vlans.<v>.mtu` (9000 in the template) and the mesh 80 bytes less. A private network that doesn't really carry 9000 is a silent blackhole, so every node probes every peer at full size (`VrackJumboBroken`), and the [real hardware checklist](nodes/hardware-checklist.md) tests it before any data. With the trunk at 1500 and a VLAN asking for 9000, networkd does not create the VLAN at all.

An operator shell on a node has `NOMAD_ADDR`, the CLI certificates and `NOMAD_NAMESPACE=apps` set. Bring a token:

```sh
export NOMAD_TOKEN=$(cat /run/nomad-tokens/avc)   # read, restart, logs, drain: the everyday token
```

## Assumptions about the hardware

The network modules were written for bare-metal hosts on OVHcloud's model, and some comments still describe it: a WAN NIC with an off-subnet gateway on both address families (IPv6's at `fe80::1`, answering the server's own MAC only), a routed IPv6 prefix with no router advertisements (OVH delivers a /56), and a second NIC trunking tagged private VLANs (`vrackInterface`). Another provider fits if it offers the same shape. Each node needs two NVMe disks for the ZFS mirror (`lib/mk-disk-layout.nix`, `nodes.<n>.disks`), UEFI with Secure Boot that can enter Setup Mode, and a TPM 2.0.
