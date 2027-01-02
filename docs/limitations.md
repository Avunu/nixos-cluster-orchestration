---
title: "Known limitations"
description: "What the library deliberately does not do, and what has not yet met real hardware or a real provider."
order: 4
---

# Known limitations

These are accepted deliberately.

1. **No origin health checking.** Cloudflare fails over between connectors, not origins. A live connector in front of a dead container returns 502.
2. **Replicas do not load-balance.** Steering is to the closest connector.
3. **Request body cap.** Cloudflare's limit (100 MB on Free and Pro) applies to everything proxied, tunnel included.
4. **Config changes bounce the connector.** A container restart drops its tunnel briefly.
5. **Containers share the node's WAN link.** Their inbound filtering is the container's own firewall, and nothing checks the source of what they send there ([Container networking](architecture.md#container-networking)).
6. **No restore is to the second.** An app's state can be had back to the minute for the last four hours and to the hour for the last day, from any node's snapshots ([Where an app runs](architecture.md#where-an-app-runs)); from off the nodes, to the hour with `backup.state` and to the night without. The continuous database archive an earlier version had is gone: it was the only thing here that reached a second, nothing restored from it, and replication took over what it was for.
7. **The JuiceFS metadata database needs etcd's quorum.** It survives a node, its primary's included, but with etcd down to a minority it has no primary and every `/mnt/jfs` stalls until the quorum is back. A site with one Nomad server and no etcd has one copy, on that server.
8. **x86_64-linux only.** The machine platform is fixed in `lib/mk-cluster.nix`.
9. **A preview is the pipeline's first real run.** [Previews and continuous deployment](operations/previews.md) is proven with GitHub, Cloudflare and the node's tools stood in for, and by evaluation.
10. **Nothing here has run on real firmware.** Every boot path is proven in VMs (OVMF, a software TPM); the [checklist](nodes/hardware-checklist.md) is what proves a real node.
11. **State replication has run in VMs only.** `checks.app-state` proves the moves, the failover and the orphan with real ZFS on three VMs, with a stand-in for the container; no check yet has Nomad itself move a stateful app, and nothing has timed a large database's first replica or a failover on real disks. The directory's move is the generic one, untried with a real Samba DC.
12. **`avc cloud` has met no provider.** Its configuration is validated against the providers' published schemas and its state encryption against OpenTofu itself, but no plan has been made against a real OVH or Cloudflare account. Unverified there: that OVH's policy language keeps `s3:DeleteObjectVersion` from a user that has `s3:DeleteObject`, the import ids, and the `ovh-us` endpoint's coverage of each resource. Read the first plan before applying it. `avc workers` is the same: both Workers are built and started from its configuration in `checks.workers`, and its steps are tested against a stand-in, but it has deployed to no account.
