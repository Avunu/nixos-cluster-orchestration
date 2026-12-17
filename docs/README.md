---
title: "nixos-cluster-orchestration"
description: "A NixOS module library for running application containers on a small cluster of encrypted bare-metal machines."
order: 0
---

A NixOS module library for running application containers on a small cluster of bare-metal machines: `systemd-nspawn` containers, started and stopped by HashiCorp Nomad, sharing state through an encrypted JuiceFS volume, each reaching the internet through its own outbound Cloudflare Tunnel. Every node's disks are encrypted and unlock unattended only into the node's own signed boot.

There is no Kubernetes, image registry or load balancer. Each node compiles its own closure locally from a flake, Nomad only turns pre-built dormant containers on and off, and no inbound port is opened for any application but the few one declares on its reserved address ([Inbound ports on a reserved address](architecture.md#inbound-ports-on-a-reserved-address)).

This repository holds no site's details. You keep your topology, apps and encrypted secrets in your own private flake, which calls [`lib.mkCluster`](reference/interface.md). Start one from the template:

```sh
nix flake init -t github:Avunu/nixos-cluster-orchestration
```

The template's own [README](../templates/cluster/README.md) walks a new site from an empty repository to its first node.

## The pages

| Section | Pages |
| --- | --- |
| How it works | [Architecture](architecture.md) |
| Reference | [The interface](reference/interface.md) · [Topology schema](reference/topology.md) · [Kinds](reference/kinds.md) |
| Security | [Encryption](security/encryption.md) · [Residual risks](security/residual-risks.md) |
| Nodes | [Installing a node](nodes/installing.md) · [Recovery](nodes/recovery.md) · [Real hardware checklist](nodes/hardware-checklist.md) |
| Operations | [Operations and the first install](operations/README.md) · [Secrets](operations/secrets.md) · [Deploying](operations/deploying.md) · [Previews and continuous deployment](operations/previews.md) · [Providers](operations/providers.md) · [Project caches](operations/caches.md) · [Backups and restore](operations/backups.md) · [Monitoring and alerting](operations/monitoring.md) · [Upgrading a running cluster](operations/upgrading.md) |
| Decisions and limits | [Defaults awaiting a decision](decisions.md) · [Known limitations](limitations.md) |
| Maintaining the library | [Releases](maintaining/releases.md) · [Testing](maintaining/testing.md) |
