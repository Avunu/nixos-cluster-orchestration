# nixos-cluster-orchestration

A NixOS module library for running application containers on a small cluster of bare-metal machines: `systemd-nspawn` containers, started and stopped by HashiCorp Nomad, sharing state through an encrypted JuiceFS volume, each reaching the internet through its own outbound Cloudflare Tunnel. There is no Kubernetes, image registry or load balancer, and every node's disks unlock unattended only into its own signed boot.

**Documentation:** [docs.avunu.net/nixos-cluster-orchestration/](https://docs.avunu.net/nixos-cluster-orchestration/). The same pages are in [`docs/`](docs/README.md), so they also read on GitHub.

## What it provides

- **One topology as the source of truth.** Nodes, VLANs, addressing, object storage and roles are one plain Nix attrset, and every module derives its networking, firewall, Nomad, quorum and monitoring settings from it.
- **Apps as one short file each.** `apps/<name>.nix` names a [kind](docs/reference/kinds.md) (Odoo, Frappe, WordPress, Rakazo, Stalwart mail, a Samba AD directory with authentik, Grafana and niks3 binary caches), which fills in the container, paths, secrets, backups and ingress. Nomad places every app, and its state follows it.
- **Encrypted, sealed nodes.** LUKS2 under a ZFS mirror, a signed boot with keys made on the node, and a TPM that releases the disk key only to that boot. Secrets are age files rekeyed per node, decrypted with no operator present.
- **Pull-based deploys.** Each node builds its own closure from your flake on a timer, so deploying is merging a pull request, canary first. A GitHub App and Worker add immediate deploys and pull request previews.
- **Backups, monitoring and an audit trail.** Nightly restic backups to a target away from the provider and hourly state backups; Prometheus, Loki and Alertmanager on every node, a dead-man Worker and a canary scan.
- **`avc`**, a guided operations tool for installs, secrets, deploys, apps, backups and recovery.

## Quick start

Your site is a private flake that calls `lib.mkCluster`. Start one from the template:

```sh
nix flake init -t github:Avunu/nixos-cluster-orchestration
nix flake lock
nix develop
```

Then follow the template's README: fill in `topology.nix` and the operators' keys, generate the secrets, and install the first node. See [Operations and the first install](docs/operations/README.md) and [Installing a node](docs/nodes/installing.md).

## Where to read more

| I want to… | Read |
| --- | --- |
| understand how a cluster is built | [Architecture](docs/architecture.md) |
| write my site's flake, topology and apps | [The interface](docs/reference/interface.md), [Topology schema](docs/reference/topology.md), [Kinds](docs/reference/kinds.md) |
| know what the encryption protects, and what it does not | [Encryption](docs/security/encryption.md), [Residual risks](docs/security/residual-risks.md) |
| install a node, or recover one | [Installing a node](docs/nodes/installing.md), [Recovery](docs/nodes/recovery.md) |
| run the cluster day to day | [Operations](docs/operations/README.md), [Secrets](docs/operations/secrets.md), [Deploying](docs/operations/deploying.md), [Backups and restore](docs/operations/backups.md) |
| take a new release, or follow them | [Upgrading a running cluster](docs/operations/upgrading.md), [Releases](docs/maintaining/releases.md) |
| check what is not done yet | [Defaults awaiting a decision](docs/decisions.md), [Known limitations](docs/limitations.md) |

## Development

```sh
nix develop
nix fmt
nix build -L .#checks.x86_64-linux.<name>   # one check; CI builds each check on its own
```

Never run the whole of `nix flake check` on a small machine: evaluating every check takes 14 to 53 GB of RAM. [Testing](docs/maintaining/testing.md) has the checks, the VM tests and the self-hosted CI they need. Commits follow [Conventional Commits](https://www.conventionalcommits.org/), which release-please turns into [releases](docs/maintaining/releases.md).

## License

MIT, Copyright (c) 2026 Avunu LLC. See [LICENSE](LICENSE).
