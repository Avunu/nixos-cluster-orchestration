---
title: "The interface"
description: "What lib.mkCluster takes and returns, the library's other exports, and three things that are easy to get wrong."
order: 1
---

# The interface

The library's flake exports `lib.mkCluster`, which returns the site's machines and what `agenix rekey` reads. A consumer's flake looks like this ([`templates/cluster`](../../templates/cluster) is a complete one):

```nix
{
  inputs = {
    cluster.url = "github:Avunu/nixos-cluster-orchestration/release"; # see Releases
    nixpkgs.follows = "cluster/nixpkgs";
    # Your own project flakes, which app files see as inputs.<name>. An app's JSON can
    # declare its own instead (Apps, "An app's source"): `avc app inputs` writes them here.
    my-odoo-project.url = "git+https://github.com/OWNER/my-odoo-project.git?ref=main&submodules=1";
  };

  outputs = inputs@{ self, cluster, ... }:
    let
      topology = import ./topology.nix;
      site = cluster.lib.mkCluster {
        inherit self inputs topology;
        directory = ./.;
        meta.name = "my-cluster";
        masterIdentities = [ ./secrets/master/yubikey-1.pub ];
        extraRecipients = [ "age1..." ];
        admins = [ "ssh-ed25519 AAAA... me@laptop" ];
        appsDir = ./apps;
        hostsDir = ./hosts;
      };
    in
    {
      inherit (site) nixosConfigurations agenix-rekey apps;
      clusterSecrets = site.secrets;
      opsIndex = cluster.lib.mkOpsIndex { inherit site topology; };
      inherit (site) appInputs;
      inherit (cluster) packages devShells;
    };
}
```

| Argument | Required | Meaning |
| --- | --- | --- |
| `self` | yes | Your flake. The machines are built with `self.inputs.nixpkgs`, falling back to the library's. Use `nixpkgs.follows = "cluster/nixpkgs"` to stay on the tested revision. `agenix rekey` writes below its root. |
| `inputs` | no | Your flake's inputs, merged with the library's and passed to modules and app files as `inputs`. Yours win, so you can bring your own `frappe-nix`, `odoo-nix` or `wordpress-nix`. Any you don't set come from the library. |
| `directory` | yes | Where the site's secrets live, under `secrets/` (see [Secrets](../operations/secrets.md)). Use `./.`, a path at your flake's root: `agenix rekey` finds where each node's rekeyed files go by it. |
| `topology` | yes | See [Topology schema](topology.md). |
| `meta` | yes | `{ name; }`. The name signs alert emails and names the default bucket of each binary cache (`<name>-cache-<cache>`). Other attributes are ignored. |
| `masterIdentities` | yes | The operators' age identities, as agenix-rekey's `age.rekey.masterIdentities` takes them: a path to an identity file, or `{ identity; pubkey; }`. Every secret in the repository is encrypted to all of them, and `agenix rekey` decrypts with any one. For a YubiKey, the file `age-plugin-yubikey --identity` prints, which holds no private key and is committed, with its recipient as `pubkey`: agenix-rekey reads a recipient from the file only from an `age1yubikey1` comment, which age-plugin-yubikey 0.6 no longer writes. Anyone holding one can decrypt every secret. |
| `extraRecipients` | no | age recipients every secret is also encrypted to and that nothing decrypts with day to day: the offline one (see [The offline kit](../security/encryption.md#the-offline-kit)). |
| `admins` | yes | The operators' SSH public keys, for `root` and `admin` on every node, and for the initrd's SSH. Empty is an evaluation error, because it would lock you out. |
| `appsDir` | no | One file per app. `null` means no apps. |
| `hostsDir` | no | `<name>.nix` per machine, each optional. |
| `grafanaDashboards` | no | Replaces the dashboards in `configs/grafana-dashboards`. |
| `extraModules` | no | NixOS modules imported on every machine. |

Other exports:

| Output | What it is |
| --- | --- |
| `lib.mkOpsIndex { site, topology; }` | What `avc` reads, exposed as your flake's `opsIndex`. `site` is what `mkCluster` returned. |
| `lib.net`, `lib.juicefs`, `lib.backupTarget`, `lib.mkAppContainer`, `lib.nomad` | The pure helpers the modules use. |
| `nixosModules.*` | The modules. They read `topology`, `clusterLib` and `clusterSite` from `specialArgs`, which `mkCluster` provides. |
| `packages.avc`, `packages.agenix`, `packages.age-plugin-yubikey`, `devShells.default` | The operations tool; agenix-rekey's command (`nix run .#agenix -- rekey`, `edit`, `view`), which reads the flake it is run in; age-plugin-yubikey 0.6.0, ahead of the nixpkgs pin, which makes a hybrid post-quantum identity on a YubiKey; and a shell with all three, `nomad`, `juicefs`, `age` and its TPM plugin. Both commands encrypt with Go age and that plugin (`lib/age.nix`). |
| `templates.default` | The consumer flake skeleton. |
| `nixosConfigurations`, `agenix-rekey`, `clusterSecrets`, `opsIndex` | The **fixture** cluster's, for this repository's checks. Yours come from your own `mkCluster` call. |

## Hardening rules

Every node imports [nix-hardening](https://github.com/Avunu/nix-hardening)'s module (also exported as `nixosModules.hardening`). Each rule is `off` until your site turns it on, so nothing changes by default. A rule at `report` warns and still builds; at `enforce` it refuses to build. `config.hardening.results` says where each rule stands.

Keep your organization's choices in a profile (a TOML file) and read it with the library's own pin of nix-hardening:

```nix
inputs = {
  nix-hardening.follows = "cluster/nix-hardening";
  hardening-profile = {
    url = "github:OWNER/hardening-standards-profile";
    flake = false;
  };
};

# in mkCluster:
extraModules = [
  (inputs.nix-hardening.lib.fromProfile "${inputs.hardening-profile}/profile.toml")
];
```

The nix-hardening README lists the rules. Only nodes are checked, not app containers.

## What `mkCluster` returns

`mkCluster` returns:

| Attribute | What it is |
| --- | --- |
| `nixosConfigurations` | One NixOS system per key of `topology.nodes`. |
| `agenix-rekey` | What `agenix rekey`, `edit` and `view` read. Export it under that name. |
| `secrets` | Every machine's secret generators as data (script, prompts, dependencies, and where each file is kept), for the tool that runs them. `nix eval --json .#clusterSecrets.<node>`. |
| `machineModules` | Each machine as a NixOS module, which the VM tests boot. |
| `apps` | `apps.x86_64-linux.install-<node>` for each node: its installer, which `avc boot install` runs. Export it as your flake's `apps`. |
| `appInputs` | The flake inputs `apps/*.json` declare, as the text `avc app inputs` writes into your `flake.nix`. Export it under that name. |
| `checks` | `checks.x86_64-linux.app-inputs` and `github-repos`, which hold `flake.nix` and `github-repos.json` to the configuration. Export both, and build them in your merge gate. |
| `installers` | The same per node as the whole [nixos-install-helper](https://github.com/Avunu/nixos-install-helper) project (`mkProject`'s result), for a site that wants more of it than the `deploy` app. |

Three things are easy to get wrong:

- **`nix flake check --no-build` evaluates read-only.** agenix-rekey reads a node's rekeyed files through a copy of their directory in the store, which a read-only run never makes (`error: path '/nix/store/…' is not valid`), so that command fails on a flake whose rekeyed files no normal evaluation has copied yet. Plain `nix flake check`, `nix eval` and real builds are unaffected. This repository's fixtures have no recipients and pass `directory` as a string to stay clear of it; `checks.secrets-tpm` and `checks.secrets` read a site that does have them.
- **Flakes only see tracked files.** Run `git add` on new apps, secrets and rekeyed files before you evaluate.
- **A rekeyed file that is missing stops the build.** A node with a recipient whose secret was added or changed and not rekeyed fails to evaluate, with agenix-rekey's "please run `agenix rekey`". A node with no recipient yet evaluates with placeholders that decrypt nowhere, and a warning.
