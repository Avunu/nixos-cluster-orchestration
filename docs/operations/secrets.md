---
title: "Secrets"
description: "Every secret's generator, where it is kept, who can read it, and how to rotate or replace it."
order: 1
---

# Secrets

Generators run offline, so anything a third party issues is a `prompt`, filled once and stored. "Per machine" means one value per node; the rest are one value for the fleet.

| Generator | Consumer | Origin |
| --- | --- | --- |
| `luks/passphrase` | The node's recovery key, per machine: the one thing besides its TPM that opens its disks. Given a slot on each leg at install, then read only to recover: typed at a prompt, or sent by `avc boot bind --recovery-key`. Rekeyed to no node and kept nowhere but here. **Never regenerate it** on an installed node | Generated |
| `volume-identity/{secret,hash}` | The volume identity, per machine. The secret goes on the root at install; the hash is compiled into the signed initrd. **Never regenerate it** on an installed node | Generated |
| `initrd-ssh/ssh_host_ed25519_key` | The initrd's SSH host key, per machine. Placed at install; the public half is what `avc boot unlock --ed25519` expects, and what `avc boot unlock` expects on a node without the hybrid one. Rotation by hand (see [Recovery](../nodes/recovery.md)) | Generated |
| `initrd-ssh-pq/ssh_host_mldsa44_ed25519_key` | The initrd's hybrid post-quantum host key (`ssh-mldsa44-ed25519`), per machine. Placed at install, or by hand on a node installed before the library had it ([Post-quantum SSH](../security/encryption.md#post-quantum-ssh)); the public half is what `avc boot unlock` pins. Rotation by hand (see [Recovery](../nodes/recovery.md)) | Generated |
| `emergency-access/{password,hash}` | The initrd emergency shell, per machine. The password never leaves the repository; the hash is in every signed initrd | Generated |
| `ovh-s3/{access-key,secret-key}` | JuiceFS on all nodes. The volume keeps its own copy in its settings, which every mount reads; `juicefs-format` puts a new pair there when the secrets change, and running mounts pick it up | Prompt, from your S3 provider |
| `juicefs-rsa/{rsa.pem,rsa-passphrase}` | The cluster's own JuiceFS volume's encryption key. Never regenerate it: the volume's data can't be read without it, and `avc` refuses to rotate it | Generated |
| `<app>-jfs/{rsa.pem,rsa-passphrase,pg-password}` | One app's JuiceFS volume: its encryption key and its metadata role's password. Never regenerate it, as above, for that app's files | Generated |
| `<app>-jfs-s3/{access-key,secret-key}` | The S3 pair that opens that app's bucket and no other | Prompt, or written by `avc cloud apply` |
| `juicefs-pg/password` | The JuiceFS metadata database's role for the mounts. Manual: every mount and the role change together | Generated |
| `juicefs-patroni/{superuser,replication,restapi}` | The metadata database's own: its superuser, the role its members replicate as, and what Patroni's API wants for anything that changes the cluster. Manual: restart `patroni` on each node afterwards, replicas first | Generated |
| `nomad-acl/token` | Nomad's management token: the ACL bootstrap and `nomad-acl-init`, on the Nomad servers only | Generated |
| `nomad-jwt/{signing.key,signing.pub}` | Signs each machine's login JWTs (RS256, a 3072-bit key; one made before is 2048 until it is rotated); the key never leaves the operator's machine | Generated |
| `nomad-login/jwt-<role>` | Each machine's scoped Nomad logins (`fence`, `node-meta`, `avc`, plus `registrar` where jobs are registered), per machine | Generated, signed by `nomad-jwt` |
| `nomad-gossip/gossip.hcl` | Nomad's serf encryption key, servers only | Generated |
| `nomad-ca/{ca.key,ca.crt}` | Nomad's CA (P-384); the key never leaves the operator's machine | Generated |
| `nomad-ca-next/{ca.key,ca.crt,trust.crt}` | Only during a CA rollover (`security.nomadCaRollover`): the CA it moves to, and `trust.crt`, the old CA and the new one, which every peer verifies against meanwhile. Only `trust.crt` reaches a node | Generated |
| `nomad-tls/{agent,cli}.{key,crt}` | Each machine's Nomad certificates (per machine), P-384 | Generated, signed by `nomad-ca` (by `nomad-ca-next` in a rollover's `"issue"` stage) |
| `wg-ctrl/{private,public}` | Each machine's mesh key (per machine); every peer reads the public half | Generated |
| `wg-ctrl-psk-<a>-<b>/psk` | The preshared key of the mesh link between nodes `<a>` and `<b>` (names sorted), one per pair of the topology's nodes, placeholders included. Shared, but declared by those two nodes only, so it is rekeyed to them and deployed on no other | Generated (`wg genpsk`) |
| `audit/token` | Each machine's token for the audit trail (per machine), listed in the Worker's `AUDIT_TOKENS` | Generated |
| `ci/token` | Each machine's token for the cluster-ci Worker (per machine), listed in the Worker's `AGENT_TOKENS`: what the pipeline's agent and the node's GitHub token refresh sign in with. Only with `ci.url` | Generated |
| `ci-reader/token` | The site's CI runners' token for the cluster-ci Worker, listed in its `READER_TOKENS` and set as the site repository's `CLUSTER_CI_TOKEN` (`avc ci reader`): read tokens for the site's repositories, and nothing else; never deployed to a node. Only with `ci.url` and `ci.reader = true` | Generated |
| `canary/value` | The string the [canary scan](monitoring.md#canary-scan) plants and looks for | Generated |
| `github-app/{app-id,private-key,webhook-secret}` | The site's GitHub App, for the cluster-ci Worker and for `avc ci installations`; never deployed to a node. `avc ci app <value>` prints one for `wrangler secret put`. Only with `ci.url` | Prompt for the id and the private key, from the App's settings; the webhook secret is generated |
| `restic/password` | Every app's backup repositories, nightly and state. Never regenerate it: a new one opens none of them, and `avc` refuses to rotate it | Generated |
| `backup-target/{access-key,secret-key}` | The backup target | `avc cloud apply` with `cloud.minio`, or prompt |
| `backup-state-target/{access-key,secret-key}` | The state backup's target, only with `backup.state` | `avc cloud apply` when it is on OVH or the MinIO server, or prompt |
| `cache-<cache>-signing/{secret,public}` | A `niks3` cache's signing key. The secret half in the caches' container; the public half is not a secret, is in the repository, and is what a project's flake (and, for the node cache, every node's `nix.conf`) trusts. A new one means every consumer trusts the new key | Generated |
| `cache-<cache>-path/path` | The path a `niks3` cache is served under, 128 random bits: the read credential, also committed in every flake that uses the cache. Rotating it changes the cache's URL | Generated |
| `cache-<cache>-admin/token` | A `niks3` cache's admin token: GC, pins, deleting. In the caches' container, and for the node cache on every node, which pushes with it. Never in CI | Generated |
| `cache-<cache>-s3/{access-key,secret-key}` | A `niks3` cache's bucket, its own pair. In the caches' container | `avc cloud apply`, or prompt |
| `alerting/cf-email-token` | Alert emails | Prompt, a Cloudflare token with Email Sending only |
| `alerting-watchdog/token` | The dead-man heartbeat | Generated |
| `cloudflare/provision-token` | The operator's own Cloudflare token, for site provisioning, `avc cloud` and `avc workers`; never deployed to a node | Prompt |
| `cloud-ovh/{application-key,application-secret,consumer-key}` | The operator's OVH API application, for `avc cloud`, only with `cloud.ovh`; never deployed to a node | Prompt |
| `cloud-minio/{access-key,secret-key}` | The operator's admin account on the MinIO server, for `avc cloud`, only with `cloud.minio`; it needs `consoleAdmin` or a policy as wide; never deployed to a node | Prompt |
| `cloud-state/passphrase` | What `cloud/terraform.tfstate` is encrypted with, only with `cloud`; never deployed to a node. Never regenerate it: a new one reads none of the state | Generated |
| `cloudflare-<account>/provision-token` | One for each of `topology.cloud.workers.accounts`: a token of that Cloudflare account, for `avc workers`; never deployed to a node | Prompt |
| `<app>-email-relay/{secret,env}` | An app with `mail.from`: the secret it shares with the email relay, as `avc workers deploy` reads it (never deployed to a node) and as the app does | Generated |
| `<app>-cf/cloudflared` | Each app's tunnel | Prompt, from `cloudflared tunnel create` (or `wordpress-nix edge provision`) |
| `<app>-smtp/smtp-url` | A Rakazo app's outbound mail (`rakazo.mail`): the relay's URL, with a token a person issued in it | Prompt, `smtps://api_token:<token>@smtp.mx.cloudflare.net:465` for Cloudflare's SMTP submission |
| `wordpress-media-mirror/{access-key,secret-key}` | The WordPress sites' media mirror bucket, only with a `wordpress` app whose `media.backup` is on. On every node, in no container: the backup's host step copies with it | `avc cloud apply`, or prompt |
| `wordpress-dev-restore/{access-key,secret-key}` | The WordPress sites' dev-restore bucket, only with a `wordpress` app whose `devRestore` is on. On every node, in no container | `avc cloud apply`, or prompt |
| `wordpress-dev-restore-key/{identity,recipient}` | What the dev-restore dumps are encrypted to, only with a `wordpress` app whose `devRestore` is on: an `age-keygen -pq` identity, never deployed to a node, the operators' way in to every site's dumps (`avc -y secrets reveal wordpress-dev-restore-key/identity`, with a master identity), and its `age1pq1` recipient, public, in the repository, which every node's backup encrypts to, beside each site's `devRestoreRecipients` (the developers' own). Rotating it leaves the dumps already uploaded to the old identity until they age out (30 days) | Generated |
| `dev-data-bucket/{access-key,secret-key}` | The development copies' bucket, only with a `devDataServer` app. On every node, since the one the service is on makes the copies, and in the service's container | `avc cloud apply`, or prompt |
| `dev-data-key/{identity,recipient}` | What the development copies are encrypted to, only with a `devDataServer` app: an `age-keygen -pq` identity, for the service, and its `age1pq1` recipient, public, in the repository. After a rotation the copies already uploaded can't be read; the next one can | Generated |
| `<app>-oidc/secret` | A `devDataServer` app's client secret at its OpenID Connect provider, only with `devDataServer.oidc.issuer` | prompt |

Each kind declares its own, from its entry in `apps/`. A secret an app mounts but that was never generated is a build error, not an empty file, and so is any other secret a node is given (below, "Not built without it").

**How a secret reaches a node.** A generator's file that is secret, deployed and read by services is an agenix secret on every node that declares it, at `/run/secrets/shared/<generator>/<file>` or `/run/secrets/per-machine/<node>/<generator>/<file>`. Its source in the repository is encrypted to the master identities; `agenix rekey` re-encrypts it to each such node's recipient under `secrets/rekeyed/<node>/`, and activation decrypts that with the node's TPM into a tmpfs that never swaps. A file marked never deployed (an operator's secret, or one only another generator reads) and a file read only at install (`luks`, `volume-identity`, `initrd-ssh`, `initrd-ssh-pq`) are rekeyed to no node and are in no closure.

**Not built without it.** A node's system does not build while a secret it is given has no source in the repository (a build gate in `system.checks`), or has one and no rekeyed file for a node that has a recipient (an assertion, which comes before agenix-rekey's own and names every file, not the first). Both are `cluster.secrets.requireProvisioned`, which mkCluster sets, and both name each file, where the node would read it, and the command that makes it: `avc secrets provision`, `avc cloud apply` for a pair `topology.cloud` issues (an app's `<app>-jfs-s3`, `ovh-s3`), `avc secrets rekey`. The site's merge gate builds every node's system, so a change that adds an app, a node or a generator without its secrets fails there and never reaches `main`, and a node handed one anyway keeps the generation it runs. Both read the repository's files by their paths and decrypt nothing, so CI needs no key. The build gate is no derivation at all on a node that has every secret, so such a node builds the very system it built before. What no node is given (an operator's secret such as `github-app`, `ci-reader` or `cloudflare/provision-token`, an install-time one, a public file) is not asked of a node. A site still evaluates without its secrets, as `avc secrets provision` and `avc boot preflight` need it to; the preflight reads the same list (`cluster.secrets.unprovisioned`) and refuses the install.

**When it does not.** agenix carries on past a file it cannot decrypt, so the boot completes without it. `cluster-secrets.service` then fails, Nomad and the units that wait for it are not started on that boot (`cluster.secrets.gate`), and `cluster_secrets_missing` counts the files (`SecretsMissing`); SSH, the network and the pull loop are untouched, so the node can be reached and can pull the commit that repairs it. A check every minute keeps the count current on a running node, where a failed switch removes the previous values too.

**The commands.** `avc secrets` is the one way a secret is made, read or changed. Each command that writes ends by rekeying and shipping (a commit on a branch, a pull request, the deploy). The deploy restarts the apps that mount the value, each node its own as it switches ([How a container runs](../architecture.md#how-a-container-runs), item 9), so avc asks Nomad for no restart of its own.

```sh
avc secrets provision                   # generate what is missing or outdated, on every machine; asks for prompted values
avc secrets inventory                   # every generator: scope, consumers, age, rotation policy, state
avc secrets rotate <generator>          # regenerate one, and everything that reads its files
avc secrets set <generator>/<file>      # store a value by hand (an issued token); asks for it, typed or from a file
avc secrets set <generator>/<file> <path>   # the same, from the file at <path>, without asking where the value is
avc -y secrets reveal <generator>/<file>   # print a value; without -y it asks first
avc secrets fix                         # after masterIdentities or extraRecipients changed: re-encrypt every source
avc secrets rekey                       # after a source changed outside avc (an install rekeys by itself)
avc secrets replace <generator>         # a new juicefs-rsa, <app>-jfs or restic, after a node left your control; typed back
avc secrets check                       # would a deploy of this tree give every node its secrets? `avc secrets check <node>` for one
```

A per-machine value is named `<machine>:<generator>/<file>` in `avc secrets set` and `avc secrets reveal`. `avc secrets set` stores a file's text whole, a newline at its end included, so write a token's file without one (`printf %s`) where its reader would not strip it. A `<path>` that is missing, unreadable, empty or not UTF-8 text is refused before anything is written. `avc secrets inventory` shows every secret's age, consumers and rotation policy; `avc secrets rotate <generator>` regenerates one and ships it, and the deploy restarts the apps that mount it. It refuses `luks`, `volume-identity`, `juicefs-rsa`, `restic` and every `<app>-jfs` in code, refuses `initrd-ssh`, `initrd-ssh-pq` and `emergency-access` with their manual procedures, and follows `secrets/policy.toml` for the rest. `avc secrets provision` makes none of those anew for an installed node (one with a recipient) either: a file of theirs that went missing comes back from git. The one exception is `initrd-ssh-pq` for a node git has never held one for: the library gained it after such nodes were installed, and it is made, then placed by hand ([Post-quantum SSH](../security/encryption.md#post-quantum-ssh)).

**How a generator runs** (`tools/avc/avc/core/secretstore.py`). `avc` reads the generators from the flake (`clusterSecrets`), orders them by their dependencies, and runs one when a declared file is missing or its `validation` changed, along with every generator that reads its files. A shared generator runs once for the fleet, a per-machine one once per node. Each script runs under bubblewrap with no network, an empty environment and nothing of your machine but the Nix store, in a directory of its own (mode 0700) on a tmpfs, `$XDG_RUNTIME_DIR` or else `/dev/shm`, which is removed when the script ends, however it ends; a machine with no tmpfs is refused. `$in` holds the files of the generators it depends on, `$prompts` what you were asked, and it must write every declared file to `$out` and nothing else. Only when every generator of the run has done so is anything written: each secret encrypted to the master recipients, each public file as it is, each by rename. A run that fails, at a script or at a prompt, leaves the repository as it was. Plaintext is never written to a disk.

Beside a generator's files, `secrets/<scope>/<generator>/.validation-hash` records the `validationHash` they were made from; when the flake's is another, or there is no record, the generator is outdated and `avc secrets provision` runs it again. `AVC_SANDBOX=none` runs the scripts without bubblewrap, for a machine that cannot make a user namespace.

**Rekeying.** A node is given the files under `secrets/rekeyed/<node>/` and nothing else, so a value that was generated and not rekeyed is a value no node has: the node builds, switches, and runs short of it. Every `avc secrets` command that writes a source therefore writes the rekeyed files for it, from the plaintext it already holds, removes the ones nothing names any more, and then runs the flake's own `agenix rekey -a`, which is the authority and finds nothing left to do. A node with no recipient is skipped. `avc secrets check` fails when a declared secret is not generated, was made from other inputs than it declares now, or has no current rekeyed file for a node that has a recipient; `avc deploy ship` and `avc deploy break-glass` run it first and refuse, and the merge gate refuses what is missing or not rekeyed again, with no key ("Not built without it").

**YubiKey touches.** Reading a secret is one `age -d` with a master identity, which age-plugin-yubikey answers after a touch (and the PIN, as the key's PIN policy asks). `avc` decrypts a file at most once per run, and never one that the same run made or wrote.

**Which YubiKey.** Every secret is encrypted to every operator's YubiKey, and age-plugin-yubikey, given all their identity files, asks for each key in turn until one answers. So before its first decryption `avc` asks the plugin which YubiKeys are plugged in (`age-plugin-yubikey --list-all`: no PIN, no touch), matches them to `masterIdentities` by serial (from the identity file's stub, or its `# Serial:` comment; by recipient when neither says), and decrypts with those alone for the rest of the run, the guided menu's later actions included. One plugged in: it is used, and named once. Several: you are asked once which (with no terminal, all of them are used). None: `avc` stops and lists the configured keys, since trying them all would only ask you to insert each one; an identity that needs no YubiKey (`AVC_AGE_IDENTITY`, a plain age key in `masterIdentities`) is then used alone instead. When the plugin cannot list the keys (no pcscd, no access to it), every identity is tried, as before, with a warning. `AVC_YUBIKEY_SERIAL=<serial>` chooses without asking the plugin, for scripts (several: separated by commas). The PIN and the touch are the plugin's own. The `agenix rekey` that `avc` runs after a write is given the same key as `AGENIX_REKEY_PRIMARY_IDENTITY`, with `AGENIX_REKEY_PRIMARY_IDENTITY_ONLY=true` when it is one, if its entry in `masterIdentities` names its `pubkey` and you have not set `AGENIX_REKEY_PRIMARY_IDENTITY` yourself; before any decryption, only a single key plugged in is passed on, and nothing is asked. `agenix` run by hand reads those two variables and nothing of `avc`'s: set them for a key that is plugged in, and it asks for that one alone.

| Operation | Decryptions (touches) |
| --- | --- |
| `avc secrets provision` on a new site | None: every input was made in the run |
| `avc secrets provision`, `avc secrets rotate` | One per stored secret that a generator being run reads through `$in`, however many generators read it; none when there is none |
| `avc secrets set` | None |
| The rekey after any of the above | None |
| `avc secrets reveal`, `avc boot bind --recovery-key`, `avc audit tokens`, `avc ci tokens` | One per value read (one per node for the tokens) |
| `avc boot bind` | None: the node's own TPM slot authorises the new one |
| `avc boot install` | Three for the partitioning secrets, and one per secret the new node is given |
| `avc boot identity` | One per secret the node is given, when a new identity is made |
| `avc cloud plan`, `avc cloud apply`, `avc cloud tofu` | One per credential: the state's passphrase, and up to six for the providers |
| `avc secrets rekey` | One per secret a node lacks; a source that several nodes lack is decrypted once for all of them. An install rekeys by itself |
| `avc secrets fix` | One per secret in the repository. A missed touch is asked for again, and a run that stops is taken up by the next one, which asks only for what is left |
| `avc secrets check`, `avc secrets inventory` | None |

`agenix rekey` run by hand decrypts once per secret per node instead, which is why `avc secrets rekey` fills in the files first. Both encrypt with Go age (`lib/age.nix`), not agenix-rekey's default rage, which cannot encrypt to a post-quantum recipient; `checks.age-compat` holds what they write to what a node's own age reads. `AVC_AGE_IDENTITY=<file>` puts an identity file before the flake's master identities, for a key the flake names only as a recipient: the offline one.

agenix-rekey's own commands still work on a source, and none of them knows about generators or policy; follow one that writes with `avc secrets rekey`:

```sh
nix run .#agenix -- rekey -a               # what `avc secrets rekey` ends with
nix run .#agenix -- edit secrets/shared/<generator>/<file>.age
nix run .#agenix -- view secrets/shared/<generator>/<file>.age
```

Rotation notes:

- **`nomad-gossip`:** Nomad copies the key into `<data_dir>/server/serf.keyring` on first start, so a new `gossip.hcl` changes nothing on a running server. Rotate with `nomad operator gossip keyring` (install, use, remove), then regenerate the secret to match (`avc secrets rotate nomad-gossip`).
- **`nomad-ca`:** regenerating reissues every machine's certificates: a hard cut, every node at once. Move to a new CA with `security.nomadCaRollover` instead, three deploys with no cut (the steps are under [Upgrading a running cluster](upgrading.md), "Nomad's CA is P-384"; the same steps rotate a P-384 CA). `security.nomadTlsRotation` reissues the agent certificates alone. `NomadTlsCertExpiring` and `NomadTlsCaExpiring` warn first; during a rollover the CA gauge reads the old CA.
- **`nomad-jwt`:** regenerating reissues every node's logins, and each server's `nomad-acl-init` updates the auth method on its next switch. Manual in the policy.
- **`wg-ctrl`:** both ends of a link must switch: a node with a new key is cut off from each peer until that peer lists the new public key, and back within seconds after. Manual in the policy.
- **`wg-ctrl-psk-<a>-<b>`:** the same for one link: from the switch of the first of the two to the switch of the other, the pair is down both ways (within seconds in the test; at most three minutes, when WireGuard drops the session made with the old key), and the rest of the mesh is not touched. A new key is applied by networkd's restart, which the ciphertext's hash in its unit triggers; `networkctl reload` does not apply it. Rotate one pair at a time, and run `avc deploy now` after the merge, which takes the nodes one after the other at once rather than each on its own tick, a pull interval apart at worst. With three nodes, quorum (etcd, Patroni) holds with one link down. Manual: `avc secrets rotate` refuses it, with or without the policy's rule; set it by hand with `avc secrets set wg-ctrl-psk-<a>-<b>/psk`, a value from `wg genpsk` (`checks.control-plane-failure`, `wg-psk-change-one-sided-recovers`). A node with no mesh key still boots and stays reachable, and its mesh services retry; like any node short of a secret it starts no Nomad on that boot ([Secrets](#secrets)).
- **`audit`:** a new token must reach the Worker (`avc audit tokens | wrangler secret put AUDIT_TOKENS`), or that node's events are refused (`AuditEventRejected`).
- **`ci`:** a new token must reach the Worker (`avc ci tokens | wrangler secret put AGENT_TOKENS`), or that node's agent is refused: it then deploys on the timer alone, and its previews stand still.
- **`ci-reader`:** a new token must reach both the Worker and the site's repository (the two `avc ci reader` lines), or the CI runners read public repositories only, and a gate that needs a private input fails at its fetch.
- **`canary`:** harmless to regenerate; the next scan plants the new value.
