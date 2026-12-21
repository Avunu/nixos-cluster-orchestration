---
title: "Encryption"
description: "The threat goal, what protects what, the offline kit, post-quantum keys and what the library never does."
order: 1
---

# Encryption

## The threat goal

Conventional access to the hosting provider's side of a machine must not be enough to read client data: pulled drives, a rescue boot, a BIOS change, a snapshot, or another machine attached to the private VLANs. What stays out of scope is written down in [Residual risks](residual-risks.md): an attacker on the hardware buses, firmware or BMC compromise, and a full takeover of the provider account that boots the real system.

## What protects what

| Where data is | How it is protected |
| --- | --- |
| Both disks | LUKS2 on each leg of the ZFS mirror (`crypt-a`, `crypt-b`); evaluation refuses a vdev that is not on dm-crypt, and `PoolVdevNotEncrypted` checks it at run time. Swap takes a random key every boot. The ESPs are plaintext and hold the signed boot files, public values, and one kind of secret: the initrd's SSH host keys (ed25519, and the hybrid post-quantum one), inside the initrd (see [Residual risks](residual-risks.md)). |
| The disk key | Each leg's header holds two key slots and no more. One is a TPM2 slot (`systemd-cryptenroll`), made at install bound to no PCR and replaced by `avc boot bind`, once Secure Boot enforces the node's own keys, with one sealed to PCR 7, which records Secure Boot's state and keys. The other is the node's **recovery key**, which exists as ciphertext in the private repository, encrypted to the operators' YubiKeys, and nowhere else. The key a leg is formatted with is made in the installer's memory and has no slot once the install is over. The TPM is the one unattended factor: see [Residual risks](residual-risks.md). |
| The boot | Secure Boot through Lanzaboote, with keys made on the node at install and never copied off it (`/var/lib/sbctl`, on the encrypted root). No Microsoft keys by default: option ROMs this boot measured are enrolled by hash. |
| A swapped volume | A per-node secret on the encrypted root whose hash is compiled into the signed initrd. The initrd checks it before it mounts anything from the pool, and halts on a mismatch, so a forged disk with copied identifiers gets nothing. |
| The emergency shell | Protected by a hashed password, and entering it first extends PCR 7 with a burn, so the TPM refuses the disk key for the rest of that boot. |
| The JuiceFS volume | Encrypted by JuiceFS with an RSA key (`juicefs-rsa`, `aes256gcm-rsa`). Every mount, and `juicefs-format` on every node, refuse a volume that is not encrypted (exit 3, `JuiceFSVolumeNotEncrypted`). Its automatic metadata dumps in the bucket are encrypted too. |
| Logs | Each node's Loki keeps its store on that node's own encrypted disk (`/var/lib/loki`), not in a bucket. Core dumps are off on every node and in every container. |
| Backups | restic, with each app's repository at a salted hash of its name. |
| The state backup | Restic, like the nightly backup and under the same password, at a salted hash of the app's name that is not the nightly repository's. See [Backups and restore](../operations/backups.md). |
| Between nodes | Nomad mTLS and gossip key; everything else on the WireGuard mesh, each link with a preshared key of its pair's on top of X25519. The preshared keys are secrets like any other: they are as safe against a future quantum computer as the repository's encryption of them (today the operators' P-256 age recipients, and a node's own unless it has a sealed post-quantum identity: see [Post-quantum](#post-quantum)). |
| A node's secrets | In its closure and in the repository, each encrypted to the node's age identity, which only that node's TPM opens: a post-quantum identity sealed by the TPM (systemd-creds), or on a node installed before that, an age-plugin-tpm key in the TPM. The sealed identity, or the identity file that names the key to the TPM, is on the node's encrypted disk; the sealed one is in no repository. Either is bound to no boot state, so the disk is what keeps a rescue boot from using it. In memory once decrypted, on a tmpfs that never swaps. |

Unattended unlock needs no person and no network, and never stands in a person's way. The recovery key, typed, always works: on the console, a BMC KVM, or over SSH into the initrd (`avc boot unlock`). If the TPM refuses, the node waits at the prompt.

Two records watch this: each node's **boot report** (`modules/boot-report.nix`: how it unlocked, Secure Boot state, PCR 7, initrd SSH logins) becomes metrics and alerts, and an **off-host audit trail** sends boots, deploys, SSH logins, Nomad ACL changes and canary hits to a Cloudflare Worker that only appends (see [Audit trail](../operations/monitoring.md#audit-trail)). Both are the node's own account. Nothing off the node sees a disk key released, so a machine that boots where it reaches neither leaves no record: see [A node left your control](../nodes/recovery.md#a-node-left-your-control).

A node supports only the filesystems it mounts: ZFS, vfat for the two ESPs, FUSE for JuiceFS, and overlay for podman, which no app in the catalogue runs any more (`lib/filesystems.nix`). Every other filesystem driver the kernel builds is blacklisted, so a `mount` cannot load one, and the initrd carries none but ZFS. A check reads the kernel's own list of filesystem types, so one the list misses, or a new one from a kernel update, fails the tests instead of staying loadable. An operator who needs one on a running node, say to read an ext4 or ISO image, runs `modprobe` for it first. The app containers carry no filesystem tools at all.

## What the private repository holds

| Thing | Where | Notes |
| --- | --- | --- |
| Topology, apps, hosts | `topology.nix`, `apps/`, `hosts/` | The site's description, in plain Nix. |
| Secrets and public values | `secrets/shared/`, `secrets/per-machine/<node>/` | One file per generator file: `<generator>/<file>.age`, encrypted to the master identities, or `<generator>/<file>` in the clear for a public value. No node can read a `.age` file here. See [Secrets](../operations/secrets.md). |
| What each node reads | `secrets/rekeyed/<node>/` | `agenix rekey`'s output: each secret the node is given, re-encrypted to that node's recipient. These are the files in a node's closure. Commit them with the secret they came from. |
| Each node's recipient | `secrets/recipients/<node>.pub` | The public half of the node's age identity: `age1pq1…`, a post-quantum identity sealed by its TPM, or on a node installed before that, `age1tag1…`, an age-plugin-tpm key that never leaves its TPM. Which one also decides how the node decrypts (`cluster.secrets.identityKind`). `avc boot install` writes it, from the node's TPM, before the node's system is built. A node without one is given placeholders. |
| An age-plugin-tpm node's identity file | `secrets/identities/<node>.age` | Only for a node whose recipient is `age1tag1…`: what `age-plugin-tpm --generate` wrote on that node, a handle to the key in its TPM, useless on any other machine. Encrypted to the master identities like every secret; what a reinstall on the same machine puts back, so that nothing has to be rekeyed. A sealed identity has no copy here: it opens on its TPM only, and a reinstall makes a new one. Moving the node to a sealed identity removes this file. |
| Master identities | `masterIdentities` and `extraRecipients` in `flake.nix` | The operators' YubiKey identities: two, so that losing one loses nothing. `extraRecipients` is for an **offline** recipient that exists only on paper or sealed media (`age-keygen -pq`, so that it is post-quantum like the YubiKeys': see [Post-quantum](#post-quantum)); a site whose recovery keys are to be readable by the YubiKeys alone names none, because every secret is encrypted to it too. After changing them, `avc secrets fix` re-encrypts every secret to the new set and rekeys (`agenix update-masterkeys` would skip the ones no node is given). `secrets/.master-recipients` records the set the files are encrypted to. |
| `secrets/policy.toml` | `avc`'s rotation policy | The template's marks `luks`, `volume-identity`, `juicefs-rsa` and `restic` never, and `nomad-ca`, `nomad-ca-next`, `nomad-jwt`, `wg-ctrl`, `wg-ctrl-psk-*` and `juicefs-pg` manual. `avc` refuses the never-ones in code too, and treats `wg-ctrl-psk-*` and `nomad-ca-next` as manual without the rule. |

**Name a second unlocker for each site**: a second person with their own YubiKey in `masterIdentities`, an SSH key in `admins`, and access to the provider's console, who has run `avc boot unlock` once. Unattended unlock depends on the TPM and an unchanged PCR 7; the recovery key depends on a person with a YubiKey.

## The offline kit

Kept outside any repository, off the cluster, and away from the laptop you work on:

- the second YubiKey, when one operator holds both, and the offline age identity if `extraRecipients` names one (made with `age-keygen -pq -o offline.txt`; its recipient, `age-keygen -y offline.txt`, is the `age1pq1…` line `extraRecipients` names);
- a dated `git bundle` of the private repository (`git bundle create site-<date>.bundle --all`);
- direct copies of `restic/password`, and of `juicefs-rsa/rsa.pem` and `juicefs-rsa/rsa-passphrase` (the PEM is about 3.4 KB), and the same two files of every `<app>-jfs`: each app's volume has its own key;
- `cloud-state/passphrase`, with `cloud`: without it OpenTofu's state is unreadable, and what it made has to be imported again by hand;
- `ovh-s3/{access-key,secret-key}`, `backup-target/{access-key,secret-key}` and `backup-state-target/{access-key,secret-key}`, and from the topology `objectStorage`, `backup.target`, `backup.state.target` and `backup.repoSalt`.

**No disk secret goes in the kit.** A node's recovery key (`luks/passphrase`) and its volume identity secret exist as ciphertext in the repository and nowhere else: the bundle carries them, and a master identity reads them. A copy in the clear, on paper or on a stick, would be a second way into every disk that nothing watches.

With the bundle and one master identity, `avc` gives back every secret: `git clone site-<date>.bundle site`, `nix develop` in it, plug in a YubiKey, and `avc secrets reveal <node>:luks/passphrase`. With the offline identity instead: `AVC_AGE_IDENTITY=<offline identity file> avc secrets reveal …`. To let a new operator in, add their YubiKey's identity to `masterIdentities`, commit, and run `avc secrets fix` with a key that already reads: it re-encrypts every secret, the nodes' identity files included, to the new set and rekeys. A key not yet in `masterIdentities` reads nothing. With the JuiceFS key, the S3 pair and the bucket alone, the volume's metadata can be rebuilt anywhere (see [Restore without a node](../operations/backups.md#restore-without-a-node)).

## Post-quantum

Every secret in the repository is encrypted to public keys that are in the repository too, and the repository, its history and every node's closure are copied to many places. Whoever keeps a copy can read a secret once a quantum computer breaks the key it is encrypted to. The data itself is under symmetric keys (LUKS, JuiceFS, restic), which that does not break; the keys to it are in the secrets.

| Recipient | Kind | Post-quantum |
| --- | --- | --- |
| An operator's YubiKey, made by age-plugin-yubikey 0.5 or earlier | `age1yubikey1…`, P-256 (`piv-p256`) | no |
| An operator's YubiKey, `--type tagpq` (0.6, the default) | `age1tagpq1…`, ML-KEM-768 and P-256 | yes |
| An offline identity, `age-keygen -pq` | `age1pq1…`, ML-KEM-768 and X25519 | yes |
| A node installed before sealed identities: its TPM's key (age-plugin-tpm) | `age1tag1…`, P-256 (`p256tag`, `p256tagv2` from age 1.4) | no, and no TPM plugin offers one yet |
| A node: `age-keygen -pq`, sealed by its TPM (systemd-creds) | `age1pq1…`, ML-KEM-768 and X25519 | yes |

`avc secrets pq` reports every `.age` file under `secrets/` whose header has a stanza that is not post-quantum, and every node recipient (`secrets/recipients/`) and master recipient (`secrets/.master-recipients`) that is not `age1pq1` or `age1tagpq1`. It reads headers only and asks for no key. It only reports, and `avc secrets check` ends with a one-line count; `avc secrets pq --strict` fails on any, for a site that has finished.

Moving the master identities, one YubiKey at a time and never two tools at once on the same key:

```sh
nix run .#age-plugin-yubikey -- --generate --slot <a free slot> --type tagpq --pin-policy once
nix run .#age-plugin-yubikey -- --identity --slot <that slot> > secrets/master/yubikey-1-pq.pub
```

Then, in one commit, point every entry of `masterIdentities` at its new identity file, with its `age1tagpq1…` recipient as `pubkey`, and make any `extraRecipients` an `age1pq1…` one: age refuses to encrypt one file to post-quantum and classical recipients together, so the set moves all at once. Keep the old identity files until every source is re-encrypted: `AVC_AGE_IDENTITY=$PWD/secrets/master/yubikey-1.pub avc secrets fix` decrypts each source with the old key and encrypts it to the new set, and `avc secrets pq` then shows every source post-quantum. An identity file written by age-plugin-yubikey 0.5 reads only files encrypted to its `age1yubikey1` recipient, so write the new one with 0.6.

### A node's identity

A node installed by this version gets a post-quantum identity: `avc boot install` runs `age-keygen -pq` in the installer and seals the identity at once with the machine's TPM, `systemd-creds encrypt --with-key=tpm2` and bound to no PCR, since PCR 7 moves when the node enrolls its own keys after the install and at every firmware or Secure Boot change (`cluster-age-identity`, `lib/age.nix`). The node keeps only that credential, `/var/lib/cluster-secrets/identity.cred` (`cluster.secrets.sealedIdentityPath`). Its `age` (agenix's `ageBin`) opens it with `systemd-creds decrypt` into a pipe at each activation, so the identity in the clear is never a file, and the credential is useless on any other machine and holds nothing a quantum computer opens. The repository holds the `age1pq1…` recipient and no copy of the identity, and a reinstall makes a new one. As with the age-plugin-tpm key, root on the running node can use it, and anything booted on the machine that can read the disk could too; the disk's encryption and the PCR 7 bind are what stand in the way. Not `host+tpm2`: the installer that seals it has its own host key and forgets it.

How a node decrypts follows its committed recipient (`cluster.secrets.identityKind`): `age1pq1…` is sealed, anything else age-plugin-tpm. So a site holds both kinds, and a node moves on its own, with a deploy:

1. `avc boot identity <node> --pq`, with the node running. Over your SSH to it, it seals a new identity on the node's TPM, beside the old identity file, which it does not touch; shows the new recipient and asks you to confirm it, as an install does; writes the recipient to `secrets/recipients/<node>.pub`, removes `secrets/identities/<node>.age`, rekeys everything the node reads to the new recipient (`avc secrets rekey`, one YubiKey touch per secret), and opens the pull request. Run it again and the sealed identity already on the node is used, not replaced; if the last run stopped after writing the recipient (a YubiKey touch timed out during the rekey, or the pull request was never opened), it finishes the rekey and opens the pull request.
2. Merge it. The closure the node runs meanwhile still decrypts with its old identity file. The one built from the change reads the new recipient and with it the sealed identity: its `identityPath` and `ageBin` are part of the boot stack, so the canary takes it first, through a reboot, before the other nodes ([Upgrading a running cluster](../operations/upgrading.md)). Or `avc deploy break-glass <node>` to switch one node now.
3. `avc secrets pq` no longer lists the node. Once no generation older than the change is wanted for a rollback, remove the old identity file on the node (`rm /var/lib/cluster-secrets/identity.txt`): an older generation, booted, would decrypt nothing without it, and nothing needs it after that. The ciphertexts that were encrypted to its P-256 key stay in the history and in old closures: rotate the values they held ([Post-quantum](#post-quantum), and the master identities above).

Rekeyed files have one recipient each, so the nodes move one at a time, in any order, and age's rule against mixing post-quantum and classical recipients in one file never applies to them.

What a hybrid YubiKey identity is: the P-256 half is in the secure element, as before. The ML-KEM seed is not; it is in a PIV data object, encrypted under a PIN-protected key with PIN policy `once` or `always`, and in the clear with `never`, and touch does not protect it. So its post-quantum half rests on the PIN and on holding the key. Ciphertexts already committed stay in the history under the old recipients: re-encrypting retires nothing, rotating the values does.

## Opting out

`nodes.<n>.insecurePlaintextBoot = "<reason>"` is the one switch, per node. That node gets plain disks, systemd-boot, no Secure Boot, no TPM binding, no initrd SSH and no volume identity. Every evaluation warns, the node exports `cluster_boot_insecure_optout 1`, and `BootSecurityOptedOut` fires. Nothing else changes: Nomad mTLS, the mesh, the raw_exec lockdown, default-deny and the encrypted JuiceFS volume have no opt-out.

Like every node, an opted-out one holds the fleet's shared keys (`juicefs-rsa`, `ovh-s3`, `restic`, `backup-target`) as ciphertext on its plaintext disk, and its TPM decrypts them for whatever is booted on the machine: the node's age identity is bound to the TPM, not to a boot state. So a rescue boot of it reads every client's files and backups, whatever runs on it. The site has to say it knows: `insecureFleetKeysOnPlaintextDisk = "<reason>"` at the top level, or evaluation fails. The test fixtures opt out on every node; a real site should not.

Without the opt-out, evaluation fails unless the **resulting** configuration has LUKS under the pool, Lanzaboote, the TPM option on every leg, the identity check and the rest. The assertions read results, not intent: a host file that swaps the disk layout fails too.

## Post-quantum SSH

Both of a node's sshd, stage 2's and the initrd's, accept post-quantum hybrid key exchange only: `mlkem768x25519-sha256`, then `sntrup761x25519-sha512` under both its names (`lib/ssh.nix`). A session recorded today is not readable by whoever breaks X25519 later. A client that offers only curve25519 or ECDH is refused at the handshake (`no matching key exchange method found`). That takes **OpenSSH 8.5 or newer** on the client (9.9 for ML-KEM); everything the library runs (`avc`, the deploy, the tests) is OpenSSH 10.6, and an operator's own ssh has to be checked with `ssh -V` before the rollout below. The initrd's sshd reads the same setting as stage 2's, and evaluation refuses a node whose initrd would offer anything else.

The initrd also has a hybrid **`ssh-mldsa44-ed25519`** host key (`initrd-ssh-pq`), beside its ed25519 one: a signature a forger has to break ML-DSA-44 and Ed25519 both to make. Once the repository has it, `avc boot unlock` pins that key **alone** and asks ssh for that algorithm alone (`HostKeyAlgorithms`): with the ed25519 key pinned beside it, someone who can forge Ed25519 would only have to offer that one. An initrd from before its node had the key (a generation still on the ESP, booted from the menu) offers no hybrid key, and is refused with `no matching host key type found`: `avc boot unlock <node> --ed25519` pins its ed25519 key instead, and says so. The main sshd has a hybrid host key too, made on the node by NixOS. The library does not hold it: an operator's ssh learns it from the node after an authenticated connection (OpenSSH's `UpdateHostKeys`, on by default). From then on `avc` asks for that key alone (`-o HostKeyAlgorithms=ssh-mldsa44-ed25519`) on every connection of its own to the node: its commands, what it pipes to a node, `avc deploy break-glass` (through `NIX_SSHOPTS`). It decides per node, from the operator's known_hosts as `ssh -G` resolves them, so a node whose hybrid key is not known yet is reached as before, and pinned from the next connection. Plain `ssh root@<node>` outside `avc` is the operator's: `HostKeyAlgorithms ssh-mldsa44-ed25519` for the cluster's hosts in `~/.ssh/config` does the same there. A provider's rescue system keeps whatever host key it has: an install pins the hybrid key when the rescue system presents one, and its ed25519 key otherwise.

**Rolling it out on installed nodes.** A node installed before the library had the hybrid key has none on its root, where the bootloader install reads it for every new generation. So, in this order, and nothing is locked out at any step:

1. Check every operator's `ssh -V` (8.5 or newer). The key exchange changes with the deploy that brings this library, on stage 2 and on every new initrd; the generations already on the ESP keep the old one.
2. `avc secrets provision`. It makes `initrd-ssh-pq` for every node, the installed ones included, since no node has held one yet (only while git has never had one for that node), prints the command that places it on each installed node, and opens the pull request **without** asking for auto-merge, and does not wait for it. Leave it unmerged.
3. On each installed node, put the key where the initrd's is built from, with the command it printed: `avc -y secrets reveal <node>:initrd-ssh-pq/ssh_host_mldsa44_ed25519_key | ssh root@<node> install -D -m 0400 /dev/stdin /var/lib/initrd-ssh/ssh_host_mldsa44_ed25519_key`.
4. `avc deploy ship`, which asks for the merge, waits for it and deploys. The closure names the key and a hash of its public half in its boot contract (`hybridHostKeyPath`, `hybridHostKeySha256`), so each node waits for approval as for any contract change ([Deploying](../operations/deploying.md)), and refuses even an approved closure while the key is not on it (`its initrd is built with the SSH host key … which is not on this node`) or the key on it is not the repository's (`… is not the one its initrd is to present`). Merged before step 3, every installed node stops at that refusal until its key is placed, and nothing is locked out. Approve per node.
5. From the next new generation, the initrd presents the hybrid key and `avc boot unlock` pins it. Older generations on the ESP keep presenting ed25519 alone: `--ed25519` for those, until they are gone.

A new node is given the key at install, by the disko hook, beside the ed25519 one.

## Never

- **Never regenerate `luks` or `volume-identity` on an installed node.** A new recovery key opens nothing, and a new identity halts the node at its next boot. `avc secrets rotate` refuses both, and `avc secrets provision` makes neither anew on a node that has a recipient.
- **Never copy a recovery key out of the repository.** It is read in two places: typed at a prompt (`avc boot unlock`, which names the command that prints it), and sent on stdin by `avc boot bind --recovery-key`. Nothing else needs it, and the kit does not hold it.
- **Never enroll a TPM slot by hand.** A bare `systemd-cryptenroll` runs none of `cluster-boot-seal bind`'s checks (Setup Mode, the burn, a foreign authority, the identity), so it can seal to a PCR 7 that someone else can reproduce. Rebind with `avc boot bind <node> --replace`.
- **Never bind in Setup Mode.** PCR 7 in Setup Mode is the same constant on every machine, so a seal taken then can be reproduced by anyone who clears the keys. `cluster-boot-seal bind` refuses.
- **Never leave a node between its install and its bind.** The install's TPM slot is bound to no PCR: until `avc boot bind`, anything booted on the machine, the provider's rescue system included, can have its TPM open the disks. `TpmBindingUnsealed` fires after six hours of it, and no client data belongs on the node before S8.
- **Never clear a node's TPM once it is installed**, unless you mean to: the disk key's slot and the node's age key are both in it. The recovery key gets you back in, and `avc boot identity` and a rebind put both back ([Recovery](../nodes/recovery.md)).
- **A manual `juicefs dump` is plaintext**, file names included. The automatic dumps in the bucket are encrypted; one you take by hand is not. Keep it on an encrypted disk and delete it.
