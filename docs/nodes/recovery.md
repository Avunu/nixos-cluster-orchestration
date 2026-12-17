---
title: "Recovery"
description: "Who can do what once a node is sealed, and what to do when a closure, a disk, a key or a whole node is lost."
order: 2
---

# Recovery

## Who can do what, once sealed

| Event | What it takes |
| --- | --- |
| A kernel update, a new generation | Nothing. PCR 7 does not change. |
| Secure Boot toggled off; db or dbx changed | The signed loader still runs, but PCR 7 differs and the TPM refuses the disk key: type the recovery key at the next boot (`avc boot unlock <node>`), then `avc boot bind <node> --replace --recovery-key`. The key is needed because no TPM slot on the node opens any more. `Pcr7Changed` fires from that boot until the rebind. |
| The TPM was cleared | As above, though PCR 7 is the same, so `UnlockTpmFailing` says it rather than `Pcr7Changed`; and the node's age key went with the seal: it boots on the recovery key and decrypts none of its secrets (`SecretsMissing`, and Nomad's agent is held). `avc boot unlock <node>`, `avc boot identity <node>`, `avc deploy break-glass <node>`, then `avc boot bind <node> --replace --recovery-key`. See [The node's age key is gone](#the-nodes-age-key-is-gone). |
| A firmware update **cleared** the keys (the firmware is in Setup Mode) | Bind refuses in Setup Mode. `avc boot unlock <node>`, `avc boot enroll <node>`, reboot, `avc boot unlock <node>` again, then `avc boot bind <node> --replace --recovery-key`. |
| The firmware restored its **factory** keys | The node's own loader is refused (Access Denied), so no prompt appears. At the BIOS: put the firmware in Setup Mode (or turn Secure Boot off), boot with the recovery key, then `avc boot enroll <node>`, reboot, unlock, `avc boot bind <node> --replace --recovery-key`. How real firmware behaves here is on the [checklist](hardware-checklist.md). |
| A disk died | The node boots on the other one, unattended and DEGRADED (`ZfsPoolUnhealthy`, `EspNotMounted`). See [Replacing a disk](#replacing-a-disk). |
| The Secure Boot signing keys are lost (`/var/lib/sbctl` gone, root intact) | Every new generation fails to install (`DeployActivationFailing`), but the installed ones still boot. See [Signing keys lost, or rotated on purpose](#signing-keys-lost-or-rotated-on-purpose). |
| The identity secret is damaged or missing | The node halts at boot (`volume-identity: MISMATCH`). See [Identity secret damaged](#identity-secret-damaged). `VolumeIdentityMissing` warns while the node is still running. |
| An initrd authorized key must be retired, or a fix to the boot path must stick | Rotate the Secure Boot keys and rebind: [Signing keys lost, or rotated on purpose](#signing-keys-lost-or-rotated-on-purpose). Removing the key from `admins` alone is not enough (D26). |
| The initrd's SSH host key | `avc secrets rotate` refuses it and prints the procedure: a new pair from `ssh-keygen -t ed25519`, each half stored with `avc secrets set <node>:initrd-ssh/ssh_host_ed25519_key` (and `.pub`), then `avc -y secrets reveal <node>:initrd-ssh/ssh_host_ed25519_key \| ssh root@<node> install -m 0400 /dev/stdin /var/lib/initrd-ssh/ssh_host_ed25519_key`, then deploy. It takes effect at the next **new** generation; the ones already on the ESP keep the old key. The hybrid one (`initrd-ssh-pq`) the same way, with `ssh-keygen -t mldsa44-ed25519` and `/var/lib/initrd-ssh/ssh_host_mldsa44_ed25519_key`, placed **before** the change merges: a hash of its public half is in the boot contract, so the pull deploy refuses every closure on a node whose key is not the new one, until it is placed. Until a generation with the new key boots, `avc boot unlock <node> --ed25519`. |
| The mainboard, or its TPM, was replaced | The new TPM holds no seal and no age key, and the firmware none of the node's keys. At the BIOS: Setup Mode. Boot with the recovery key (`avc boot unlock <node>`), `avc boot identity <node>` and `avc deploy break-glass <node>` ([The node's age key is gone](#the-nodes-age-key-is-gone)), `avc boot enroll <node>` (the signing keys are on the encrypted root), reboot, unlock, `avc boot bind <node> --replace --recovery-key`. `checks.install-node` shows the first step, the disks behind another TPM asking for the recovery key and holding their secrets shut; the rest is not rehearsed as one sequence. |
| The machine is going back to the provider, or being retired | [Returning hardware](#returning-hardware), before it leaves. |
| The machine left your control: stolen, seized, returned unwiped, or booted where you can't account for it | [A node left your control](#a-node-left-your-control). |
| Everything lost | [Total loss](#total-loss). |

## Booting an older generation

The boot menu's timeout is 0, so it shows only if you press a key (hold space) at the console while the loader starts. The menu's editor is off. Three ways to pick a generation:

1. **At the console:** press a key as the loader starts, choose the generation. Any signed generation still on the ESP boots and unlocks unattended.
2. **From rescue:** mount the ESPs and set `default` in `/loader/loader.conf` on both (`default nixos-generation-<n>-*.efi`, the names are in `/EFI/Linux`). `loader.conf` is not signed.
3. **When the provider's rescue can't boot under enforcing Secure Boot:** turn Secure Boot off at the BIOS, do the above from rescue, and turn it back on. That changes PCR 7 while it is off, so expect the prompt at the next boot (`avc boot unlock <node>`) and run `avc boot bind <node> --replace --recovery-key` afterwards.

## Rolling back a bad closure

A closure that builds and passes every gate but fails at a reboot has to be kept off, because the pull loop would otherwise activate it again within about 90 seconds of the node coming back. The order:

1. Hold the pull loop on every node (`avc deploy hold <node>`), so nothing else takes the bad closure.
2. Revert or pin the private repository to the last good commit. Ship it with `avc deploy ship`: the revert goes by pull request through the merge gate like every other change, about 20 minutes when it changes the lock. The holds of step 1 and the denylist of step 4 keep the nodes off the bad closure meanwhile.
3. Boot the previous generation on the broken node ([above](#booting-an-older-generation)).
4. `avc boot rollback <node>` (or `avc boot rollback --all`) adds every generation after the running one to `/var/lib/cluster-upgrade/refused`, which survives reboots. The tick refuses anything listed (`cluster_deploy_rollback_held 1`, `DeployRollbackHeld`).
5. Once `main` has the revert, release the holds (`avc deploy release <node>`). Released earlier, a node that never took the bad closure takes it.

The node does step 4 by itself too: `cluster-upgrade-rollback-guard` runs at boot, before the first tick, and refuses every generation after the booted one when the node booted something other than the profile's current generation.

**After a rollback the boot default is unchanged.** The bad closure is still the default entry, so a reboot goes back into it until a good closure deploys and becomes the default. `avc boot reboot` refuses while the default entry is on the denylist, whatever its boot contract says (a kernel or nixpkgs bump changes none). To take a closure off the list: `avc boot unrollback <node> <closure>`.

A failed bootloader install leaves the profile on the closure it failed for, with the running system and the boot entries unchanged. A node that then reboots boots the old entry, which is not the profile's current generation, so the rollback guard refuses the newer closure (`DeployRollbackHeld`) rather than retrying it. Fix what failed (a full or unmounted ESP, lost signing keys), then `avc boot unrollback <node> <closure>`. The same holds for a node that went down between setting its profile and its switch.

## Replacing a disk

On the running, DEGRADED node, with deploys held (`avc deploy hold <node>`), for a new disk in the place of `nvme0` (leg `a`, ESP `/boot`; for `nvme1` use `disk-nvme1-*`, `crypt-b` and `/boot-fallback`):

```sh
zpool status -g rpool                      # the dead leg's GUID
sgdisk -n1:0:+1G -t1:EF00 -c1:disk-nvme0-ESP -n2:0:+32G -c2:disk-nvme0-swap \
       -n3:0:0 -c3:disk-nvme0-luks /dev/disk/by-id/<new disk>
udevadm settle
mkfs.vfat -F 32 /dev/disk/by-partlabel/disk-nvme0-ESP     # before anything else: an unformatted ESP fails boot.mount
```

The new leg is formatted with the node's recovery key, sent from your workstation on stdin, so that it is never on the node's disk or in its shell history (one YubiKey touch each):

```sh
avc -y secrets reveal <node>:luks/passphrase | ssh root@<node> \
  cryptsetup -q luksFormat --type luks2 --key-file - /dev/disk/by-partlabel/disk-nvme0-luks
avc -y secrets reveal <node>:luks/passphrase | ssh root@<node> \
  cryptsetup open --allow-discards --key-file - /dev/disk/by-partlabel/disk-nvme0-luks crypt-a
```

Back on the node:

```sh
zpool replace -f rpool <dead leg's GUID> /dev/mapper/crypt-a
zpool status rpool                         # wait for "resilvered"
mount /boot && /run/current-system/bin/switch-to-configuration boot   # signs onto both ESPs again
```

Then bind only the new leg: `avc boot bind <node> --device /dev/disk/by-partlabel/disk-nvme0-luks --recovery-key`. The key, because the new leg has no TPM slot yet to authorise one. Not a bare `bind`, which refuses because the healthy leg is bound, and not `--replace`, which would rebind the healthy leg too. Release the hold. If the new disk enumerates differently, point `nodes.<n>.disks` at `/dev/disk/by-id/...`; the disks are in the boot contract, so that deploy waits for an approval on the node.

## Identity secret damaged

The node halts at every boot until the secret is back; each attempt needs a power cycle from the BMC.

1. Boot the provider's rescue system. Under enforcing Secure Boot that may need Secure Boot off at the BIOS first; turn it back on afterwards and expect a `--replace` rebind, because PCR 7 changed.
2. Open both legs with the recovery key, from your workstation: `avc -y secrets reveal <node>:luks/passphrase | ssh root@<rescue-address> cryptsetup open --key-file - /dev/disk/by-partlabel/disk-nvme0-luks crypt-a`, the same for `disk-nvme1-luks` and `crypt-b`. A rescue boot can't ask the TPM: its PCR 7 is not the node's.
3. `zpool import -f -N -d /dev/mapper rpool` (`-f`, because the pool was last used by another host ID), then `mount -t zfs rpool/root /mnt`.
4. From your workstation: `avc -y secrets reveal <node>:volume-identity/secret | ssh root@<rescue-address> install -m 0400 /dev/stdin /mnt/var/lib/volume-identity/secret`. Into a pipe, `avc secrets reveal` writes the bytes with no trailing newline, which is what the check hashes.
5. **`umount /mnt` and `zpool export rpool`** before rebooting, then `cryptsetup close crypt-a` and `crypt-b`. A rescue interrupted before the export leaves a pool the node refuses to import at its next boot: boot rescue again and finish it.

`checks.boot-degraded`'s `identity-repair-rehearsal` rehearses this sequence in a VM, including the interrupted rescue.

## The node's age key is gone

The TPM was cleared or replaced, or the node's identity (`/var/lib/cluster-secrets/identity.cred`, or `identity.txt` on an age-plugin-tpm node) was lost from the disk. The node boots (on its TPM slot if the TPM is the same, on the recovery key if not) and decrypts none of its secrets: `cluster-secrets.service` fails, `SecretsMissing` fires, Nomad's agent is held, and the pull loop can't fetch a private repository without its token. SSH still works.

```sh
avc boot identity <node>
avc deploy break-glass <node>
```

`avc boot identity` does on the running node what the install does in the installer, over your ordinary SSH to the node: the host key is checked against your own `known_hosts`, and a node that is not in it, or whose key changed, is refused. A new recipient is shown and confirmed as at an install, before the node, the repository or a secret is touched (`-y` does not answer; no terminal, no new identity). If the node's sealed identity is still there and its TPM opens it, it is kept, and nothing changes unless an earlier run stopped after writing its recipient to the working tree: then the rekey and the pull request that run did not get to are finished; for an age-plugin-tpm node whose TPM still holds the key the repository's identity file names, it puts that file back and nothing else changes: the secrets decrypt at the next activation. Otherwise it seals a new post-quantum identity with the TPM, on the node, commits the recipient, rekeys everything the node reads (one YubiKey touch per secret) and opens the pull request. The node holds no secret until a closure built from that tree is on it, and can't pull one, so `avc deploy break-glass <node>` builds on your machine and switches the node over SSH. If the TPM changed, the disk's TPM slot went with it: `avc boot bind <node> --replace --recovery-key`.

The old recipient's rekeyed files stay in the repository's history. They are encrypted to a key that no longer exists.

## Signing keys lost, or rotated on purpose

Lost keys and a deliberate rotation are the same procedure. A rotation is what retires an initrd authorized key that was removed from `admins`, or makes a fix to the boot path irreversible: every older generation signed with the old keys still passes PCR 7 if someone kept a copy and puts it back on the ESP (D26). The deploy tick says so when `admins` changes. The order matters:

1. At the BIOS, put the firmware in Setup Mode (this clears its keys).
2. Boot, and type the recovery key (`avc boot unlock <node>`).
3. On the node, move the old keys away if they still exist (`mv /var/lib/sbctl /root/sbctl.old`), then `sbctl create-keys`.
4. `avc boot enroll <node>`.
5. **Sign again before any reboot:** `/run/current-system/bin/switch-to-configuration boot`, which writes both ESPs. Rebooting first would leave a loader the new keys refuse.
6. Reboot, type the recovery key, then `avc boot bind <node> --replace --recovery-key`. Delete the old keys.

## A node left your control

A whole machine that powers on unlocks itself: the TPM asks nobody. So when a node is stolen, seized, kept by the provider, returned without [its headers wiped](#returning-hardware), or booted somewhere you can't account for, assume it booted, and count everything on it as read. What stood in the way was the running system's logins and the attacks this design leaves [out of scope](../security/residual-risks.md), and nothing will tell you whether they held: a machine with no route to the Worker sends no boot report. Drives that left without their mainboard are a different case. They stay closed without the recovery key, which is in no place they could have come from, and nothing here is needed for them.

What the node held, and what replaces it:

| On the node | How it is replaced |
| --- | --- |
| Client data: every app's local state, since each node holds a copy of each app's ([Where an app runs](../architecture.md#where-an-app-runs)), and through its mount every file on the JuiceFS volume | Nothing replaces it. It is disclosed, and whom to tell is your decision and your clients'. |
| The machine's age identity (sealed by its TPM, or the key in its TPM and the identity file on its disk), which decrypts everything rekeyed to that machine at every commit in the repository's history | Nothing fixes history, so each value below gets a new value. Re-encrypting the old one changes nothing. |
| `ci` (the machine's own), and what it held for GitHub | Push `AGENT_TOKENS` again without the node (`avc ci tokens`, after it is out of `nodes`): the Worker then answers it nothing. The GitHub tokens it held read the site's repositories, ciphertext included, and nothing else; they expire within the hour and cannot be renewed without the Worker. No GitHub credential that lasts was on the node. |
| `ovh-s3`, `backup-target`, `backup-state-target` | New pairs from the provider, `avc secrets rotate ovh-s3`, `avc secrets rotate backup-target` and `avc secrets rotate backup-state-target`, then delete the old pairs at the provider. |
| `wg-ctrl`, `audit`, `nomad-tls`, `nomad-login` (the machine's own) | Take the node out of `nodes` and ship it, so every peer drops its mesh key, and push `AUDIT_TOKENS` again without it. Nomad can't revoke one certificate or one login JWT: move to a new CA and regenerate `nomad-jwt`, by their rotation notes in [Secrets](../operations/secrets.md). The node's certificate is trusted until a CA rollover's last step; regenerating `nomad-ca` outright ends that at once, as a hard cut. |
| `nomad-gossip` on a server, `nomad-acl` on a server, the alerting tokens on every node | The gossip key by its rotation note. The alerting tokens with `avc secrets rotate`. The library has no procedure for replacing the management token. Nomad's own is an ACL bootstrap reset on the servers, which is not rehearsed here. |
| `juicefs-pg`, `juicefs-patroni` | By hand, in a window: every mount, every member and the roles change together. |
| Each app's own secrets, its tunnel credentials included (every app is a dormant container on every node) | `avc secrets rotate <generator>` for each, and a new tunnel credential from Cloudflare. |
| `juicefs-rsa`, every `<app>-jfs`, `restic` | Bound to data. New volumes and new repositories: below. |
| every `<app>-jfs-s3` | As `ovh-s3`: a new pair from the provider (`avc cloud apply` after removing the old key there), then delete the old one. |
| `luks`, `volume-identity`, `initrd-ssh`, `initrd-ssh-pq`, `emergency-access`, the node's identity and the Secure Boot keys | The lost machine's own, and they open nothing else. With the node out of `nodes`, `git rm -r` its `secrets/per-machine/<node>`, `secrets/rekeyed/<node>`, `secrets/recipients/<node>.pub` and, if it has one, `secrets/identities/<node>.age`. Its replacement is a new install, S0 to S8, under new values. |

The order: the node's token out of the Worker's `AGENT_TOKENS` and the S3 pairs first, because they are what reaches the data and the repository from outside. Then the node out of `nodes`, then Nomad, then the two data-bound keys, which need a window.

**The data-bound keys.** `avc secrets rotate` and `avc secrets provision` refuse `juicefs-rsa`, every `<app>-jfs` and `restic`, and go on refusing: a new value opens nothing that exists. Here that is the purpose, and it has one command of its own, `avc secrets replace <generator>`. It takes only these generators, says what must already be true, and makes the new value only when you type `replace <generator>` back: `-y` does not answer it. It generates and rekeys and ships nothing: the new key belongs in one commit with the bucket or the salt it goes with, below. Before either procedure, compare the [offline kit](../security/encryption.md#the-offline-kit)'s `juicefs-rsa/rsa.pem`, `juicefs-rsa/rsa-passphrase` and `restic/password` with the repository's (`avc secrets reveal juicefs-rsa/rsa.pem`, and so on). The old volume and the old repositories open with those and with nothing else, and after a replacement the repository holds them only in its history.

**A new JuiceFS volume.** A volume's key can't be changed, so this is a deliberate loss of the storage tier: a new, empty volume in a new bucket, and every app back from its backup.

1. `cluster-backup` on a node, for each app running there (`avc app backup <app>` finds the node), and look at the result (`cluster-backup-list <app>`). These snapshots are what comes back.
2. Hold every node (`avc deploy hold <node>`), and stop the apps (`nomad job stop app-<name>`) and then `juicefs-mount` on every node.
3. Create a new, empty bucket. In one commit: its name in `objectStorage.juicefsBucket`, and a new key from `avc secrets replace juicefs-rsa`. Ship it (`avc deploy ship`). An app's own volume is the same with its `<app>-jfs` and its bucket.
4. On the node holding the metadata database's primary (`patronictl list` names it), empty the database (as `postgres`: `dropdb -p 5433 juicefs`, then `createdb -p 5433 -O juicefs juicefs`). This is the step that makes the volume new. With the old metadata still there, `juicefs-format` finds a volume it knows and keeps it, old bucket and old key.
5. Release the nodes (`avc deploy release <node>`). The first `juicefs-format` to run finds no metadata and an empty bucket, which is a first bring-up: it formats an encrypted volume with the new key, and the others find it formatted.
6. With each app's container running on the new volume, `cluster-restore <app> --yes` on the node it is running on (`avc app restore <app>`).
7. When every app has been checked, delete the old bucket. Until then the old volume can be read from the kit ([Restore without a node](../operations/backups.md#restore-without-a-node)).

**New restic repositories**, after the restores above, which read the old ones. `restic key add` and `restic key remove` change a repository's password but not its master key, and the old password has already given that away. In one commit: a new `backup.repoSalt`, and a new password from `avc secrets replace restic`, shipped with `avc deploy ship`. A repository's path is a hash of the salt and the app's name, so every app moves to a new, empty repository, and the first backup creates it under the new password. Run `cluster-backup` for every app at once, and check each. The old repositories stay where they were, readable with the old password, until you delete them.

Afterwards, put the new key, password, pairs, bucket and salt in the offline kit, with a new bundle.

Two limits. A new key protects what is written from then on: whoever copied the old bucket or the old repositories while holding the old key can read that copy for good. And each step above follows from what the code does in that state (`checks.jfs-encrypted` proves `juicefs-format`'s states one at a time, `checks.backup-roundtrip` a restore, `checks.avc` that `replace` makes a key for its name typed back and for nothing else), but neither migration has been rehearsed as a sequence, in a VM or on machines. Rehearse it on a scratch site before you need it.

## Returning hardware

Before a machine goes back to the provider or is retired, while it is still yours. Done in this order, nothing in [A node left your control](#a-node-left-your-control) is needed afterwards.

1. Move its work away: `nomad node drain -enable -yes <node>`. Each app stops there and starts on another node with its state, losing nothing ([Where an app runs](../architecture.md#where-an-app-runs)); `cluster-state status` shows when none is left. Its role tags go to another node first.
2. **Wipe both LUKS headers**, on the running node, before any step that can fail or be interrupted:

   ```sh
   cryptsetup erase /dev/disk/by-partlabel/disk-nvme0-luks
   cryptsetup erase /dev/disk/by-partlabel/disk-nvme1-luks
   cryptsetup luksDump /dev/disk/by-partlabel/disk-nvme0-luks   # no key slot is left
   ```

   `erase` destroys every key slot, the recovery key's and the TPM's, so from here no key and no TPM opens these disks. The running system still has the volume key in memory.
3. Power it off. It can't unlock again.
4. At the firmware, clear the TPM and the Secure Boot keys. A copy of a header made before step 2 still carries a TPM slot, which opens only on this TPM with this PCR 7. Clearing ends that, and leaves such a copy the recovery key alone. It also destroys the node's age key, so what was rekeyed to it, at any commit, decrypts nowhere.
5. From the provider's rescue, discard both whole disks (`blkdiscard /dev/nvme0n1`, then `nvme1n1`). The ESPs are plaintext and hold the initrd's SSH host key and the emergency password's hash.
6. Take the node out of `nodes`, `git rm -r` its `secrets/per-machine/<node>`, `secrets/rekeyed/<node>`, `secrets/recipients/<node>.pub` and any `secrets/identities/<node>.age`, ship it, and push `AUDIT_TOKENS` again without it.

`checks.boot-attack` shows that a cleared TPM withholds the disk key. The header wipe is `cryptsetup`'s own and is not in the VM tests.

## Total loss

All nodes gone, or a rebuild from scratch, in this order:

1. The private repository from the offline kit: `git clone site-<date>.bundle site`, and a master identity that reads it: a YubiKey, or the offline identity (`AVC_AGE_IDENTITY=<offline identity file>`). A new operator's YubiKey goes into `masterIdentities`, and `avc secrets fix` re-encrypts everything to the new set. The old nodes' recipients, identity files and rekeyed files name TPMs that are gone: `git rm -r secrets/recipients secrets/identities secrets/rekeyed`, so that every node is a node not yet installed.
2. The first node installed and sealed, S0 to S8.
3. The JuiceFS metadata restored from the bucket with the PEM and its passphrase: the first node does it from a recent dump once you tell it to start an empty database ([When every copy of the JuiceFS metadata is lost](../operations/backups.md#when-every-copy-of-the-juicefs-metadata-is-lost)), or by hand ([Restore without a node](../operations/backups.md#restore-without-a-node)).
4. Nomad bootstraps itself on the first voter, which registers every job.
5. `cluster-restore <app> --yes` per app.

`checks.jfs-encrypted`'s `total-loss-escrow-only` proves step 3 from the kit alone, and `checks.install-node` and `checks.boot-install` the mechanism of step 2; the whole chain has not been rehearsed on real machines.
