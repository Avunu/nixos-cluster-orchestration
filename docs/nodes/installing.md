---
title: "Installing a node"
description: "From the provider's rescue system to a sealed node, in steps S0 to S8, with nobody typing a disk key."
order: 1
---

# Installing a node

The order: install in Setup Mode, a first boot nobody types into, enroll the node's own keys from the running system, reboot enforcing, bind the TPM slot to PCR 7, reboot. Nobody types a disk key at any step: the install leaves each leg a TPM slot that opens on this machine's TPM, and the bind seals it. Each `avc boot` command runs one step and says what comes next. The sequence ran end to end in VMs: the install through the real installer, with a software TPM, in `checks.install-node`, and S3 to S7 on the real seal tool in `checks.boot-install`. Real firmware, a real TPM and YubiKeys have their own [checklist](hardware-checklist.md).

Four rules behind the order:

- **Never bind in Setup Mode** ([Never](../security/encryption.md#never)).
- **The bind follows the install by hours, not days.** Between them the TPM gives the disk key to any boot of the machine ([What protects what](../security/encryption.md#what-protects-what)).
- **Every signed generation carries the identity check and the PCR burn.** On a fresh install that is automatic: generation 1 has both, and evaluation fails without them.
- **The identity's hash is known before the first build.** `avc secrets provision` makes the secret and its hash together on your machine. The hash is a public value compiled into generation 1's initrd, signed at install; the secret is written to the new root by the install before the first boot. Read the ESP and you find the hash, not the secret.

Where each secret is, step by step:

| Secret | Before the install | During it | Afterwards |
| --- | --- | --- | --- |
| The key each leg is formatted with | Does not exist | Made by the disk layout's hook in the installer's memory (`/run/cluster-install`), one per leg | Its slot is removed and the file deleted before the install goes on; the installer's reboot forgets the memory |
| The disk key's TPM slot | Does not exist | Enrolled by the same hook, bound to this TPM and to no PCR | In each leg's header. Replaced at S6 by one sealed to PCR 7 |
| The recovery key (`luks/passphrase`) | Ciphertext in the repository, encrypted to the YubiKeys | Decrypted on your machine into a tmpfs, sent over SSH into the installer's `/run`, given a slot on each leg | Ciphertext in the repository. The tmpfs copy is removed when the installer ends, the other at the reboot |
| The volume identity secret, the initrd's SSH host key | As the recovery key | As the recovery key, then written to the new root by the layout's hook | On the node's encrypted root (the host key also inside the initrd, on the ESP), and ciphertext in the repository |
| The node's age identity (post-quantum, `age-keygen -pq`) | Does not exist | Made in the installer's memory and sealed at once by the machine's TPM (`systemd-creds`); only the sealed credential leaves the installer, staged for the new root | On the node's encrypted root, sealed (`/var/lib/cluster-secrets/identity.cred`). Its plaintext is never a file, and the repository holds only its recipient |
| What the node reads (its services' secrets) | Ciphertext to the YubiKeys | Rekeyed on your machine to the node's new recipient, before its system is built | In the node's closure and in `secrets/rekeyed/<node>/`, encrypted to that recipient |
| The Secure Boot signing keys | Do not exist | Made on the new root by the layout's hook | On the node's encrypted root (`/var/lib/sbctl`), and nowhere else |

## S0. Prepare the private repository

You, at your workstation, in `nix develop`. The node doesn't exist yet.

```sh
age-plugin-yubikey --generate --type tagpq   # once per YubiKey: a hybrid (post-quantum) key in a PIV slot
age-plugin-yubikey --identity > secrets/master/yubikey-1.pub   # its identity file: no private key, committed
$EDITOR flake.nix                             # masterIdentities (both YubiKeys), admins
$EDITOR topology.nix                          # mesh, nodes.<n>.{initrdNicModules,disks,wanMac}
git add -A                                    # flakes only see tracked files
avc secrets provision                         # every machine, placeholders too, so their mesh keys exist
avc secrets check
avc boot preflight <node>
```

`avc secrets provision` commits `secrets/` on a branch and opens the pull request; nothing is rekeyed yet, because no node has a recipient. `avc boot preflight` must pass. It evaluates the node's system and disk script, so every posture assertion fires here and not on the server; it refuses a node that is given a secret the repository does not hold, which would otherwise stop the install only at its build ("Not built without it", under Secrets); and it prints the identity hash and the initrd host key's fingerprint for your records.

If it fails, nothing has touched a machine: fix and repeat.

`wanMac` is the WAN NIC's MAC, read in the rescue system (`ip -br link`, or `BOOTMAC=` on its kernel command line). `br-wan` takes it. Without it networkd gives the bridge a MAC made from the machine-id, a provider that filters by source MAC (OVH does) drops every frame from it, and the node boots with no network at all. `avc boot install` refuses a node without one, and a machine with no NIC that has it.

`publicGw6Mac` is read later, on the running node (`ip -6 neigh show dev br-wan`), and is optional: see [Container networking](../architecture.md#container-networking).

## S1. Firmware

At the provider's BMC console:

- Enable the TPM and the IOMMU. CSM off.
- Clear the Secure Boot keys, so the firmware is in Setup Mode.
- Put the disks ("UEFI OS") ahead of network boot in the boot order. OVH's servers network-boot first, into its iPXE, which then boots the disk while staying resident; it answers the kernel's request for its initrd with an empty one, and the first boot panics (`VFS: Unable to mount root fs`). Its rescue system is network boot too: from now on reach it with the one-time boot menu, and once the node's own keys are enrolled (S4), the firmware refuses it anyway.
- Write down the BMC version and the TPM's state. Clear the TPM if the firmware offers it. If it can't be cleared, go on and write that down. This is the last time it may be cleared: from S2 on it holds the node's keys.

## S2. Install

```sh
avc boot install <node> root@<rescue-address>
```

From the provider's rescue system, booted with your SSH key, with outbound network and Secure Boot not enforcing, **and with the server's console open** (OVH: the IPMI/KVM of the server, in the Manager): the first thing `avc` asks is something only the console can answer.

`avc` runs the preflight again, verifies the rescue system's SSH host key, asks you to type the node's name, and runs the site's installer for the node, `nix run .#install-<node>`: [nixos-install-helper](https://github.com/Avunu/nixos-install-helper)'s network install, which is nixos-anywhere in two runs with a step of `avc`'s between them.

0. **The host key.** A rescue system has an SSH host key nobody has seen before, and this install sends that address the node's recovery key and takes from it the recipient every secret the node reads is encrypted to. So `avc` reads the key the address presents, prints its fingerprint, and asks whether the console shows the same one. At the console, logged in to the rescue system:

   ```sh
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

   Compare the whole `SHA256:…` string, and answer yes only if it is the same. Or read it at the console first and give it up front, and nothing is asked: `avc boot install <node> root@<rescue-address> --host-key-fingerprint SHA256:…`. A fingerprint that does not match is refused, `-y` does not answer the question, and without a terminal the option is the only way. Up to here nothing has been sent to the address.

   The key is then pinned for the run: a `known_hosts` file of this install's own, in memory, that every connection is checked against, strictly, and no other. That covers `avc`'s connections and nixos-anywhere's: nixos-anywhere asks ssh for no host key checking at all, so the installer is run with an `ssh` of `avc`'s first on its PATH, which puts the pinned options in front of nixos-anywhere's, where ssh keeps them. Over the first connection so authenticated, `avc` reads the host keys in the rescue system's `/etc/ssh` (and makes an ed25519 one there if there is none) and pins those too: they are the ones the installer will answer with.
1. **kexec.** The rescue system is replaced, in memory, by the NixOS installer (nixos-anywhere downloads nixos-images' release; `AVC_INSTALL_ARGS="--kexec <tarball>"` gives it one instead). The installer keeps the rescue system's host keys: nixos-images' kexec script copies `/etc/ssh/ssh_host_*` into the installer's initrd, and the installer puts them back before its sshd starts. So the check simply goes on across the kexec, with no second comparison. Nothing on the disks has changed.
2. **`avc boot stage`**, on your machine, against the installer:
   - it copies the node's `age` and `cluster-age-identity` (`lib/age.nix`) into the installer, which makes a post-quantum age identity there and seals it with the machine's TPM, and it checks that what is encrypted to the new recipient opens there. A node that has an age-plugin-tpm identity in the repository, reinstalled on a TPM that still answers for it, keeps that one: nothing is rekeyed and nothing is asked (`avc boot identity --pq` moves it later, [Post-quantum](../security/encryption.md#a-nodes-identity));
   - a **new** recipient is shown, and you are asked whether to encrypt everything the node reads to it, the fleet's shared keys included. Like the host key, this is a person's answer: `-y` does not give it, and without a terminal it is refused. Nothing has been rekeyed or written to the repository before it;
   - it writes the recipient to `secrets/recipients/<node>.pub`, and no copy of the identity, and rekeys everything the node reads to the new recipient (`secrets/rekeyed/<node>/`);
   - it stages the sealed identity for the new root, and decrypts the three partitioning secrets (the recovery key, the volume identity secret, the initrd's host key) into a tmpfs.

   Your YubiKey is asked for one touch per file it decrypts: the three partitioning secrets, and each secret rekeyed to the node. The identity is made in the installer rather than in the provider's rescue system because that is the kernel and the TPM driver that enroll the disk's TPM slot a moment later, and it has Nix, so the plugin is the one this library pins and no static build has to be kept for a rescue system that may have no TPM driver at all.
3. **Partition, install, reboot.** Only now is the node's system built, so the closure that is installed already holds the secrets its TPM decrypts. nixos-anywhere sends the partitioning secrets into the installer's `/run` and runs the disk layout: both disks get an ESP, swap, and a LUKS2 leg. Each leg is formatted with a key made on the spot, in memory; that key enrolls a TPM2 slot bound to no PCR and adds a slot for the recovery key, and is then removed and deleted. The layout's hook writes the identity secret, the initrd's SSH host key and new Secure Boot keys to the new root, the system is installed and generation 1 signed onto both ESPs, and the machine reboots.

Then `avc` ships what the step wrote under `secrets/` (the recipient and the rekeyed files) by pull request, like every change.

If it fails before the partitioning, nothing on the disks has changed. After it, run it again from rescue: it formats again, and keeps the identity it made the first time. An installer without a TPM, or without the recovery key, refuses before it formats anything: the first node could never unlock itself and the second could never be recovered.

If the address ever answers with a host key that is not a pinned one (someone else on the address after the kexec, say), ssh refuses that connection before anything is sent over it, `avc` stops the installer (nixos-anywhere would retry for ever), and says how far the install had come: before `avc boot stage` nothing was partitioned, rekeyed or sent; after it, what had been sent went to the verified machine, and the install is run again from rescue.

What the pin protects against is someone between you and the server, or answering on its address: without the machine's own host key they are refused, and are sent nothing. What it does not protect against is in [Residual risks](../security/residual-risks.md): a console that lies, and a rescue system that is not what it seems.

## S3. First boot: Setup Mode, and nobody types

```sh
avc boot status <node>
```

The node comes up by itself, within about a minute of the installer's reboot: the install's TPM slot opens both legs, and its secrets decrypt with the identity made at S2. `avc boot status` should show Setup Mode, both legs `ONLINE`, `identity OK`, and for each leg `1 TPM slot(s), 0 sealed to PCR 7`.

That last line is the state to leave quickly. The slot is bound to this TPM and to nothing else, so any boot of this machine can ask the TPM for the disk key (`cluster_boot_tpm_unsealed_tokens`, `TpmBindingUnsealed` after six hours). It cannot be sealed yet: PCR 7 in Setup Mode is the same on every machine.

If the node waits at a prompt instead (a TPM cleared since S2, say), the recovery key opens it: `avc boot unlock <node>` types over the initrd's SSH, port 2222, and names the command that prints the key; one answer opens both legs. `avc boot unlock` checks the initrd's host key against the repository's copy, which protects against reaching the wrong machine by accident. It does **not** authenticate the machine: the key is readable on the ESP, so anyone who has read the ESP can impersonate the initrd. A recovery key can be typed into a tampered machine. Then S6 needs `--recovery-key`.

A wrong key asks again, for ever. If the node lands in emergency mode, its SSH, network and password prompts stay up: answer the prompts, then `systemctl restart zfs-import-rpool; systemctl --no-block default`. The emergency password is `avc secrets reveal <node>:emergency-access/password`.

## S4. Enroll the node's own keys

```sh
avc boot enroll <node>
avc boot reboot <node>
```

This runs `cluster-boot-seal enroll` on the node: it refuses unless the firmware is in Setup Mode, and enrolls the node's own keys with `sbctl enroll-keys --tpm-eventlog`, which adds the option ROMs this boot measured (NIC, NVMe, RAID firmware) to the allowed list by hash, so they keep loading. Microsoft's keys are not enrolled; `cluster.boot.enrollMicrosoftKeys = true` in a host file does that instead, and then the node can't be bound at all if any of its option ROMs is Microsoft-signed (see [Residual risks](../security/residual-risks.md), D27).

If enrollment is refused or the node won't boot afterwards, put the firmware back in Setup Mode. The install's slot still opens the disks, and the recovery key does whatever happens.

## S5. Second boot: enforcing

```sh
avc boot status <node>        # Secure Boot: enabled (user), PCR 7 different from S3's
```

Again nobody types: the install's slot is bound to no PCR, so the change of PCR 7 does not matter to it. Some firmware needs Secure Boot switched on by hand at this point.

## S6. Bind the TPM

```sh
avc boot bind <node>
```

`avc` runs `cluster-boot-seal bind` on the node and sends it nothing. It refuses unless Secure Boot is enforcing and Setup Mode is off; if PCR 7 was burned this boot (the node went through emergency mode: reboot first); unless PCR 7's event log shows only this node's own certificate (or hash entries) as the authority that let the boot run (where the log can't be read or doesn't replay to the TPM's PCR 7, unless db holds only this node's certificate and hashes: [Residual risks](../security/residual-risks.md)); unless the identity secret matches the hash; and if a leg already has a slot sealed to PCR 7. Then for each leg it enrolls a TPM2 key slot sealed to PCR 7 with `systemd-cryptenroll`, authorised by the leg's own TPM slot, which must open now; removes the install's slot once the new one is written; and checks that each slot opens and that none is left unsealed. The recovery key's slot is never touched, and the recovery key never leaves the repository.

A leg with no TPM slot that opens (the node was unlocked by hand at S3 or S5, a disk was replaced, PCR 7 has changed since a bind) has nothing on the node to authorise a new slot: `avc boot bind <node> --recovery-key` decrypts the recovery key with your YubiKey and sends it on stdin, to the node and nowhere that prints.

To redo it: `avc boot bind <node> --replace` enrolls the new slot first and only then removes the leg's older TPM slots, so a failure loses nothing.

## S7. Third boot: nobody types

```sh
avc boot reboot <node>
```

`avc boot reboot` refuses unless the next boot should come back by itself: the default entry's boot contract is the running one, the default entry is not on the rollback denylist ([Rolling back](recovery.md#rolling-back-a-bad-closure)), an ESP is mounted, no automated hold is set, every leg has a TPM slot that opens now (`cluster-boot-seal check`), the identity secret is in place (`cluster-boot-seal identity`), and the last boot unlocked every leg from the TPM. It says so when a leg's slot is still the install's. A short TPM count is only a note in two cases. When `avc boot bind` succeeded this boot (it writes `/run/avc-boot-bound` only once the bind has returned 0; `/run` clears at boot), the last unlock was a typed one from before the binding, and only this reboot can prove the binding; `cluster-boot-seal check` must still pass. When PCR 7 was burned this boot (emergency mode), no TPM slot can be tried, so the check says nothing about the binding and only the reboot shows it. Then it drains the node, reboots it, waits for a new boot, and ends the drain ([Deploying](../operations/deploying.md) says how).

Expect stage 2 within about a minute. On the node: `cluster_boot_unlock_tpm_devices` equal to the number of legs, `cluster_boot_secure_boot_enabled 1`, `cluster_boot_setup_mode 0`, `cluster_boot_tpm_unsealed_tokens 0` for each leg; and an email from the Worker, `[NOTICE] <site>: <node> booted (tpm)`.

If the TPM refuses, the prompt is there: `avc boot unlock <node>` with the recovery key, then back to S6 with `--replace --recovery-key`.

## S8. Attack it, then seal it

Run the [real hardware checklist](hardware-checklist.md) on the node with canary data only. Stop if the TPM releases the key to anything but the node's own signed boot. The node is **sealed** when the checklist passes. Only then may client data move onto it.

## The first deploy after an install

A freshly installed node runs generation 1, built from your working tree with the recipient the install had just written, so it holds its secrets from its first boot. It has a boot contract and a boot stack, so its pull deploys proceed once the install's pull request has merged. The first canary node of a new site has nothing to wait for. Each later node takes the stack the canary has booted; if your repository has moved on to a newer stack since, it waits until the canary reboots into that one (see [Deploying](../operations/deploying.md)).
