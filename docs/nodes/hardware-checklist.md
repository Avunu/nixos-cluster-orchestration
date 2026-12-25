---
title: "Real hardware checklist"
description: "What a VM cannot prove, to run on the first real node with canary data."
order: 3
---

# Real hardware checklist

A VM can't prove these. Run each on the first real node, with canary data only, and write the answer down.

**Firmware and Secure Boot**
- How the board enters Setup Mode; whether `sbctl enroll-keys` from the running system is accepted; whether Secure Boot turns on by itself afterwards.
- **Option ROMs, before enrollment:** from rescue, `tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements` on each node: list every PCR 7 authority and every option ROM measured. Confirm that `cluster-boot-seal enroll` (`--tpm-eventlog`) enrolls them by hash, that the node boots with every device present (NICs, NVMe, any RAID controller or GPU), and that `avc boot bind` accepts. Repeat after a BIOS update: an option ROM whose hash changed is no longer allowed and won't run.
- Booting from `\EFI\BOOT\BOOTX64.EFI` with no NVRAM entry, and which ESP the firmware picks after a disk swap.
- Real PCR 7 contents and their stability across a BIOS update and a dbx update; `tpm2_eventlog` across a rescue cycle.
- The TPM's lockout state and leftover handles; whether a TPM clear is offered. Whether the TPM is a discrete chip or part of the firmware, from the board's documentation: it decides what a [bus attack](../security/residual-risks.md) can reach.
- The provider's own signed software: its rescue with Secure Boot on (netboot, iPXE). Record what happens.
- After install, read the raw disks: no canary. Rescue boot, a BIOS toggle, key changes: the TPM refuses. A volume swap, if the provider allows one.
- **Between S3 and S6, on purpose:** boot the provider's rescue system and ask the TPM for a leg (`cryptsetup open --test-passphrase --token-only`). It opens: that is the window the install leaves, and what `avc boot bind` closes. Repeat after S6: it must not.
- A kernel update and a reboot: unlocks by itself.
- `kexec` from the provider's rescue before enrollment.

**The TPM, at the install**
- In the kexec'd installer: `/dev/tpmrm0` is there (the driver the nixos-images release carries, `tpm_crb` or `tpm_tis`, binds to this board's TPM), and `cluster-age-identity new` (`systemd-creds encrypt --with-key=tpm2`) and `systemd-cryptenroll --tpm2-device=auto` both work on it; and the first boot decrypts with the identity sealed there (`cluster_secrets_missing 0`), which is the systemd-creds seal crossing from the installer to the signed system on this board's TPM. `avc boot install` refuses a machine without one before it formats anything.
- The identity made in the installer decrypts on the installed node: the same TPM, reached by another kernel. `avc boot stage` checks a round trip in the installer; the first boot's `cluster-secrets.service` is the other half.
- A second `avc boot install` on the same machine keeps the identity; one after a TPM clear makes a new one and rekeys.
- The installer's ZFS (the release's kernel module) accepts the pool the node's own `zpool` creates there.

**YubiKeys**
- `age-plugin-yubikey` with each of the two keys: `avc secrets provision`, `avc secrets reveal`, and an install with the other operator's key plugged in (`avc` names the one it found once, and asks for no other); with both plugged in, asked once which. Count the touches an install asks for, and whether the PIN policy asks once or every time.
- SSH with the operators' `ed25519-sk` keys: to the rescue system (nixos-anywhere copies a temporary key of its own after the first connection), to a node, and to the initrd (`avc boot unlock`). The initrd's sshd accepts such a key in a VM (nixos-common's `boot-fallback` check, with OpenSSH's software authenticator); a real key adds the touch.

**Network**
- The WAN NIC's real name and driver in the initrd (`lspci -k`), so `initrdNicModules` is right and `avc boot unlock` reaches the prompt.
- Whether frames from another machine attached to the private network reach the node as they would in the test switch, and whether a spoofed source address passes.
- **Jumbo frames, before any data:** between every pair of nodes, both ways, on every VLAN, `ping -M do -s 8972 <peer>` must pass; on the mesh, `ping -M do -s 8892 <peer mesh address>` must pass and `-s 8893` fail. Check `ip link` on the trunk and VLANs: a VLAN whose MTU the NIC refused is simply absent. Then a bulk transfer. If any of it fails, set `vlans.*.mtu = 1500`; the mesh follows to 1420.
- With every cable out, the node still unlocks by itself. With the TPM refusing, the prompt still appears on the console.

**Hardware**
- The IOMMU is on: `/sys/class/iommu` is not empty (`IommuDisabled`).
- The watchdog driver loads and stays quiet at a long initrd prompt after a reset (`WatchdogDeviceMissing`).
- The real initrd's size against the 1 GiB ESP.
- A physically absent NVMe, device timeouts, and `nofail` with both ESPs on real disks.

**Install route and provider**
- `avc boot install` through kexec from the provider's rescue: a Debian-based system, where the VM test's is NixOS. That root logs in with your key there, that the kexec keeps the address and the key, and how long the provider leaves a rescue system up.
- **The host key step, on the provider's rescue.** Where the fingerprint is read: on OVH, the server's IPMI/KVM console in the Manager, logged in to the rescue system, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Record whether the rescue system has that file at all (if its sshd keeps its key elsewhere, `avc` shows the fingerprint of the key it presents and names the file by its type: find where that key is and compare there), and whether the fingerprint `avc` prints is the console's. Then that the install goes through without another question: the release's installer answers with the key from the rescue system's `/etc/ssh`. If it stops after the kexec with a refused host key instead, the installer did not keep the key: write down what `/etc/ssh` held in the rescue system, and whether `/etc/ssh` is writable there.
- The same step with `--host-key-fingerprint`, and once with a wrong fingerprint: refused, the rescue system's `/root/.ssh/authorized_keys` and disks as they were.
- The Worker on real Cloudflare, the R2 bucket's lock, event rates, and its cron within the 15-minute grace.
- An offline-kit drill with the real kit: from the bundle and the second YubiKey (or the offline identity) to `avc secrets reveal <node>:luks/passphrase`, including adding an operator to `masterIdentities` and `avc secrets fix`. Then the recovery key itself: type it at a node's prompt.
