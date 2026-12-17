---
title: "Operations"
description: "avc, the operations tool, and the first install of a site."
order: 0
---

# Operations

`nix run .#avc` is the guided entrypoint for status, apps, secrets, deploys, boot and audit, and every menu entry is also a subcommand: `avc status show`, `avc app restart <app>`, `avc secrets rotate <generator>`, `avc deploy now`, `avc boot status <node>`, and so on (`avc --help`, `avc <group> --help`). `avc site ...` delegates to an optional provisioning tool that this library doesn't include. Pass one with `packages.avc.override { siteProvisioner = ...; }`. Without it, those commands say so and everything else works.

## First install

Minimum before the first node: both operators' YubiKey identities in `masterIdentities`, your SSH keys in `admins`, the topology filled in, and the `ovh-s3` generator. A site whose repository or inputs are private also needs the cluster-ci Worker and its GitHub App before the first node pulls ([Previews and continuous deployment](previews.md), steps 1 to 4): the install itself is pushed, but the node's pull loop reads GitHub with tokens that Worker hands it. Then [Installing a node](../nodes/installing.md), S0 to S8:

```sh
nix develop
age-plugin-yubikey --generate --type tagpq   # once per YubiKey (0.6, `nix run .#age-plugin-yubikey --`)
age-plugin-yubikey --identity > secrets/master/yubikey-1.pub   # name it and its age1tagpq1 recipient in `masterIdentities`
git add -A
avc secrets provision                      # prompts for what third parties issue; commits and opens the pull request
avc boot preflight node1
avc boot install node1 root@<rescue-address>   # asks for the host key at the console; then the TPM identity, the disks, the first closure
avc boot status node1                      # up by itself, in Setup Mode
avc boot enroll node1
avc boot reboot node1                      # enforcing, still on the install's TPM slot
```

Then, before S6 and S7 (`avc boot bind`, `avc boot reboot`), deploy the [watchdog Worker](monitoring.md#dead-man), set `alerting.heartbeatUrl` and `alerting.auditUrl`, and push `AUDIT_TOKENS`. S7's boot report and the `booted (tpm)` email that says S7 worked both go there. Do not let that take the day: until the bind, the node's TPM opens its disks for any boot of the machine.
