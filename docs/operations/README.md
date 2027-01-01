---
title: "Operations"
description: "avc, the operations tool, and the first install of a site."
order: 0
---

# Operations

`nix run .#avc` is the guided entrypoint for status, apps, secrets, deploys, boot and audit, and every menu entry is also a subcommand: `avc status show`, `avc app restart <app>`, `avc secrets rotate <generator>`, `avc deploy now`, `avc boot status <node>`, and so on (`avc --help`, `avc <group> --help`). `avc site ...` delegates to an optional provisioning tool that this library doesn't include. Pass one with `packages.avc.override { siteProvisioner = ...; }`. Without it, those commands say so and everything else works.

## Connecting to the nodes

```sh
avc node connect          # every node; or `avc node connect node2`
avc node check            # which are open
avc node disconnect       # close them
```

`avc` never prompts for a key on its calls to a node, and a YubiKey wants its PIN and a touch for every connection. `avc node connect` opens one connection per node, asks for those once for each, and keeps it in the background until it has been idle for 48 hours. Everything `avc` does on a node goes over it.

It works from any operator's machine, whatever their `~/.ssh/config` says: it takes the addresses from the topology and finds the key itself. That is the private key file in `~/.ssh` that belongs to one of the site's `admins`. On a machine without one, it reads the key's handle from the YubiKey (`ssh-keygen -K`, for a resident key) and keeps it in `~/.ssh/avc-key-*`; the key itself stays on the device. End each `admins` line with `yubikey-<serial>`, as in `ann@yubikey-12345678`, and only the key of the YubiKey that is plugged in is tried.

If your `~/.ssh/config` has a `ControlPath` for the node, the connection is opened there, so a plain `ssh root@<node>` uses it too. Otherwise it is at `~/.ssh/avc-<address>`, and `ssh -S ~/.ssh/avc-<address> root@<address>` uses it. With `AVC_NODE_SSH` set (a bastion or an alias), your `~/.ssh/config` decides how to connect.

## A command in an app

```sh
avc app exec erp bench list-apps
avc app exec erp                          # a shell
avc app exec erp bench mariadb < fix.sql  # input and output can be files or pipes
```

`avc app exec <app>` asks Nomad which node runs the app and runs the command in its container there, as the container's root. Everything after the app's name is the command's, flags included, and arrives as you typed it: write `sh -c '...'` for a pipe or a variable inside the container. `avc` exits with the command's status. A `bench` run this way becomes the site's own user by itself.

- **It is for operators, and it is production.** It goes over the same SSH as everything else `avc` does, as the node's root, and it reaches the app's live data.
- **The app's code is read-only.** `bench install-app` installs an app that the deployed bench already contains; a new one goes into the bench's repository first.
- **Keep passwords off the command line.** `avc` keeps the command out of the journal, but a program may log its own arguments, and the process list shows them. Give a secret on standard input.
- **A restart ends it.** A deploy that only reloads the container leaves the command running; one that restarts it, or a move to another node, does not.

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
