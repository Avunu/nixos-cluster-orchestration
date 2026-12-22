---
title: "Defaults awaiting a decision"
description: "Choices built with a default that is easy to reverse, for whoever runs a site to confirm."
order: 3
---

# Defaults awaiting a decision

Each of these is built with a default and is easy to reverse. They are choices for whoever runs a site to confirm. The D-numbers are the labels these decisions carry in the code's comments.

| Choice | Default | To reverse |
| --- | --- | --- |
| The initrd emergency shell (D3) | Kept, behind a hashed random password, with a PCR 7 burn before it starts. The only way in if the initrd's network fails. | No shell at all: `emergencyAccess = false` in `modules/boot-security-core.nix` and its assertion in `modules/boot-security.nix`. SSH recovery still works. |
| The Nomad management token (D6) | Kept on every Nomad server, read only by `nomad-acl-init` and the audit trail's ACL stream. Keeping it to one server, or deleting it, adds little: every server has working management tokens in its raft state, and root on one can mint another. | Delete it after `nomad-acl-init` and make policy changes through `acl-bootstrap-reset`. |
| Deploy judgement calls (D15) | Three activation attempts per closure; no automatic live rollback; contract changes approved per closure on the node; boot counting off; `RebootPendingTooLong` after 14 days; attended reboots, one node at a time. | `MAX=3` in `lib/cluster-upgrade.nix`; an approved digest in the private repository instead of per-node approval; Lanzaboote's boot counting. |
| Hashed restic paths (D17) | `apps/<sha256(salt + app)>`, so app names don't reach the backup provider. | Delete the `cluster.backup.repoPathFor` line and the salt assertion in `modules/backup.nix`. |
| CI merge gate and canary (D22) | Public CI on a self-hosted KVM runner; the site's merges gated on `boot-install` and `boot-fallback` at its own lock; one canary node required on any site of more than one node. Every new boot stack holds the other nodes' deploys until the canary reboots; a new app (after a site's first) or secret is not one. | `deploy.withoutCanary = "<reason>"`; per closure, `/run/cluster-upgrade.skip-canary`. |
| Same-node `peerAccess` identity (D23) | A deterministic extra veth, `vp-<iid>`, per peer app. | Forbid long names on `peerAccess` apps instead, which would force renames. |
| The directory | A Samba AD DC with authentik (`modules/kinds/samba-dc.nix`, from samba-nix), in place of FreeIPA's image under podman with Authelia: Nix-built, upgraded by deploys, and with no capability beyond nspawn's. LDAPS from the app's own CA, made once by a generator. | ACME for the DC's certificate (samba-nix's `tls.acme`, with a Cloudflare DNS token), so clients need no CA of the site's. |
| Smart cards | The app's own card CA, RSA-4096, which signs only a key the declared YubiKey attests it made in slot 9a (`sambaDc.pkinit`, `avc idp enrol`). A lost card is revoked by enrolling its replacement: the directory pins one certificate per user, so the old one maps to nobody. No revocation list: nothing else trusts the CA's certificates. | A revocation list (samba-nix's `pkinit.revocationList`), for relying parties that trust the CA without the directory's mapping. With a list set, the KDC refuses a card whose status it cannot determine, and a new list takes a restart of the DC. |
| Audit retention | Nothing chosen: events are kept until someone deletes them. | An R2 lifecycle or bucket lock rule with the period the risk analysis chooses; no code depends on it. |
| The mesh interface's name | `wg-ctrl`. | `meshIf` in `lib/net.nix`, one line. |
| Container WAN anti-spoofing | None. A container's root can send from any source address on its ipvlan link, and reconfigure the shared port ([Container networking](architecture.md#container-networking)). Chosen for low per-app overhead. | A `tc` egress program on `br-wan` that matches each packet's socket namespace to its container's two addresses: prototyped, and no slower in a VM, but not built. User namespaces for the app containers would also keep them off the port's settings. |
| Microsoft keys (D27) | Not enrolled; option ROMs by hash. Chosen by the user. | `cluster.boot.enrollMicrosoftKeys = true` per node, with the risk above. |
| Restart and reschedule policies | Every app: 2 restarts in 30 minutes, then the allocation fails and is placed again, on another node if one will take it (`Mode = "fail"`, Nomad's default, written down). Stateless apps restart 15 s apart; stateful apps `stopOnClientAfterSeconds` + 30 s apart, and their state moves with a new placement. | `restartPolicy` in `lib/mk-app-container.nix`: `Mode = "delay"` for stateful apps keeps one restarting where its state is instead of moving it, but then a start its node refuses (a legacy directory elsewhere, a silent peer) never moves either. |
| Old signed generations (D26) | Bootable until the Secure Boot keys rotate. Accepted by the user. | A forward-moving seal (systemd-pcrlock or a signed PCR 11 policy), not built. |
