---
title: "Monitoring and alerting"
description: "What every node measures, the alerts and where they go, the dead-man, the audit trail, the canary scan and logs."
order: 7
---

# Monitoring and alerting

Every node runs node_exporter, `smartctl_exporter`, a JuiceFS write probe, the boot report and audit, the canary scan and a jumbo-frame probe of every peer, and ships its journal and every container's journal through Vector over the mesh. Every node also runs the whole of monitoring: a Prometheus that scrapes every node, a Loki that every node ships to, an Alertmanager, and blackbox probes of every app's public hostname.

No node is the monitoring node, and nothing about monitoring is placed or elected: it does not depend on the scheduler it watches.

- **One alert is one email.** Each Prometheus evaluates the same rules and tells its own Alertmanager; the Alertmanagers gossip on the mesh (port 9094) about what has been sent.
- **Every node has every log line.** Each node's Vector feeds its own Loki from the journal, and every other node's through a 512 MiB buffer on disk. A node down for longer than its peers' buffers hold has a gap in its own copy when it returns; the other copies are whole.
- **Grafana asks the node it is on,** wherever Nomad puts it, so a graph may show a gap for the time that node was down which another node's history does not have.
- **The weekly report is sent once,** by the node whose address sorts first among those its Prometheus sees up.
- **What it costs:** the stack once per node, in memory and in disk (each Loki has its 50 GB dataset).

```
Prometheus (lib/alert-rules.nix) -> Alertmanager -> alert-email-bridge
  -> send-notification-email (lib/notify-email.nix) -> Cloudflare Email Sending API
```

Setup, once:

1. Onboard the sender's domain (`alerting.from`) to Cloudflare Email Sending, including SPF and DKIM.
2. Create an API token with the Email Sending permission only, and run `avc secrets set alerting/cf-email-token`.
3. After the deploy, run `cluster-alert-test` on any node. It fires a real alert through the whole path, which resolves by itself after 5 minutes.

An app with [browser tests](../reference/kinds.md#browser-tests) reports each run: `E2EFailing`, `E2EStale` and `E2ENeverRan` alert on it, and the **Browser Tests** dashboard shows it.

A weekly report emails each app's last backup, rehearsal and repository check. It is a positive signal: if it stops arriving, that tells you something.

| Alert | Severity | Means |
| --- | --- | --- |
| `BootUnlockedByPassphrase` | critical | The last boot was unlocked by the typed recovery key, not from the TPM. Expected only after an attended recovery. |
| `UnlockTpmFailing` | critical | The TPM did not unlock every leg on the last boot: fix the binding before the next reboot. |
| `TpmBindingMissing` | critical | A leg has no TPM binding (after a disk replacement, until `avc boot bind <node> --device <device> --recovery-key`), or its LUKS header could not be read. |
| `TpmBindingUnsealed` | critical | A leg's TPM slot has been the install's, bound to no PCR, for six hours: any boot of the machine can open the disks. Finish the install (`avc boot enroll`, reboot, `avc boot bind`). |
| `SecureBootOff` | critical | The node booted without Secure Boot enforcing. |
| `Pcr7Changed` | critical | A leg is sealed to a PCR 7 this boot does not have: firmware, keys or Secure Boot state changed since the bind, and the TPM will not open it. Read from the leg's own TPM slot, whose policy is a hash of the PCR 7 it was sealed to, so it fires from the first audit of such a boot, which runs before node_exporter starts, and clears with the rebind, which reruns the audit; an install's Setup Mode, enrolment and bind never raise it, and a node bound before this check needs nothing done. Quiet on a leg that is not sealed and on a boot whose PCR 7 emergency mode burned (`cluster_boot_pcr7_burned`). A leg whose LUKS header the audit cannot read raises it too, since nothing shows it sealed to this PCR 7. |
| `VolumeIdentityMissing` | critical | The identity secret is missing or wrong: the next boot would halt. |
| `PoolVdevNotEncrypted` | critical | A vdev of `rpool` is not on dm-crypt. |
| `BootReportMissing` | critical | The node has not reported on its boot. |
| `BootSecurityOptedOut` | critical | The node runs with `insecurePlaintextBoot`, holding the fleet's keys on a plaintext disk. |
| `EspNotMounted` | warning | An ESP is not mounted: that disk's boot files are going stale. |
| `CoreDumpsNotOff` | warning | `kernel.core_pattern` is not the pipe to nowhere. |
| `IommuDisabled` | warning | No IOMMU groups. |
| `WatchdogDeviceMissing` | warning | No hardware watchdog. |
| `NodeRebooted` | warning | The node rebooted recently. |
| `RebootPendingTooLong` | warning | The node has run a closure it has not booted for two weeks. |
| `DeployActivationFailing` | critical | The deployed closure cannot be activated (three attempts, then waiting for a new commit). |
| `DeployBlockedByBootContract` | critical | A closure changes what an unlock depends on, and waits for `/run/cluster-upgrade.approve`. |
| `DeployRollbackHeld` | warning | A closure on the rollback list is being held back, or the node booted a non-default generation. |
| `DeployWaitingForCanary` | warning | A new boot stack has waited a day for the canary's reboot. |
| `CanaryBootUnproven` | warning | The canary booted without a clean TPM unlock, so it vouches for nothing. |
| `CanaryFound` | critical | The canary turned up in plaintext somewhere it must never be: find the writer. |
| `CanaryScanStale` | warning | The canary scan has not run for 8 days. |
| `JuiceFSVolumeNotEncrypted` | critical | A node refused a JuiceFS volume that is not encrypted. |
| `GitHubTokenStale` | warning | A node has had no GitHub tokens from the cluster-ci Worker for 25 minutes. The ones it holds last up to an hour; after that its pull loop reads public repositories only. Only with `ci.url`. |
| `SecretsMissing` | critical | Secrets the node was given did not decrypt: its TPM does not hold the identity they were rekeyed to. A boot that began this way did not start Nomad. |
| `JuiceFSUnwritable` | critical | `/mnt/jfs` is not writable. |
| `JuiceFSProbeStale` | warning | The JuiceFS probe has not run. |
| `JuiceFSMetaDumpStale` | warning | The newest metadata dump in the bucket is old, or a volume has gone that long without writing its first. |
| `JuiceFSMetaNoPrimary` | critical | The metadata database has had no primary for 3 minutes: every `/mnt/jfs` is stalled. |
| `JuiceFSMetaMemberDown` | warning | A node's member of the metadata database is down or unreachable. |
| `JuiceFSMetaReplicaNotStreaming` | warning | A replica of the metadata database is not following the primary. |
| `AuditDeliveryStale` | warning | Audit events are held on the node, undelivered. |
| `AuditProducerStale` | warning | An audit producer (sender, journal follower, Nomad stream) has stopped working. |
| `AuditNomadStreamRefused` | warning | Nomad's ACL event stream refuses the audit follower. |
| `AuditEventRejected` | warning | The Worker refused audit events from the node (a token or schema mismatch). |
| `NomadFenceStale` | critical | The fence has not completed a run. |
| `NomadTlsCertExpiring` | critical | A node's Nomad agent certificate expires soon. |
| `NomadTlsCaExpiring` | critical | The Nomad CA expires soon. |
| `VrackJumboBroken` | critical | Full-size frames to a peer are lost while small ones pass. |
| `NodeDown` | critical | The node is not reporting metrics. |
| `UnitFailed` | warning | A host unit failed. |
| `UnitRestartLoop` | warning | An audit, JuiceFS mount or format unit keeps restarting. |
| `AppUnitFailed` | critical | An app's unit failed. |
| `AppDeployDegraded` | critical | The last deploy did not apply inside an app's container. |
| `AppDown` | critical | An app's public hostname is unreachable. |
| `AppLogCritical` | warning | An app logged at critical level or above. |
| `AppErrorBurst` | warning | An app logged over 100 errors in 10 minutes. |
| `AppMigrationFailed` | warning | A database migration failed. |
| `WordPressPhpFatal` | warning | A WordPress site logged a PHP fatal error. |
| `WordPressCronFailing` | warning | A WordPress site's cron failed three times in a row. |
| `WordPressOffloadFailed` | warning | wp-cloud-files could not put an attachment in the site's bucket. |
| `BackupStale` | critical | No successful backup recently, on any node. |
| `BackupPartial` | warning | The last backup could not read some files. |
| `BackupVerifyStale` | warning | Backups not proven restorable recently. |
| `BackupCheckStale` | warning | A repository not pruned or checked recently. |
| `BackupNeverRan` | critical | An app has never been backed up. |
| `BackupNeverVerified` | warning | An app's backups have never passed a restore rehearsal. |
| `BackupTargetDown` | warning | The backup target is unreachable. |
| `ZfsPoolUnhealthy` | critical | A ZFS pool is DEGRADED or worse. |
| `FilesystemFull` | critical | A filesystem is nearly full. |
| `FilesystemFilling` | warning | A filesystem is filling. |
| `DiskUnhealthy` | critical | A disk fails its SMART health check. |
| `SambaDCDown` | critical | A directory's DC is not answering: its KDC or LDAP server is not running. |
| `AuthentikDown` | critical | A directory's authentik is not ready, so no app can sign its users in. |
| `SambaDCHealthStale` | warning | The Samba DC health check has not run. |
| `SambaDCHealthNeverRan` | warning | The Samba DC health check has never reported. |
| `E2EFailing` | critical | An app's production browser tests have failed for `e2e.failingFor` (two runs in a row by default). |
| `E2EStale` | warning | An app's browser tests have not reported for `e2e.staleAfter`. |
| `E2ENeverRan` | warning | An app's browser tests have never reported. |
| `StateBackupStale` | warning | An app's state has not reached the state backup target for 4 hours (`backup.state.staleHours`). |
| `StateBackupNeverRan` | warning | An app's state has never reached the state backup target. |
| `StateReplicaLagging` | warning | A node's copy of an app's local state is over 10 minutes behind the running one. |
| `StateReplicationStale` | warning | A node has not snapshotted or pulled app state for 15 minutes. |
| `StateReplicationFailing` | warning | Replicating some app's state fails on a node. |
| `StateOrphaned` | warning | A node holds a copy of app state set aside after a failover, with writes no other node has. |
| `CacheDown` | warning | The binary cache answers no node. Deploys build what they would have fetched. |
| `CachePushStale` | warning | A node has pushed nothing to the binary cache for three days. |
| `LokiDown` | warning | Loki is down: logs are queueing on every node. |
| `LogShipperDown` | warning | A node's log shipper is down. |
| `LogShippingFailing` | warning | A node has been failing to push logs. |
| `Watchdog` | none | Always firing: the heartbeat the dead-man Worker listens for. |

## Dead-man

Alerting runs on the cluster, so it can't report the cluster's own death. `workers/cluster-watchdog` is a Cloudflare Worker that receives Alertmanager's always-firing `Watchdog` as a heartbeat, and emails you if heartbeats stop for 20 minutes. To deploy it, first fill in `CLUSTER_NAME`, `ACCOUNT_ID`, `ALERT_FROM` and `ALERT_TO` and the R2 bucket's name in `wrangler.toml`, then:

```sh
cd workers/cluster-watchdog
wrangler kv namespace create WATCHDOG          # put the printed id in wrangler.toml
wrangler r2 bucket create <bucket_name in wrangler.toml>   # the audit trail; add a bucket lock rule
avc -y secrets reveal alerting-watchdog/token | wrangler secret put WATCHDOG_TOKEN
wrangler secret put CF_EMAIL_TOKEN             # the Email-Sending-only token
avc audit tokens | wrangler secret put AUDIT_TOKENS
wrangler deploy
```

Then set `alerting.heartbeatUrl` to its `/heartbeat` URL and `alerting.auditUrl` to its `/event` URL, and ship it.

## Audit trail

Each node sends events to the Worker's `/event`, with its own `audit/token`, from a spool on the node that survives outages: `boot` (the boot report: unlock method, devices, initrd SSH logins, Secure Boot, PCR 7, generation), `deploy` (each tick's result), `ssh_login`, `nomad_acl` (token and policy changes, from every Nomad server: each sends what its own event stream showed, so one change is in the trail once per server, under each one's name, and no one server can keep it out) and `canary` (a hit). The Worker accepts only the fields each kind's schema names, each required, from a token allowed that kind, and stores each event in the R2 bucket before it emails: it can append, never read or delete. It emails each boot: `[NOTICE]` when the report says every leg unlocked from the TPM under enforcing Secure Boot, `[FIRING]` otherwise. The report is the node's own account, so a clean one is a notice to read, not proof.

Lock the R2 bucket against deletion with a bucket lock rule, so a stolen Cloudflare token cannot rewrite history either. How long to keep events is the site's decision ([Defaults awaiting a decision](../decisions.md)); until a rule says otherwise, they are kept. The sender is strict about TLS: a private CA in front of the Worker needs proper CA extensions.

## Canary scan

A weekly scan plants the `canary` value in a file on the JuiceFS volume (`/mnt/jfs/.canary/<node>`), as client data is stored, and then looks for it where client data must never be in plaintext. Each place is a class, reported as `cluster_canary_hits{path_class=...}`: `tmp`, `coredump` (any core file at all), `journal` (read through journalctl, because journald compresses fields), `swap` (the raw devices under the random-key mapping), `esp`, `s3` (the exact objects JuiceFS stored the file in, as the provider stores them), and with `cluster.canary.rawDisks = true` in a host file, `raw` (every byte of both disks). A hit is `CanaryFound`, and a `canary` audit event. A class that cannot look fails the unit instead of reporting 0. Opted-out nodes scan too: their swap and disks are plaintext, so a hit there is real.

## Logs

Grafana queries Loki with labels `node`, `app`, `site`, `service` and `level`. An app's output is its container's journal, shipped from the node it runs on; `avc app logs <name>` reads it there. Nomad keeps no copy of any task's output, and what an app's runner says is in the host's journal as `cluster-app-run@<name>`. The payload flakes supply the application fields. A label contract is pinned at build time: `modules/logging.nix` runs its VRL program over sample entries with `vector vrl`, and a program that stops emitting a label fails the system's build. Each node's Loki has its store on that node's own encrypted disk, in its own dataset (`rpool/loki`, 50 GB quota).
