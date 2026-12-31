---
title: "Backups and restore"
description: "The two backups, where they go and how to restore from them, a node or no node."
order: 6
---

# Backups and restore

There are two backups, to two places, on two schedules.

**The nightly one** is the long history, and goes to `backup.target`: somewhere that is neither the nodes nor their provider. Each app is backed up, by whichever node is running it when the timer fires, into its own restic repository, `<target>/apps/<sha256 of repoSalt and the app's name>`. The two are joined with nothing between them, so from a machine that isn't a node, `printf %s "$salt$app" | sha256sum` gives the directory name. `cluster-backup-list <app>` prints it on a node, and is the only map from hash to app. A snapshot holds a logical database dump, taken inside the container with its own tools, and the app's JuiceFS paths, so a restore brings back a database and the files it refers to together. `backup.localSnapshot = true` adds an app's local state, read from a ZFS snapshot, for apps no dump covers.

**The state backup** is the recent past off the nodes, and exists once the topology has `backup.state`, with a target of its own: the nodes' own object storage is the natural one, since an hourly upload wants to be near and the nightly copy is the one that is far. Every hour (`backup.state.schedule`), each app's local state, as its newest replicated snapshot has it, goes into a second repository of the app's, `<state target>/state/<another hash>`: the database's directory itself, crash-consistent, which a database recovers from as from a power cut. One node does it per app, a replica, so reading a whole database costs the running app nothing. 48 hourly and 14 daily snapshots are kept (`backup.state.retention`). It is a physical copy: it restores to the same database version, and not the app's JuiceFS files, which are in object storage already.

```sh
cluster-state-backup [<app>]               # now; does nothing on a node that is not the one to
cluster-state-backup-list <app>            # its snapshots, dated as the data is
cluster-state-restore <app>                # print the plan
cluster-state-restore <app> --snapshot <id> --yes   # the app stopped first: nomad job stop app-<name>
```

A state restore replaces the whole dataset on the node it runs on, after a ZFS snapshot of what was there, and every other node receives the result; then `nomad job start app-<name>`. The restore refuses while the app runs on any node, rather than stopping it there. While restic runs the app cannot start, on that node or any other: a start is refused, and Nomad tries again; `cluster-state status` shows that node as `restoring (<node>)`. A restore that fails is rolled back to the snapshot it took. One that never finished (the node lost power, the command was killed) leaves the dataset marked `cluster:restoring`, and the app refuses to start there, or on any node that can reach that one, until `cluster-state-restore` runs again on that node to the end. Which to reach for: a node died, nothing, the app has moved already. A mistake in the last day, a replicated snapshot on any node (`zfs list -t snapshot <pool>/state/apps/<app>`, and `zfs clone` to read one). The nodes are gone, or the mistake is older: the state backup for the last two weeks to the hour, the nightly one beyond that or across a database version.

The nightly backup's commands:

```sh
cluster-backup [<app>]                     # back up now
cluster-backup-list <app>                  # its snapshots
cluster-restore <app>                      # print the plan (dry run)
cluster-restore <app> --yes                # restore the latest snapshot
cluster-restore <app> --snapshot <id> --yes
cluster-restore <app> --db-only --yes      # or --files-only
cluster-restore <app> --to-scratch /var/tmp/r
```

A weekly rehearsal restores each app's backup to prove it works. If you lose a node, its apps start on the others by themselves, from their replicated state ([Where an app runs](../architecture.md#where-an-app-runs)); the backup is for losing more than that, or for going further back. `cluster-restore` runs on the node the app is running on, or on any node while it runs on none. Keep your age key somewhere other than your laptop, because backups can't be decrypted without it.

An app's `backup.hostPostCommand` runs on the host after its snapshot is written, on the node that took it, with `$APP` and `$BACKUP_STAGING` (the run's dumps) set: a copy that belongs beside the backup but is made with a key the container never sees, such as a WordPress site's media mirror, or an app's sanitized copy for its developers ([Development data](../reference/kinds.md#development-data)). It runs after the deploy hold is released, so a long copy holds up no deploy. Its failure marks the run partial (`BackupPartial`); the snapshot is kept.

The staging, verify and restore directories (`/var/lib/cluster-backup/{staging,verify,restore}`) hold plaintext dumps until the next run, on the node's encrypted root.

For an S3 target, use a bucket with versioning and a user that cannot delete object versions, so a compromised cluster can hide objects but cannot destroy history. With the target on a MinIO server of `cloud.minio`, `avc cloud apply` makes exactly that ([Providers](providers.md)): the nightly bucket is versioned, what a prune or a node deletes is a hidden version kept `cloud.minio.noncurrentDays`, and the nodes' key cannot delete a version or turn versioning off. Elsewhere, make them by hand and `avc secrets provision` asks for the key.

## When every copy of the JuiceFS metadata is lost

One reinstalled node is not this case: its member copies the database from the primary and nothing is restored. This is every member's data gone at once (or the one node of a one-node site), with the bucket intact.

On a site with an etcd, every member then waits, because none of them may start an empty database while the bucket holds a volume: `patroni` restarts every 10 seconds and says so, and `JuiceFSMetaNoPrimary` fires. Pick one node and `touch /var/lib/patroni/found-new-cluster` there. That member starts empty, the others join it, and `juicefs-format` restores the newest dump. Remove the file afterwards. A one-node site needs no such step.

`juicefs-format` restores the newest metadata dump on its own if it is at most 6 hours old. The mounts write one every 2 hours, encrypted, to `<bucket>/appfs/meta/`. An older one means the dumps stopped, and restoring it would lose every file written since, so the unit refuses with exit 5 and says why. To restore that dump anyway, name it on the node: `echo <dump name> > /var/lib/juicefs-format/restore-stale-dump`, then `systemctl restart juicefs-format`. Exit 4 is an outage (the database or the object storage unreachable). The unit retries it every 30 seconds, and `UnitRestartLoop` fires if it goes on for 15 minutes. Exit 3 is a volume that is not encrypted, which is refused for good.

The metadata database is deliberately not backed up by restic, because restoring a stale dump against a live bucket produces a filesystem that lies about its contents. Its protection is its replicas, and behind them JuiceFS's own metadata dump in the bucket.

## Restore without a node

From the [offline kit](../security/encryption.md#the-offline-kit) alone, on any machine with `juicefs` (`nix develop`) and a local metadata engine:

```sh
export JFS_RSA_PASSPHRASE="$(cat rsa-passphrase)"
# the newest <bucket>/appfs/meta/dump-<date>.json.gz, downloaded with the S3 pair
juicefs load sqlite3://meta.db dump-<date>.json.gz --encrypt-rsa-key rsa.pem --encrypt-algo aes256gcm-rsa
juicefs config sqlite3://meta.db --access-key <access-key> --secret-key <secret-key> --yes   # a dump does not carry the S3 secret
juicefs mount -d sqlite3://meta.db /mnt/rescue --read-only
```

Without the passphrase, with the wrong one, or with the wrong PEM, the load or the mount fails rather than reading garbage. For the backups: `restic -r <target>/apps/<hash> snapshots` with `restic/password` and the target's credentials.
