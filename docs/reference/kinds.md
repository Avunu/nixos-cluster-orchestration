---
title: "Kinds"
description: "An app file and the kinds that fill it in: an app's files, its database, WordPress, Rakazo, mail, the directory, browser tests, and adding an app."
order: 3
---

# Kinds

An app is one file in `appsDir`, named after the app. It is a function of `{ inputs, lib, pkgs, name }`, or JSON for what tooling writes. A `.nix` and a `.json` of the same name merge. The file holds only what differs:

```nix
# apps/shop.nix
{ inputs, ... }:
{
  odoo = {
    package = inputs.my-odoo-project.packages.x86_64-linux.default;
    hostname = "shop.example.com";
    workers = 4;
  };
  tunnel.id = "<tunnel uuid>";
  resources = { cpu = 2000; memoryMB = 4096; };
}
```

| Kind | Parameters | What it derives |
| --- | --- | --- |
| `odoo` | `package`, `hostname`, `dbName` or [`databases`](#several-odoo-databases), `workers`, `maxCronThreads`, `serverWideModules` | Odoo and nginx on a socket, local PostgreSQL, the filestore on JuiceFS, an admin password var. |
| `frappe` | `package`, `site`, `webThreads`, `settings` | A bench, local MariaDB and Redis (both in the app's dataset, which follows it), the site directory on JuiceFS, its secrets. |
| `sambaDc` | `realm`, `netbiosName`, `hostName`, `privateIp4`, `upnSuffix`, `server`, `pkinit`, `authentik` | The [directory](#the-directory): a Samba Active Directory domain controller from [samba-nix](https://github.com/Avunu/samba-nix), at a private address reachable only over WARP, with its own CA for LDAPS, optional sign-in with YubiKeys alone (PKINIT, each key attested and made on the card), and optional authentik as the web sign-in and OIDC provider. |
| `grafana` | `hostname`, `loginName`, `adminGroup`, `editorGroup`, with `oidc.idp` | Grafana on whichever node Nomad picks, signed in through an identity provider's authentik, reaching Loki and Prometheus through `network.hostAccess`. |
| `niks3` | `hostname`, `caches.<cache>` (`bucket`, `public`, `push`, `retentionDays`, `priority`, `keyName`), `nodeCache`, `readRedirectTtl` | The site's binary caches ([Project caches](../operations/caches.md)): a [niks3](https://github.com/Mic92/niks3) server per cache in one container on whichever node Nomad picks, each with its own bucket, database, signing key and OIDC rule, all at one hostname, each under a random path; and for `nodeCache`, on every node the substituter, the push after each switch, and the proxy that finds it. One per site. |
| `wordpress` | `package`, `domain`, `extraDomains`, `stagingDomain`, `profile`, `settings`, `media`, `devRestore`, `devRestoreRecipients`, `access.adminPaths`, `applicationPasswords` | A Bedrock site ([WordPress](#wordpress)): wordpress-nix's FrankenPHP on a socket serving the site's Composer-built tree, read-only in the store; local MariaDB; uploads on JuiceFS; its salts and its S3 and mail secret; every hostname routed from the first deploy; the nightly media mirror and the dev-restore dump, encrypted to a post-quantum age recipient, from the host. |
| `rakazo` | `hostname`, `loginName`, `computers.provider`, `computers.max`, `computers.memoryMB`, `mail.from`, `settings`, `package` | A [Rakazo](https://github.com/Avunu/rakazo-nix) server ([Rakazo](#rakazo)): rakazo-nix's api, worker and web, the web on a unix socket, a local PostgreSQL 18, one secret (the env file the server reads), the tunnel to that socket, signups off, no preview, and with `computers.provider = "incus"` each bot's computer as an unprivileged Incus container inside the app's own. |
| `autocraft` | `hostname`, `homeOwner`, `operators`, `trackedRepos`, `defaultSwitches`, `repoSwitches`, `pipeline`, `mention`, `settings`, `package`, `jev`, `pods`, `repoStatus` | An [AutoCraft](https://github.com/Avunu/autocraft-nix) server ([AutoCraft](#autocraft)): triage and review of a GitHub organization's issues and pull requests, with autocraft-nix's dashboard, runner and periodic sync over SQLite in the app's dataset, the tunnel to the dashboard on the container's loopback, a generated session key and the GitHub App's values as asked-for secrets, review only by default, no preview, and optionally a repo status page behind Cloudflare Access. |
| `asterisk` | `hostname`, `trunk`, `ringGroups`, `record`, `countryCode`, `international`, `emergencyNumbers`, `maxOutboundCalls`, `ringSeconds`, `rtpPorts`, `dialplan`, `acmeEmail`, `package`, with `oidc.idp` | A [telephone system](#telephones) for the directory's users, on Asterisk, with public addresses of its own: an extension and a voicemail box per user who declares one, a SIP trunk, and a read-only API for voicemail, recordings and the call log. No preview. |
| `vaultwarden` | `hostname`, `config`, with `oidc.idp` | A [password manager](#passwords) for the directory's users: nixpkgs' Vaultwarden on the tunnel, single sign-on the only way in, SQLite in the app's dataset, no preview. |
| `devDataServer` | `hostname`, `oidc`, or with `oidc.idp` | [Development data](#development-data): the service that hands an app's developers its sanitized database copies, on the tunnel, signed in through any OpenID Connect provider. No state, no preview. One per site. |
| `githubRunner` | `repository`, `runners`, `labels`, `cacheGB`, `builds` | [GitHub Actions runners](#github-runners) for one repository, so that the site gates its own merges: one job at a time, each on a fresh registration, building through the node's Nix daemon under a CPU and memory limit. No tunnel, state or preview. |
| `stalwart` | `hostname`, `domains`, `delivery`, `direct`, `plan`, `package`, `cliPackage` | A [Stalwart](https://stalw.art) 1.x mail server ([Mail](#mail)): its settings applied from a declarative plan before each start, its database in the app's dataset, mail in through the Cloudflare email relay and out through Cloudflare's SMTP endpoint, or both directly on public addresses of its own, no preview. |

The payload modules come from [wordpress-nix](https://github.com/Avunu/wordpress-nix), [frappe-nix](https://github.com/Avunu/frappe-nix), [odoo-nix](https://github.com/Avunu/odoo-nix), [rakazo-nix](https://github.com/Avunu/rakazo-nix) and [autocraft-nix](https://github.com/Avunu/autocraft-nix). Your project flake supplies the `package`, except for `rakazo` and `autocraft`, which build their own, `devDataServer`, which runs [nix-devops](https://github.com/Avunu/nix-devops)'s service, `asterisk` and `vaultwarden`, which run nixpkgs' packages and modules, and `stalwart`, which runs nixpkgs' Stalwart and takes its inbound receiver from [cloudflare-email](https://github.com/Avunu/cloudflare-email). To pin its payload module to the library's, use `inputs.odoo-nix.follows = "cluster/odoo-nix"`.

Beside the kind, every generic `clusterApps` option stays available (`modules/app-container.nix`): `tunnel.id`, `resources`, `startTimeout`, `network` ([Container networking](../architecture.md#container-networking)), `module` for extra guest config, and so on. `oidc = { idp = "<a sambaDc app>"; redirectUris = [ ... ]; }` makes any app a client of that directory's authentik. `e2e` runs the project's [browser tests](#browser-tests) on a timer (the `odoo` kind). `enable = false;` keeps an app without deploying it.

## An app's source

An app that is only data can be one JSON file, its source repository included:

```json
{
  "source": { "url": "git+https://github.com/OWNER/odoo-shop.git?ref=main&submodules=1" },
  "odoo": { "hostname": "shop.example.com", "workers": 4 },
  "tunnel": { "id": "00000000-0000-4000-8000-000000000000" },
  "resources": { "cpu": 2000, "memoryMB": 4096 }
}
```

That is `apps/odoo-shop.json`. Run `avc app inputs`, and commit `flake.nix` and `flake.lock` with it.

| `source` key | Meaning |
| --- | --- |
| `url` | The project's flake reference. Leave it out when another app, or an input you wrote by hand, declares the same input. |
| `input` | The flake input's name; the app's own by default. Two apps that name one input share it. |
| `follows` | A map from the project's inputs to what they follow, in place of the kind's default: `nixpkgs` and `cluster/<kind>-nix` for `odoo` and `frappe`, `cluster/wordpress-nix` alone for `wordpress`. |

- **Why a command.** Nix reads a flake's `inputs` before it evaluates anything, and takes only literals there, so `flake.nix` cannot import them from JSON. `avc app inputs` writes them between the lines `# BEGIN app inputs` and `# END app inputs`, and the merge gate fails when they are not what the JSON says (`checks.app-inputs`). They are ordinary inputs from there on: locked, updated and previewed like any other.
- **What follows from it.** The kind's `package` is the input's `packages.x86_64-linux.default`, and `preview.input`, `preview.repo` and `preview.inputUrl` come from the URL. Set any of them yourself and yours wins.
- **An app that is off declares no input**, so its repository need not exist yet. That reads `enable` from the JSON: `enable = false` in a `.nix` beside it switches the app off, but the input is still written.
- **What JSON cannot say** (a `module` that is a function, say) goes in a `.nix` of the same name. The two merge into one app, preview slots included.

## An app's files

An app with `juicefsPaths` has a JuiceFS volume of its own: a bucket (`<appBucketPrefix>-<app>`), an S3 pair that opens that bucket and no other, an encryption key, and a database and role of its own in the [metadata database](#the-juicefs-metadata-database). Nothing of one app's files is in another's bucket or database.

- **Mounted where the app runs.** The app's container starts its mount (`juicefs-mount-<app>`, at `/mnt/jfs-app/<app>`) and the mount goes when the container does. The first start anywhere formats the volume; every later one finds it formatted. A mount that dies takes its container with it, and Nomad starts the app again, mount and all.
- **One process per mount.** The JuiceFS client is its unit's main process. `juicefs mount` would otherwise run a supervisor in front of it, a second process of about 20 MiB per mount that restarts the client and kills one whose mount has hung. systemd does the restarts (the cluster volume's unit restarts its client itself, an app's goes with its container), and gives the client the open-file limit, OOM score and I/O-flusher mark the supervisor gave it. Nothing kills a hung client now: on `/mnt/jfs` the write probe times out and `JuiceFSUnwritable` fires, and an app's mount is watched by nothing but the app.
- **A new app needs its bucket first.** `avc cloud apply` makes the bucket and writes the S3 pair into the site's secrets ([Providers](../operations/providers.md)); without `topology.cloud`, make the bucket and its key by hand and `avc secrets provision` prompts for them. The key and role password are generated. Until the pair and the key are in the repository no node builds a system with the app ("Not built without it", under Secrets), so the merge gate refuses the pull request that adds it: run both commands, which commit to the same branch, and the one pull request passes. Until the bucket exists the app's start fails and Nomad retries it.
- **A preview's files are a clone inside the app's volume** (`previews/<slot>` beside `data`), so a preview needs no bucket and shares none of its writes with production.
- **Two apps can share one volume** by naming it (`juicefsVolume`).
- **Removing an app** leaves its Nomad job, bucket and database. Nothing deregisters a job: once every Nomad server is on a generation without the app, `nomad job stop -purge app-<name>` (before that, a server still on an older generation registers it again when it restarts). The app's local state stays on every node too, `<pool>/state/apps/<app>`, to `zfs destroy -r` when you no longer want it. The bucket carries `prevent_destroy`, so `avc cloud plan` fails on it and names it; delete it by hand once you are sure, and its database with `dropdb -p 5433 jfs_<app>` on the primary.
- **Every node still holds every app's keys**, because any node may be the one an app runs on. A volume per app bounds a leaked S3 key, a mistake and a restore to one app; it does not bound a lost node.

The cluster keeps one small volume for itself (`/mnt/jfs`, on every node): the deploy's canary marker, the write probe and the canary scan. No app's files are in it.

Not watched per app: the age of a volume's metadata dump. `JuiceFSMetaDumpStale` is about the cluster's own volume. An app's dumps are written while it is mounted, and matter only if every copy of the metadata database is lost.

## The JuiceFS metadata database

JuiceFS keeps file names, sizes and the map from files to objects in PostgreSQL. On a site with an etcd, every node runs a member of one PostgreSQL cluster (`modules/storage-juicefs-pg.nix`), and Patroni keeps one of them the primary by a lock in etcd.

- **Every member has the data as it is written.** The replicas stream from the primary, and a commit is not acknowledged until one of them has it (`synchronous_mode: quorum`). A node that dies takes no acknowledged write with it.
- **The primary's node can die.** Its lock runs out after 20 seconds, a replica that holds every acknowledged write is promoted, and the mounts on the other nodes carry on: 23 to 27 seconds from the kill to the next write in `checks.cluster`. Acknowledged writes are not lost. A file operation in flight at that moment can come back to the app as an I/O error; the ones after it stall until there is a primary. A member is given up only after about ten seconds without an answer, so a shorter hiccup of the mesh is a stall and nothing else.
- **No node is named.** Each mount asks its own node's loopback (`127.0.0.1:5432`), where HAProxy asks every member's Patroni which one is the primary and passes the connection there. A member that stops being the primary has its connections cut.
- **A reinstalled node's member copies the database back** from the primary, by itself.
- **A primary left alone keeps writing.** With every replica gone, the primary carries on without waiting for one (Patroni records that, and promotes nobody who missed those writes). The other choice would stop every app on a three-node site that is down to one node.
- **It needs etcd's quorum.** With etcd down to a minority there is no primary, by design: that is what keeps two sides of a partition from both writing.

`patronictl list` on any node shows the members (`Leader`, `Quorum Standby`), and `patronictl switchover` moves the primary by hand, before planned work on its node. Patroni's settings are in `modules/storage-juicefs-pg.nix`; each node applies them, so don't `patronictl edit-config`.

A few of them, the connection limit among them (`max_connections`, 500), take effect only when a member restarts. A deploy restarts none: `patronictl list` marks the member `Pending restart` until its node reboots, or until `patronictl restart jfs-meta <node>`. Restarting the primary cuts its connections, as a failover does.

A site with one Nomad server and no `etcd` tag has one PostgreSQL, on that server, in the same place and with the same roles. [Growing to three voters](topology.md#growing-to-three-voters) turns it into the first member.

**Moving a site from the `juicefs-meta` tag.** The node that carried the tag has the database, and its member starts the cluster from it; the others, with nothing, wait until it has (a member with no data creates no database while the bucket holds a volume). Remove the tag in the same commit. This path is the one `checks.voter-growth` covers for a one-server site; on a site that already had an etcd it has not been run.

## WordPress

A site is one stock [Roots Bedrock](https://roots.io/bedrock/) project in a repository of its own, built by [wordpress-nix](https://github.com/Avunu/wordpress-nix) from its `composer.lock` into a store path: core, plugins and themes from Composer, premium code committed. Production never writes code: the tree is read-only, with Bedrock's `DISALLOW_FILE_MODS`. A plugin update is a commit to the site, which reaches the cluster as a bump of its flake input. One container per site, with its own MariaDB; there is no shared database.

```nix
# flake.nix: the site follows the library's wordpress-nix, so the module here and the
# build there are one version (and one nixpkgs). The site has no nixpkgs input.
site-acme = {
  url = "git+https://github.com/OWNER/site-acme.git?ref=main";
  inputs.wordpress-nix.follows = "cluster/wordpress-nix";
};

# apps/acme.nix
{ inputs, ... }:
{
  wordpress = {
    package = inputs.site-acme.packages.x86_64-linux.default;
    domain = "acme.example";
    extraDomains = [ "www.acme.example" ];
    stagingDomain = "staging.acme.example";
    media = {
      bucket = "wp-acme-media";
      endpoint = "https://<account id>.r2.cloudflarestorage.com";
      publicUrl = "https://media.acme.example";
    };
  };
}
```

- **Its tunnel is in the client's account.** `wordpress-nix edge provision` makes the tunnel where the site's zone is, with its DNS, cache and WAF rules, and writes `tunnel.id` and `tunnel.accountId` into `apps/<name>.json`. `avc cloud` leaves that tunnel and its records alone ([Providers](../operations/providers.md)), and a client zone is never in `cloud.cloudflare.zones`. Every hostname is routed from the first deploy, so a cutover is a DNS change.
- **Secrets.** `<name>/env` holds Bedrock's eight salts (generated). `<name>-cloud-files/cloud-files` is an env file with `S3_KEY`, `S3_SECRET` (the site's bucket-scoped R2 key) and `CLOUDFLARE_EMAIL_*`, prompted. `<name>-media-ro/{access-key,secret-key}` is a read-only key to the bucket, for the mirror, on the host only. `<name>-cf/cloudflared` is the tunnel's. Run `avc secrets provision` before the app's file is merged: a secret the app mounts that was never generated is a build error.
- **Mail and sign-in.** `mail.from = "shop@example.com";` sends the site's mail through the shared email relay, with `mail.replyTo` for the answers, and `signIn.displayName = "The Shop";` signs its people in at the shared service ([The shared Workers](../operations/providers.md#the-shared-workers)). The site needs `avunu/cloudflare-email` 0.5 or later and `avunu/jwt-auth`. A preview slot sends nothing.
- **Sizing.** `profile` sets PHP's threads and limits and the InnoDB pool, and the app's `resources.memoryMB` with them, so the worst case fits the reservation:

  | Profile | PHP threads | `memory_limit` | InnoDB pool | `memoryMB` |
  | --- | --- | --- | --- | --- |
  | `brochure` | 3 | 192M | 256M | 1280 |
  | `woocommerce` | 4 | 384M | 384M | 2560 |

  Forty sites at that size are about 56 GB of reservations, which must fit on two of three nodes while one is down.
- **Backups.** The nightly backup takes MariaDB's dump and the uploads, as for any app, and rehearses the restore against an options table. After it, on the same node, with deploys no longer held, the host copies the site's R2 bucket into the fleet's versioned media mirror (`rclone copy`, never `sync`: R2 keeps no versions, so this copy is what brings back a deleted file), and uploads the dump to the dev-restore bucket for a developer's `wp restore`: gzipped, then encrypted with age to the `wordpress-dev-restore-key` recipient, a post-quantum one (`age1pq1`, ML-KEM-768 + X25519), in the pipe, so no plaintext copy is written and the bucket holds only `<prefix>/wordpress/<name>/<YYYYMMDD-HHMMSS>.sql.gz.age` (UTC). Neither the provider nor whoever holds the bucket's key reads a dump without an identity, now or with a quantum computer later. Each dump is also encrypted to the site's `devRestoreRecipients`: each developer who restores makes their own identity (`age-keygen -pq -o ~/.config/age/dev-restore.key`, kept on their machine) and gives only its `age1pq1` recipient, which goes in the list; a classical `age1...` one is refused. Taking someone off the list stops the next night's dump from opening for them; the ones already uploaded do until they age out, in 30 days. The fleet's identity is the operators' (`avc -y secrets reveal wordpress-dev-restore-key/identity` needs a master identity), not something to hand out: whoever holds it opens every site's dumps until it is rotated, and rotating it leaves the last 30 days of dumps to the old one. Either identity decrypts with `age -d -i <identity>` (a `wp restore` that lists and decrypts them by itself is nix-devops's layout and wordpress-nix's to ship). A node with a `devRestore` site is not built until `avc secrets provision` has made the key, and a host step that somehow runs without it uploads nothing and fails. Objects are kept 30 days. The two buckets are named like the apps' JuiceFS buckets (`<prefix>-wordpress-media`, `<prefix>-wordpress-dev-restore`), so no app's JuiceFS volume may be called `wordpress-media` or `wordpress-dev-restore`; the node fails to evaluate if one is. `cluster-restore <name> --db-only` puts back a database a migration broke.
- **Previews.** `preview.slots` works as for the other kinds: a slot gets production's salts and database copy, `WP_ENV=staging` (no mail, no indexing, production-only plugins off), no cron, its home and its theme and plugin URLs from the request, and the bucket's name without a key, so it serves production's media and cannot change it.
- **Releases.** The nodes build every site with the library's wordpress-nix, whatever the site's own lock says. A wordpress-nix release reaches the library's lock first, then a library release and the site's `cluster` input, whose merge gate builds every site and boots one (`wordpress-site-smoke`), and only then the sites' own locks. `project-inputs-follow` refuses a site input that does not follow the library's payload flake.

The site is not created here: `wordpress-nix site import` loads its converted database after the first start, and every deploy after that migrates it (`wp core update-db`).

## Rakazo

[Rakazo](https://github.com/Avunu/rakazo-nix) is a server (an API, a worker and a web UI) with a PostgreSQL database, and bots that work on computers of their own. rakazo-nix builds it from its pinned upstream release and ships the NixOS module the kind imports, so an app file names no package:

```nix
# apps/rakazo.nix
{ ... }:
{
  rakazo = {
    hostname = "rakazo.example.com";
    computers = {
      provider = "incus";   # "none" (the default) runs bots without computers
      max = 2;              # computers at once; each adds computers.memoryMB (2048) to the app
    };
  };
  tunnel.id = "<tunnel uuid>";
}
```

- **One allocation.** PostgreSQL's data, the server's state directory (`DATA_DIR` is its `appdata/`: the bots' homes and files, and the database snapshots before each migration), and, with Incus, `/var/lib/incus` and the certificate the server uses to reach it are directories of the app's one dataset (with `userNamespace.enable`, `/var/lib/incus` is not: below). Nothing is on JuiceFS: Incus mounts each bot's home into its computer, which a FUSE mount cannot be.
- **Ingress.** The tunnel's origin is the web server's unix socket (rakazo-nix's `webSocketPath`, `unix:/run/rakazo-web/web.sock`), which systemd holds, so a request that arrives while the web server restarts waits instead of failing; the connector reaches it through the `rakazo-web` group. Probed at `/api/auth/ok`. The server's own `cloudflare` option stays off: the app's tunnel is the library's.
- **Secrets.** `<name>/env` is one env file, bind-mounted at `/run/secrets/env`, with the five names the server reads (`POSTGRES_APP_PASSWORD`, `BETTER_AUTH_SECRET`, `ENCRYPTION_KEY`, `SCREEN_PROXY_SECRET`, `SANDBOX_SUPERVISOR_TOKEN`), generated as hex and shared, so the server keeps its sessions and what it encrypted (connector tokens) on whichever node it runs. Never rotate it: `ENCRYPTION_KEY` changing makes that data unreadable. A model provider's key is not one of them; the kind has no place for one yet.
- **Sign-in.** With `oidc.idp = "<a sambaDc app>"`, users sign in through that app's authentik and no other way: password sign-in is off, and a user's account is made at their first sign-in. `oidc.allowGroups = [ "staff" ]` limits that to those directory groups; without it, every user authentik signs in gets an account. After the deploy, `nomad job restart app-<idp>`, so authentik mounts the new client's secret. authentik reports every email address as unverified, so Rakazo's `RAKAZO_ADMIN_EMAILS` (its server admins) and its signup allowlist, which want a verified one, do not work with it. Switch it on before the first account is made: Rakazo never joins a sign-in to an existing password account by its email address.
- **Mail.** `rakazo.mail.from = "rakazo@example.com"` sends mail through an SMTP relay (`EMAIL_PROVIDER = smtp`, `EMAIL_FROM` from `from`). The relay's URL is the secret `<name>-smtp/smtp-url`, which `avc secrets provision` asks for once and then never generates. Cloudflare's SMTP submission takes `smtps://api_token:<token>@smtp.mx.cloudflare.net:465`, the account's API token with Email Sending: Edit as the password; the sender's domain must be onboarded for Email Sending in that account. The api and the worker both send mail, so both get the URL, as a credential file at `/run/secrets/smtp-url`, never as a setting or in the env file. Email-code sign-in exists only where password sign-in does, so with `oidc.idp` mail adds no way in.
- **No preview, and without `oidc.idp`, signups off.** A preview's database is a clone of the app's, with its connector tokens and routines, which Rakazo would run, so `preview.slots` is refused. The first account is made on the node with `rakazo first-account-link` or `rakazo bootstrap-owner`.
- **Stops.** The worker lets running jobs end for up to 600 s, so `stopTimeoutSeconds` and `nomad.killTimeoutSeconds` are 600. Upstream can drain for 45 minutes: a longer job is handed back as if the worker had crashed.
- **Sizing.** 6 GiB for the server and PostgreSQL, and `computers.memoryMB` (2 GiB) for each of `computers.max`: `resources.memoryMB` is 10 GiB for the example. The container's `MemoryMax` is that, and the computers are inside it.
- **Backups.** The database is dumped as for any app. `backup.localSnapshot` is on, so the state directory (the homes and files) is snapshotted too; Incus's state and the database's own files are excluded. A restore of the state directory has not been rehearsed.
- **Releases.** Upstream's migrations are one-way, and every node builds the server on each bump of the input (the cluster's cache is off). So `rakazo-nix` is out of Dependabot's `nix` group (`.github/dependabot.yml`): a bump is a pull request of its own, read before it merges, and no workflow of this repository merges one by itself. A site that follows the library's `rakazo-nix` (`follows`) gets the bump inside a bump of `cluster`, which its flake-update workflow proposes on its own branch and merges once merge-gate passes: a hold on `rakazo-nix` does nothing there. To read each one first, set the repository variable `FLAKE_UPDATE_MERGE` to `off`, or hold `cluster`; a site with its own `rakazo-nix` input puts that in `.github/flake-update-hold`.

**Bot computers on Incus.** `computers.provider = "incus"` runs [Incus](https://linuxcontainers.org/incus/) inside the app's container, and starts each bot's computer as an unprivileged Incus container of its own (rakazo-nix's docs, `production/computers.md`, say how the module sets Incus up). Incus needs things a container cannot give itself, so the kind turns on the generic `incus.enable` of the app, which is opt-in for every other app:

| Where | What `incus.enable` adds | Why |
| --- | --- | --- |
| The container | `/dev/fuse`, allowed (`rwm`) and bound in | lxcfs; without it instances do not start |
| The container | `CAP_BPF` | Incus applies each instance's device limits with a cgroup BPF program, which nspawn's seccomp filter blocks |
| Every node | The kernel modules `fuse`, `veth`, `bridge`, `nf_conntrack`, `nf_nat` and the `nft_*` and `xt_*` ones Incus's bridge and NAT use | A container cannot load modules; Nomad may place the app anywhere |
| Every node | Incus's sysctls (NixOS's Incus module's list: `fs.aio-max-nr`, `fs.inotify.*`, `kernel.keys.*`, the neighbour table sizes, `net.core.bpf_jit_limit`, `kernel.dmesg_restrict`) | Many instances; `mkDefault`, so a node's own value wins |
| Every node | `br_netfilter` refused (an assertion) | With it loaded, the container's firewall drops an instance's DHCP request as invalid |

It gives no user namespace and no `/dev/zfs`, and the instances' own isolation is the unprivileged Incus container and the kernel: AppArmor does not confine instances inside a container. The guest side (the proc and sysfs mounts Incus's nesting needs, nftables, UDP 53 and 67 on the bot bridge, `ipv6.address = none`) is the rakazo-nix module's. What no one has run: the module's own VM tests (rakazo-nix's `incus-nspawn`) put the stack and Incus in an nspawn container set up as above and start a computer in it; a real node, and a node reboot or move with Incus's state on the dataset, are not covered.

**For people you do not trust with the node.** A bot's code runs in an instance, in a container, whose root is effectively the node's root ([Residual risks](../security/residual-risks.md)). `userNamespace.enable` changes that: the container's root is an unprivileged user of the node.

```nix
{ ... }:
{
  userNamespace.enable = true;
  stateQuota = "200G";              # the database and the bots' homes, with their snapshots
  scratchDataset.quota = "100G";    # the image and the running computers' disks
  rakazo = {
    hostname = "rakazo.example.com";
    computers = {
      provider = "incus";
      diskGB = 20;                  # one computer's disk
    };
  };
  tunnel.id = "<tunnel uuid>";
}
```

- **Storage.** Incus then drives ZFS itself, on a dataset that is the app's on each node, `rpool/state/scratch/<app>`: a computer is a clone of the image, made in an instant, with a disk limit. ZFS shows the container that dataset and what is in it, and refuses it every other. Incus's own state is there too.
- **What follows the app.** The database and the state directory, with the bots' homes, are replicated to every node as before. The scratch dataset is not: a computer lasts until it sleeps, and on a node the app has not run on, Incus starts empty and imports the computers' image again from the node's own store, before the server starts. A computer that was running when the app stopped, moved or died is deleted at the next start, and its bot gets a new one on the same home.
- **Each start** also runs `container-delegate@<app>` on the node, which hands the dataset over and gives nested instances the proc, sysfs and cgroup files the kernel and LXC ask for. `journalctl -u container-delegate@<app>` says so.
- **An app that has data.** Turning it on, or off, changes no file's owner. It takes effect at the container's next start, and the deploy that brings it cannot apply it to the one that runs: that deploy reports the app degraded until `nomad job restart app-<name>`. Computers running then are lost, their homes are not. The old Incus state stays in `/state/clients/<app>/incus` and is not used again; delete it on the node that runs the app once the bots work.
- **Not for** an app with files on JuiceFS or with previews, which is refused.

Without it, or besides it, put the app on a node of its own with a constraint:

```nix
nomad.constraints = [
  { LTarget = "\${node.unique.name}"; Operand = "="; RTarget = "node4"; }
];
```

That keeps this app on `node4` (and gives up its failover: its state is still replicated to every node, but Nomad places it nowhere else). It does not keep any other app off that node: for that, every other app needs the opposite constraint (`Operand = "!="`). The library has no node taint or reservation, and no `affinity`, which Nomad has and the job spec here does not render.

## AutoCraft

[AutoCraft](https://github.com/storytold/autocraft) mirrors a GitHub organization's issues and pull requests, triages them (type, priority, duplicates) and reviews pull requests, as a GitHub App. [autocraft-nix](https://github.com/Avunu/autocraft-nix) builds it from a pinned upstream commit and ships the NixOS module the kind imports, so an app file names no package:

```nix
# apps/autocraft.nix
{ ... }:
{
  autocraft = {
    hostname = "autocraft.example.com";
    homeOwner = "example-org";          # the organization the GitHub App is installed on
    operators = [ "your-github-login" ];
    trackedRepos = [ "example-org/one" "example-org/two" ];
  };
  tunnel.id = "<tunnel uuid>";
}
```

- **What it runs.** autocraft-nix's dashboard (the web UI, its API and MCP, and the GitHub webhook receiver), the pipeline runner, the periodic sync and a daily copy of the database, in one container. Model calls do not run here: the server queues them for Task Runners on the operators' machines (autocraft-nix's nixosModules.task-runner), under each operator's own Claude subscription.
- **Review only.** Each tracked repo's switches default to review on and fix, merge and mainfix off, so AutoCraft comments and labels but pushes and merges nothing. `defaultSwitches` and `repoSwitches` change that; `mainfix` can only be switched on by a person on the dashboard. `operators` and `trackedRepos` only add: remove one with `autocraft-server access remove` or `repos untrack` in the container.
- **Ingress.** The hostname is public: the dashboard signs people in with GitHub itself, and GitHub delivers to `/webhooks/github`, which refuses a delivery without the App's signature. The tunnel's origin is the dashboard's port on the container's loopback (`http://127.0.0.1:3005`; upstream listens on TCP only, and the container's network is its own). Probed at `/`, which answers 401 without a session.
- **Secrets.** Two generators, both shared. `<name>` is the session key, generated: it seals the App's keys in the database, so never rotate it. `<name>-github-app` is asked for: the App's ID, slug, private key, client ID and a client secret, and the webhook secret entered for it. Register the App on GitHub first (its callback `https://<hostname>/auth/callback`, its webhook `https://<hostname>/webhooks/github`, the permissions in upstream's `src/github/app.ts`, installed on the repos to track), then `avc secrets provision`. Each field is bind-mounted at `/run/secrets/<field>`, and the module assembles the file the server reads.
- **Jev (optional).** `jev = true` gives the first pass of triage (type, priority, duplicates) to [TypeSafe](https://typesafe.ai)'s Jev model, which otherwise Claude Haiku does through the Task Runners. The text of the tracked issues and pull requests, private repos' included, is then sent to TypeSafe. The key is asked for by a further shared generator, `<name>-jev`: run `avc secrets provision` on the branch that turns it on. If the key is rejected or out of credit, Haiku takes over and Jev is tried again after an hour; `autocraft-server inference jev` in the container says whether it is in use.
- **Reviews, fixes and builds (`pods`).** Without `pods.enable = true` AutoCraft only triages: upstream reviews in Kubernetes pods. With it, autocraft-nix's `autocraft-pods` runs them as crun containers inside the app's container, without a cluster ([what a pod can do](https://docs.avunu.net/autocraft-nix/production/pods/)).
  - The app gets `/dev/net/tun` (`tun.enable`), and `pods.memoryMB` (8 GiB) on top of the server's 4 GiB. `pods.cpus` (4) and `pods.workspaceSlots` (2) bound the rest.
  - **Take a backup before turning it on.** The first start also switches on upstream's item core, a migration of the live items that is not undone by turning `pods` off.
  - The pods run commands a model chose, on code from the tracked repos. They have no capabilities and run as an unprivileged user, but no user namespace: `userNamespace.enable` is refused with `pods`.
  - Their volumes stay on the node, in the container. A workspace is made again after a move.
- **One allocation.** The database, its daily copies and the task artifacts are `/var/lib/autocraft`, the app's dataset. The caches (checkouts, diffs, the embedding model) stay in the container and are made again after a move.
- **Backups.** No dump: the database is SQLite. The backup runs `autocraft-backup` in the container first, which writes a consistent copy into the dataset, then snapshots the dataset (`backup.localSnapshot`). The rehearsal checks that a copy came back.
- **No preview.** A preview's database is a clone of the app's, and its processes would act on GitHub as the same App, so `preview.slots` is refused.
- **Sizing.** 2000 MHz and 4 GiB: three Node processes and the local embedding model. 60 s stops: the runner and the periodic process each get 30 s to end their work.
- **Releases.** The server migrates its database at start, forward only, and every node builds it on each bump of the input. So `autocraft-nix` is out of Dependabot's `nix` group with `rakazo-nix` (`.github/dependabot.yml`), and the same holds for a site that follows it: see [Rakazo](#rakazo)'s Releases.
- **Repo status page (optional).** `repoStatus` adds [Craft Repo Status](https://github.com/storytold/craft-repo-status-app) to the same container. It is a read-only page of the repos' releases, downloads, urgent issues and open PRs, each PR graded by CI, reviews, mergeability and CodeRabbit:

  ```nix
  autocraft.repoStatus = {
    hostname = "status.example.com";
    categories."example-org/one" = "library";   # the Type column; others show —
    # repos = trackedRepos, firstPartyOwners = [ homeOwner ], intervalMinutes = 60
  };
  ```

  autocraft-nix's `services.craft-repo-status` fetches hourly and nginx serves the page on the container's loopback (`http://127.0.0.1:3006`). The page has no sign-in and shows private repos' issue and PR titles. So its hostname is in `tunnel.accessProtected`: **create a Cloudflare Access application for it before the tunnel serves it**, and alerting leaves it out of its probes. The fetch uses its own token, asked for by a third shared generator, `<name>-repo-status`. Use a fine-grained token with read-only Contents, Issues, Pull requests and Metadata on the repos. Each run costs about 11 GraphQL points per repo from that token's owner's 5000 an hour. The page's cache is not state: after a move it fetches again.

## Mail

The `stalwart` kind is a mail server. With `delivery = "relay"`, the default, it opens no port, like any other app: mail comes in and goes out through Cloudflare. With `delivery = "direct"` it is an ordinary mail server on public addresses of its own ([below](#mail-without-a-relay)).

```nix
# apps/mail.nix
{ ... }:
{
  stalwart = {
    hostname = "mail.example.com";
    domains = [ "example.com" ];
    plan = [
      {
        "@type" = "upsert";
        object = "Account";
        matchOn = [ "name" "domainId" ];
        value.alice = {
          "@type" = "User";
          name = "alice";
          domainId = "#domain0";
          credentials."0" = { "@type" = "Password"; secret = "$6$..."; };
        };
      }
    ];
  };
  tunnel.id = "...";
}
```

- **In.** The domains' MX is Cloudflare Email Routing, routed to the [Cloudflare email relay](https://docs.avunu.net/cloudflare-email/). The relay stores each message and pushes it, signed, to `https://<hostname>/inbound/<relay-key>`. In the container, [cloudflare-email-lmtp](https://docs.avunu.net/cloudflare-email/docs/adapters/mail-servers/) checks the signature and hands the message to Stalwart over LMTP on loopback. Give the relay's tenant `"platform": "lmtp"`, the app's domains, that inbound URL, and the app's `relay-secret` as its secret: `avc secrets reveal <app>/relay-key` and `avc secrets reveal <app>/relay-secret` print them.
- **Out.** Mail for any domain that is not local goes to `smtp.mx.cloudflare.net:465` with the API token the app's `<app>-email` generator asks for (Email Sending: Edit). Cloudflare signs it, so Stalwart signs nothing. Each domain has to be onboarded for Email Sending, and Cloudflare's daily quota and 50 recipients per message apply.
- **Clients.** The web UI, JMAP, CalDAV and CardDAV are on the tunnel at `hostname`. IMAP and SMTP submission are not, because a tunnel carries HTTP only. `delivery = "direct"` opens them.
- **Settings.** Stalwart 1.x keeps its settings in its own database. Before each start the guest brings the server up in recovery mode on loopback, runs `stalwart-cli apply` with the plan, and restarts it normally. The plan holds the kind's own operations (the domains, the LMTP and HTTP listeners, the routes, no DKIM signing, no SMTP AUTH on the loopback LMTP listener, the web UI from the bundle nixpkgs pairs with the package rather than GitHub's latest) followed by `plan`. `upsert` matches objects by name, so applying a plan twice changes nothing, and nothing is ever deleted: to remove an object, add a `destroy` to the plan. Anything in `plan` ends up in the Nix store, so give account passwords as crypt hashes. The server reads its secrets from files each time it uses them. `admin` with the app's `admin-password` is the break-glass administrator, and the account the plan is applied with.
- **State.** The RocksDB (mail, accounts, settings) and the receiver's record of what it delivered live in the app's dataset, and are snapshotted. A node's death loses at most the replication interval. Anything the relay pushed in that interval is still in its bucket, and the relay's ops API can push it again.

### Mail without a relay

```nix
  stalwart = {
    hostname = "mail.example.com";
    domains = [ "example.com" ];
    delivery = "direct";
  };
  network = {
    publicIPv4 = "203.0.113.1";      # from a block of topology.publicBlocks
    publicIPv6 = "2001:db8:e::5";    # optional
    hostOctet = 5;
  };
```

- **Ports.** 25, 465 (submission) and 993 (IMAP), and 80 and 443 for the web UI, JMAP and Let's Encrypt, on the app's [public addresses](../architecture.md#an-apps-public-addresses). No tunnel, and no Cloudflare in the path. Nothing is relayed without a sign-in.
- **Out** goes to each domain's own MX, from the app's address, signed with DKIM. It never leaves from a node's address: while no node holds the app's, it waits in the queue.
- **Certificate.** Let's Encrypt's, over port 80, for the host name and each domain's MTA-STS name. A renewal restarts Stalwart, for a few seconds.
- **DNS**, made by `avc cloud apply` where Cloudflare has the zone ([DNS](../operations/providers.md#dns)); elsewhere, copy the values from the app's evaluated `dns` option:

  | Record | For |
  | --- | --- |
  | A, AAAA, and the reverse name at OVH | the host name |
  | MX | each domain |
  | SPF | each domain (the app's addresses, `direct.spfInclude`, and nobody else), and the host name |
  | DKIM | each domain, under the selector `cluster`; the key is a generated secret |
  | DMARC | each domain, `direct.dmarcPolicy` |
  | MTA-STS and TLS reporting | each domain, `direct.mtaSts` |
  | SRV | mail clients that look for their settings |
  | CAA | the host name: Let's Encrypt only |

- **First start.** `avc secrets provision` makes the DKIM keys, and evaluation refuses the app until they are committed. Then deploy, then `avc cloud apply`. If the domain has mail elsewhere, its records stay as they are until `cloud.cloudflare.adopt` names them.
- **Before you move a domain**, check that the provider lets the address send on port 25, and that the address is on no blocklist. A new address has no reputation: start with little mail.

`checks.stalwart-direct` runs it against another mail server, a DNS server and a certificate authority: the certificate issued, mail in, relaying refused, and the DKIM signature on mail out verified.

`checks.stalwart` checks the wiring. `checks.stalwart-vm` runs the guest on a real Stalwart: the plan is applied and accepted, re-applying it creates nothing, and a relay push through the tunnel's socket lands in a mailbox.

## Telephones

The `asterisk` kind is the organisation's telephone system. Its users are the directory's: one who declares an extension has a telephone.

```nix
# apps/idm.nix: in the sambaDc app
server.users.alice = {
  ipPhone = "101";                    # the extension, and the voicemail box
  telephoneNumber = "+15555550101";   # optional: a number of the trunk's, and the caller ID
};

# apps/pbx.nix
{ ... }:
{
  asterisk = {
    hostname = "pbx.example.com";
    acmeEmail = "postmaster@example.com";
    trunk = {
      host = "example.pstn.twilio.com";
      username = "example";
      inboundAddresses = [ "203.0.113.16/30" ];   # as the provider publishes them
      callerId = "+15555550100";
    };
    ringGroups."100" = {
      members = [ "alice" "bob" ];
      number = "+15555550100";
      voicemail = "101";
    };
    record = "external";              # or "none" (the default), "all"
  };
  oidc.idp = "idm";
  network = { publicIPv4 = "203.0.113.2"; hostOctet = 6; };
}
```

- **Signing in.** SIP signs in with a password, and the directory's users have none. So each gets one that is only for their telephone, made by `avc secrets provision`. The user reads it at `https://<hostname>/`, after signing in with authentik, and types it with the other settings into any softphone that does SIP over TLS with SRTP (SDES). A user who is `disabled` or loses the extension loses the telephone with that deploy. Up to five telephones of one user ring together.
- **The trunk** is any provider's SIP trunk: Twilio Elastic SIP Trunking, Telnyx and most others, over TLS with SRTP unless `transport` and `srtp` say otherwise. Calls in are taken from `inboundAddresses` only. Register each number's street address with the provider for emergency calls.
- **Dialling.** Extensions, national numbers, `emergencyNumbers`, and `*97` for one's own voicemail. Numbers abroad only with `international`: they are what a stolen password is used for, and country code 1 includes the Caribbean, so set limits at the provider as well. `dialplan` adds lines of `extensions.conf`, for the modules `asterisk-guest.nix` loads.
- **The API**, for an ERP: `https://<hostname>/api/`, read-only, with the header `Authorization: Bearer <token>` (`avc secrets reveal <app>/api-token`). A directory is listed as JSON.

  | Path | What |
  | --- | --- |
  | `/api/voicemail/<extension>/INBOX/` | `msgNNNN.wav`, and `msgNNNN.txt` with the caller, the time (`origtime`) and the length |
  | `/api/recordings/<yyyy>/<mm>/<dd>/` | `<call id>.wav` |
  | `/api/calls/calls.csv` | A line per finished call: call id, start, answer, end, from, to, caller ID, channel, destination channel, outcome, seconds, seconds talked, recording |

- **Recording.** Whether the people on a call must be told is a matter of law, and nothing here tells them. Nothing deletes recordings either.
- **State.** Voicemail, recordings, the call log and where each telephone is, in the app's dataset. A move, or a deploy that changes the app (a new extension is one), ends the calls in progress.

`checks.asterisk` checks the wiring. `checks.asterisk-vm` makes the calls, with softphones and a stand-in for the provider. No call over a real provider's trunk is part of any check.

## Passwords

The `vaultwarden` kind is a password manager for the directory's users, for the Bitwarden apps and browser extensions.

```nix
# apps/vault.nix
{ ... }:
{
  vaultwarden.hostname = "vault.example.com";
  oidc = {
    idp = "idm";
    allowGroups = [ "staff" ];   # optional
  };
}
```

- **Accounts.** Signing in through authentik is the only way in, and the first sign-in makes the account, by the user's email address in the directory. So each user needs `mail`. Nobody can register otherwise.
- **The master password stays.** The vault is encrypted with a key made from it, which the server never has, so each user chooses one at the first sign-in and types it to open the vault. Nobody can reset it. Keep what the organisation must not lose in a collection that more than one person can open.
- **Leaving.** A user disabled in the directory can't sign in again. What a client has already downloaded is still on it, and the vault stays on the server.
- **Settings.** `config` is nixpkgs' `services.vaultwarden.config`, such as `SMTP_HOST` for invitations by email. There is no `/admin` page: what it saves would override these.

`checks.vaultwarden` checks the wiring, and starts the server with it: registering and signing in with a password are refused.

## Development data

A developer gets the production database as it is now, without anyone's real data in it, by signing in: no key, no S3 credential, no access to a node. Two settings do it. The service, once per site:

```nix
# apps/dev-data.nix
{ ... }:
{
  devDataServer = {
    hostname = "dev-data.example.com";
    oidc.issuer = "https://id.example.com/realms/staff";
  };
}
```

Any OpenID Connect provider will do that has a discovery document and puts the user's groups in the ID token. Register a confidential client there with the redirect URI `https://dev-data.example.com/callback`. Its id is the app's name, or `oidc.clientId`, and `avc secrets provision` asks for its secret (`<app>-oidc/secret`). Where the groups are in another claim than `groups`, or need a scope of their own, set `oidc.groupsClaim` and `oidc.scopes`. A site that runs its own provider with the `sambaDc` kind sets the app's `oidc.idp` to that app instead of an issuer, and the client and its secret are made for it.

And on each app whose data its developers may have, who they are:

```nix
devData.groups = [ "dev-shop" "dev-shop-external" ];
```

In the project's dev shell, `odoo db pull` does the rest (odoo-nix's `odoo-nix.devData.url`, and `.project`, which is the app's name here), or `bench pull` (frappe-nix's `frappe-nix.devData`, the same two).

- **How a copy is made.** When a developer asks for one, on the node the service is on. Every node has each app's state, and a snapshot of it from the last minute or two ([Where an app runs](../architecture.md#where-an-app-runs)). The node clones the newest, which copies nothing, starts a throwaway server on the clone, PostgreSQL or MariaDB as the app has it, runs the app's sanitizer there and stores the dump. The app's own server has no part in it. It takes as long as the sanitizer and the dump do; the developer's command waits. Copies are shared: whoever asks while one is made, or within 15 minutes of it, gets that one.
- **What the sanitizer can reach.** The clone of the database's files, and nothing else: it runs as a user of its own with no network, no secret and no view of the node, since it is the app's code over real data. Odoo's is `odoo neutralize` and then `odoo db sanitize`, by the rules in the project's modules. The rules need odoo-nix 4.3 or later, which this library's is; a project that does not follow `cluster/odoo-nix` brings its own. Frappe's is frappe-nix's `frappe-sanitize-copy`, which does both in one transaction, by its own rules and each app's `sanitize.toml`; a project that brings its own frappe-nix needs one that has it. If an app's `module` renames the site's database, set `devData.database` to match. Only the `odoo` and `frappe` kinds have a sanitizer; `devData.groups` on another is refused.
- **When it refuses.** The sanitizer fails if a real value is left in what the rules keep. Nothing is uploaded, the copies from before stay, the developer is told that it failed, and `dev-data-copy-<app>` is left failed on the node the service is on (`UnitFailed`). `journalctl -u dev-data-copy-<app>` there names the column, not the value. `systemctl start dev-data-copy-<app>` makes a copy by hand, on any node.
- **What it needs of the node.** Room on the state pool for what the sanitizer writes, up to four times the app's data and 4 GiB, until the copy is made. The clone, `<pool>/dev-data/<app>`, is destroyed however it ends.
- **Where it is.** In the bucket `<prefix>-dev-data`, one folder per app, 14 days, encrypted with age to `dev-data-key`, whose identity is given to the service alone. `avc cloud apply` makes the bucket and its key pair.
- **Who gets it.** The service reads the groups in the ID token: a member of any of `devData.groups` may download that app's copies. Someone taken out of the group is refused at their next sign-in, and a session they already have ends within 15 minutes, or 15 minutes after the one copy it is waiting for is made. Each download is in the app's log with the user, the app and the copy.
- **Developers from outside** need an account at the provider and a place in one of the groups, and nothing else. If the provider copies its groups from a directory, make outsiders a group of their own at the provider (`dev-shop-external`): a copied group has the directory's members and no others. With `oidc.idp`, leave `oidc.allowGroups` empty for the same reason: it can name only the directory's groups, and would lock them out.
- **Turning it off.** Without `devData.groups` no copy is made, and nothing deletes the last ones: `rclone delete` the app's folder.

`checks.dev-data` checks the wiring. `checks.dev-data-vm` asks for copies of running apps in a VM with the service's own code, tries the sandbox from inside, and reads what comes back.

## GitHub runners

A site's merge gate needs a runner with KVM, a warm Nix store and enough memory to evaluate a node. The nodes have all three. `githubRunner` puts a runner on the cluster, for one repository:

```nix
# apps/ci-runner.nix
{ ... }: {
  githubRunner.repository = "acme/cluster";
}
```

1. Make a fine-grained GitHub token on that repository alone, with read and write **Administration**, which is what registering a runner takes. Such a token can also change the repository's settings and expires, so note the date. `avc secrets provision` asks for it.
2. Deploy. The runner appears in the repository's settings, under Actions, Runners.
3. Set the repository variable `CI_RUNS_ON` to `["self-hosted", "cluster"]`. The template's workflows then use it.

- **If the cluster is down,** nothing passes its gate, the fix included. Delete `CI_RUNS_ON` to go back to the runners you had, or use `avc deploy break-glass`.
- **What it may use.** A job evaluates in the app's container, under `resources.memoryMB` (24 GiB: one node of a site with 60 apps takes about 21). It builds through the node's Nix daemon, whose builds share `builds.memoryMB` (16 GiB) and a fifth of an app's CPU weight. The node's own deploys do not use the daemon and are not slowed.
- **More at once.** `nomad.count = 2` runs it on two nodes. Nomad sets aside only 4 GiB for each (`resources.reserveMB`), so that a runner never keeps an app from moving to a node. The rest is memory the node has free at the time. If a node runs out, the kernel kills the job first.
- **What a job can reach.** It runs as a user of its own with no capability, the daemon does not trust it, and it cannot read the token. It still runs beside production ([Residual risks](../security/residual-risks.md)): only name a repository whose writers may deploy the site anyway, and never a public one.

## The directory

The `sambaDc` kind is the site's directory: a Samba Active Directory domain controller for Kerberos and LDAP, and, with `authentik.enable`, [authentik](https://goauthentik.io) for web sign-in and as the OpenID Connect provider for the other apps. Both come from [samba-nix](https://github.com/Avunu/samba-nix)'s NixOS modules, so a deploy upgrades them like any other app, and the container needs no capability beyond nspawn's own.

```nix
# apps/idm.nix
{ ... }:
{
  sambaDc = {
    realm = "AD.EXAMPLE.COM";
    netbiosName = "EXAMPLE";
    privateIp4 = "10.21.0.10";
    upnSuffix = "example.com"; # alice signs in as alice@example.com
    server = {
      groups.staff = { gidNumber = 10100; members = [ "alice" ]; };
      users.alice = { mail = "alice@example.com"; uidNumber = 10001; gidNumber = 10100; };
    };
    pkinit = {
      enable = true;
      cards.alice = 12345678; # her YubiKey's serial number
    };
    authentik = {
      enable = true;
      hostname = "auth.example.com";
    };
  };
  tunnel.id = "...";
}
```

- **Reaching it.** Kerberos (88) and LDAPS (636) are on `privateIp4`, from `topology.privateServices`, on a dummy interface inside the container, and Samba binds to it alone. Cloudflare routes that address to the app's tunnel for WARP clients (`avc cloud apply` makes the route), and cloudflared reaches it over loopback, so the container's firewall opens nothing. WARP clients resolve the DC's name, `<hostName>.<realm in lower case>` (`dc1.ad.example.com` above), to that address through a Gateway DNS override.
- **Its certificate.** LDAPS presents a certificate from the app's own CA, made once by the `<app>-tls` generator: the CA for 20 years, the DC's certificate for 10, naming the DC and its address. It is made again when either changes. Clients trust `ca.pem`, which is public: `avc secrets reveal <app>-tls/ca.pem`.
- **The directory.** `server` is the rest of samba-nix's `services.samba-dc.server` ([its options](https://github.com/Avunu/samba-nix/blob/main/docs/options.md)): users, groups, password policy, join right. The domain and PKINIT are the kind's. The DC's reconciler makes the directory match it at every start. Without `pkinit`, a declared user gets no password from it: set one with `nixos-container run <app> -- samba-tool user setpassword <login>`. The Administrator's password is `<app>/admin-password`, read when the domain is first provisioned.
- **Sign-in names.** With `upnSuffix`, usually the domain of the users' email addresses, each user is `<login>@<upnSuffix>`: their UPN in the directory, the name on their card, and their username in authentik and in what it tells apps (`preferred_username`). The realm stays `realm`. `kinit --enterprise alice@example.com` (Heimdal; `kinit -E` with MIT) asks by that name, and `kinit alice` still works.
- **Smart cards.** With `pkinit.enable`, every declared user signs in with a YubiKey, and nothing else: no user has a password, and `pkinit.cards` names each user's card by its serial number. The app has a card CA of its own (`<app>-pkinit-ca`, RSA-4096, 20 years), whose key is the operators' secret and on no node, and a KDC certificate from it (`<app>-pkinit-kdc`, 10 years). A card's certificate, `<app>-card-<login>`, is public, and is made with the card plugged in:

  ```sh
  avc idp enrol <app> <login>          # a new card
  avc idp enrol <app> <login> --renew  # the same key, signed again before it expires
  ```

  That makes an RSA-4096 key on the card, in PIV slot 9a, which needs the PIN once a session and a touch, and reads the card's attestation of it. The CA signs only a key that attestation proves the declared card made itself: it chains to Yubico's PIV attestation roots, names the card's serial, is for the signing request's key and requires a PIN ([`pki.py`](../../modules/kinds/samba-dc/pki.py)). A key imported onto a card, or kept anywhere else, is refused. Only slot 9a changes: a YubiKey that also holds an operator's age identity (a retired slot) or FIDO2 credentials keeps them. The certificate is valid for `pkinit.cardDays` (5 years). Firmware 5.7 or later.
- **A lost card.** Put the new card's serial in `pkinit.cards.<login>` and enrol it. The new certificate replaces the old one in the user's `altSecurityIdentities`, which pins one certificate by issuer and serial, so the old card maps to nobody from the moment that deploys, and the user keeps the same account, groups and authentik user. Until a new card is there, `server.users.<login>.disabled = true` shuts them out. Machines trust the card CA, `secrets/shared/<app>-pkinit-ca/ca.pem`, as the KDC's anchor (samba-nix's `nixosModules.client`).
- **authentik.** At `authentik.hostname` on the app's tunnel, not behind Cloudflare Access, because apps call it back. It syncs the declared users and groups over LDAPS, checked against the app's CA. It signs users in with a Kerberos ticket (a WARP client's browser), a passkey, or a password for its own accounts. `akadmin` is its administrator, with the password `<app>-authentik/admin-password`. Every app with `oidc.idp = "<app>"` is an application there: the client id is that app's name, the secret `<app>-oidc-<client>/secret`, which both mount, and groups come in the `profile` scope. `oidc.allowGroups` on that app limits it to members of those groups. A new client's secret reaches authentik at the directory's next restart (`nomad job restart app-<app>`).
- **State and backups.** Samba's state, samba-tool's nightly offline backup of it, and authentik's PostgreSQL and media are in the app's dataset. The backup dumps authentik's database, and reads the rest from a ZFS snapshot. The weekly rehearsal checks the restored `sam.ldb` and that the newest samba-tool backup holds one.
- **Health.** Every node checks the DCs it runs every 15 minutes: the DC's KDC and LDAP server are running, and authentik answers ready. `SambaDCDown`, `AuthentikDown`, `SambaDCHealthStale` and `SambaDCHealthNeverRan` alert on it.

`checks.samba-dc` checks the wiring. `checks.samba-dc-container` runs the fixture's directory in a NixOS container: the domain provisions under nspawn, the Administrator gets a ticket and LDAPS presents a certificate valid for the DC's name, the user has her UPN, her card's certificate (signed for a stand-in card's attested key, under a test attestation root in place of Yubico's) maps to her and gets her a ticket by her login and by her email address, authentik syncs the declared user and group and has Grafana's application, the health check and the backup's export work from the host, and a restart keeps the provisioned domain. Not tested: a real YubiKey, which `avc idp enrol` drives with `ykman`.

## Several Odoo databases

One `odoo` app can serve several separate databases from its one codebase, at its one hostname: each with its own users, modules, data and filestore, chosen on the sign-in screen ([odoo-nix](https://github.com/Avunu/odoo-nix/blob/main/docs/production/multiple-databases.md) says what they share).

```json
{
  "source": { "url": "git+https://github.com/OWNER/odoo-group.git?ref=main&submodules=1" },
  "odoo": {
    "hostname": "erp.group.example",
    "databases": {
      "acme": {},
      "globex": { "modules": ["sale_management", "crm"] }
    }
  },
  "tunnel": { "id": "00000000-0000-4000-8000-000000000000" }
}
```

- **Declare to provision.** A new name is created on the next deploy, with `base` and its `modules`. Its `admin` password is the app's generated `<app>-initial` secret: run `avc secrets provision` when the app first takes `databases`, and change the password after signing in.
- **Removing a name** stops serving it. The database stays in the app's PostgreSQL, and in its backups, until you drop it.
- **Instead of `dbName`.** An app that has one database keeps it by listing its name, and adds others beside it.
- **Deploys** migrate all of them or none: one failure restores the rest, and the app goes back to the version it ran.
- **Backups** already take every database in the container, each to its own dump.
- **Previews** neutralize every database in their copy.
- **Development copies** ([Development data](#development-data)) are of one database, so `devData.groups` is refused beside `databases`.
- **The database manager** stays off the public side: only the selector is served.
- **Browser tests** have to open `/web/login?db=<name>`.
- **Size** `workers` and `resources` for all of them together.

## Browser tests

An app whose project keeps a Playwright suite can run its `@prod` tests on a timer, inside its own container ([modules/app-e2e.nix](../../modules/app-e2e.nix)). Today only the `odoo` kind supports it: odoo-nix's `services.odoo-nix.e2e` runs the suite, and its [browser tests guide](https://github.com/Avunu/odoo-nix/blob/main/docs/development/browser-tests.md) covers the project side.

```nix
# apps/shop.nix
{ inputs, ... }:
{
  odoo = { … };
  e2e = {
    enable = true;
    package = inputs.my-odoo-project.packages.x86_64-linux.e2e;
    # schedule = "*:0/30"; grep = "@prod"; block = [ "analytics.example" ];
  };
  resources.memoryMB = 4096 + 768; # Chromium, during a run
}
```

- **Nothing goes through the tunnel.** The suite opens `https://<hostname>`. The browser and the test process resolve that name to a TLS listener on the container's own loopback (its network is private, so each app has its own `127.0.0.1:443`). That listener serves the same nginx locations as the tunnel's socket. Redirects, Secure cookies and the app's idea of its own URL are therefore production's, and Cloudflare sees no request.
- **The sign-in.** `<app>-e2e/env` is a prompted secret, mounted at `/run/secrets/e2e-env`. It holds `VAR=value` lines for the user the tests sign in as: for odoo-nix, `E2E_SYNTHETIC_LOGIN`, `E2E_SYNTHETIC_PASSWORD` and `E2E_SYNTHETIC_TOTP`. Make that user in the app with the least role the tests need, give it an authenticator app, and run `avc secrets set <app>-e2e/env` before the deploy. `secret = false` runs without one.
- **The results.** Each run writes metrics in the container. Every minute the node copies them to node_exporter as `cluster_e2e_last_run_success`, `cluster_e2e_last_run_timestamp_seconds`, `cluster_e2e_last_run_duration_seconds` and `cluster_e2e_tests`, each with an `app` label, only from the node the app runs on. `E2EFailing` (critical) fires after `failingFor` (35 minutes by default: two failed runs in a row at the default schedule). `E2EStale` fires after `staleAfter` seconds without a run, and `E2ENeverRan` if the app has never reported. The **Browser Tests** Grafana dashboard shows each app's last run, pass/fail over time and the runs' journal lines.
- **A failure, in detail.** The journal (`nixos-container run <app> -- journalctl -u e2e-<app>`) names the test, the step and the assertion. A failed run's HTML report and traces are kept in the container for seven days. `cluster-e2e-report <app>`, on the node running the app, copies the latest one out: open it with `npx playwright show-report <dir>/latest-failure/playwright-report`, or a `trace.zip` at trace.playwright.dev.
- **Previews.** A preview slot copies the option, but not the schedule, the secret or the alerts.

`checks.app-e2e` checks the wiring and the metrics copy. odoo-nix's `nginx` VM test runs a suite through the loopback listener.

## Adding an app

1. Add its flake input if it has one.
2. Write `apps/<name>.nix`, `git add` it, and run `avc secrets provision` for the kind's generated secrets: it generates them, rekeys them for the nodes and ships the lot. Nomad starts the app. With no `tunnel.id` it has no ingress yet.
3. Wire the tunnel:
   ```sh
   cloudflared tunnel create <name>
   # set tunnel.id in the file and `git add` it; the secret exists once the id is set
   avc secrets set <name>-cf/cloudflared ~/.cloudflared/<id>.json
   cloudflared tunnel route dns <name> <hostname>
   ```
4. `avc secrets set` ships the id and the credentials together, and the deploy restarts the app on the node that runs it, because the credentials are a new bind mount ([How a container runs](../architecture.md#how-a-container-runs), item 9). With `topology.cloud`, `avc cloud apply` does steps 3 and 4.

Odoo and Frappe databases are not initialised for you. Restore or create one after the first start. Deploys then migrate it.
