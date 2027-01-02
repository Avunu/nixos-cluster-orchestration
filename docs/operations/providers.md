---
title: "Providers"
description: "What OpenTofu makes at OVH, MinIO and Cloudflare from the topology, and how avc cloud runs it."
order: 4
---

# Providers

What the site needs from OVH, a MinIO server and Cloudflare is made by [OpenTofu](https://opentofu.org), from a configuration nobody writes: `lib/cloud.nix` derives it from the topology and the apps, as the flake's `cloud` output. `avc cloud` runs it on your machine. No node holds a provider's API credentials or runs OpenTofu.

```sh
avc cloud plan                 # what would change; nothing done
avc cloud apply                # done, written back, and shipped as a pull request
avc cloud apply --destroy <address>[,<address>]
avc cloud tofu "state list"    # OpenTofu itself, same configuration, state and credentials
```

| Provider | What is made | From |
| --- | --- | --- |
| OVH | A bucket, a user of its own, that user's S3 key pair, and a policy that reaches that bucket and no other | `objectStorage.juicefsBucket`; one for each app with `juicefsPaths`; `backup.state.target.bucket` when it is on the same endpoint |
| OVH | The same for each binary cache's bucket, unversioned | each of a `niks3` app's `caches`, its `bucket` |
| OVH | The same for the WordPress sites' media mirror (versioned) and dev-restore bucket, one each for the fleet | an app of kind `wordpress` with `media.backup`, or `devRestore` |
| OVH | Versioning on the state backup's and the media mirror's buckets, and hidden versions expired after `noncurrentDays` | `backup.state.target.bucket`; the media mirror |
| MinIO | The nightly backup's bucket, versioned, with hidden versions expired after `cloud.minio.noncurrentDays` (the server removes abandoned uploads itself); a user of its own, which is the nodes' key pair; a policy that reaches that bucket and no other, attached to it | `backup.target.bucket` when the target is on `cloud.minio.endpoint` |
| MinIO | The same for the state backup's bucket | `backup.state.target.bucket` when it is on that server too |
| Cloudflare | A tunnel per app, locally configured | every app with a hostname whose `tunnel.accountId` is unset or `cloud.cloudflare.accountId` |
| Cloudflare | A proxied CNAME per hostname, to the app's tunnel | hostnames in a zone of `cloud.cloudflare.zones` |
| Cloudflare | An A and an AAAA record, not proxied, per name on an app's public addresses | `network.publicHostnames`, in a zone of `cloud.cloudflare.zones` |
| Cloudflare | What an app or its kind needs beside them, such as a mail server's MX, SPF, DKIM and DMARC | the app's `dns`, in the same zones |
| Cloudflare | The site's own records | `cloud.cloudflare.records` |
| OVH | The reverse name of an app's public address: the first of its `publicHostnames` | `publicBlocks.<name>.ovhBlock` |
| Cloudflare | The private route to a Samba DC's address | `sambaDc.privateIp4` |
| Cloudflare | The audit trail's R2 bucket, with a lock rule | `cloud.cloudflare.auditBucket` |

No user may delete an object version, so on the versioned bucket a node that is taken over can hide backups and not destroy them. On the MinIO server the users' policy names exactly what restic needs, on the bucket's bare ARN and on its objects (`arn:aws:s3:::<bucket>` and `<bucket>/*`, which Silo requires for a bucket-level action): get, put and delete an object, list the bucket, its uploads and an upload's parts, find the bucket's location, abort an upload. Not `s3:DeleteObjectVersion`, and nothing that changes the bucket's versioning, lifecycle or policy (`checks.cloud`, `checks.cloud-accounts`, `checks.cloud-minio`).

**The MinIO server needs an admin account, and only you hold it.** OpenTofu makes users and policies through the server's admin API, so `cloud-minio` is an account with `consoleAdmin` (or a policy as wide), the server's root user or one you made for this. It is an operator secret like the others here: on no node. One without admin rights fails the plan at once, at `data.minio_iam_users.admin_rights` (Access Denied), before anything is made, and `avc cloud plan` says which secret to fix. Each bucket's user is named for the site and the bucket, `<site>-backup` and `<site>-state-backup`; MinIO's user is a key pair itself (its name is the access key), and its secret is made once and kept in the state: a later plan does not change it.

**What comes back goes where the site reads it.** An S3 key pair into its var (`ovh-s3`, `<app>-jfs-s3`, `backup-target`, `backup-state-target`, `cache-<cache>-s3`), written only when it differs. A new tunnel's id into `apps/<app>.json`, which merges with the app's `.nix`, and its credentials file into the app's `<app>-cf/cloudflared`. So a new app with a hostname needs no `cloudflared tunnel create` and no `tunnel.id`: `avc cloud apply` makes the tunnel and writes both. The apply ends in the same pull request every change does.

**A tunnel made by hand is adopted.** An app that already has a `tunnel.id` gets an import of it, and its secret and its name stay as they are. A DNS record made by hand is under [DNS](#dns). An OVH bucket that exists already is adopted without asking: the provider lists the project's buckets in `cloud.ovh.region` at every plan, and one it lists is imported, its encryption, owner and tags (and an unversioned bucket's versioning) taken as they are. A user and key pair are made for it as for any bucket; one made by hand is then yours to remove once the new pair is deployed. The backup bucket on a MinIO server that exists already, empty or not, is adopted the same way, once, before the first apply: `avc cloud tofu "import minio_s3_bucket.backup <bucket>"` (`state_backup` for the state backup's). Its objects stay; the apply turns versioning on and sets the lifecycle, which replace what the bucket had. There is no `import` block for it, because one fails every plan where the bucket does not exist yet. Do not import a user made by hand: its secret is not something OpenTofu can read back, so there would be no key to write. Remove it, or leave it, and let the apply make `<site>-backup`.

## The shared Workers

Two Cloudflare Workers serve all the apps: the [email relay](https://github.com/Avunu/email-relay-worker), which sends their mail, and the [sign-in service](https://github.com/Avunu/jwt-auth-worker). Their code is pinned in the library (`workers/email-relay`, `workers/jwt-auth`), and avc deploys them with wrangler:

```nix
# topology.nix
cloud.workers = {
  accountId = "…";                          # the account they run in
  emailRelay.hostname = "email-relay.example.com";
  signIn = {
    hostname = "auth.example.com";
    from = "login@example.com";
    turnstileSiteKey = "0x…";               # of a Turnstile widget for that hostname
  };
};

# apps/shop.nix
mail.from = "shop@example.com";
signIn.displayName = "The Shop";
```

```sh
avc secrets provision      # makes shop-email-relay
avc workers plan           # what would change; nothing done
avc workers deploy         # asks, then does it
```

`mail.from` makes one secret, and it goes to both sides: the app reads it in its container, and the deploy gives it to the relay with a row that lets the app send from that domain and no other. Take the line out, and the next deploy takes the row and the secret away. `signIn` does the same for the sign-in service's list, which needs no secret. `avc cloud plan` and `apply` end with the Workers, so there is one command for everything.

A deploy makes the bucket and the database if they are not there, switches on Email Sending for the domains the apps send from (and prints the DNS records Cloudflare wants for a new one), migrates the sign-in database before its new code, and uploads. Each carries a tag made from all that is in it, so a Worker is deployed again only when something differs.

- **The domain must be in the Workers' account.** Cloudflare lets a Worker send only from domains of its own account. A client whose domains are in the client's own account has Workers there ([below](#workers-in-a-clients-account)).
- **Who is no app here** goes in `emailRelay.tenants` and `signIn.tenants`, written as the Workers' READMEs have it. The relay's secret for such a row is set by hand (`wrangler secret put TENANT_<SLUG>`), and avc leaves it alone.
- **Odoo and Frappe** keep the relay's address and secret in their own database, so for them the app's side is entered once by hand: `https://<hostname>/send/<app>` and the value of `<app>-email-relay/secret`. Mail they receive is set up as a row in `emailRelay.tenants`.

**A Worker that is already there is used, and one that is not is made.** One that avc has not deployed before is taken over with its data and its secrets. Before the first deploy:

1. Name it: `name`, and `bucket` or `database`, as they are now. avc checks this against the account. If the same Worker is there under another name, or keeps its data elsewhere than the topology says, or its hostname leads to some other Worker, nothing is deployed and avc prints the lines to write. The sign-in service also needs its own `migrations` list if it began on version 4, as its `wrangler.jsonc` has it.
2. Bring its whole list. For the relay avc checks: a tenant the Worker has a secret for, and the site does not name, stops the deploy until `--drop TENANT_<SLUG>` says it is meant. The sign-in service's list cannot be read back, so compare it yourself: a site left out can no longer sign in.
3. Switch off whatever deployed it before, such as Workers Builds, or the next push there puts the old list back.

`AUTH_SECRET`, `TURNSTILE_SECRET_KEY` and the sign-in providers' secrets are never changed on a Worker that has them. A new sign-in Worker gets an `AUTH_SECRET` of its own and avc asks for the Turnstile one.

The token, `cloudflare/provision-token`, needs Workers Scripts, D1, R2 and Email Sending write on the account, and Zone read and Workers Routes write on the zones of the two hostnames and the sending domains.

### Workers in a client's account

```nix
# topology.nix
cloud.workers.accounts.client = {
  accountId = "…";
  emailRelay = {
    hostname = "email-relay.client.example.com";
    bucket = null;                          # it only sends: no R2 needed in the account
  };
};

# apps/shop.nix
mail.from = "shop@client.example.com";
mail.account = "client";
```

Each account has its own Workers, lists and token: `avc secrets provision` asks for `cloudflare-client/provision-token`, with the permissions above (D1 only for a sign-in service, R2 only for a relay with a bucket). An account takes an `emailRelay`, a `signIn` or both, with the same settings as the topology's own, and an app picks with `mail.account` and `signIn.account`. What names none uses the topology's own, which `avc` calls `default`.

`avc workers plan` and `deploy` go over every account, and change nothing in any of them while one has something to refuse. `--account client` keeps to one. A tenant to cut off there is `--drop client/TENANT_<SLUG>`.

A relay stores the mail it receives in R2, so `bucket = null` is only for one that receives none: a row with `domains` does not evaluate with it.

## DNS

Every name an app has in a zone of `cloud.cloudflare.zones` is made here, so a new app needs nothing set by hand in the dashboard. A zone is usually older than the cluster, though, and a record in it may be what a live service somewhere else is found by. So each plan reads the zones and sorts what is already at the names it wants:

- **Ours** (its comment starts with the site's name): kept as the configuration says.
- **The same as ours would be**: imported, and nothing changes.
- **Anything else**: left alone, and none of that app's records are made, since an MX that points here beside an SPF that names the old server is worse than neither. The plan warns (`check.dns_in_use`) and names each. When the time comes, `cloud.cloudflare.adopt = [ "example.com MX" ]` lets ours replace that one, in place. Where there are several of a kind (a mail provider's five MX), delete the others by hand: OpenTofu destroys nothing it did not make.

So a mail server can be built, deployed and tested beside the one it replaces, and moving the domain is one line in the topology. A record that is independent of the rest, such as a DKIM key under a selector of the cluster's own, is made at once.

A name that goes from a tunnel to a public address (a mail server from `relay` to `direct`) goes from a CNAME to an A record. The two can't exist together, and Cloudflare may refuse the second while the first is still there: name the CNAME with `--destroy`, and apply again if the first apply stops there.

Reverse names are made only once the name leads to the address, as OVH refuses them before. The consumer key needs GET, POST, PUT and DELETE on `/ip/*` for them.

**A tunnel in another account is left alone.** An app whose `tunnel.accountId` names another Cloudflare account than `cloud.cloudflare.accountId` has its tunnel and its DNS records made there, outside OpenTofu: a client's zone in the client's own account, where a CNAME to `<id>.cfargotunnel.com` resolves only to a tunnel in that same account. `wordpress-nix edge provision` makes such a tunnel and prints its id and credentials, which go into the app's file and `<app>-cf/cloudflared` as for a tunnel made by hand. `avc cloud` makes no tunnel, import or record for the app, and names its hostnames as someone else's. None of them may be in a zone of `cloud.cloudflare.zones`, or the node fails to evaluate: two owners of one record would undo each other's changes (`checks.cloud-accounts`, `checks.container-tunnel`).

**Nothing is destroyed by accident.** Buckets and tunnels carry `prevent_destroy`, so a plan that would delete one fails in OpenTofu. Anything else a plan would delete or replace, `avc cloud apply` refuses until each address is named with `--destroy`. A replaced key pair is one a node is using: name it, apply, and let the ship reach the nodes.

**The buckets moved to the provider's new resource.** The OVH provider deprecated `ovh_cloud_project_storage` and `ovh_cloud_project_storage_object_bucket_lifecycle_configuration` (its API v1) for `ovh_cloud_storage_object_bucket` and `ovh_cloud_storage_object_bucket_lifecycle` (its API v2), and cannot move a resource from one type to the other. A site whose state holds the old ones moves on its next `avc cloud apply`, with nothing to do by hand, in one plan that changes only the state: each bucket is imported under its new address, each old address is forgotten (a `removed` block with `destroy = false`, which asks nothing of the provider), and each versioned bucket's lifecycle is made under its new type, which puts the same rule in place of itself. The users, key pairs and policies are not deprecated and do not move, so no key a node holds changes. The plan reads `N to import, L to create, 0 to update, F to forget, 0 to replace, 0 to delete`, where N is the buckets, L the versioned ones, and F the two together; avc shows each address. It refuses a plan that forgets a bucket and makes a new one of the same name instead of importing it, whatever `--destroy` names: that is a bucket the provider did not list, in another region than `cloud.ovh.region` or out of the consumer key's reach. Before that first apply, the consumer key needs the API v2 routes (below); one without them fails the plan with `This call has not been granted`, before anything is done (`checks.cloud` plans the move with the real provider against a stand-in for the OVH API).

**The state** is `cloud/terraform.tfstate` in your repository, committed with each apply. It holds every key the providers issued, so OpenTofu encrypts it (and every saved plan) with `cloud-state/passphrase`, enforced: without the passphrase it refuses to read the state, and it never writes one in the clear. Put the passphrase in the [offline kit](../security/encryption.md#the-offline-kit). Two operators applying at once would each commit a state; the pull request of the second conflicts, which is the lock.

**The providers are the ones Nix built.** avc's OpenTofu carries the OVH, MinIO (`aminueza/minio`), Cloudflare and random providers from the library's nixpkgs, and `tofu init` looks nowhere else and downloads nothing. So `cloud/.terraform.lock.hcl` is not kept: every run removes it before `init` writes it again, because a lock left by an earlier run names the versions of an earlier nixpkgs, and `init` would fail on them ("no longer available") once the library's nixpkgs moves. A provider changes when the library's nixpkgs does.

To turn it on: `cloud` in the topology; `avc secrets provision` for `cloud-state` (it leaves the key pairs `avc cloud apply` issues, such as `ovh-s3`, to that command while they are missing), and for `cloud-ovh` an API application of your own (`https://<endpoint>/createToken`, with GET, POST, PUT and DELETE on `/cloud/project/<project>/*` and on `/publicCloud/project/<project>/*`, the API v2 routes the buckets are made with; a rule names no API version, so `/publicCloud/...` covers `/v2/publicCloud/...`); for `cloud-minio` the server's admin account, as above; `cloudflare/provision-token` needs Cloudflare Tunnel, DNS and R2 write, and Zone read for a zone whose id is `null`. Then `avc cloud plan`.

Not made here: the cluster's own two Workers, `cluster-ci` and `cluster-watchdog` (`wrangler deploy`), API tokens, Access applications and their policies, a WordPress site's R2 bucket, tunnel, DNS and edge rules (`wordpress-nix media provision` and `edge provision`, in the site's zone's account), the nightly backup's target unless it is on a MinIO server of `cloud.minio` (it is meant to be elsewhere, and only there is it ours to make), and the servers themselves.
