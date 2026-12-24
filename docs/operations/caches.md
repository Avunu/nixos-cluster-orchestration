---
title: "Project caches"
description: "Binary caches for the nodes and the project flakes, served by one niks3 app."
order: 5
---

# Project caches

One app of kind `niks3` serves every binary cache of the site, each a [niks3](https://github.com/Mic92/niks3) server of its own, at one hostname on the app's tunnel. A cache per client, a cache per layer repository (odoo-nix, frappe-nix, wordpress-nix and the other `*-nix` ones), and the nodes' own:

```nix
# apps/cache.nix
{
  niks3 = {
    hostname = "cache.example.com";
    caches = {
      cluster = { };                                      # the nodes' (nodeCache)
      odoo-nix = {
        public = true;                                    # at https://cache.example.com/odoo-nix
        push = { repositories = [ "Avunu/odoo-nix" ]; events = [ "push" "schedule" ]; };
      };
      acme.push.ownerId = 1234567;                         # every repository of one GitHub owner
      shop.push.repositories = [ "Avunu/shop" "Avunu/shop-theme" ];
    };
  };
}
```

Then `avc cloud apply` (a bucket per cache and its key pair, and the app's tunnel as for any app) and `avc secrets provision` (`cache-<cache>-signing`, `-path`, `-admin`), which ships. After that, a cache is one command, and one more for its bucket:

```sh
avc cache new acme --owner-id 1234567                  # or --repository Avunu/shop,Avunu/shop-theme
avc cache new odoo-nix --repository Avunu/odoo-nix --schedule --public
avc cloud apply                                        # its bucket and cache-<cache>-s3
avc cache show acme --layers odoo-nix                  # the project's nixConfig
avc cache list
```

`avc cache new` writes the cache into the serving app's JSON (`apps/<app>.json`, which merges with its `.nix`), makes its key, path and admin token, and ships. A project then commits its cache, and the layers it builds on, in its flake, as `avc cache show` prints it:

```nix
nixConfig = {
  extra-substituters = [
    "https://cache.example.com/<cache-shop-path/path>"
    "https://cache.example.com/odoo-nix"
  ];
  extra-trusted-public-keys = [ "<cache-shop-signing/public>" "<cache-odoo-nix-signing/public>" ];
};
```

CI reads it with `accept-flake-config = true`; a developer answers Nix's question once. nix-devops's `nix-cache` action sets that for a job, and pushes: `push` (a file of store paths), `url` (the cache's) and `audience` (`avc cache show` prints it), in a job with `permissions: id-token: write`. Every repository commits its own cache's URL, so whoever can read the repository can read its cache. A public repository never commits a private cache's.

- **One hostname, a path per cache.** `https://<hostname>/<path>/` is the cache: a substituter for `GET` and `HEAD`, and niks3's API under `<path>/api/`. Anything else is 404: `/`, a wrong path, the bare path. The path, 128 random bits (`cache-<cache>-path`), is the credential a reader needs and the only one: anyone with a project's flake has its cache, which is the point. nginx logs no access, and the path is written into its configuration when the container starts, never into the store. Cloudflare sees the URLs, as it sees every request on a tunnel: keep its request logs off, or count it among the holders.
- **A public cache.** `public = true` serves a cache at `https://<hostname>/<cache>` as well: a fixed URL, for a public repository, whose flake would publish the random one anyway. Its random path keeps working, so a flake that named it before needs no change. Anyone can read it, and so can whoever finds the hostname; pushes still need a token its rule takes. The nodes' cache is refused it.
- **What a path does not protect.** A layer's path is in every flake that uses the layer, so it is as secret as the least private of them; layers hold builds of public sources. A NAR is read through a redirect to a presigned URL of the bucket (`readRedirectTtl`, an hour), which anyone holding it can use for that one object until it lapses, without the path.
- **Who may push.** A GitHub Actions workflow, with its job's OIDC token for the cache's audience (`https://<hostname>/<cache>`): from a repository in `push.repositories`, or any repository of the owner with the numeric id `push.ownerId`; from a ref in `push.refs` (`refs/heads/main`); on an event in `push.events` (`push`). All three, always: the kind has no rule that binds less, and refuses one whose ref or claims match anything. A pull request, a fork or Dependabot never pushes. The workflow needs `id-token: write` and nothing else, no secret. Each cache's server has its own rule, its own database and its own key, so a project can only ever push to, and sign for, its own cache.
- **What goes in.** What a project's CI pushes: whole closures, its dependencies from the layers included, so a project's cache never depends on a layer's retention.
- **Retention.** niks3's GC, daily: a closure pushed more than `retentionDays` (30) ago, and not since, is dropped, and objects no closure holds leave the bucket. A layer's scheduled job pushes again what it keeps.
- **The nodes' cache** (`nodeCache`, `cluster` when there is one) is the nodes' own: each node pushes the system it runs after every switch and daily (`cluster-cache-push`, with the cache's admin token), less any store path that is an encrypted secret and whatever refers to one, and reads it at its own loopback (port 8732) through HAProxy and the mesh (port 8733), the container at a fixed address in the node's app subnet (`network.hostOctet`, 9). With the cache on no node the port refuses connections and Nix builds. `CacheDown` and `CachePushStale` are its alerts.
- **What is not backed up.** The buckets. The databases are dumped nightly with the app; a lost signing key is a new key every consumer must trust, so the secrets repository is its backup.
- **Rotation.** `avc cache rotate-path <cache>` is a new URL: the old path answers 404 once the container restarts, and each flake commits the new one. `cache-<cache>-signing` is a new key, trusted by each consumer before the old is dropped. The OIDC rules change with the app's file and take effect when the container restarts.
- **Offboarding.** `avc cache rm <cache>` takes it out of the app's JSON; its bucket stays (`prevent_destroy`) until it is removed from OpenTofu's state on purpose.
