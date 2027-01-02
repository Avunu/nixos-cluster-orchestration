# Changelog

## [6.10.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.9.0...v6.10.0) (2027-01-02)


### Features

* **avc:** app exec runs a command in an app's container ([#183](https://github.com/Avunu/nixos-cluster-orchestration/issues/183)) ([f87ba14](https://github.com/Avunu/nixos-cluster-orchestration/commit/f87ba14e065c612129a431c3079c3e765830f0e6))
* deploy the shared email relay and sign-in Workers with the apps' settings ([#179](https://github.com/Avunu/nixos-cluster-orchestration/issues/179)) ([4c5dacf](https://github.com/Avunu/nixos-cluster-orchestration/commit/4c5dacf788bae8f6b6aa06e5cf5be9dd697f1b9e))
* **dev-data:** make a development copy of now, when it is asked for ([#178](https://github.com/Avunu/nixos-cluster-orchestration/issues/178)) ([10af5f0](https://github.com/Avunu/nixos-cluster-orchestration/commit/10af5f079dade13766e9c210a1b4d6bf974ea21c))
* **kinds:** sanitized database copies for an app's developers ([#173](https://github.com/Avunu/nixos-cluster-orchestration/issues/173)) ([87a120b](https://github.com/Avunu/nixos-cluster-orchestration/commit/87a120b084ddfb4d762cd332436bb23beb1ac06a))
* **odoo:** serve several databases from one app ([#172](https://github.com/Avunu/nixos-cluster-orchestration/issues/172)) ([0b561f0](https://github.com/Avunu/nixos-cluster-orchestration/commit/0b561f0f9663003e0b9c90c6efa8150d4ba10669))
* run Determinate Nix on every node ([#190](https://github.com/Avunu/nixos-cluster-orchestration/issues/190)) ([fc8fe0b](https://github.com/Avunu/nixos-cluster-orchestration/commit/fc8fe0b72a3dedb5c17f8714a476e14040cb6481))


### Bug Fixes

* **deps:** bump nixos-common ([#167](https://github.com/Avunu/nixos-cluster-orchestration/issues/167)) ([63e5a6a](https://github.com/Avunu/nixos-cluster-orchestration/commit/63e5a6ac74cc361816a69cab821ee043f465753f))
* **deps:** bump samba-nix ([#174](https://github.com/Avunu/nixos-cluster-orchestration/issues/174)) ([c32ab86](https://github.com/Avunu/nixos-cluster-orchestration/commit/c32ab864cfa83a3b54f41d66721adf9a8326908f))
* **deps:** wordpress-nix 3.5.0 ([#171](https://github.com/Avunu/nixos-cluster-orchestration/issues/171)) ([51ecea8](https://github.com/Avunu/nixos-cluster-orchestration/commit/51ecea8c2679d7d9249270ccb61aa22d79c32b6e))

## [6.9.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.8.0...v6.9.0) (2026-12-30)


### Features

* **avc:** secrets set takes the value's file as an argument ([#164](https://github.com/Avunu/nixos-cluster-orchestration/issues/164)) ([a99c708](https://github.com/Avunu/nixos-cluster-orchestration/commit/a99c70869ccc168d5e7ddbbca1e8b44771954cf4))
* **rakazo:** outbound mail through an SMTP relay ([#161](https://github.com/Avunu/nixos-cluster-orchestration/issues/161)) ([0dfc764](https://github.com/Avunu/nixos-cluster-orchestration/commit/0dfc764b562f7d0957a560dfee3ea489d442f42b))


### Bug Fixes

* **cloud:** plan OVH's buckets without a deprecation warning for each ([#159](https://github.com/Avunu/nixos-cluster-orchestration/issues/159)) ([793c4ec](https://github.com/Avunu/nixos-cluster-orchestration/commit/793c4eccee689ac2933881e529c504d111326461))
* **deps:** wordpress-nix 3.4.1 ([#169](https://github.com/Avunu/nixos-cluster-orchestration/issues/169)) ([3e2f699](https://github.com/Avunu/nixos-cluster-orchestration/commit/3e2f699f3adee9ec0ab4b1bf8fa623abffc7bad1))
* **frappe:** Redis follows the app between nodes ([27eb606](https://github.com/Avunu/nixos-cluster-orchestration/commit/27eb606d67017531d5927c95a464525a2ec686da))
* **state:** one answer for every app of a drained node, and patience with a slow one ([#163](https://github.com/Avunu/nixos-cluster-orchestration/issues/163)) ([516bce3](https://github.com/Avunu/nixos-cluster-orchestration/commit/516bce32195acfa8aa2ecf18f419cca41fd296d4))
* **storage:** 500 connections for the JuiceFS metadata database ([#160](https://github.com/Avunu/nixos-cluster-orchestration/issues/160)) ([39baabd](https://github.com/Avunu/nixos-cluster-orchestration/commit/39baabdfa05e98a52783f0cff0c3be757a688867))
* **storage:** let the metadata database take 500 clients ([#165](https://github.com/Avunu/nixos-cluster-orchestration/issues/165)) ([6bf3100](https://github.com/Avunu/nixos-cluster-orchestration/commit/6bf3100ac023d8f3f54e5866ab410f00cb458a5b))
* **storage:** set max_connections once ([#168](https://github.com/Avunu/nixos-cluster-orchestration/issues/168)) ([b2c0042](https://github.com/Avunu/nixos-cluster-orchestration/commit/b2c0042416163b4f890b772dad0b860f4a5f754e))

## [6.8.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.7.2...v6.8.0) (2026-12-29)


### Features

* **avc:** node connect opens each node's SSH connection with the operator's YubiKey ([#158](https://github.com/Avunu/nixos-cluster-orchestration/issues/158)) ([7ba65ab](https://github.com/Avunu/nixos-cluster-orchestration/commit/7ba65ab9801e5c41cef9aa5d1cfcd6f4a9c3f935))


### Bug Fixes

* **deps:** bump nixos-common ([#154](https://github.com/Avunu/nixos-cluster-orchestration/issues/154)) ([7801247](https://github.com/Avunu/nixos-cluster-orchestration/commit/780124785e381ed0e2cb0ce584c109675f6689ef))
* **deps:** bump samba-nix ([#153](https://github.com/Avunu/nixos-cluster-orchestration/issues/153)) ([80e57c8](https://github.com/Avunu/nixos-cluster-orchestration/commit/80e57c89858799e81933f2310f0ea5f202268e5e))
* **state:** answer a peer about every app at once, and ask a late one again ([#155](https://github.com/Avunu/nixos-cluster-orchestration/issues/155)) ([f26a9fa](https://github.com/Avunu/nixos-cluster-orchestration/commit/f26a9fa207de611420284abbf43face096b6034f))

## [6.7.2](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.7.1...v6.7.2) (2026-12-28)


### Bug Fixes

* **autocraft:** build the server with pnpm 11.29 ([#151](https://github.com/Avunu/nixos-cluster-orchestration/issues/151)) ([c444519](https://github.com/Avunu/nixos-cluster-orchestration/commit/c444519ad54c6b498769f2d3b13f9c7af90d3cb5))

## [6.7.1](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.7.0...v6.7.1) (2026-12-28)


### Bug Fixes

* **niks3:** a cache may have a name longer than 25 characters ([#148](https://github.com/Avunu/nixos-cluster-orchestration/issues/148)) ([f2b5c74](https://github.com/Avunu/nixos-cluster-orchestration/commit/f2b5c745612c7bbc3624e4ff3ac73cc8c24562ef))

## [6.7.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.6.0...v6.7.0) (2026-12-28)


### Features

* **apps:** an app's JSON can name its source repository ([#137](https://github.com/Avunu/nixos-cluster-orchestration/issues/137)) ([fc59487](https://github.com/Avunu/nixos-cluster-orchestration/commit/fc59487e8142f0793ce8adf31e129ea7b7456aab))
* **avc:** a stopped `avc secrets fix` is taken up where it was ([#145](https://github.com/Avunu/nixos-cluster-orchestration/issues/145)) ([996594c](https://github.com/Avunu/nixos-cluster-orchestration/commit/996594cb8f5105073765739cf4d3e11bc65e09bf))
* **deps:** odoo-nix 4 and nixos-common 1.4.1 ([#149](https://github.com/Avunu/nixos-cluster-orchestration/issues/149)) ([2175d66](https://github.com/Avunu/nixos-cluster-orchestration/commit/2175d66e584ab1b2273d80135e5e9c880444977f))
* **kinds:** GitHub runners on the cluster, for the site's own merge gate ([#142](https://github.com/Avunu/nixos-cluster-orchestration/issues/142)) ([65e32ec](https://github.com/Avunu/nixos-cluster-orchestration/commit/65e32ece69c7e59b0252b4e579b2202cf16ffdd4))


### Bug Fixes

* **apps:** restart a container that a switch left on an old closure ([#143](https://github.com/Avunu/nixos-cluster-orchestration/issues/143)) ([5dcc963](https://github.com/Avunu/nixos-cluster-orchestration/commit/5dcc9637b733ef60bc537d2a9372d43951374a91))
* **tests:** two VM tests that fail by timing ([#146](https://github.com/Avunu/nixos-cluster-orchestration/issues/146)) ([5b0da3e](https://github.com/Avunu/nixos-cluster-orchestration/commit/5b0da3ead8066bff383266272d7db227ffd38eef))


### Performance Improvements

* **secrets:** the TPM opens a node's identity once for each activation ([#147](https://github.com/Avunu/nixos-cluster-orchestration/issues/147)) ([cb99b06](https://github.com/Avunu/nixos-cluster-orchestration/commit/cb99b0615e88b63bcaf80efe031e75a6356105a1))
* **tests:** do not fsync the test VMs' disks ([#144](https://github.com/Avunu/nixos-cluster-orchestration/issues/144)) ([679319e](https://github.com/Avunu/nixos-cluster-orchestration/commit/679319ef7f153a30dc734edcb22cd3f381474dfa))

## [6.6.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.5.0...v6.6.0) (2026-12-27)


### Features

* **autocraft:** run reviews, fixes and builds in the app's container ([#139](https://github.com/Avunu/nixos-cluster-orchestration/issues/139)) ([ac1d3c5](https://github.com/Avunu/nixos-cluster-orchestration/commit/ac1d3c5247f355213f1eba9a3011697e4822f243))


### Bug Fixes

* **deps:** wordpress-nix with writable plugin directories ([#138](https://github.com/Avunu/nixos-cluster-orchestration/issues/138)) ([a64f812](https://github.com/Avunu/nixos-cluster-orchestration/commit/a64f812c52dbfc319c3718108ef6028b766ffec4))

## [6.5.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.4.0...v6.5.0) (2026-12-26)


### Features

* **autocraft:** Jev for the first pass of triage ([#135](https://github.com/Avunu/nixos-cluster-orchestration/issues/135)) ([802f331](https://github.com/Avunu/nixos-cluster-orchestration/commit/802f331429b48d88629c30b52ffd12af330774d6))


### Bug Fixes

* **monitoring:** clear an app's degraded mark when it leaves the node ([#132](https://github.com/Avunu/nixos-cluster-orchestration/issues/132)) ([9312807](https://github.com/Avunu/nixos-cluster-orchestration/commit/93128071e6977fef6807e871e23ce4ec7f4146b2))

## [6.4.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.3.0...v6.4.0) (2026-12-25)


### Features

* public addresses for apps, DNS, direct mail, telephones and passwords ([#123](https://github.com/Avunu/nixos-cluster-orchestration/issues/123)) ([290327c](https://github.com/Avunu/nixos-cluster-orchestration/commit/290327cd059f00fa59cfc0e5a96941391735d77f))
* **rakazo:** a user namespace of the app's own, and Incus on ZFS in it ([#124](https://github.com/Avunu/nixos-cluster-orchestration/issues/124)) ([ee62981](https://github.com/Avunu/nixos-cluster-orchestration/commit/ee629814f779f1becbda763ed602384cf6e07f6c))


### Bug Fixes

* **deps:** move rakazo-nix to v3.0.0 (Rakazo v0.43.0) ([#130](https://github.com/Avunu/nixos-cluster-orchestration/issues/130)) ([3793b81](https://github.com/Avunu/nixos-cluster-orchestration/commit/3793b814d405160a383dbe095305527e082b77d6))

## [6.3.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.2.0...v6.3.0) (2026-12-24)


### Features

* **niks3:** a public cache is served at a fixed URL, its name ([#121](https://github.com/Avunu/nixos-cluster-orchestration/issues/121)) ([f1f6851](https://github.com/Avunu/nixos-cluster-orchestration/commit/f1f68515289ddeccce049ee1f2704e9074bbc6d5))


### Bug Fixes

* **samba-dc:** the directory survives a restart, and authentik starts on a node ([#120](https://github.com/Avunu/nixos-cluster-orchestration/issues/120)) ([300c725](https://github.com/Avunu/nixos-cluster-orchestration/commit/300c7252e18356d72e6df1f901aee127c26f3eb5))

## [6.2.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.1.1...v6.2.0) (2026-12-23)


### Features

* **rakazo:** sign-in through a directory app's authentik, for chosen groups ([#119](https://github.com/Avunu/nixos-cluster-orchestration/issues/119)) ([6705a9b](https://github.com/Avunu/nixos-cluster-orchestration/commit/6705a9b1912420c27aecff8b9cdb00cb1e23ba95))


### Bug Fixes

* **avc:** ignore PYTHONPATH, so a dev shell's avc never shadows another ([#116](https://github.com/Avunu/nixos-cluster-orchestration/issues/116)) ([81d3754](https://github.com/Avunu/nixos-cluster-orchestration/commit/81d375446d6a2397b7094ed1eb3db668a79df3f2))
* **secrets:** export a generator's PATH, so what it starts finds its tools ([#117](https://github.com/Avunu/nixos-cluster-orchestration/issues/117)) ([be74e54](https://github.com/Avunu/nixos-cluster-orchestration/commit/be74e541651f70212ca8584eff36cc28534b4bc6))

## [6.1.1](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.1.0...v6.1.1) (2026-12-23)


### Bug Fixes

* **avc:** provision skips cards, enrol checks the CA first, and the card PKI runs outside a dev shell ([#113](https://github.com/Avunu/nixos-cluster-orchestration/issues/113)) ([d489051](https://github.com/Avunu/nixos-cluster-orchestration/commit/d489051b3f264c51bde6d643e1ebe91652fee708))
* **deps:** frappe-nix 3.1.3, so a bench with Insights evaluates ([#114](https://github.com/Avunu/nixos-cluster-orchestration/issues/114)) ([8aa9dd7](https://github.com/Avunu/nixos-cluster-orchestration/commit/8aa9dd72591aaac2fa2a0ca53a600b4873c9501f))

## [6.1.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v6.0.0...v6.1.0) (2026-12-23)


### Features

* **apps:** clusterApps.&lt;n&gt;.e2e, an app's browser tests on a timer in its container ([#106](https://github.com/Avunu/nixos-cluster-orchestration/issues/106)) ([ad15616](https://github.com/Avunu/nixos-cluster-orchestration/commit/ad15616d09648f778606a137d51613842f54e3e9))
* **apps:** put an app's previous version back when its migration fails ([#111](https://github.com/Avunu/nixos-cluster-orchestration/issues/111)) ([ecf00f4](https://github.com/Avunu/nixos-cluster-orchestration/commit/ecf00f4c6ba0401d0f04d66fdaa0f3e43fbdd2cf))
* **ci:** tell a pull request when it is in production ([#110](https://github.com/Avunu/nixos-cluster-orchestration/issues/110)) ([5dccab1](https://github.com/Avunu/nixos-cluster-orchestration/commit/5dccab137f595d8713869ca9e52dc742c07c92da))
* **samba-dc:** sign-in with attested YubiKeys, and email-address sign-in names ([#108](https://github.com/Avunu/nixos-cluster-orchestration/issues/108)) ([a9dfe7c](https://github.com/Avunu/nixos-cluster-orchestration/commit/a9dfe7c9c0d47579f5cd50193b9a973af1253f99))


### Bug Fixes

* **deps:** pin samba-nix to the v1.3.0 release ([#109](https://github.com/Avunu/nixos-cluster-orchestration/issues/109)) ([b674200](https://github.com/Avunu/nixos-cluster-orchestration/commit/b67420017004bed74fb579fb86aa05202b9bf62a))

## [6.0.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v5.0.0...v6.0.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* **secrets:** a node with an age-plugin-tpm recipient (`age1tag1…`) must first move to a sealed identity on library 5.x, with `avc boot identity <node> --pq`, merged and deployed, before taking this release. `avc boot identity --pq` and `cluster.secrets.identityKind` are removed. The node's ageBin changes, so the canary takes the boot stack first.

### Features

* an AutoCraft server for GitHub triage and review (the autocraft kind) ([#99](https://github.com/Avunu/nixos-cluster-orchestration/issues/99)) ([57e8c38](https://github.com/Avunu/nixos-cluster-orchestration/commit/57e8c383f15115211e1280e93a8512ed52da1449))
* **autocraft:** optional repo status page (repoStatus) ([#102](https://github.com/Avunu/nixos-cluster-orchestration/issues/102)) ([4daa4ac](https://github.com/Avunu/nixos-cluster-orchestration/commit/4daa4ac462509d394d279dd51b66fa35878c9738))
* **secrets:** drop age-plugin-tpm; a node's identity is the sealed post-quantum one ([#105](https://github.com/Avunu/nixos-cluster-orchestration/issues/105)) ([bb40ea2](https://github.com/Avunu/nixos-cluster-orchestration/commit/bb40ea273b1f7a1b8e59d0ffe612ef8601ecdd9f))


### Bug Fixes

* **deps:** bump the nix group across 1 directory with 6 updates ([#96](https://github.com/Avunu/nixos-cluster-orchestration/issues/96)) ([f9f8c3a](https://github.com/Avunu/nixos-cluster-orchestration/commit/f9f8c3afe9848eb7c1e256aa36c3c9c2659bc3b3))

## [5.0.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v4.0.0...v5.0.0) (2026-12-18)


### ⚠ BREAKING CHANGES

* the freeipa kind, its alerts and its secrets are gone. An app with `freeipa = { ... }` must move to `sambaDc`, and an app's `oidc.idp` must name a sambaDc app with authentik enabled.

### Features

* a Samba AD directory with authentik (the sambaDc kind); remove the freeipa kind ([#97](https://github.com/Avunu/nixos-cluster-orchestration/issues/97)) ([eec8bf9](https://github.com/Avunu/nixos-cluster-orchestration/commit/eec8bf9aa30295f586ee98326b75f051d023c974))

## [4.0.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v3.0.0...v4.0.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* **cloud:** the new resources use the OVH API v2 routes. The consumer key in cloud-ovh/consumer-key needs GET, POST, PUT and DELETE on /publicCloud/project/<project>/* as well as /cloud/project/<project>/*; without them `avc cloud plan` fails (nothing is changed) until a key with both is set.

### Features

* **template:** a failed flake-update gate is a comment on its pull request; a pass carries only onto a main that passed ([#90](https://github.com/Avunu/nixos-cluster-orchestration/issues/90)) ([7afe493](https://github.com/Avunu/nixos-cluster-orchestration/commit/7afe493a9bc0e0ae433d6a75f744cf78ff3f3300))


### Bug Fixes

* **avc:** a multi-line secret from a file, and a paste that says how much arrived ([#91](https://github.com/Avunu/nixos-cluster-orchestration/issues/91)) ([403a652](https://github.com/Avunu/nixos-cluster-orchestration/commit/403a652228df2dfd60f4fb97f5c561ab73fa6bb9))
* **avc:** decrypt with the operator YubiKey that is plugged in, chosen once per run ([#94](https://github.com/Avunu/nixos-cluster-orchestration/issues/94)) ([ffbf465](https://github.com/Avunu/nixos-cluster-orchestration/commit/ffbf4652cb15b018f6475adcb30ec2d945e72f7b))
* **cloud:** move the OVH buckets to ovh_cloud_storage_object_bucket by import, never by destroy ([#93](https://github.com/Avunu/nixos-cluster-orchestration/issues/93)) ([8c878bb](https://github.com/Avunu/nixos-cluster-orchestration/commit/8c878bb44edbeed9836254742790dbcf65d1434a))

## [3.0.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v2.2.0...v3.0.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* the `attic` kind is removed. A site with an attic app, even one switched off with `enable = false`, must delete it and serve the nodes' cache from a `niks3` app (`niks3.caches.cluster = { };`), then run `avc cloud apply` and `avc secrets provision`.

### Features

* niks3 binary caches, one per project at one hostname; remove the attic kind ([#85](https://github.com/Avunu/nixos-cluster-orchestration/issues/85)) ([42966de](https://github.com/Avunu/nixos-cluster-orchestration/commit/42966dea099239bf4562a1295368c4b148884e47))


### Bug Fixes

* **tests:** let the fence win the race against a slow container start ([#86](https://github.com/Avunu/nixos-cluster-orchestration/issues/86)) ([aad487f](https://github.com/Avunu/nixos-cluster-orchestration/commit/aad487f52c218977eb605490dbacd4639e2c2185))

## [2.2.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v2.1.0...v2.2.0) (2026-12-15)


### Features

* **nomad:** P-384 PKI, and a CA rollover with no hard cut ([#75](https://github.com/Avunu/nixos-cluster-orchestration/issues/75)) ([53c7030](https://github.com/Avunu/nixos-cluster-orchestration/commit/53c70309aed39ac52bd93bdfc824c77331f01340))
* **template:** one flake-update pull request per input, merged on its own ([#81](https://github.com/Avunu/nixos-cluster-orchestration/issues/81)) ([a095e7e](https://github.com/Avunu/nixos-cluster-orchestration/commit/a095e7e6d914e24e4be2411ce67a69af6f365eb6))


### Bug Fixes

* **deps:** rakazo-nix 0f84a36, and the rakazo kind serves its web UI on a socket ([#84](https://github.com/Avunu/nixos-cluster-orchestration/issues/84)) ([1beb38b](https://github.com/Avunu/nixos-cluster-orchestration/commit/1beb38be9f4bb1e3e249959d842135b0eac2cb3f))
* reboot waits for the release handover; HAProxy not stopped first by a switch ([#80](https://github.com/Avunu/nixos-cluster-orchestration/issues/80)) ([bfec746](https://github.com/Avunu/nixos-cluster-orchestration/commit/bfec74625df076d449f8ba4ab128539b2f2cff45))
* **tests:** the cluster test waits for the pinned app's new allocation ([#83](https://github.com/Avunu/nixos-cluster-orchestration/issues/83)) ([6d30793](https://github.com/Avunu/nixos-cluster-orchestration/commit/6d30793e5eb4e363159c922baea38587109a8ec0))

## [2.1.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v2.0.0...v2.1.0) (2026-12-14)


### Features

* **network:** reserved egress IPv4 per app, with optional inbound ports ([#74](https://github.com/Avunu/nixos-cluster-orchestration/issues/74)) ([ea4e866](https://github.com/Avunu/nixos-cluster-orchestration/commit/ea4e86671497d89783b15f39e5d2011baaa0b55a))
* **network:** reserved IPv6 address per app, for AAAA records and ingress ([#78](https://github.com/Avunu/nixos-cluster-orchestration/issues/78)) ([911a813](https://github.com/Avunu/nixos-cluster-orchestration/commit/911a8136c13f5a16e75702ba31f400ae5215357a))
* **rakazo:** a rakazo app kind, and incus.enable for apps that run Incus ([#68](https://github.com/Avunu/nixos-cluster-orchestration/issues/68)) ([c790bf8](https://github.com/Avunu/nixos-cluster-orchestration/commit/c790bf8aebc9c9ff57acc6e111d0b6829aa7d2df))
* **stalwart:** a stalwart app kind: Stalwart 1.x mailing through Cloudflare ([#77](https://github.com/Avunu/nixos-cluster-orchestration/issues/77)) ([ddd3646](https://github.com/Avunu/nixos-cluster-orchestration/commit/ddd3646efa783202fefe04fca9a76405d73227bb))


### Bug Fixes

* **app-state:** a clean handover leaves no orphan ([#76](https://github.com/Avunu/nixos-cluster-orchestration/issues/76)) ([ffa74a7](https://github.com/Avunu/nixos-cluster-orchestration/commit/ffa74a78395f51e7081d5dd315d7b63395f651bb))
* **audit,watchdog:** get events and emails through to the watchdog Worker ([#64](https://github.com/Avunu/nixos-cluster-orchestration/issues/64)) ([2a68afa](https://github.com/Avunu/nixos-cluster-orchestration/commit/2a68afab0a8883aa81426b67cdfdce52e3d9c68b))
* **avc:** boot identity asks for a FIDO key's PIN, and ship commits a rekey's deletions ([#71](https://github.com/Avunu/nixos-cluster-orchestration/issues/71)) ([6323cbe](https://github.com/Avunu/nixos-cluster-orchestration/commit/6323cbe4edc9266b7b41d0fa08445f2256b07872))
* **ci-agent:** a preview's copy of the app's files keeps their owners ([#67](https://github.com/Avunu/nixos-cluster-orchestration/issues/67)) ([d471843](https://github.com/Avunu/nixos-cluster-orchestration/commit/d471843408e2a8ebaf7d8ba16cb212a9d777c733))
* **deps:** bump the nix group across 1 directory with 4 updates ([#72](https://github.com/Avunu/nixos-cluster-orchestration/issues/72)) ([0c78ef1](https://github.com/Avunu/nixos-cluster-orchestration/commit/0c78ef1f027315ea9cde758b90c9462d49c42e5f))
* **github-access:** the credential helper reads its own directory, not RUN_DIR ([#65](https://github.com/Avunu/nixos-cluster-orchestration/issues/65)) ([28c28f8](https://github.com/Avunu/nixos-cluster-orchestration/commit/28c28f8862bcb4b05edea3d480b1e3abeebc9667))
* **previews:** each node's preview copies under its own name in the volume ([#69](https://github.com/Avunu/nixos-cluster-orchestration/issues/69)) ([8842a5b](https://github.com/Avunu/nixos-cluster-orchestration/commit/8842a5b55be7ebc6bb13617fac635e22506a5b0e))

## [2.0.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v1.2.0...v2.0.0) (2026-12-10)


### ⚠ BREAKING CHANGES

* **wordpress:** a site with a `wordpress` app whose `devRestore` is on (the default) must run `avc secrets provision` to make `wordpress-dev-restore-key` before its nodes build. Then delete the plaintext dumps already in the dev-restore bucket (`rclone delete --include '*.sql.gz' <remote>:<prefix>-wordpress-dev-restore/wordpress/`). Developers read the identity with `avc -y secrets reveal wordpress-dev-restore-key/identity` and decrypt with `age -d -i`, until python-devops-nix's layout lists `.sql.gz.age` and wordpress-nix's `wp restore` decrypts.
* **mesh:** a node's system does not build until each of its mesh links has a preshared key. On the branch with the library bump, run `avc secrets provision` (one key per pair of nodes, rekeyed to the two) and push it. After the merge a link is down from the switch of its first node until the other has switched; run `avc deploy now` right away. With three nodes quorum holds throughout. Add the `wg-ctrl-psk-*` manual rule from the template's secrets/policy.toml. README, "Upgrading a running cluster".

### Features

* **mesh:** a WireGuard preshared key on every wg-ctrl link ([#61](https://github.com/Avunu/nixos-cluster-orchestration/issues/61)) ([be714c8](https://github.com/Avunu/nixos-cluster-orchestration/commit/be714c85bbb19b4fa12db0f246ece638e0f58384))
* **secrets:** Go age for agenix rekey, a stanza-compat gate, age-plugin-yubikey 0.6.0 and `avc secrets pq` ([#60](https://github.com/Avunu/nixos-cluster-orchestration/issues/60)) ([a96ebe1](https://github.com/Avunu/nixos-cluster-orchestration/commit/a96ebe1963ef521ae7befc989b4975a9433f90df))
* **secrets:** post-quantum node identities sealed by the TPM ([#62](https://github.com/Avunu/nixos-cluster-orchestration/issues/62)) ([8e5cafc](https://github.com/Avunu/nixos-cluster-orchestration/commit/8e5cafcfac58813d8842d308d9fda00729dd3a8d))
* **security:** post-quantum small items (plan 3.9, library parts of 3.11) ([#58](https://github.com/Avunu/nixos-cluster-orchestration/issues/58)) ([8a20982](https://github.com/Avunu/nixos-cluster-orchestration/commit/8a20982ccfa1f192be6c8d548a809a3b451ccd95))
* **ssh:** post-quantum key exchange only, and a hybrid initrd host key ([#59](https://github.com/Avunu/nixos-cluster-orchestration/issues/59)) ([fc62f55](https://github.com/Avunu/nixos-cluster-orchestration/commit/fc62f55e1c3dd73d2c8a1346e8cf47b5c5b39c10))
* **wordpress:** encrypt dev-restore dumps with age to a post-quantum recipient ([#57](https://github.com/Avunu/nixos-cluster-orchestration/issues/57)) ([004b8be](https://github.com/Avunu/nixos-cluster-orchestration/commit/004b8beb8074d250647bea7bca953cd7743c168e))


### Bug Fixes

* **deps:** wordpress-nix v3.0.0 ([#56](https://github.com/Avunu/nixos-cluster-orchestration/issues/56)) ([2e30243](https://github.com/Avunu/nixos-cluster-orchestration/commit/2e302435aac19efb8854c4c58263709dd8a8bc3e))

## [1.2.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v1.1.0...v1.2.0) (2026-12-09)


### Features

* **cloud:** avc cloud makes the backup buckets on a MinIO-compatible server ([#55](https://github.com/Avunu/nixos-cluster-orchestration/issues/55)) ([ca3e5e0](https://github.com/Avunu/nixos-cluster-orchestration/commit/ca3e5e0937af8081114ef320694fa0612fb41adf))
* **net:** app containers' public IPv6 over an ipvlan L2 slave of br-wan, and their tunnels over IPv6 ([#53](https://github.com/Avunu/nixos-cluster-orchestration/issues/53)) ([b324e56](https://github.com/Avunu/nixos-cluster-orchestration/commit/b324e56f9306a1e29233e53e9086ff8ee92a1bbe))
* **secrets:** a node's system does not build while a secret it reads is not in the repository ([#49](https://github.com/Avunu/nixos-cluster-orchestration/issues/49)) ([b3f7f4f](https://github.com/Avunu/nixos-cluster-orchestration/commit/b3f7f4f7064f6c5dab461c06c006a7e1177e7bf5))


### Bug Fixes

* **apps:** a deploy that changes an app's secrets restarts that app ([#50](https://github.com/Avunu/nixos-cluster-orchestration/issues/50)) ([14b6c73](https://github.com/Avunu/nixos-cluster-orchestration/commit/14b6c7318ea9f882221e9cf2a0ac469bf77c28dd))
* **avc:** ask Nomad for a node's allocations with GET, so a reboot can drain ([#44](https://github.com/Avunu/nixos-cluster-orchestration/issues/44)) ([3d9227a](https://github.com/Avunu/nixos-cluster-orchestration/commit/3d9227a42c6de7bcf6194723125b0830dce33374))
* **avc:** tofu init follows the providers Nix supplies, never an old lock ([#47](https://github.com/Avunu/nixos-cluster-orchestration/issues/47)) ([ec93e8c](https://github.com/Avunu/nixos-cluster-orchestration/commit/ec93e8cedb80d13236c1a848942e161b3c517796))
* **ci:** a host boots at most CI_VM_SLOTS VM tests at once, whichever run they came from ([#52](https://github.com/Avunu/nixos-cluster-orchestration/issues/52)) ([f5b68a1](https://github.com/Avunu/nixos-cluster-orchestration/commit/f5b68a10d05460070f8b5ff36377151febede5b6))
* **deps:** bump the nix group with 4 updates ([#46](https://github.com/Avunu/nixos-cluster-orchestration/issues/46)) ([fc3709a](https://github.com/Avunu/nixos-cluster-orchestration/commit/fc3709a8025f2603868066717e612c885d953a2d))
* **secrets:** a secret added or rotated is not a new boot stack ([#48](https://github.com/Avunu/nixos-cluster-orchestration/issues/48)) ([74936b0](https://github.com/Avunu/nixos-cluster-orchestration/commit/74936b03d9489857210b253bb19d90e1340337f9))


### Performance Improvements

* one JuiceFS process per mount, and no Nomad logmon per app ([#54](https://github.com/Avunu/nixos-cluster-orchestration/issues/54)) ([76d7554](https://github.com/Avunu/nixos-cluster-orchestration/commit/76d75545f0572a2d8d6ab9f074687345250ed37d))

## [1.1.0](https://github.com/Avunu/nixos-cluster-orchestration/compare/v1.0.0...v1.1.0) (2026-12-04)


### Features

* **ci:** the site's CI runners read its private repositories through the cluster-ci Worker ([#42](https://github.com/Avunu/nixos-cluster-orchestration/issues/42)) ([006d6eb](https://github.com/Avunu/nixos-cluster-orchestration/commit/006d6eb26d152b29b5576b42a5428d78610df1c6))
* **flake-update:** merge an update at the commit merge-gate passed, with no branch protection ([#40](https://github.com/Avunu/nixos-cluster-orchestration/issues/40)) ([40617cb](https://github.com/Avunu/nixos-cluster-orchestration/commit/40617cb16303fdf6da136e2619452053f0a19e5d))


### Bug Fixes

* **deploy:** the canary publisher waits out a stalled shared filesystem ([#38](https://github.com/Avunu/nixos-cluster-orchestration/issues/38)) ([a8bf142](https://github.com/Avunu/nixos-cluster-orchestration/commit/a8bf14273c3de251f8439215badcbff0516d2fec))
* **frappe:** generate an encryption key Fernet accepts, and never rotate it ([#41](https://github.com/Avunu/nixos-cluster-orchestration/issues/41)) ([47ff691](https://github.com/Avunu/nixos-cluster-orchestration/commit/47ff691d83dc7cac6f8bb217af424b9358c57a39))

## 1.0.0 (2026-12-03)


### ⚠ BREAKING CHANGES

* the kind needs wordpress-nix v3's NixOS module (package, environmentFiles, settings, profile, migrate); the library's flake.lock must move to that release in the same change. A `wordpress` app file of the v2 shape no longer evaluates, and `wpdb` apps are refused.
* **avc:** boot install runs the site's installer; stage, identity, and a bind that sends no key
* an install leaves each leg a TPM slot and the recovery key, and the bind seals it
* **avc:** secrets on the library's own runner, with age and agenix-rekey; no clan call is left
* a site's flake, its secrets' layout and every node's decryption key change. Not yet replaced: the tool that runs the generators, the install that makes a node's TPM identity, and avc, which still calls `clan`.
* a JuiceFS volume per app: its own bucket, keys and metadata database
* the JuiceFS metadata database on every node (Patroni), no juicefs-meta node
* every Nomad server registers jobs and applies ACLs; no nomad-leader
* monitoring on every node; no metrics node, no autoscaler
* retire the database archive; a state backup to a second target
* Nomad places every app, and its local state follows it
* cluster.boot.tang.*, cluster.boot.network.trunk.interface, cluster.boot.clevisPackage, nixosModules.tangServer, topology security.tang and a node's tangIp are removed. Metrics, alerts and boot-event fields that named Clevis or Tang are renamed or removed (cluster_boot_unlock_tpm_devices, cluster_unlock_tpm_ok, cluster_boot_tpm_refusals, cluster_boot_tpm_tokens, TpmBindingMissing, UnlockTpmFailing; boot event field tpm_devices, unlock value tpm). `avc boot bind` takes no advertisement and `avc audit tang-clients` is gone. A bound node needs `avc boot bind --replace` to get its TPM slot.

### Features

* a binary cache for the cluster, an Attic server Nomad places ([98f68dd](https://github.com/Avunu/nixos-cluster-orchestration/commit/98f68dd7e5269ab4bc399cf5e66911de1d26f280))
* a JuiceFS volume per app: its own bucket, keys and metadata database ([0c39a83](https://github.com/Avunu/nixos-cluster-orchestration/commit/0c39a838a1220911619e649030818570fd85065b))
* a node's swap partition size, from the topology (swapPerDiskGiB) ([f74e994](https://github.com/Avunu/nixos-cluster-orchestration/commit/f74e994651b2fa296a831f2e9c2e9da406abfc96))
* a node's swap partition size, from the topology (swapPerDiskGiB) ([4837728](https://github.com/Avunu/nixos-cluster-orchestration/commit/483772813a0c935ff097ae7818bc7e0d1aa67c49))
* a week of reach in the database archive, and dropping earlier generations ([f2df257](https://github.com/Avunu/nixos-cluster-orchestration/commit/f2df257d32c1e7f804d557b76c50e2603d9ccf74))
* **alerts:** GitHubTokenStale, before a node's tokens run out ([6a088af](https://github.com/Avunu/nixos-cluster-orchestration/commit/6a088af0fcf62a19c8ff536b02809e1783d218c4))
* an install leaves each leg a TPM slot and the recovery key, and the bind seals it ([02e6f25](https://github.com/Avunu/nixos-cluster-orchestration/commit/02e6f2571b38a0074a85aaf8e1cc5fab9ac2dbdd))
* an installer per node, from nixos-install-helper ([3b1c47f](https://github.com/Avunu/nixos-cluster-orchestration/commit/3b1c47ff42c9af7629621874f1b9489d7a1ef9b3))
* archive app databases to object storage, encrypted in the container ([9a492fb](https://github.com/Avunu/nixos-cluster-orchestration/commit/9a492fb19f0f5a2e2934d70d3746fa01f3e9384a))
* archive app databases to object storage, encrypted in the container ([975022f](https://github.com/Avunu/nixos-cluster-orchestration/commit/975022fc3c993279d5494d84adaac64b6a813636))
* **avc:** a host key pin for one run, and an ssh that holds other programs to it ([ab5091a](https://github.com/Avunu/nixos-cluster-orchestration/commit/ab5091ae4ba82b5dcd714d1191f66f1e24059a5f))
* **avc:** boot install runs the site's installer; stage, identity, and a bind that sends no key ([96fbb05](https://github.com/Avunu/nixos-cluster-orchestration/commit/96fbb05ce6e04e24fdf52b75e251f1a0c1d650b6))
* **avc:** boot install verifies the rescue system's host key and pins it for the run ([d88d29d](https://github.com/Avunu/nixos-cluster-orchestration/commit/d88d29d59e244739edbe87b79e2385a35880acc6))
* **avc:** boot install verifies the rescue system's host key, pins it for the whole run, and confirms a new recipient ([2958a2f](https://github.com/Avunu/nixos-cluster-orchestration/commit/2958a2f1886b24b575595958d19425eb2f5dd007))
* **avc:** secrets on the library's own runner, with age and agenix-rekey; no clan call is left ([4cc46ba](https://github.com/Avunu/nixos-cluster-orchestration/commit/4cc46ba849826995cb07de0464ffbef0c1a81799))
* **avc:** secrets replace, the one way to a new data-bound key ([cd5835d](https://github.com/Avunu/nixos-cluster-orchestration/commit/cd5835dffad0535320abac2f01268d1c7dcc3f14))
* **avc:** ship every change by pull request ([f5b308f](https://github.com/Avunu/nixos-cluster-orchestration/commit/f5b308f9c446094f6778d3d6bfe4e6ee6cb6a913))
* **avc:** ship every change by pull request ([b9a436a](https://github.com/Avunu/nixos-cluster-orchestration/commit/b9a436a20ff0e67be27339d7f8330cadbc218f95))
* **avc:** the App's values for the Worker, github-repos.json, and who installed the App ([575f74a](https://github.com/Avunu/nixos-cluster-orchestration/commit/575f74a76acb47e3060bf54a8e6a092af0983eff))
* **cluster-ci:** hand nodes read-only tokens for the site's repositories ([f9cfcf0](https://github.com/Avunu/nixos-cluster-orchestration/commit/f9cfcf073a1c94618c04087077d532339ca119ff))
* **console:** btop on tty1 instead of a login prompt ([#24](https://github.com/Avunu/nixos-cluster-orchestration/issues/24)) ([10c753a](https://github.com/Avunu/nixos-cluster-orchestration/commit/10c753a4bbfc6331435434be43035671e0a197bf))
* every Nomad server registers jobs and applies ACLs; no nomad-leader ([6412a04](https://github.com/Avunu/nixos-cluster-orchestration/commit/6412a04a69969258414246f13d57895c2097933f))
* **fs:** support only the filesystems a node mounts ([#35](https://github.com/Avunu/nixos-cluster-orchestration/issues/35)) ([01c731e](https://github.com/Avunu/nixos-cluster-orchestration/commit/01c731e947881f29659339c4f4077ba85322c28f))
* initial public release ([e9c8a4d](https://github.com/Avunu/nixos-cluster-orchestration/commit/e9c8a4dc11a988cde374ca939fae9109a7ec8d7a))
* monitoring on every node; no metrics node, no autoscaler ([77e8a2c](https://github.com/Avunu/nixos-cluster-orchestration/commit/77e8a2cba88714d12fc41f357643a33bec32107b))
* nodes read GitHub with short-lived tokens from the cluster-ci Worker ([cbfc88b](https://github.com/Avunu/nixos-cluster-orchestration/commit/cbfc88b22029063a7ac2223b9c6890542bcb42ed))
* Nomad places every app, and its local state follows it ([1c24232](https://github.com/Avunu/nixos-cluster-orchestration/commit/1c242327c5552fee9873fe8e58379c83c6a2ac58))
* previews per pull request and deploys on merge, from a GitHub App ([3e596b7](https://github.com/Avunu/nixos-cluster-orchestration/commit/3e596b7687336f84b3359c0a6af186c90d08a01a))
* provision OVH and Cloudflare with OpenTofu, from the topology ([2af2c7e](https://github.com/Avunu/nixos-cluster-orchestration/commit/2af2c7efaf25c748ab3d5ade285b33fa12bc742a))
* **release:** release the library, and let sites follow a release branch ([#28](https://github.com/Avunu/nixos-cluster-orchestration/issues/28)) ([14a90bc](https://github.com/Avunu/nixos-cluster-orchestration/commit/14a90bc3b7c2aaa8581841023b98ec78f0ea59cb))
* retire the database archive; a state backup to a second target ([b67da16](https://github.com/Avunu/nixos-cluster-orchestration/commit/b67da16d3251028f8284129a30b6f8c43912a2b1))
* secrets are the library's own generators, on agenix and agenix-rekey; clan-core is gone ([cb0f70f](https://github.com/Avunu/nixos-cluster-orchestration/commit/cb0f70fbeb954cff56f2ae6a20ab173d7039b1cf))
* **secrets:** a node's identity file is kept in the repository, encrypted to the operators ([b31ee4d](https://github.com/Avunu/nixos-cluster-orchestration/commit/b31ee4d7cc43f48d9696491d65524fa67be5d3f9))
* **secrets:** the export names the script's derivation, the master recipients and where a validation hash is recorded ([156d966](https://github.com/Avunu/nixos-cluster-orchestration/commit/156d9662ddbf1d137bed9c932122dd3934823c76))
* single-plane wordpress kind, tunnel.accountId, flake-update hold/split ([#15](https://github.com/Avunu/nixos-cluster-orchestration/issues/15)) ([16296b0](https://github.com/Avunu/nixos-cluster-orchestration/commit/16296b07c617d058fff3b4ba5b04873f643b3d7e))
* the JuiceFS metadata database on every node (Patroni), no juicefs-meta node ([5b8484c](https://github.com/Avunu/nixos-cluster-orchestration/commit/5b8484c8f1e1f59e055541a373e481a02d3e90cf))
* unlock from the TPM alone, without Tang and Clevis ([30c3d37](https://github.com/Avunu/nixos-cluster-orchestration/commit/30c3d378799d262af4787208ba977fff26862618))


### Bug Fixes

* a node with no way to the metadata database finishes booting; a mount that ends comes back ([a4764de](https://github.com/Avunu/nixos-cluster-orchestration/commit/a4764de204eea7a146a462134e0209146d1f51bb))
* **alerts:** Pcr7Changed fires on a seal to another PCR 7, not on PCR 7 moving ([#36](https://github.com/Avunu/nixos-cluster-orchestration/issues/36)) ([a5ea8cd](https://github.com/Avunu/nixos-cluster-orchestration/commit/a5ea8cdd348a1fab607c075d00f9e419e8c9ce4b))
* **app-state:** acquire and release outside the container's device policy ([#26](https://github.com/Avunu/nixos-cluster-orchestration/issues/26)) ([355c902](https://github.com/Avunu/nixos-cluster-orchestration/commit/355c902f0cb3ac4b3593c844e749ad81b3bb4f51))
* **avc:** a generator runs as a user with a passwd entry ([28528a8](https://github.com/Avunu/nixos-cluster-orchestration/commit/28528a83e1c534316b8e6dca3c1693c702baed7d))
* **avc:** boot reboot drains the node first, so a planned reboot moves its apps ([#30](https://github.com/Avunu/nixos-cluster-orchestration/issues/30)) ([d5c815c](https://github.com/Avunu/nixos-cluster-orchestration/commit/d5c815c1829c2bc0dcdf657b4cf0596ee168987e))
* **avc:** provision leaves the key pairs avc cloud apply issues to it ([796d44e](https://github.com/Avunu/nixos-cluster-orchestration/commit/796d44efdda37496198c1d0b77e79e0bd3fac96b))
* **avc:** provision leaves the key pairs avc cloud apply issues to it ([1dcd209](https://github.com/Avunu/nixos-cluster-orchestration/commit/1dcd2092ee4d8eabc9b05e82e88268bb53181fcb))
* **avc:** provision makes a new app's volume key on a running cluster ([#23](https://github.com/Avunu/nixos-cluster-orchestration/issues/23)) ([2153a31](https://github.com/Avunu/nixos-cluster-orchestration/commit/2153a3132e88db6a814a9eca30c46e016b396d0c))
* **boot:** enroll the node's own keys alone when the boot measured no option ROM ([#21](https://github.com/Avunu/nixos-cluster-orchestration/issues/21)) ([fdaf0e7](https://github.com/Avunu/nixos-cluster-orchestration/commit/fdaf0e78f32738467aa2db9d5c32fa05ad464ce7))
* **boot:** seal on db when the firmware's event log can't say who verified the boot ([#22](https://github.com/Avunu/nixos-cluster-orchestration/issues/22)) ([9ba4fd3](https://github.com/Avunu/nixos-cluster-orchestration/commit/9ba4fd3ed3ef8610fab46240bfa7018510c251d9))
* br-wan takes the WAN NIC's MAC; avc boot status says when SSH fails ([#17](https://github.com/Avunu/nixos-cluster-orchestration/issues/17)) ([c342a3c](https://github.com/Avunu/nixos-cluster-orchestration/commit/c342a3c67f2afe48075d3bcc37410ad5b89184f6))
* **ci:** refuse a GitHub App key the Worker cannot read, and say why ([#20](https://github.com/Avunu/nixos-cluster-orchestration/issues/20)) ([5de1c96](https://github.com/Avunu/nixos-cluster-orchestration/commit/5de1c96a5d31cdcaafc156c4bd560e16c2fd2a48))
* **cluster-ci:** a report's state is one of ours; a malformed body is refused; a missing App key is named ([870dd62](https://github.com/Avunu/nixos-cluster-orchestration/commit/870dd62ec2711c21410c67b3ad79337f4b1c31b7))
* **deploy:** key the canary boot stack on built boot outputs, not library sources ([#27](https://github.com/Avunu/nixos-cluster-orchestration/issues/27)) ([699cc4f](https://github.com/Avunu/nixos-cluster-orchestration/commit/699cc4ff2ca3236fd211902a8bd8a3a29ea287d9))
* jfs-meta-dump-age on a volume with no dump yet ([b6ade38](https://github.com/Avunu/nixos-cluster-orchestration/commit/b6ade381cae3fff2c2a2a8c706a52e00d2cd54b3))
* **jfs:** a deploy that changes an app's JuiceFS units no longer bounces the app ([#29](https://github.com/Avunu/nixos-cluster-orchestration/issues/29)) ([efa8f4c](https://github.com/Avunu/nixos-cluster-orchestration/commit/efa8f4c997968a1a376f832aab5a07bd15683665))
* **state:** stopped jobs stay stopped, and a state restore holds the app down ([#31](https://github.com/Avunu/nixos-cluster-orchestration/issues/31)) ([3d0cc8d](https://github.com/Avunu/nixos-cluster-orchestration/commit/3d0cc8df9d3a7bd5f7a7d6bcd660401561325920))

## Changelog
