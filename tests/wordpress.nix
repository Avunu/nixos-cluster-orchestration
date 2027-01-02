# Eval-level checks for modules/kinds/wordpress.nix, against the fixture node1
# configuration (the demo-site instance, over a stub Bedrock tree). What the site does
# at run time is wordpress-nix's to prove, and checks.wordpress-site-smoke boots one;
# what can regress here unnoticed is the wiring.
#
# Run: nix build .#checks.<system>.wordpress
{
  pkgs,
  lib,
  topology,
  nodeSystem,
}:
let
  c = nodeSystem.config;
  app = c.clusterApps.demo-site;
  container = c.containers.demo-site;
  guest = container.config;
  wp = guest.services.wordpress-nix;
  gens = c.cluster.secrets.generators;
  wordpressLib = (import ../lib { inherit lib; }).wordpress;
  wordpressWorkers = (import ../lib { inherit lib; }).workers;
  os = topology.objectStorage;

  # The same site as a preview slot (modules/apps.nix makes these from preview.slots,
  # which needs the cluster-ci Worker the fixture has not got), and as a shop.
  extended = nodeSystem.extendModules {
    modules = [
      (
        { lib, ... }:
        {
          clusterApps.demo-site-pv1 = {
            inherit (app) wordpress mail;
            preview.of = "demo-site";
            backup.enable = false;
          };
          clusterApps.demo-site.wordpress.profile = lib.mkForce "woocommerce";
        }
      )
    ];
  };
  ec = extended.config;
  slot = ec.clusterApps.demo-site-pv1;
  slotWp = ec.containers.demo-site-pv1.config.services.wordpress-nix;

  post = app.backup.hostPostCommand;

  # The dev-restore key's fail-closed paths. The fixture's keys (tests/lib), and node1
  # with its site's directory swapped for one whose fleet recipient is missing, or
  # classical (X25519 alone).
  devKeys = import ./lib/fixture-dev-restore-key.nix;
  classicalDir = ./lib/dev-restore-classical;
  classicalRecipient = lib.trim (
    builtins.readFile (classicalDir + "/secrets/shared/wordpress-dev-restore-key/recipient")
  );
  withDirectory =
    dir:
    (nodeSystem.extendModules {
      modules = [ { cluster.secrets.directory = lib.mkForce dir; } ];
    }).config;
  unprovisioned = withDirectory (
    builtins.path {
      name = "fixture-without-dev-restore-recipient";
      path = c.cluster.secrets.directory;
      filter = p: _: !lib.hasSuffix "/wordpress-dev-restore-key/recipient" p;
    }
  );
  devRestoreGate = lib.filter (
    d: d.name == "wordpress-dev-restore-unprovisioned"
  ) unprovisioned.system.checks;
  devRestoreGateFailure = pkgs.testers.testBuildFailure (lib.head devRestoreGate);
  unprovisionedPost = unprovisioned.clusterApps.demo-site.backup.hostPostCommand;
  # The kind's own refusals, found by their words: the rest of a node pointed at a
  # directory with nothing else in it is not evaluated.
  pqRefusals =
    cfg:
    map (a: a.message) (
      lib.filter (a: !a.assertion && lib.hasInfix "post-quantum age recipient" a.message) cfg.assertions
    );
  withDevRecipients =
    rs:
    (nodeSystem.extendModules {
      modules = [ { clusterApps.demo-site.wordpress.devRestoreRecipients = rs; } ];
    }).config;
  withDeveloper = withDevRecipients [ devKeys.developer.recipient ];
  developerPost = withDeveloper.clusterApps.demo-site.backup.hostPostCommand;
  probes = map (p: p.url) (lib.filter (p: p.app == "demo-site") c.cluster.alerting.appProbes);

  checks = [
    {
      name = "one container per site: no admin face, no shared database";
      ok =
        !(c.clusterApps ? demo-site-admin)
        && !(c.clusterApps ? demo-wpdb)
        && app.network.peerAccess == [ ]
        && app.tier == "monolith";
    }
    {
      name = "wordpress-nix serves the site's package over the socket, with its own MariaDB";
      ok =
        wp.enable
        && wp.package == app.wordpress.package
        && wp.socketPath == "/run/wordpress/wp.sock"
        && wp.database.createLocally
        && wp.cron.enable
        && wp.migrate.enable
        && wp.profile == "brochure"
        && guest.services.mysql.settings.mysqld.innodb_doublewrite == 0;
    }
    {
      name = "Bedrock's environment: the salts and the S3 and mail secret as files, the rest as settings";
      ok =
        wp.environmentFiles == [
          "/run/secrets/env"
          "/run/secrets/cloud-files"
          "/run/secrets/email-relay"
        ]
        && wp.settings.WP_ENV == "production"
        && wp.settings.WP_HOME == "https://demo-site.example.org"
        && wp.settings.WP_SITEURL == "https://demo-site.example.org/wp"
        && wp.settings.S3_BUCKET == "wp-demo-site-media"
        && wp.settings.S3_PUBLIC_URL == "https://media.demo-site.example.org"
        && wp.settings.WORDPRESS_NIX_APPLICATION_PASSWORDS == "false"
        && !(wp.settings ? S3_KEY)
        && !(wp.settings ? S3_SECRET)
        && !(wp.settings ? WORDPRESS_NIX_HOME_FROM_REQUEST);
    }
    {
      # The salts and the S3 key are read by the service user itself.
      name = "the env and cloud-files secrets are generated and prompted, shared, and the service user's";
      ok =
        gens.demo-site.share
        && gens.demo-site.files.env.owner == "980"
        && gens.demo-site.files.env.group == "980"
        && guest.users.users.wordpress.uid == 980
        && gens.demo-site-cloud-files.share
        && gens.demo-site-cloud-files.prompts.cloud-files.type == "multiline-hidden"
        && gens.demo-site-cloud-files.files.cloud-files.owner == "980"
        && app.secrets.env.generator == "demo-site"
        && app.secrets.cloud-files.generator == "demo-site-cloud-files";
    }
    {
      # modules/workers.nix: one secret, whose other half only avc reads, and a row in each
      # shared Worker's list that lets the site send from its own domain and sign in at its
      # own names.
      name = "the site is on the shared email relay and sign-in service, on both sides";
      ok =
        let
          made =
            (wordpressWorkers.deployments {
              inherit topology;
              apps = c.cluster.nomadApps;
            }).default.workers;
        in
        wp.settings.CLOUDFLARE_EMAIL_RELAY_URL == "https://email-relay.example.com/send/demo-site"
        && wp.settings.CLOUDFLARE_EMAIL_FROM == "demo-site@example.com"
        && wp.settings.CLOUDFLARE_EMAIL_FORCE_FROM == "true"
        && wp.settings.WORDPRESS_NIX_MAIL_REPLY_TO == "office@demo-site.example.org"
        && !(wp.settings ? CLOUDFLARE_EMAIL_RELAY_SECRET)
        && gens.demo-site-email-relay.files.env.owner == "980"
        && !gens.demo-site-email-relay.files.secret.deploy
        && made.emailRelay.secrets == { TENANT_DEMO_SITE = "demo-site-email-relay/secret"; }
        && lib.elem {
          slug = "demo-site";
          platform = "wordpress";
          sendDomains = [ "example.com" ];
        } made.emailRelay.tenants
        && wp.settings.JWT_AUTH_ISSUER == "https://auth.example.com"
        && wp.settings.JWT_AUTH_CLIENT_ID == "demo-site"
        && lib.elem {
          clientId = "demo-site";
          displayName = "Demo Site";
          redirectUris = [
            "https://demo-site.example.org/?jwt_auth_callback=1"
            "https://staging.demo-site.example.org/?jwt_auth_callback=1"
          ];
        } made.signIn.tenants;
    }
    {
      # An app that names another account is in that one's Workers, and in no other's.
      name = "an app sends through the relay of the account it names, with that account's token";
      ok =
        let
          mail = app.mail // {
            account = "client";
            slug = "moved";
          };
          made = wordpressWorkers.deployments {
            inherit topology;
            apps.moved = {
              inherit mail;
              signIn = null;
            };
          };
          slugs = a: map (t: t.slug) made.${a}.workers.emailRelay.tenants;
        in
        wordpressWorkers.relayUrl topology mail == "https://email-relay.client.example/send/moved"
        &&
          slugs "client" == [
            "moved"
            "their-shop"
          ]
        && !(lib.elem "moved" (slugs "default"))
        && made.client.token == "cloudflare-client/provision-token"
        && made.client.workers.emailRelay.config.account_id == "11111111111111111111111111111111"
        && made.client.workers.emailRelay.config.r2_buckets == [ ]
        && !(made.client.workers ? signIn)
        && !gens.cloudflare-client.files.provision-token.deploy;
    }
    {
      # The backup's keys are the host's: nothing in the container could reach the
      # mirror, or the bucket's read-only copy.
      name = "the mirror's keys are on the host and in no container";
      ok =
        gens ? demo-site-media-ro
        && gens ? ${wordpressLib.mediaMirrorGenerator}
        && gens ? ${wordpressLib.devRestoreGenerator}
        &&
          lib.attrNames app.secrets == [
            "cloud-files"
            "email-relay"
            "env"
          ]
        && !(lib.hasInfix "media-ro" (builtins.toJSON container.bindMounts))
        && !(lib.hasInfix "wordpress-media-mirror" (builtins.toJSON container.bindMounts))
        && !(lib.hasInfix "wordpress-dev-restore" (builtins.toJSON container.bindMounts));
    }
    {
      name = "uploads follow the app on JuiceFS; MariaDB is in the app's dataset";
      ok =
        app.juicefsPaths == {
          "/var/lib/wordpress/uploads" = "data/uploads";
        }
        && app.localState == { "/var/lib/mysql" = "/state/clients/demo-site/mysql"; };
    }
    {
      name = "every hostname is routed from the first deploy, through the socket, to a tunnel in the site's own account";
      ok =
        app.tunnel.ingress == {
          "demo-site.example.org" = "unix:/run/wordpress/wp.sock";
          "www.demo-site.example.org" = "unix:/run/wordpress/wp.sock";
          "staging.demo-site.example.org" = "unix:/run/wordpress/wp.sock";
        }
        && app.tunnel.socketGroups == [ "wordpress" ]
        && app.tunnel.accountId == "11111111111111111111111111111111"
        &&
          app.tunnel.credentials == {
            generator = "demo-site-cf";
            file = "cloudflared";
          };
    }
    {
      name = "alerting probes each hostname at /wp-json/, past the page cache";
      ok =
        lib.sort lib.lessThan probes == [
          "https://demo-site.example.org/wp-json/"
          "https://staging.demo-site.example.org/wp-json/"
          "https://www.demo-site.example.org/wp-json/"
        ];
    }
    {
      name = "the profile sizes the reservation: brochure 1280 MiB, woocommerce 2560";
      ok =
        app.resources.memoryMB == 1280
        && ec.clusterApps.demo-site.resources.memoryMB == 2560
        && ec.containers.demo-site.config.services.wordpress-nix.profile == "woocommerce";
    }
    {
      name = "the nightly backup is MariaDB's dump, rehearsed against an options table";
      ok =
        app.backup.enable
        && app.backup.engine == null
        && guest.services.mysql.enable
        && lib.hasInfix "options" app.backup.verifyQuery;
    }
    {
      # copy, never sync; the mirror and dev-restore buckets are the fleet's, under the
      # site's prefix; the keys are read from the host's secret paths.
      name = "the host copies media into the mirror and the dump into the dev-restore bucket";
      ok =
        post != null
        && lib.hasInfix "rclone copy --checksum media:wp-demo-site-media" post
        && lib.hasInfix "mirror:${wordpressLib.mediaMirrorBucket os}/demo-site" post
        && !(lib.hasInfix " sync " post)
        && lib.hasInfix gens.demo-site-media-ro.files.access-key.path post
        && lib.hasInfix gens.${wordpressLib.mediaMirrorGenerator}.files.secret-key.path post
        && lib.hasInfix "${wordpressLib.devRestoreBucket os}/wordpress/demo-site" post
        && lib.hasInfix ''"$BACKUP_STAGING/$db.sql"'' post
        && lib.hasInfix "delete --min-age 30d" post
        # The keys open objects in one bucket and cannot create one: rclone must not try.
        && lib.hasInfix "RCLONE_CONFIG_MIRROR_NO_CHECK_BUCKET=true" post
        && lib.hasInfix "RCLONE_CONFIG_DEVRESTORE_NO_CHECK_BUCKET=true" post
        && lib.hasInfix "RCLONE_CONFIG_MEDIA_NO_CHECK_BUCKET=true" post;
    }
    {
      # Encrypted in the pipe, between gzip and the upload: no plaintext is written and
      # none reaches the bucket. The recipient is the fixture's public file, post-quantum.
      name = "the dev-restore dump is encrypted with age to the age1pq1 recipient before upload";
      ok =
        let
          key = gens.${wordpressLib.devRestoreKeyGenerator}.files;
        in
        post != null
        && lib.hasInfix "-age-${pkgs.age.version}/bin/age -R /nix/store/" post
        && lib.hasInfix "-wordpress-dev-restore-recipients-demo-site" post
        && lib.hasInfix ''rcat "$dest/$(date -u +%Y%m%d-%H%M%S).sql.gz.age"'' post
        && !(lib.hasInfix ''.sql.gz"'' post)
        && !(lib.hasInfix "mktemp" post)
        # The site's own database by name, not whichever `show databases` lists first.
        && lib.hasInfix "db=${guest.services.wordpress-nix.database.name}" post
        && !(lib.hasInfix "head -n 1" post)
        && key.recipient.exists
        && lib.hasPrefix "age1pq1" key.recipient.value
        && !(lib.any (a: !a.assertion && lib.hasInfix "post-quantum age recipient" a.message) c.assertions);
    }
    {
      # No fallback to classical: age would refuse to mix them, and one classical
      # recipient alone puts the dumps back under X25519.
      name = "a classical age recipient is refused, the fleet's or a developer's";
      ok =
        lib.hasPrefix "age1" classicalRecipient
        && !(lib.hasPrefix "age1pq1" classicalRecipient)
        &&
          pqRefusals (withDirectory classicalDir) == [
            "secrets/shared/wordpress-dev-restore-key/recipient must be one post-quantum age recipient (age1pq1..., from `age-keygen -pq`): the WordPress dev-restore dumps are encrypted to it."
          ]
        && (
          let
            m = pqRefusals (withDevRecipients [
              devKeys.developer.recipient
              classicalRecipient
            ]);
          in
          lib.length m == 1
          && lib.hasPrefix "clusterApps.demo-site: each of wordpress.devRestoreRecipients" (lib.head m)
          && lib.hasInfix classicalRecipient (lib.head m)
          && !(lib.hasInfix devKeys.developer.recipient (lib.head m))
        )
        &&
          pqRefusals (withDevRecipients [ "${devKeys.developer.recipient} ${devKeys.developer.recipient}" ])
          != [ ]
        && pqRefusals withDeveloper == [ ]
        && pqRefusals c == [ ];
    }
    {
      # Without the fleet's recipient the node is not built, and the host step, should
      # it run anyway, fails before it reads the dump or reaches the bucket.
      name = "without the dev-restore recipient: a build gate, and a host step that uploads nothing";
      ok =
        !(lib.any (d: d.name == "wordpress-dev-restore-unprovisioned") c.system.checks)
        && lib.length devRestoreGate == 1
        && lib.hasInfix "not uploading the dump" unprovisionedPost
        && lib.hasInfix "exit 1" unprovisionedPost
        && !(lib.hasInfix "/bin/age" unprovisionedPost)
        && !(lib.hasInfix "rcat" unprovisionedPost)
        && !(lib.hasInfix "BACKUP_STAGING" unprovisionedPost);
    }
    {
      # Each developer's own recipient beside the fleet's, in one `age -R` file: taking
      # one off the list is a change of configuration, not a rotation.
      name = "a site's devRestoreRecipients are encrypted to as well as the fleet's";
      ok =
        developerPost != post
        && lib.hasInfix "age -R /nix/store/" developerPost
        && !(lib.hasInfix " -r " developerPost);
    }
    {
      # The identity is the operators': on no node, in no closure; only the recipient
      # is read at evaluation.
      name = "the dev-restore key's identity is deployed nowhere; its recipient is public";
      ok =
        let
          g = gens.${wordpressLib.devRestoreKeyGenerator};
        in
        g.share
        && g.files.identity.secret
        && !g.files.identity.deploy
        && !g.files.recipient.secret
        && !(lib.any (f: f.generator == wordpressLib.devRestoreKeyGenerator) c.cluster.secrets.deployed)
        && !(lib.hasInfix wordpressLib.devRestoreKeyGenerator (builtins.toJSON container.bindMounts));
    }
    {
      # A cutover's staging verification sets only WP_HOME: wp-login and wp-admin must
      # follow it, not stay on the domain that still points at the old host.
      name = "WP_SITEURL follows a site's own WP_HOME, and a site's own WP_SITEURL wins";
      ok =
        let
          with' =
            settings:
            (nodeSystem.extendModules {
              modules = [ { clusterApps.demo-site.wordpress = { inherit settings; }; } ];
            }).config.containers.demo-site.config.services.wordpress-nix.settings;
          staging = with' { WP_HOME = "https://staging.demo-site.example.org"; };
          both = with' {
            WP_HOME = "https://staging.demo-site.example.org";
            WP_SITEURL = "https://core.example.org/wp";
          };
        in
        staging.WP_HOME == "https://staging.demo-site.example.org"
        && staging.WP_SITEURL == "https://staging.demo-site.example.org/wp"
        && both.WP_SITEURL == "https://core.example.org/wp";
    }
    {
      # Both are <prefix>-<name>: one bucket, two owners.
      name = "a JuiceFS volume named like a fleet bucket is refused";
      ok =
        let
          clash =
            v:
            (nodeSystem.extendModules {
              modules = [ { clusterApps.demo-site.juicefsVolume = lib.mkForce v; } ];
            }).config.assertions;
          refused =
            v: lib.any (a: !a.assertion && lib.hasInfix "JuiceFS volume named ${v}" a.message) (clash v);
        in
        refused wordpressLib.mediaMirrorName
        && refused wordpressLib.devRestoreName
        &&
          wordpressLib.mediaMirrorBucket os
          == "${os.appBucketPrefix or os.juicefsBucket}-${wordpressLib.mediaMirrorName}"
        && !(lib.any (a: !a.assertion && lib.hasInfix "JuiceFS volume named" a.message) c.assertions);
    }
    {
      name = "with neither copy wanted, the backup runs no host command and declares no key";
      ok =
        let
          bare =
            (nodeSystem.extendModules {
              modules = [
                {
                  clusterApps.demo-site.wordpress = {
                    media = lib.mkForce null;
                    devRestore = false;
                  };
                }
              ];
            }).config;
        in
        bare.clusterApps.demo-site.backup.hostPostCommand == null
        && !(bare.cluster.secrets.generators ? demo-site-media-ro)
        && !(bare.cluster.secrets.generators ? ${wordpressLib.mediaMirrorGenerator})
        && !(bare.cluster.secrets.generators ? ${wordpressLib.devRestoreGenerator})
        && !(bare.cluster.secrets.generators ? ${wordpressLib.devRestoreKeyGenerator});
    }
    {
      # A slot's database is production's, a moment ago: no key to the bucket (read
      # only), no cron, no mail (WP_ENV=staging), and its home from the request.
      name = "a preview slot: production's salts, no S3 key, staging, cron off, home from the request over a home Bedrock accepts";
      ok =
        slotWp.environmentFiles == [ "/run/secrets/env" ]
        && slot.secrets.env.generator == "demo-site"
        && !(slot.secrets ? cloud-files)
        && slotWp.settings.WP_ENV == "staging"
        && slotWp.settings.WORDPRESS_NIX_HOME_FROM_REQUEST == "true"
        # Bedrock requires both; the request's host replaces them at run time.
        && slotWp.settings.WP_HOME == "https://demo-site.example.org"
        && slotWp.settings.WP_SITEURL == "https://demo-site.example.org/wp"
        && slotWp.settings.S3_BUCKET == "wp-demo-site-media"
        && !slotWp.cron.enable
        && slot.localState == { "/var/lib/mysql" = "/state-preview/demo-site-pv1/clients/demo-site/mysql"; }
        && slot.juicefsPaths == { "/var/lib/wordpress/uploads" = "previews/node1/demo-site-pv1/uploads"; }
        && slot.preview.origin == "unix:/run/wordpress/wp.sock"
        && slot.preview.healthPath == "/wp-json/"
        && slot.backup.hostPostCommand == null
        # A copy of production's customers: it has no way to mail them.
        && !(slotWp.settings ? CLOUDFLARE_EMAIL_RELAY_URL)
        && !(slot.secrets ? email-relay)
        && !(ec.cluster.secrets.generators ? demo-site-pv1-email-relay)
        && !(ec.cluster.secrets.generators ? demo-site-pv1)
        && !(ec.cluster.secrets.generators ? demo-site-pv1-cloud-files);
    }
    {
      name = "a hostname named twice is refused";
      ok =
        let
          twice =
            (nodeSystem.extendModules {
              modules = [ { clusterApps.demo-site.wordpress.extraDomains = [ "demo-site.example.org" ]; } ];
            }).config.assertions;
        in
        lib.any (a: !a.assertion && lib.hasInfix "name one hostname twice" a.message) twice;
    }
  ];

  failed = lib.filter (x: !x.ok) checks;

  # The key generator as `avc secrets provision` runs it: a post-quantum identity and
  # its recipient, which a dump encrypted as the host does decrypts with, and whose
  # header has the hybrid ML-KEM-768 + X25519 stanza and no classical one.
  keyGen = gens.${wordpressLib.devRestoreKeyGenerator}.finalScript;
in
pkgs.runCommand "wordpress-checks"
  {
    nativeBuildInputs = [
      pkgs.age
      pkgs.gzip
    ];
    inherit devRestoreGateFailure;
    # The host steps themselves, so that what they name is built; the recipients file
    # each passes to `age -R` is read from it below.
    fleetPost = post;
    inherit developerPost;
    fleetRecipient = lib.trim gens.${wordpressLib.devRestoreKeyGenerator}.files.recipient.value;
    developerRecipient = devKeys.developer.recipient;
    developerIdentity = devKeys.developer.identity;
    fleetIdentity = devKeys.identity;
  }
  (
    if failed == [ ] then
      ''
        echo "${toString (builtins.length checks)} wordpress kind checks passed"
        mkdir gen && out=$PWD/gen ${keyGen}
        grep -q '^AGE-SECRET-KEY-PQ-1' gen/identity
        grep -q '^age1pq1' gen/recipient
        test "$(wc -l < gen/recipient)" = 0
        echo "INSERT INTO wp_options VALUES ('blogname', 'Fixture');" | gzip -c | age -R gen/recipient > dump.sql.gz.age
        test "$(head -n 1 dump.sql.gz.age)" = age-encryption.org/v1
        grep -a -q '^-> mlkem768x25519 ' dump.sql.gz.age
        ! grep -a -q '^-> X25519 ' dump.sql.gz.age
        age -d -i gen/identity dump.sql.gz.age | gzip -cd | grep -q "'Fixture'"
        echo "the dev-restore key generator makes a post-quantum pair that round-trips a dump"

        # The gate, built: it fails, naming the missing file and the command that makes it.
        test "$(cat $devRestoreGateFailure/testBuildFailure.exit)" = 1
        grep -qF 'secrets/shared/wordpress-dev-restore-key/recipient is not in the repository' $devRestoreGateFailure/testBuildFailure.log
        grep -qF '`avc secrets provision`' $devRestoreGateFailure/testBuildFailure.log
        echo "a node without the dev-restore recipient is not built"

        # The recipients the host step encrypts to: the fleet's alone, or the fleet's and
        # the developer's; a dump to the latter opens with either identity.
        recipientsOf() { grep -o -- '-R /nix/store/[a-z0-9]*-wordpress-dev-restore-recipients-demo-site' | cut -d' ' -f2; }
        fleetRecipients=$(echo "$fleetPost" | recipientsOf)
        developerRecipients=$(echo "$developerPost" | recipientsOf)
        test "$(cat $fleetRecipients)" = "$fleetRecipient"
        test "$(sed -n 1p $developerRecipients)" = "$fleetRecipient"
        test "$(sed -n 2p $developerRecipients)" = "$developerRecipient"
        test "$(wc -l < $developerRecipients)" = 2
        echo "$fleetIdentity" > fleet.key
        echo "$developerIdentity" > developer.key
        echo "INSERT INTO wp_options VALUES ('blogname', 'Both');" | gzip -c | age -R $developerRecipients > both.sql.gz.age
        test "$(grep -a -c '^-> mlkem768x25519 ' both.sql.gz.age)" = 2
        ! grep -a -q '^-> X25519 ' both.sql.gz.age
        age -d -i fleet.key both.sql.gz.age | gzip -cd | grep -q "'Both'"
        age -d -i developer.key both.sql.gz.age | gzip -cd | grep -q "'Both'"
        echo "INSERT INTO wp_options VALUES ('blogname', 'Fleet');" | gzip -c | age -R $fleetRecipients > fleet.sql.gz.age
        age -d -i fleet.key fleet.sql.gz.age | gzip -cd | grep -q "'Fleet'"
        ! age -d -i developer.key fleet.sql.gz.age 2>/dev/null
        echo "a developer's own recipient opens the site's dumps, and only those encrypted to it"
        touch $out
      ''
    else
      ''
        echo "FAILED:" >&2
        ${lib.concatMapStringsSep "\n" (x: ''echo "  - ${x.name}" >&2'') failed}
        exit 1
      ''
  )
