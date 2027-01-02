# One Bedrock site (tests/fixtures/bedrock-site), built by wordpress-nix and served by
# the wordpress kind (modules/kinds/wordpress.nix) on the fixture node1: its real
# machine module, with the app catalogue replaced by the site and one preview slot of it.
#
#   - Nomad places the site; MariaDB, the migrate unit and FrankenPHP come up, and the
#     site answers through its socket, the way the tunnel reaches it
#   - installed, it serves its home page, the REST API and the login page; the
#     classic /wp-admin path redirects into Bedrock's /wp; nothing under uploads runs
#     as PHP; the code tree cannot be written, not even by PHP, and a plugin cannot
#     be installed from a file
#   - its journal has no permission error from FrankenPHP, PHP or wp-cli
#   - backed up, damaged and restored with `cluster-restore --db-only`, the database
#     is the one backed up
#   - the backup's dev-restore dump reaches the bucket encrypted with age to the
#     fixture's post-quantum recipient (an mlkem768x25519 stanza, no classical one),
#     and, fetched from the bucket and decrypted with the identity as a developer
#     would, loads back into the site
#   - a preview slot, started by hand (the pipeline's agent starts them on a real
#     site): staging, no cron, no S3 key, mail short-circuited, and its home and its
#     content, plugin and theme URLs taken from whatever hostname the request named
#
# What it needs from wordpress-nix: v3's lib.mkBedrockSite and NixOS module. The site's
# vendor tree is a fixed-output derivation fetched from Composer's registries, so a
# build without a substituter needs the network (the sandbox allows that to an FOD).
#
# Run: nix build .#checks.x86_64-linux.wordpress-site-smoke -L   (needs KVM)
{
  pkgs,
  lib,
  mkSite,
  topology,
  wordpressNix,
}:
let
  site = mkSite topology;
  wordpressLib = (import ../lib { inherit lib; }).wordpress;
  devRestoreBucket = wordpressLib.devRestoreBucket topology.objectStorage;
  # The identity matching the fixture's committed recipient
  # (tests/fixtures/secrets/shared/wordpress-dev-restore-key/recipient).
  devKeys = import ./lib/fixture-dev-restore-key.nix;
  devRestoreIdentity = pkgs.writeText "fixture-dev-restore-identity" (devKeys.identity + "\n");
  # A developer's own, which the site lists in devRestoreRecipients.
  developerIdentity = pkgs.writeText "fixture-dev-restore-developer" (
    devKeys.developer.identity + "\n"
  );
  machine = site.nixosConfigurations.node1;

  # The fixture's salts and S3 secret, as env files Bedrock parses: the placeholders
  # the harness writes by default are not.
  salts = pkgs.writeText "fixture-wordpress-env" (
    lib.concatMapStrings (k: "${k}='fixture-${lib.toLower k}-0123456789abcdef'\n") [
      "AUTH_KEY"
      "SECURE_AUTH_KEY"
      "LOGGED_IN_KEY"
      "NONCE_KEY"
      "AUTH_SALT"
      "SECURE_AUTH_SALT"
      "LOGGED_IN_SALT"
      "NONCE_SALT"
    ]
  );
  cloudFiles = pkgs.writeText "fixture-wordpress-cloud-files" ''
    S3_KEY='fixture-key'
    S3_SECRET='fixture-secret'
  '';
  emailRelay = pkgs.writeText "fixture-wordpress-email-relay" ''
    CLOUDFLARE_EMAIL_RELAY_SECRET='fixture-relay-secret'
  '';

  harness = import ./lib/cluster-harness.nix {
    inherit pkgs lib topology;
    extraFixtureSources = {
      "demo-site/env" = salts;
      "demo-site-cloud-files/cloud-files" = cloudFiles;
      "demo-site-email-relay/env" = emailRelay;
    };
  };

  package = wordpressNix.lib.mkBedrockSite {
    inherit pkgs;
    name = "fixture-site";
    src = ./fixtures/bedrock-site;
  };

  # A plugin to install from a file: the VM has no route to wordpress.org, so an install
  # by slug would fail on the download, read-only tree or not.
  helloZip = pkgs.runCommand "hello-plugin.zip" { nativeBuildInputs = [ pkgs.zip ]; } ''
    mkdir hello
    printf '<?php\n/* Plugin Name: Hello */\n' > hello/hello.php
    zip -qr $out hello
  '';

  domain = "demo-site.example.org";
  previewHost = "pr-1-demo-site.preview.example.net";
  wordpress = {
    inherit package domain;
    # Named, so the settings are what a real site's are; nothing here reaches it.
    media = {
      bucket = "fixture-media";
      endpoint = "https://s3.example.net";
      publicUrl = "https://media.example.org";
      # The host's copies need the mirror's keys and buckets: tests/backup-roundtrip.nix
      # proves hostPostCommand, and checks.wordpress what this kind puts in it.
      backup = false;
    };
    # On: the nightly dump goes to the stand-in S3, encrypted (the subtest below).
    devRestore = true;
    devRestoreRecipients = [ devKeys.developer.recipient ];
  };

  siteApps =
    { lib, ... }:
    {
      clusterApps = lib.mkForce {
        # The fixture's demo-site, whose secrets the fixture has (tests/fixtures/secrets).
        demo-site = {
          inherit wordpress;
          mail.from = "demo-site@example.com";
          module =
            { pkgs, ... }:
            {
              environment.systemPackages = [ pkgs.curl ];
              environment.etc."wordpress-smoke/hello.zip".source = helloZip;
            };
        };
        # A preview slot, as modules/apps.nix makes one from preview.slots = 1 (which
        # needs the cluster-ci Worker and ZFS, neither of which this VM has).
        demo-site-pv1 = {
          inherit wordpress;
          preview.of = "demo-site";
          # As the app it copies has it: the slot is what must not use it.
          mail.from = "demo-site@example.com";
          backup.enable = false;
          module =
            { pkgs, ... }:
            {
              environment.systemPackages = [ pkgs.curl ];
            };
        };
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "wordpress-site-smoke";

  node.pkgs = lib.mkForce null;
  node.specialArgs = removeAttrs machine._module.specialArgs [ "modulesPath" ];

  nodes = {
    wan = harness.wanNode;
    node1 = {
      imports = [
        site.machineModules.node1
        (harness.nodeModule { memoryMB = 6144; })
        siteApps
      ];
    };
  };

  testScript =
    { nodes, ... }:
    ''
      ${harness.pythonHelpers}

      import re
      import shlex

      DOMAIN = "${domain}"
      PREVIEW = "${previewHost}"

      def guest(app, cmd):
          return node1.succeed(f"nixos-container run {app} -- {cmd}")

      def wp(app, args):
          return guest(app, f"runuser -u wordpress -- wp {args}").strip()

      # Through the socket, as the tunnel's connector asks it.
      def get(app, path, host=DOMAIN, fmt="%{http_code}"):
          return guest(app, f"curl -sS -o /dev/null -w {shlex.quote(fmt)} --max-time 30"
                            f" --unix-socket /run/wordpress/wp.sock -H 'Host: {host}'"
                            f" -H 'X-Forwarded-Proto: https' http://localhost{path}").strip()

      # The URL the REST API says the site is at. Picked out in the VM: the whole answer is
      # some 200 KB, and the driver reads a command's output off the VM's console, where a
      # few bytes lost on a busy runner turn the rest of it into noise.
      def rest_home(app, host=DOMAIN):
          return node1.succeed(f"nixos-container run {app} -- curl -sS --fail --max-time 30"
                               f" --unix-socket /run/wordpress/wp.sock -H 'Host: {host}'"
                               f" -H 'X-Forwarded-Proto: https' http://localhost/wp-json/"
                               " | ${pkgs.jq}/bin/jq -er .home").strip()

      # rclone's remote <name> on the stand-in S3, with the dev-restore bucket's key.
      def s3env(name):
          r = f"RCLONE_CONFIG_{name.upper()}"
          return (f"{r}_TYPE=s3 {r}_PROVIDER=Other"
                  f" {r}_ENDPOINT=${topology.objectStorage.endpoint} {r}_REGION=${topology.objectStorage.region}"
                  f" {r}_ACCESS_KEY_ID=$(cat /run/secrets/shared/wordpress-dev-restore/access-key)"
                  f" {r}_SECRET_ACCESS_KEY=$(cat /run/secrets/shared/wordpress-dev-restore/secret-key)")

      def up(app):
          for unit in ("mysql", "wordpress-migrate", "frankenphp"):
              node1.wait_until_succeeds(
                  f"nixos-container run {app} -- systemctl is-active {unit}.service"
                  f" || nixos-container run {app} -- systemctl show -p Result {unit}.service | grep -qx Result=success",
                  timeout=300)

      def install(app, url):
          wp(app, f"core install --url={url} --title=Fixture --admin_user=admin"
                  " --admin_password=fixture-password --admin_email=admin@example.org --skip-email")
          # Pretty permalinks, as a converted site has: with plain ones /wp-json/ is the
          # home page, with a 200. (Not `wp rewrite structure`, which runs a second wp-cli
          # through proc_open.)
          wp(app, "option update permalink_structure /%postname%/")
          wp(app, "rewrite flush")

      wan.start()
      wan.wait_for_unit("s3.service")
      node1.start()
      node1.wait_for_unit("multi-user.target")

      with subtest("Nomad places the site, and it answers through its socket"):
          node1.wait_for_unit("nomad-bootstrap.service")
          node1.wait_until_succeeds("systemctl is-active --quiet container@demo-site.service", timeout=900)
          up("demo-site")
          # Not installed yet: the migrate unit had nothing to migrate and said so.
          guest("demo-site", "test -S /run/wordpress/wp.sock")

      with subtest("installed, the site serves; old admin paths move into /wp"):
          install("demo-site", f"https://{DOMAIN}")
          assert get("demo-site", "/") == "200"
          assert get("demo-site", "/wp-json/") == "200"
          assert get("demo-site", "/wp/wp-login.php") == "200"
          assert get("demo-site", "/wp-admin/") == "301"
          assert get("demo-site", "/wp-admin/", fmt="%{redirect_url}").endswith("/wp/wp-admin/")
          home = rest_home("demo-site")
          assert home == f"https://{DOMAIN}", home
          assets = wp("demo-site", "eval 'echo parse_url(content_url(), PHP_URL_HOST);'")
          assert assets == DOMAIN, assets

      with subtest("nothing under uploads runs as PHP; private prefixes are refused"):
          guest("demo-site", "install -D -o wordpress -g wordpress /dev/null /var/lib/wordpress/uploads/2024/01/x.php")
          guest("demo-site", "sh -c 'echo \"<?php echo 1;\" > /var/lib/wordpress/uploads/2024/01/x.php'")
          assert get("demo-site", "/app/uploads/2024/01/x.php") == "403"
          guest("demo-site", "install -D -o wordpress -g wordpress /dev/null /var/lib/wordpress/uploads/woocommerce_uploads/a.zip")
          assert get("demo-site", "/app/uploads/woocommerce_uploads/a.zip") == "403"

      with subtest("the code tree is read-only, to PHP too"):
          said = wp("demo-site", "eval 'echo @file_put_contents(ABSPATH . \"probe.txt\", \"x\") === false ? \"ro\" : \"rw\";'")
          assert said == "ro", said
          # From a local file the service user owns, so nothing but the tree can refuse it.
          guest("demo-site", "install -o wordpress -g wordpress -m 0644 /etc/wordpress-smoke/hello.zip /var/lib/wordpress/hello.zip")
          out = node1.fail("nixos-container run demo-site -- runuser -u wordpress -- wp plugin install /var/lib/wordpress/hello.zip 2>&1")
          assert "Could not create directory" in out, out
          node1.fail("nixos-container run demo-site -- runuser -u wordpress -- wp plugin is-installed hello")

      with subtest("no permission errors in the site's journal"):
          log = guest("demo-site", "journalctl -o cat --no-pager -u frankenphp -u wordpress-migrate -u wordpress-cron")
          for bad in ("Permission denied", "Read-only file system", "EACCES", "EROFS"):
              assert bad not in log, f"{bad} in the journal:\n{log}"

      with subtest("backed up, damaged, restored with --db-only"):
          # The fleet's dev-restore bucket, which `avc cloud apply` makes on a real site;
          # the host step's key cannot create it.
          node1.succeed(f"{s3env('d')} ${pkgs.rclone}/bin/rclone mkdir d:${devRestoreBucket}")
          wan.succeed("test -d /srv/s3/${devRestoreBucket}")
          node1.succeed("cluster-backup demo-site")
          # The host step's failure does not fail the backup (the snapshot was written),
          # so look for its own word.
          node1.succeed("journalctl -u cluster-backup-demo-site --no-pager -o cat | grep -F 'dump uploaded for dev restores, encrypted'")
          wp("demo-site", "option update blogname Damaged")
          node1.succeed("cluster-restore demo-site --db-only --yes")
          up("demo-site")
          assert wp("demo-site", "option get blogname") == "Fixture"

      with subtest("the dev-restore dump is age-encrypted to the post-quantum recipient, and restores"):
          # The backup above ran the host step, which uploaded this run's dump.
          folder = "/srv/s3/${devRestoreBucket}/wordpress/demo-site"
          names = wan.succeed(f"ls {folder}").split()
          assert len(names) == 1 and re.fullmatch(r"\d{8}-\d{6}\.sql\.gz\.age", names[0]), names
          obj = f"{folder}/{names[0]}"
          assert wan.succeed(f"head -n 1 {obj}").strip() == "age-encryption.org/v1"
          # Two post-quantum stanzas: the fleet's recipient and the developer's.
          assert wan.succeed(f"grep -a -c '^-> mlkem768x25519 ' {obj}").strip() == "2"
          wan.fail(f"grep -a -q '^-> X25519 ' {obj}")
          # Not gzip, so not the plaintext dump: gzip's magic is 1f 8b.
          assert wan.succeed(f"head -c 2 {obj} | od -An -tx1").split() != ["1f", "8b"]
          # What a restore does: fetch it from the bucket with the read key, decrypt it
          # with the fleet's identity (an operator's), load it.
          fetch = f"{s3env('d')} ${pkgs.rclone}/bin/rclone cat d:${devRestoreBucket}/wordpress/demo-site/{names[0]}"
          db = wp("demo-site", "eval 'echo DB_NAME;'")
          wp("demo-site", "option update blogname Damaged")
          node1.succeed(f"set -o pipefail; {fetch} | ${pkgs.age}/bin/age -d -i ${devRestoreIdentity}"
                        f" | ${pkgs.gzip}/bin/gzip -cd | nixos-container run demo-site -- mysql {shlex.quote(db)}")
          assert wp("demo-site", "option get blogname") == "Fixture"
          # The developer's own identity opens it too: no fleet key handed out.
          node1.succeed(f"set -o pipefail; {fetch} | ${pkgs.age}/bin/age -d -i ${developerIdentity}"
                        f" | ${pkgs.gzip}/bin/gzip -cd | grep -F Fixture > /dev/null")
          # Without the identity, the object opens to nothing.
          node1.fail(f"{fetch} | ${pkgs.gzip}/bin/gzip -t")

      with subtest("a preview slot: staging, no cron, no S3 key, no mail, home from the request"):
          # What the agent does: clone production's dataset (here an empty one, installed
          # below) and point the slot's profile at the guest it built.
          node1.succeed("mkdir -p /state-preview/demo-site-pv1/clients/demo-site/mysql")
          node1.succeed("mkdir -p /nix/var/nix/profiles/per-container/demo-site-pv1"
                        " && ln -sfn ${nodes.node1.containers.demo-site-pv1.config.system.build.toplevel}"
                        " /nix/var/nix/profiles/per-container/demo-site-pv1/system")
          node1.succeed("systemctl start container@demo-site-pv1.service")
          up("demo-site-pv1")
          install("demo-site-pv1", f"https://{DOMAIN}")
          guest("demo-site-pv1", "test ! -e /run/secrets/cloud-files")
          guest("demo-site-pv1", "test ! -e /run/secrets/email-relay")
          # The relay's settings and secret, as WordPress reads them: the site's, not the slot's.
          relay = shlex.quote('echo getenv("CLOUDFLARE_EMAIL_RELAY_URL"), " ", getenv("CLOUDFLARE_EMAIL_RELAY_SECRET");')
          sends = wp("demo-site", f"eval {relay}")
          assert sends == "https://email-relay.example.com/send/demo-site fixture-relay-secret", sends
          assert wp("demo-site-pv1", f"eval {relay}") == ""
          guest("demo-site-pv1", "test -e /run/secrets/env")
          node1.fail("nixos-container run demo-site-pv1 -- systemctl is-active wordpress-cron.timer")
          assert wp("demo-site-pv1", "eval 'echo WP_ENV;'") == "staging"
          assert wp("demo-site-pv1", "eval 'echo defined(\"S3_KEY\") || getenv(\"S3_KEY\") ? \"key\" : \"none\";'") == "none"
          assert wp("demo-site-pv1", "eval 'echo has_filter(\"pre_wp_mail\") ? \"off\" : \"on\";'") == "off"
          assert get("demo-site-pv1", "/wp-json/", host=PREVIEW) == "200"
          home = rest_home("demo-site-pv1", host=PREVIEW)
          assert home == f"https://{PREVIEW}", home
          # Its theme's and plugins' assets are its own, not production's: Bedrock makes
          # WP_CONTENT_URL from WP_HOME, which is production's on a slot too.
          for fn in ("content_url()", "plugins_url()", "get_theme_root_uri()"):
              host = wp("demo-site-pv1", f"--url=https://{PREVIEW} eval 'echo parse_url({fn}, PHP_URL_HOST);'")
              assert host == PREVIEW, f"{fn}: {host}"
          # Production is untouched by all of it.
          assert get("demo-site", "/wp-json/") == "200"
    '';
}
