# Eval-level check of modules/secrets.nix: what a node is given of the site's secrets
# and what it is not, where each lands, what the gate holds, and what agenix-rekey
# makes of a node whose secrets were never rekeyed.
#
# Three sites: the fixture (placeholders, no node has a recipient), the secure fixture
# (the install-time secrets), and tests/fixtures/agenix (real ciphertext, a recipient
# and rekeyed files, which tests/secrets-tpm.nix boots).
#
# Run: nix build .#checks.<system>.secrets
{
  pkgs,
  lib,
  mkCluster,
  mkSecure,
  fixtureCluster,
  fixtureTopology,
}:
let
  node1 = fixtureCluster.nixosConfigurations.node1;
  c = node1.config;
  # A worker: no Nomad server's secrets.
  worker = fixtureCluster.nixosConfigurations.node2.config;
  secure = (mkSecure { }).nixosConfigurations.node1.config;

  agenixFixture = import ./fixtures/agenix;
  real =
    (mkCluster {
      self = {
        inputs = { };
        outPath = agenixFixture.directory;
      };
      inherit (agenixFixture) directory;
      topology = fixtureTopology;
      meta.name = "fixture-agenix";
      masterIdentities = [
        {
          identity = agenixFixture.masterIdentityAt;
          pubkey = agenixFixture.masterPubkey;
        }
      ];
      admins = import ./fixtures/admins.nix;
    }).nixosConfigurations.node1;

  # The fixture with one app added and nothing provisioned for it: an app with files on
  # JuiceFS, whose volume key (`probe-jfs`, generated) and S3 pair (`probe-jfs-s3`, which
  # the fixture's topology.cloud issues) are in no file. What the merge gate of a site
  # saw when three apps were merged without their secrets.
  unprovisionedApp =
    (mkCluster {
      self = {
        inputs = { };
        outPath = ./fixtures;
      };
      directory = toString ./fixtures; # see tests/fixtures/default.nix
      topology = fixtureTopology;
      meta.name = "fixture-unprovisioned";
      masterIdentities = import ./fixtures/master-identities.nix;
      admins = import ./fixtures/admins.nix;
      appsDir = ./fixtures/apps;
      hostsDir = ./fixtures/hosts;
      extraModules = [
        {
          clusterApps.probe = {
            resources = {
              cpu = 100;
              memoryMB = 256;
            };
            juicefsPaths."/srv/data" = "data";
            module = { };
          };
        }
      ];
    }).nixosConfigurations.node1;
  # tests/fixtures/agenix without its rekeyed files: two sources, generated and never
  # rekeyed for node1, which has a recipient.
  unrekeyed = real.extendModules {
    modules = [
      {
        cluster.secrets.directory = lib.mkForce (
          builtins.path {
            name = "agenix-fixture-unrekeyed";
            path = agenixFixture.directory;
            filter = p: _: !lib.hasInfix "/secrets/rekeyed" p;
          }
        );
      }
    ];
  };
  gateOf =
    cfg: lib.filter (d: lib.hasPrefix "cluster-secrets-unprovisioned-" d.name) cfg.system.checks;
  # The gate as it runs: built, it fails, and its log is what the merge gate prints.
  gateFailure = pkgs.testers.testBuildFailure (lib.head (gateOf unprovisionedApp.config));
  lineFor = cfg: infix: lib.findFirst (lib.hasInfix infix) null cfg.cluster.secrets.unprovisioned;

  gens = c.cluster.secrets.generators;
  file =
    cfg: gen: name:
    cfg.cluster.secrets.generators.${gen}.files.${name};
  ageNames = cfg: lib.attrNames cfg.age.secrets;
  evaluates = v: (builtins.tryEval (builtins.deepSeq v true)).success;
  failed = cfg: map (a: a.message) (lib.filter (a: !a.assertion) cfg.assertions);

  # agenix-rekey's stand-in for a host with no recipient (its modules/agenix-rekey.nix).
  dummyPubkey = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq";

  checks = [
    # ── what a node is given ────────────────────────────────────────────────
    {
      name = "every generated file a node is meant to hold is an agenix secret, at the path the modules read";
      ok =
        c.cluster.secrets.lowered != [ ]
        && lib.length c.cluster.secrets.lowered == lib.length (ageNames c)
        && lib.all (
          f:
          let
            s = c.age.secrets.${lib.removePrefix "/run/secrets/" f.path};
          in
          s.path == f.path
          && toString s.rekeyFile == toString f.source
          && s.owner == f.owner
          && s.group == f.group
          && s.mode == f.mode
        ) c.cluster.secrets.lowered;
    }
    {
      # The VM tests and the modules' own scripts name these.
      name = "the paths are the ones in use: /run/secrets/shared/<generator>/<file> and /run/secrets/per-machine/<node>/<generator>/<file>";
      ok =
        (file c "nomad-acl" "token").path == "/run/secrets/shared/nomad-acl/token"
        && (file c "nomad-tls" "agent.key").path == "/run/secrets/per-machine/node1/nomad-tls/agent.key"
        &&
          (file worker "nomad-tls" "agent.key").path == "/run/secrets/per-machine/node2/nomad-tls/agent.key"
        && c.age.secretsDir == "/run/secrets"
        && c.age.secrets."per-machine/node1/wg-ctrl/private".owner == "systemd-network";
    }
    {
      name = "the files are kept one per generator file, where lib/secrets-layout.nix says";
      ok =
        (file c "nomad-acl" "token").storedAs == "secrets/shared/nomad-acl/token.age"
        && (file c "nomad-tls" "agent.key").storedAs == "secrets/per-machine/node1/nomad-tls/agent.key.age"
        && (file c "wg-ctrl" "public").storedAs == "secrets/per-machine/node1/wg-ctrl/public"
        && toString c.age.rekey.localStorageDir == toString ./fixtures + "/secrets/rekeyed/node1";
    }
    {
      name = "a public file is read from the repository, and a secret has no value at evaluation";
      ok =
        (file c "wg-ctrl" "public").exists
        && (file c "wg-ctrl" "public").value == (import ./lib/fixture-wg.nix).node1.public
        && !(evaluates (file c "wg-ctrl" "private").value);
    }
    {
      name = "a persisted prompt is a file of its generator";
      ok = gens.ovh-s3.files ? "access-key" && gens.ovh-s3.files."access-key".secret;
    }

    # ── what a node is not given ────────────────────────────────────────────
    {
      name = "an operator's secret and a generator's input are on no node";
      ok =
        (file c "nomad-ca" "ca.key").exists
        && lib.all (n: !(c.age.secrets ? ${n})) [
          "shared/nomad-ca/ca.key"
          "shared/nomad-jwt/signing.key"
          "shared/cloudflare/provision-token"
        ]
        && c.age.secrets ? "shared/nomad-ca/ca.crt";
    }
    {
      name = "an install-time secret is on no running node, and stays where the install reads it";
      ok =
        (file secure "luks" "passphrase").exists
        &&
          (file secure "luks" "passphrase").path
          == "/run/partitioning-secrets/per-machine/node1/luks/passphrase"
        && lib.all (
          n: !lib.hasInfix "luks" n && !lib.hasInfix "volume-identity" n && !lib.hasInfix "initrd-ssh" n
        ) (ageNames secure)
        && !(secure.age.secrets ? "per-machine/node1/emergency-access/password");
    }
    {
      name = "a worker is given no Nomad server's secret";
      ok =
        !(worker.cluster.secrets.generators ? nomad-acl)
        && lib.all (n: !lib.hasInfix "nomad-acl" n && !lib.hasInfix "nomad-gossip" n) (ageNames worker);
    }
    {
      name = "a file is read by services or at install, and nothing else can be asked for";
      ok =
        !(evaluates
          (node1.extendModules {
            modules = [ { cluster.secrets.generators.probe.files.x.neededFor = "activation"; } ];
          }).config.cluster.secrets.generators.probe.files.x.neededFor
        );
    }
    {
      name = "a public file named like a ciphertext is refused";
      ok = lib.any (lib.hasInfix "may not be named *.age") (
        failed
          (node1.extendModules {
            modules = [ { cluster.secrets.generators.probe.files."x.age".secret = false; } ];
          }).config
      );
    }

    # ── how it gets there ───────────────────────────────────────────────────
    {
      name = "a node decrypts with its sealed identity and nothing else, from files rekeyed into the repository";
      ok =
        c.age.identityPaths == [ c.cluster.secrets.identityPath ]
        && c.age.rekey.storageMode == "local"
        # The operators' YubiKeys need their plugin; a node's `age1pq1` key needs none.
        && map lib.getName c.age.rekey.agePlugins == [ "age-plugin-yubikey" ]
        # The node's own age (lib/age.nix): systemd-creds for the sealed identity, no plugin.
        && lib.hasSuffix "-cluster-node-age/bin/age" c.age.ageBin
        && c.age.ageBin == real.config.age.ageBin;
    }
    {
      name = "an activation opens the identity before the first secret and forgets it after the last";
      ok =
        let
          # Positions, not lib.hasInfix: its regular expression overflows the stack on a
          # whole activation script.
          parts = marker: lib.splitString marker c.system.activationScripts.script;
          at = marker: builtins.stringLength (lib.head (parts marker));
          before = a: b: lib.length (parts a) > 1 && lib.length (parts b) > 1 && at a < at b;
        in
        before "snippet clusterOpenIdentity" "snippet agenixInstall"
        && before "snippet agenixInstall" "snippet clusterCloseIdentity"
        && before "snippet clusterCloseIdentity" "snippet users";
    }
    {
      name = "a node's identity is the one sealed by its TPM, before and after its install";
      ok =
        let
          s = cfg: cfg.cluster.secrets.identityPath;
        in
        s c == "/var/lib/cluster-secrets/identity.cred"
        && s real.config == s c
        && lib.hasPrefix "age1pq1" real.config.age.rekey.hostPubkey
        && c.cluster.secrets.export.sealedIdentityPath == "/var/lib/cluster-secrets/identity.cred"
        && !(c.cluster.secrets.export ? identityKind)
        && !(c.cluster.secrets.export ? identityStoredAs);
    }
    {
      # library 5.x took an age-plugin-tpm key; this one would decrypt nothing with it
      # (docs/security/encryption.md, "Post-quantum").
      name = "a node whose recipient is an age-plugin-tpm key (age1tag1) is refused, naming the way off it";
      ok =
        let
          tag =
            (real.extendModules {
              modules = [
                {
                  age.rekey.hostPubkey = lib.mkForce "age1tag1qv42r8p30xkamqah76xqqdyffj0ttemvxlkpykzedvt2ujwmwxh7y3h2ne5";
                }
              ];
            }).config;
          refused = lib.filter (lib.hasInfix "not a sealed post-quantum identity") (failed tag);
        in
        lib.length refused == 1
        && lib.hasInfix "avc boot identity node1 --pq" (lib.head refused)
        && !(lib.any (lib.hasInfix "not a sealed post-quantum identity") (failed real.config));
    }
    {
      # The node's age opens a sealed identity by its name (lib/age.nix).
      name = "a sealed identity's path ends in .cred";
      ok =
        !(evaluates
          (node1.extendModules {
            modules = [ { cluster.secrets.sealedIdentityPath = "/var/lib/cluster-secrets/identity.txt"; } ];
          }).config.cluster.secrets.sealedIdentityPath
        );
    }
    {
      name = "a node with no recipient yet evaluates, with placeholders that nothing was rekeyed for";
      ok =
        c.age.rekey.hostPubkey == dummyPubkey
        && evaluates (map (s: s.file.drvPath) (lib.attrValues c.age.secrets))
        && lib.all (s: lib.hasInfix "placeholder" s.file.name) (lib.attrValues c.age.secrets);
    }
    {
      name = "a node with a recipient is built from its own rekeyed files";
      ok =
        real.config.age.rekey.hostPubkey == lib.removeSuffix "\n" (
          builtins.readFile (agenixFixture.directory + "/secrets/recipients/node1.pub")
        )
        &&
          ageNames real.config == [
            "per-machine/node1/wg-ctrl/private"
            "shared/canary/value"
          ]
        && lib.all (s: lib.hasSuffix "-${s.name}.age" s.file) (lib.attrValues real.config.age.secrets);
    }
    {
      # agenix-rekey's own assertion: "Rekeyed secret for age.secrets.<n> not found,
      # please run `agenix rekey -a` again". A missing rekeyed file stops the build; it
      # never becomes a node without the secret.
      name = "a node with a recipient and a secret nobody rekeyed for it does not evaluate";
      ok =
        !(evaluates
          (real.extendModules {
            modules = [
              {
                age.secrets.unrekeyed.rekeyFile = agenixFixture.directory + "/secrets/shared/canary/value.age";
              }
            ];
          }).config.age.secrets.unrekeyed.file
        );
    }

    # ── not built short of a secret ─────────────────────────────────────────
    {
      # And so no closure changes: the gate is no derivation at all when it passes.
      name = "a site's node whose every secret is in the repository has nothing to refuse, and no gate in its build";
      ok =
        c.cluster.secrets.requireProvisioned
        && c.cluster.secrets.unprovisioned == [ ]
        && gateOf c == [ ]
        && lib.all (
          n: fixtureCluster.nixosConfigurations.${n}.config.cluster.secrets.unprovisioned == [ ]
        ) (lib.attrNames fixtureTopology.nodes);
    }
    {
      name = "a node given a secret with no source in the repository is not built, and the gate names each file and what makes it";
      ok =
        let
          u = unprovisionedApp.config.cluster.secrets;
          key = lineFor unprovisionedApp.config "secrets/shared/probe-jfs/pg-password.age";
          s3 = lineFor unprovisionedApp.config "secrets/shared/probe-jfs-s3/secret-key.age";
        in
        lib.length u.unprovisioned == 5
        && lib.length (gateOf unprovisionedApp.config) == 1
        && key != null
        && lib.hasInfix "/run/secrets/shared/probe-jfs/pg-password" key
        && lib.hasSuffix "`avc secrets provision`" key
        && s3 != null
        && lib.hasSuffix "`avc cloud apply` (topology.cloud issues it)" s3
        # The node still evaluates, as `avc secrets provision` needs it to.
        && evaluates unprovisionedApp.config.system.build.toplevel.drvPath;
    }
    {
      # ci-reader, github-app, cloudflare/provision-token and the like: in the
      # repository for the operator, on no node, so no node waits for them.
      name = "an operator's secret, an install-time one and a public file are not asked of a node";
      ok =
        let
          extended =
            (node1.extendModules {
              modules = [
                {
                  cluster.secrets.generators.probe-operator.files.token.deploy = false;
                  cluster.secrets.generators.probe-install.files.key.neededFor = "partitioning";
                  cluster.secrets.generators.probe-public.files.value.secret = false;
                }
              ];
            }).config;
        in
        extended.cluster.secrets.unprovisioned == [ ] && gateOf extended == [ ];
    }
    {
      name = "a node with a recipient and a source nobody rekeyed for it does not evaluate, and the assertion names every file and the rekeyed one agenix-rekey looks for";
      ok =
        let
          messages = failed unrekeyed.config;
          canaryLine = lineFor unrekeyed.config "secrets/shared/canary/value.age is not rekeyed";
          # The name the gate gives, which must be the committed one.
          named = lib.head (builtins.match ".*\\(no (secrets/rekeyed/node1/[^ ]+)\\).*" canaryLine);
        in
        canaryLine != null
        && lib.hasSuffix "`avc secrets rekey`" canaryLine
        && builtins.pathExists (agenixFixture.directory + "/${named}")
        && lineFor unrekeyed.config "wg-ctrl/private.age is not rekeyed" != null
        # One message, with the sources this site never generated in it too.
        && lib.any (
          m:
          lib.hasInfix canaryLine m
          && lib.hasInfix "secrets/shared/nomad-acl/token.age is not in the repository" m
        ) messages
        && !(evaluates unrekeyed.config.system.build.toplevel.drvPath)
        # And the fixture as committed, rekeyed, asserts nothing of the kind.
        && !(lib.any (lib.hasInfix "is not rekeyed") (failed real.config));
    }

    # ── fail closed ─────────────────────────────────────────────────────────
    {
      name = "Nomad does not start on a boot whose secrets did not all decrypt, nor what retries until it answers";
      ok =
        lib.sort lib.lessThan c.cluster.secrets.gate == [
          "nomad-acl-init.service"
          "nomad-bootstrap.service"
          "nomad-login@avc.service"
          "nomad-login@fence.service"
          "nomad-login@node-meta.service"
          "nomad-login@registrar.service"
          "nomad.service"
        ]
        &&
          lib.sort lib.lessThan worker.cluster.secrets.gate == [
            "nomad-login@avc.service"
            "nomad-login@fence.service"
            "nomad-login@node-meta.service"
            "nomad.service"
          ]
        && c.systemd.services.cluster-secrets.requiredBy == c.cluster.secrets.gate
        && c.systemd.services.cluster-secrets.before == c.cluster.secrets.gate
        && c.systemd.services.cluster-secrets.serviceConfig.RemainAfterExit;
    }
    {
      # systemd keeps the start job of a oneshot it is restarting, and multi-user.target
      # waits for it: with the agent held, a unit left to retry against it would keep
      # the boot from finishing.
      name = "every unit that starts with the boot and retries after Nomad is held with it";
      ok =
        let
          retriesAfterNomad = lib.attrNames (
            lib.filterAttrs (
              _: u:
              lib.elem "nomad.service" u.after
              && lib.elem "multi-user.target" u.wantedBy
              && (u.serviceConfig.Type or "") == "oneshot"
              && (u.serviceConfig.Restart or "no") != "no"
            ) c.systemd.services
          );
        in
        retriesAfterNomad != [ ]
        && lib.all (u: lib.elem "${u}.service" c.cluster.secrets.gate) retriesAfterNomad;
    }
    {
      name = "the gate is not restarted by a switch, and the watch runs without it";
      ok =
        !c.systemd.services.cluster-secrets.restartIfChanged
        && c.systemd.timers.cluster-secrets-watch.wantedBy == [ "timers.target" ]
        &&
          c.systemd.services.cluster-secrets-watch.serviceConfig.ExecStart
          == c.systemd.services.cluster-secrets.serviceConfig.ExecStart;
    }
    {
      # The gate's unit file is in the boot stack (lib/boot-stack.nix), so it names the
      # list of secrets by its place in /etc, which a switch writes, and not by content.
      name = "the gate reads the node's secrets from /etc, and that list is every secret the node is given";
      ok =
        let
          list = c.environment.etc."cluster-secrets/expected".source;
        in
        lib.hasSuffix " /etc/cluster-secrets/expected" c.systemd.services.cluster-secrets.serviceConfig.ExecStart
        && builtins.readFile list == lib.concatMapStrings (f: "${f.path}\n") c.cluster.secrets.lowered
        && c.cluster.secrets.lowered != [ ];
    }
    {
      # A node whose secrets failed has to be reachable, and has to be able to pull the
      # commit that repairs it.
      name = "nothing a repair needs waits for the gate";
      ok =
        lib.all
          (
            u:
            let
              unit = c.systemd.services.${u};
            in
            !lib.elem "cluster-secrets.service" (unit.requires ++ unit.after ++ unit.bindsTo ++ unit.requisite)
          )
          [
            "sshd"
            "systemd-networkd"
            "cluster-upgrade"
          ];
    }

    # ── for the tool that runs the generators ───────────────────────────────
    {
      name = "every generator of every machine is exported as data";
      ok =
        let
          e = fixtureCluster.secrets;
          tls = e.node1.generators.nomad-tls;
        in
        lib.attrNames e == lib.attrNames fixtureTopology.nodes
        && lib.attrNames e.node1.generators == lib.attrNames gens
        && tls.dependencies == [ "nomad-ca" ]
        && !tls.share
        && lib.isDerivation tls.script
        && tls.validationHash == gens.nomad-tls.validationHash
        && tls.files."agent.key".storedAs == "secrets/per-machine/node1/nomad-tls/agent.key.age"
        && e.node1.generators.ovh-s3.prompts."secret-key".type == "hidden"
        && e.node1.recipient == null
        && evaluates (builtins.unsafeDiscardStringContext (builtins.toJSON e.node2));
    }
  ];

  bad = lib.filter (x: !x.ok) checks;
in
pkgs.runCommand "secrets-checks"
  {
    # The frappe kind's generator, run as avc runs it ($out, nothing else): its
    # encryption key must be one Fernet accepts, or the site encrypts nothing.
    nativeBuildInputs = [ (pkgs.python3.withPackages (p: [ p.cryptography ])) ];
    frappeGenerator = gens.demo-erp.finalScript;
    inherit gateFailure;
  }
  (
    if bad == [ ] then
      ''
        mkdir gen
        env -i out="$PWD/gen" HOME=/var/empty "$frappeGenerator"
        python3 -c 'import sys; from cryptography.fernet import Fernet; Fernet(open(sys.argv[1], "rb").read())' gen/encryption-key \
          || { echo "FAILED: the frappe kind's encryption key is not a Fernet key" >&2; exit 1; }
        # The gate's build fails, and says why in its log, which is what CI shows.
        log="$gateFailure/testBuildFailure.log"
        for want in \
          'node1 would start without 5 secret(s) it reads' \
          'secrets/shared/probe-jfs/rsa.pem.age is not in the repository' \
          'secrets/shared/probe-jfs-s3/access-key.age is not in the repository (probe-jfs-s3/access-key, for /run/secrets/shared/probe-jfs-s3/access-key): `avc cloud apply`'; do
          grep -qF "$want" "$log" || { echo "FAILED: the gate's log does not say: $want" >&2; cat "$log" >&2; exit 1; }
        done
        echo "${toString (builtins.length checks)} secrets checks passed, the frappe kind's generated key is a Fernet key, and the gate's build fails naming each file"
        touch $out
      ''
    else
      ''
        echo "FAILED:" >&2
        ${lib.concatMapStringsSep "\n" (x: ''echo "  - ${x.name}" >&2'') bad}
        exit 1
      ''
  )
