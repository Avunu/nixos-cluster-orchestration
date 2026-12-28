# modules/secrets.nix — how a secret is declared, where it is kept, and how it
# reaches a node. What the cluster's secrets ARE is modules/vars.nix and the kinds.
#
# ── declared ────────────────────────────────────────────────────────────────
# `cluster.secrets.generators.<name>` describes how a set of files is made: a script
# that writes them to $out, the programs it needs, what it asks the operator
# ($prompts/<name>), and the generators whose files it reads ($in/<generator>/<file>).
# Nothing on a node ever runs one. `cluster.secrets.export` is the same information as
# data, for the tool on the operator's machine that does.
#
# ── kept ────────────────────────────────────────────────────────────────────
# One file per generator file in the site's repository, by lib/secrets-layout.nix:
# a secret encrypted to the operators' master identities, a public file in the clear.
#
# ── on a node ───────────────────────────────────────────────────────────────
# A file that is secret, deployed and read by services becomes an agenix secret at the
# path the modules read, /run/secrets/<scope>/<generator>/<file>. Its `rekeyFile` is
# the master-encrypted source, which the node cannot read; `agenix rekey` re-encrypts
# it to this node's recipient and commits the result, and that file is what the
# closure carries. A switch therefore needs nothing uploaded and no operator key, which
# is what the pull loop (modules/pull-deploy.nix) requires.
#
# The node's identity is an `age-keygen -pq` one (ML-KEM-768 + X25519), post-quantum,
# kept only as a systemd-creds credential sealed by the node's TPM
# (`sealedIdentityPath`, `*.cred`), and its committed recipient is `age1pq1…`. The
# node's `age` opens it through the TPM into a pipe (lib/age.nix, `node`); its
# plaintext is never a file, and the credential is of no use off the machine.
#
# A node whose committed recipient is anything else is refused at evaluation. That is
# an age-plugin-tpm key (`age1tag1…`, P-256), which library 5.x and earlier supported:
# move such a node with that library's `avc boot identity <node> --pq` before taking
# this one (docs/security/encryption.md, "Post-quantum").
#
# What a node is never given: a file with `deploy = false` (an operator's, or an
# input to another generator), and a file with `neededFor = "partitioning"` (read once,
# at install). Neither is rekeyed, so neither is in any closure.
#
# A declared file whose source is not in the repository yet is not lowered: the node
# evaluates without it, as a new site must before its secrets exist (`avc secrets
# provision` and `avc boot preflight` evaluate it). What reads it would find nothing at
# its path, so a node does not BUILD without it: with `requireProvisioned` (mkCluster
# sets it) such a file is a build gate in `system.checks` that names each one and the
# command that makes it. A file that is generated and not rekeyed for a node that has a
# recipient already stops the evaluation (agenix-rekey's assertion, at the first such
# file); an assertion of ours comes before it and names every file the node is short
# of. The site's merge gate builds every node's system, so a change that needs a secret
# nobody generated or rekeyed fails there, before any node has it, and a node that is
# handed one anyway keeps the generation it runs. Both read only which files exist in
# the repository, so CI needs no key. lib/mk-app-container.nix refuses an app's own
# mounted secrets at evaluation already.
#
# A node with no recipient in the repository yet (not installed) gets agenix-rekey's
# placeholders, which decrypt nowhere, and its warning.
#
# The identity is made on the node's TPM before anything is installed (`avc boot
# install`, from the installer the node is booted into): the recipient is committed,
# what the node reads is rekeyed to it, and only then is the system built, so the first
# closure a node ever boots already holds its secrets. The sealed identity goes to
# `sealedIdentityPath` on the new root and nowhere else: no copy is kept, since one that
# the operators' keys open would be P-256 until they are post-quantum too, and a reinstall
# makes a new identity and rekeys.
#
# ── fail closed ─────────────────────────────────────────────────────────────
# agenix decrypts during activation and carries on when a file does not decrypt: the
# boot completes, the secret is absent, and after a live switch the previous values are
# gone too. `cluster-secrets.service` turns that into a failed unit: it requires every
# lowered secret at its path, once per boot, and `cluster.secrets.gate` lists the units
# that do not start without it. That is Nomad's agent, the one unit that makes a node
# take work: with no agent the node runs no app and the servers see it down, where a
# node short one secret would otherwise join and start the apps that do not need it.
# And the units that only talk to that agent and retry until it answers
# (modules/nomad-acl.nix, modules/nomad-register.nix): systemd keeps the start job of
# a oneshot it is restarting, so left to retry against an agent that is held they
# would keep the boot from ever finishing.
#
# Not gated, on purpose: sshd, networkd and the pull loop, because a node whose secrets
# failed must stay reachable and must still be able to pull the commit that repairs it;
# and the infrastructure units that read a secret, which fail on the missing file by
# themselves.
#
# A gate that passed does not run again on a switch, because a unit it holds would be
# restarted with it. `cluster-secrets-watch` does, every minute: the same check, a
# failed unit, and `cluster_secrets_missing` for SecretsMissing (lib/alert-rules.nix).
# A gate that failed is started again by the next switch, which starts every active
# target again (multi-user.target among them), and what it held starts after it.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  layout = import ../lib/secrets-layout.nix;
  ages = import ../lib/age.nix { inherit pkgs; };
  cfg = config.cluster.secrets;
  dir = cfg.directory;

  fileType =
    generator:
    types.submodule (
      { name, config, ... }:
      let
        rel = "${
          layout.scope {
            inherit (generator) share;
            inherit (cfg) machine;
          }
        }/${generator.name}";
      in
      {
        options = {
          name = mkOption {
            type = types.str;
            default = name;
            readOnly = true;
            description = "The file's name under $out.";
          };
          secret = mkOption {
            type = types.bool;
            default = true;
            description = "Whether the file is encrypted in the repository. A public file is committed in the clear and readable at evaluation, as `value`.";
          };
          deploy = mkOption {
            type = types.bool;
            default = true;
            description = "Whether a node is given the file. False for an operator's secret and for one that only another generator reads.";
          };
          owner = mkOption {
            type = types.str;
            default = "root";
            description = "The file's owner on the node.";
          };
          group = mkOption {
            type = types.str;
            default = "root";
            description = "The file's group on the node.";
          };
          mode = mkOption {
            type = types.strMatching "^[0-7]{4}$";
            default = "0400";
            description = "The file's mode on the node.";
          };
          neededFor = mkOption {
            type = types.enum [
              "partitioning"
              "services"
            ];
            default = "services";
            description = ''
              When the file is read. `services`: by units on the running node, where
              activation decrypts it. `partitioning`: once, at install, by disko and its
              hooks; it is on no running node.
            '';
          };
          path = mkOption {
            type = types.str;
            readOnly = true;
            description = "Where the file is on the node; for a public file, where it is in the repository.";
            default =
              if !config.secret then
                toString config.source
              else if config.neededFor == "partitioning" then
                "${layout.partitioningDir}/${rel}/${name}"
              else
                "${layout.runtimeDir}/${rel}/${name}";
          };
          source = mkOption {
            type = types.path;
            readOnly = true;
            description = "The file in the site's repository: the master-encrypted ciphertext, or the public value.";
            default = (if config.secret then layout.source else layout.public) dir rel name;
          };
          storedAs = mkOption {
            type = types.str;
            readOnly = true;
            description = "`source`, relative to the site's directory.";
            default = layout.storedAs {
              inherit rel;
              inherit (config) secret;
              file = name;
            };
          };
          exists = mkOption {
            type = types.bool;
            readOnly = true;
            description = "Whether `source` is in the repository, which is to say whether the generator has run.";
            default = builtins.pathExists config.source;
          };
          value = mkOption {
            type = types.str;
            readOnly = true;
            description = "A public file's content. Guard a read with `exists`: there is no value before the generator has run.";
            default =
              if config.secret then
                throw "cluster.secrets: ${generator.name}/${name} is a secret, and has no value at evaluation."
              else if config.exists then
                builtins.readFile config.source
              else
                throw "cluster.secrets: ${generator.name}/${name} has not been generated for ${cfg.machine} (no ${config.storedAs}).";
          };
        };
      }
    );

  promptType = types.submodule (
    { name, ... }:
    {
      options = {
        description = mkOption {
          type = types.str;
          default = name;
          description = "What the operator is asked for.";
        };
        type = mkOption {
          type = types.enum [
            "hidden"
            "line"
            "multiline"
            "multiline-hidden"
          ];
          default = "line";
          description = "How the answer is read.";
        };
        persist = mkOption {
          type = types.bool;
          default = false;
          description = "Whether the answer is itself a file of the generator, of the prompt's name.";
        };
      };
    }
  );

  # A scalar, or a set of scalars or of such sets. No lists: their order would be part
  # of the hash.
  scalar = types.oneOf [
    types.bool
    types.int
    types.str
  ];
  validationType = types.nullOr (
    types.oneOf [
      scalar
      (types.attrsOf (
        types.oneOf [
          scalar
          (types.attrsOf scalar)
        ]
      ))
    ]
  );

  generatorType = types.submodule (
    { name, config, ... }:
    let
      persisted = lib.attrNames (lib.filterAttrs (_: p: p.persist) config.prompts);
    in
    {
      options = {
        name = mkOption {
          type = types.str;
          default = name;
          readOnly = true;
          description = "The generator's name: its directory in the repository and on a node.";
        };
        share = mkOption {
          type = types.bool;
          default = false;
          description = "Whether the fleet has one value (made once, the same on every node that declares the generator) or each node its own.";
        };
        files = mkOption {
          type = types.attrsOf (fileType config);
          default = { };
          description = "The files the script writes to $out.";
        };
        prompts = mkOption {
          type = types.attrsOf promptType;
          default = { };
          description = "What the operator is asked before the script runs, each answer a file at $prompts/<name>.";
        };
        dependencies = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Generators whose files the script reads, at $in/<generator>/<file>.";
        };
        runtimeInputs = mkOption {
          type = types.listOf types.package;
          default = [ ];
          description = "Packages on the script's PATH.";
        };
        script = mkOption {
          type = types.lines;
          default = "";
          description = "Bash. Writes every declared file to $out.";
        };
        validation = mkOption {
          type = validationType;
          default = null;
          description = "Values the files depend on. When they change the files are stale and are made again.";
        };
        validationHash = mkOption {
          type = types.nullOr types.str;
          readOnly = true;
          description = "A hash of `validation`, or null without one.";
          default =
            if config.validation == null then
              null
            else
              builtins.hashString "sha256" (builtins.toJSON config.validation);
        };
        finalScript = mkOption {
          type = types.package;
          readOnly = true;
          description = "The script as it is run: its PATH set, a persisted prompt copied to its file. Run with $out, $in and $prompts set.";
          default = pkgs.writeScript "generator-${name}" ''
            #!${pkgs.runtimeShell}
            set -euo pipefail
            # Exported: avc runs a generator with no environment, where a PATH bash sets is
            # its own, and a program the script starts would find nothing on it.
            export PATH=${lib.makeBinPath (config.runtimeInputs ++ [ pkgs.coreutils ])}
            ${lib.concatMapStrings (p: ''
              cat "$prompts/${p}" > "$out/${p}"
            '') persisted}
            ${config.script}
          '';
        };
      };
      config.files = lib.genAttrs persisted (_: { });
    }
  );

  allFiles = lib.concatLists (
    lib.mapAttrsToList (
      _: g: lib.mapAttrsToList (_: f: f // { generator = g.name; }) g.files
    ) cfg.generators
  );
  # agenix's name for a file: its path below /run/secrets.
  ageName = f: lib.removePrefix "${layout.runtimeDir}/" f.path;

  recipientFile = layout.recipient dir cfg.machine;
  hasRecipient = builtins.pathExists recipientFile;

  # Where agenix-rekey looks for a file rekeyed to this node (its modules/agenix-rekey.nix,
  # `rekeyedLocalSecret`; avc's `rekeyed_name` is the same): a hash of the recipient and
  # of the source, then agenix's name for it. Read only for a file whose source exists.
  rekeyedStoredAs =
    f:
    let
      pubkeyHash = builtins.hashString "sha256" (lib.removeSuffix "\n" (builtins.readFile recipientFile));
      ident = builtins.substring 0 32 (
        builtins.hashString "sha256" (pubkeyHash + builtins.hashFile "sha256" f.source)
      );
    in
    "${layout.rekeyedStoredAs cfg.machine}/${ident}-${ageName f}.age";
  # A node with no recipient is given placeholders and needs nothing rekeyed.
  isRekeyed = f: !hasRecipient || builtins.pathExists (dir + "/${rekeyedStoredAs f}");

  # What `avc` command puts a missing source in the repository.
  makes =
    f:
    if lib.elem f.generator cfg.cloudIssued then
      "`avc cloud apply` (topology.cloud issues it)"
    else
      "`avc secrets provision`";
  unrekeyed = lib.filter (f: !isRekeyed f) cfg.lowered;
  unprovisioned =
    map (
      f: "${f.storedAs} is not in the repository (${f.generator}/${f.name}, for ${f.path}): ${makes f}"
    ) (lib.filter (f: !f.exists) cfg.deployed)
    ++ map (
      f: "${f.storedAs} is not rekeyed for ${cfg.machine} (no ${rekeyedStoredAs f}): `avc secrets rekey`"
    ) unrekeyed;
  report = ''
    cluster-secrets: ${cfg.machine} would start without ${toString (lib.length unprovisioned)} secret(s) it reads, so its system is not built:
    ${lib.concatMapStrings (l: "  - ${l}\n") unprovisioned}
    Each was looked for in the repository, by its path in it; nothing was decrypted. The
    command named writes it, commits it and opens the pull request; once that merges,
    this passes. `avc secrets check` says the same from the operator's machine.
  '';

  # The build gate for a source that is not in the repository: a derivation that fails,
  # naming each file. Not an assertion, because a site evaluates before its secrets
  # exist; and only there when something is missing, so a node that has every secret
  # builds the very system it did before.
  unprovisionedGate = pkgs.runCommand "cluster-secrets-unprovisioned-${cfg.machine}" {
    report = pkgs.writeText "cluster-secrets-unprovisioned-${cfg.machine}" report;
  } ''cat "$report" >&2; exit 1'';

  # A file of the site's repository by its path in it, so that the runner reads the
  # working tree's copy; anything else (a recipient, a path outside) as it is.
  inRepository =
    p:
    let
      s = builtins.unsafeDiscardStringContext (toString p);
      root = builtins.unsafeDiscardStringContext (toString dir) + "/";
    in
    if lib.hasPrefix root s then lib.removePrefix root s else s;

  textDir = "/var/lib/prometheus-node-exporter-text";

  # The paths this node is meant to hold, one per line: the data the check reads, kept
  # out of the check itself and read from /etc. The gate runs once per boot, so its unit
  # file is in the boot stack (lib/boot-stack.nix), and when that file named every secret
  # each secret added or removed was a new boot stack, which held every other node until
  # the canary had rebooted. /etc is written by every switch and is not in the boot stack.
  #
  # Activation decrypts the new closure's secrets before it writes /etc (agenix's
  # install is ordered before `users`, and /etc after it), so the list in /etc never
  # names a secret activation has not got to yet. A secret the new closure drops is gone
  # from /run/secrets a moment before it is gone from the list; a watch tick in that
  # moment fails once, as a tick of the old unit, which named the list itself, could
  # until the switch reloaded it.
  expected = pkgs.writeText "cluster-secrets-expected" (
    lib.concatMapStrings (f: "${f.path}\n") cfg.lowered
  );
  expectedAt = "/etc/cluster-secrets/expected";

  # The check, given the list to require as $1. The gate and the watch run the same
  # command, so the watch, within a minute of every switch, has run the gate's code
  # against the gate's list before any boot does.
  check = pkgs.writeShellScript "cluster-secrets-check" ''
    set -u
    list=''${1:?usage: cluster-secrets-check <list of paths>}
    # Fail closed: a list that is not there requires nothing, and would pass.
    if [ ! -r "$list" ]; then
      echo "cluster-secrets: $list, the list of this node's secrets, is missing" >&2
      exit 1
    fi
    expected=0
    missing=0
    while IFS= read -r p; do
      [ -n "$p" ] || continue
      expected=$((expected + 1))
      if [ ! -e "$p" ]; then
        echo "cluster-secrets: $p is missing: it did not decrypt at activation" >&2
        missing=$((missing + 1))
      fi
    done < "$list"
    # Write-then-rename, so a scrape never reads half a file.
    ${pkgs.coreutils}/bin/mkdir -p ${textDir}
    printf 'cluster_secrets_missing %s\ncluster_secrets_expected %s\n' "$missing" "$expected" \
      > ${textDir}/cluster_secrets.prom.tmp
    ${pkgs.coreutils}/bin/mv ${textDir}/cluster_secrets.prom.tmp ${textDir}/cluster_secrets.prom
    if [ "$missing" -gt 0 ]; then
      echo "cluster-secrets: $missing of $expected secrets are missing." \
        "The node's age identity is ${cfg.identityPath}, opened by its TPM: \`journalctl -b | grep 'age: error'\` has why." >&2
      exit 1
    fi
  '';
in
{
  options.cluster.secrets = {
    generators = mkOption {
      type = types.attrsOf generatorType;
      default = { };
      description = "How each set of secret and public files is made. See modules/secrets.nix.";
    };

    directory = mkOption {
      type = types.path;
      description = "The site's repository (mkCluster's `directory`), where lib/secrets-layout.nix puts every file.";
    };
    machine = mkOption {
      type = types.str;
      description = "This machine's name in the repository's layout: its key under topology.nodes.";
    };

    masterIdentities = mkOption {
      type = types.listOf types.unspecified;
      default = [ ];
      description = "The operators' age identities, as agenix-rekey's `age.rekey.masterIdentities` takes them (mkCluster's `masterIdentities`).";
    };
    extraEncryptionPubkeys = mkOption {
      type = types.listOf types.unspecified;
      default = [ ];
      description = "Recipients every secret is also encrypted to and nothing is decrypted with day to day: the offline one (mkCluster's `extraRecipients`).";
    };

    identityPath = mkOption {
      type = types.str;
      default = cfg.sealedIdentityPath;
      defaultText = lib.literalExpression "config.cluster.secrets.sealedIdentityPath";
      description = ''
        The identity this node decrypts its secrets with: its TPM-sealed post-quantum
        identity. It is bound to the TPM and to no boot state, so anything booted on
        the machine can decrypt the node's secrets with it. It belongs on the node's
        encrypted disk, which only the node's own signed boot opens, and not in the
        repository.
      '';
    };
    sealedIdentityPath = mkOption {
      type = types.strMatching ".*\\.cred";
      default = "/var/lib/cluster-secrets/identity.cred";
      description = ''
        Where the node keeps its post-quantum identity, a systemd-creds credential
        sealed by its TPM (lib/age.nix, `cluster-age-identity`). The node's `age` opens
        an identity by this suffix. Where an install, and `avc boot identity`, put a
        new identity.
      '';
    };

    requireProvisioned = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Whether a node's system fails to build while a secret it is given (secret,
        deployed, read by services) has no source in the repository (a build gate), or
        has one and no rekeyed file for a node that has a recipient (an assertion). Each
        names every such file and the `avc` command that makes it. mkCluster sets it on
        every site's node. Off, a file with no source is left out of the node, which only
        the library's tests of a partial site want, and one that is not rekeyed still
        stops the evaluation, at agenix-rekey's own assertion.
      '';
    };
    cloudIssued = mkOption {
      type = types.listOf types.str;
      default = [ ];
      internal = true;
      description = "Generators whose files `avc cloud apply` writes (lib/cloud.nix, `writeback`), which `requireProvisioned` names it for. mkCluster sets it.";
    };
    unprovisioned = mkOption {
      type = types.listOf types.str;
      readOnly = true;
      internal = true;
      description = "What `requireProvisioned` refuses, one line per file.";
      default = unprovisioned;
    };

    gate = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "nomad.service" ];
      description = "Units that are not started on a boot whose secrets did not all decrypt.";
    };

    lowered = mkOption {
      type = types.listOf types.unspecified;
      readOnly = true;
      internal = true;
      description = "The files agenix decrypts on this node: secret, deployed, read by services, and generated.";
      default = lib.filter (f: f.exists) cfg.deployed;
    };
    deployed = mkOption {
      type = types.listOf types.unspecified;
      readOnly = true;
      internal = true;
      description = "The files a node is meant to hold, generated yet or not.";
      default = lib.filter (f: f.secret && f.deploy && f.neededFor == "services") allFiles;
    };

    export = mkOption {
      type = types.unspecified;
      readOnly = true;
      description = ''
        Every generator of this machine as data, for the tool that runs them:
        `nix eval --json .#clusterSecrets.<machine>`. `script` is a store path to run
        with $out, $in and $prompts set, and `scriptDrv` the derivation that builds it
        (`nix build '<scriptDrv>^out'`); `storedAs` is where each file goes, relative to
        the site's directory, a secret encrypted to the master recipients:
        `masterIdentities` (each `{ identity; pubkey; }`, the identity relative to the
        site's directory when it is a file in it) and `extraRecipients`.
        `validationStoredAs` is where the runner records `validationHash`.
        `recipientStoredAs` is where an install puts the node's recipient, and
        `identityPath` and `sealedIdentityPath` where its sealed identity goes on the
        node.
      '';
      default = {
        inherit (cfg) machine;
        recipient =
          if builtins.pathExists recipientFile then layout.recipientStoredAs cfg.machine else null;
        # What an install writes (tools/avc/avc/flows/boot.py): the recipient, and the
        # sealed identity on the node.
        recipientStoredAs = layout.recipientStoredAs cfg.machine;
        inherit (cfg) identityPath sealedIdentityPath;
        # As agenix-rekey normalised them, so the runner and `agenix rekey` encrypt to
        # and decrypt with the same keys.
        masterIdentities = map (i: {
          identity = inRepository i.identity;
          inherit (i) pubkey;
        }) config.age.rekey.masterIdentities;
        extraRecipients = map inRepository config.age.rekey.extraEncryptionPubkeys;
        generators = lib.mapAttrs (_: g: {
          inherit (g) share dependencies validationHash;
          validationStoredAs = layout.validationStoredAs "${
            layout.scope {
              inherit (g) share;
              inherit (cfg) machine;
            }
          }/${g.name}";
          script = g.finalScript;
          scriptDrv = g.finalScript.drvPath;
          inherit (g) runtimeInputs;
          prompts = lib.mapAttrs (_: p: { inherit (p) description type persist; }) g.prompts;
          files = lib.mapAttrs (_: f: {
            inherit (f)
              secret
              deploy
              neededFor
              owner
              group
              mode
              path
              storedAs
              exists
              ;
          }) g.files;
        }) cfg.generators;
      };
    };
  };

  config = {
    assertions = [
      {
        # A node on an age-plugin-tpm key (`age1tag1…`), which library 5.x supported and
        # this one does not: it would decrypt nothing at its next activation.
        # agenix-rekey's recipient, which is the committed one unless a test sets another.
        assertion = !hasRecipient || lib.hasPrefix "age1pq1" config.age.rekey.hostPubkey;
        message = "cluster.secrets: ${cfg.machine}'s committed recipient (${layout.recipientStoredAs cfg.machine}) is not a sealed post-quantum identity's (`age1pq1…`): it is an age-plugin-tpm key, which this library no longer decrypts with. Move ${cfg.machine} first, on library 5.x: `avc boot identity ${cfg.machine} --pq`, merge, deploy (docs/security/encryption.md, \"Post-quantum\").";
      }
      {
        assertion = lib.all (f: f.secret || !lib.hasSuffix ".age" f.name) allFiles;
        message = "cluster.secrets: a public file may not be named *.age: that is where its generator's secret of the same stem is kept (lib/secrets-layout.nix).";
      }
      {
        # A node with a recipient and a file not rekeyed for it does not evaluate:
        # agenix-rekey's own assertion stops at the first such file, when the
        # activation script is built. This one comes first, because the toplevel checks
        # assertions before it builds anything, and names every file the node is short
        # of, sources included, with the command for each.
        assertion = !(cfg.requireProvisioned && unrekeyed != [ ]);
        message = report;
      }
      {
        assertion = lib.all (f: !lib.elem f.name layout.reserved) allFiles;
        message = "cluster.secrets: no file may be named ${lib.concatStringsSep " or " layout.reserved}: the generator runner keeps its own record there (lib/secrets-layout.nix).";
      }
    ];

    # The node's identity and nothing else, opened by its TPM (nixos-common; the `age` that
    # does it is lib/age.nix's, which the flake gives it).
    nixosCommon.sealedIdentity = {
      enable = true;
      path = cfg.identityPath;
    };

    age = {
      # Each activation decrypts into a new directory on a tmpfs that never swaps and
      # points /run/secrets at it, so a file is either the new value or absent.
      secretsDir = layout.runtimeDir;
      secretsMountPoint = "${layout.runtimeDir}.d";

      rekey = {
        storageMode = "local";
        localStorageDir = layout.rekeyed dir cfg.machine;
        hostPubkey = lib.mkIf (builtins.pathExists recipientFile) (
          lib.removeSuffix "\n" (builtins.readFile recipientFile)
        );
        inherit (cfg) masterIdentities extraEncryptionPubkeys;
        # On the operator's machine, for `agenix rekey`: the master identities are
        # YubiKeys (age-plugin-yubikey 0.6.0, lib/age.nix). A node's recipient is
        # `age1pq1`, which Go age encrypts to natively.
        agePlugins = [ ages.age-plugin-yubikey ];
      };

      secrets = lib.listToAttrs (
        map (
          f:
          lib.nameValuePair (ageName f) {
            rekeyFile = f.source;
            inherit (f) owner group mode;
          }
        ) cfg.lowered
      );
    };

    # The TPM opens the identity once for an activation, not once for each secret: that is
    # most of a second a time, and with six hundred secrets it was nine minutes of every
    # switch and every boot. agenix calls `age.ageBin` by its path for each secret, and a
    # shell function of that name is found first, so the function answers for the length of
    # agenixInstall: it gives age the identity from a variable of this shell, through a
    # pipe. The identity is in no file, no argument and no environment.
    #
    # `age.ageBin` itself is as it was, and is what runs when the TPM does not open the
    # identity here: every secret then fails with age's own message, as before. It is also
    # why this is not a new boot stack (lib/boot-stack.nix): a switch runs all of it.
    #
    # agenix has an agenixInstall only where there is a secret.
    system.activationScripts =
      lib.mkIf (config.nixosCommon.sealedIdentity.enable && config.age.secrets != { })
        {
          clusterOpenIdentity = {
            deps = [
              "agenixNewGeneration"
              "specialfs"
            ];
            text = ''
              _cluster_identity=
              if [ -s ${lib.escapeShellArg cfg.identityPath} ]; then
                _cluster_identity=$(${config.systemd.package}/bin/systemd-creds decrypt --name=${ages.credential} ${lib.escapeShellArg cfg.identityPath} -) || _cluster_identity=
              fi
              if [ -n "$_cluster_identity" ]; then
                function ${config.age.ageBin} {
                  local args=() a
                  for a in "$@"; do
                    [ "$a" != ${lib.escapeShellArg cfg.identityPath} ] || a=-
                    args+=("$a")
                  done
                  printf '%s\n' "$_cluster_identity" | ${pkgs.age}/bin/age "''${args[@]}"
                }
              fi
            '';
          };
          agenixInstall.deps = [ "clusterOpenIdentity" ];
          clusterCloseIdentity = {
            deps = [ "agenixInstall" ];
            text = ''
              unset -f ${config.age.ageBin}
              unset -v _cluster_identity
            '';
          };
          # Before anything else that runs after agenix's part.
          users.deps = [ "clusterCloseIdentity" ];
        };

    environment.etc."cluster-secrets/expected".source = expected;
    system.checks = lib.mkIf (cfg.requireProvisioned && unprovisioned != [ ]) [ unprovisionedGate ];

    systemd.services.cluster-secrets = {
      description = "Require every secret this node was given";
      wantedBy = [ "multi-user.target" ];
      before = cfg.gate;
      requiredBy = cfg.gate;
      # Once per boot. Restarted on a switch, it would restart what it gates.
      restartIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        # The list by its place in /etc, not its store path, so that the unit file, and
        # with it the boot stack, is the same whatever secrets the node holds. At a boot
        # activation has written /etc from the booted closure before this runs.
        ExecStart = "${check} ${expectedAt}";
      };
    };

    systemd.services.cluster-secrets-watch = {
      description = "Check that every secret this node was given is still there";
      serviceConfig = {
        Type = "oneshot";
        # The gate's command, word for word: a switch runs it within the minute.
        ExecStart = "${check} ${expectedAt}";
      };
    };
    systemd.timers.cluster-secrets-watch = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "1min";
        OnUnitActiveSec = "1min";
        AccuracySec = "10s";
      };
    };
  };
}
