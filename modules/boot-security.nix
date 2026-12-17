# modules/boot-security.nix — what a node must be, and the one way out of it.
#
# A node either carries a reason in `topology.nodes.<n>.insecurePlaintextBoot`, or
# its evaluation fails unless the RESULTING configuration has LUKS under the pool,
# Lanzaboote, a TPM slot on every leg and the rest. The assertions below read results, not intent,
# so a host file that swaps `disko.devices` for a plain layout or forces
# `boot.lanzaboote.enable = false` fails too. tests/security-policy.nix proves each
# of them, one forced control at a time.
#
# This is fail-closed by construction: a new site that fills in nothing fails, and
# says what to do. They are assertions rather than `throw`s because generating
# a node's secrets evaluates the machine to discover its generators, before any of the
# values below can exist (lib/mk-app-container.nix documents the same rule). A
# throw would stop a new site from ever generating them. Assertions fire only when
# the toplevel is forced.
#
# The behaviour that satisfies them lives in modules/boot-security-core.nix. The
# assertions stay here as well as in the core: this is the fleet's posture, which
# must hold however the core is staged, and the boot VM tests import the core with
# states this module would refuse (their specialisations, to begin with).
{
  config,
  lib,
  pkgs,
  topology,
  node,
  nodeName,
  clusterSite,
  ...
}:
let
  optOut = node.insecurePlaintextBoot or null;
  optedOut = optOut != null;
  fleetKeysAck = topology.insecureFleetKeysOnPlaintextDisk or null;

  gens = config.cluster.secrets.generators;
  ssh = import ../lib/ssh.nix;
  # The initrd's hybrid host key (initrd-ssh-pq below), once the repository has it.
  hybridPub = gens.initrd-ssh-pq.files."ssh_host_mldsa44_ed25519_key.pub";
  hybridHostKeyPath = "/var/lib/initrd-ssh/ssh_host_mldsa44_ed25519_key";
  security = topology.security or { };
  nicModules = node.initrdNicModules or [ ];

  # Every refusal names the way out, so a new site is never left guessing. Each
  # message's first sentence is unique: tests/security-policy.nix matches on it, so
  # a test cannot pass because some other assertion failed.
  refuseUnless = assertion: what: {
    inherit assertion;
    message =
      "boot security: node ${nodeName}: ${what}\n"
      + "A node that may hold plaintext instead sets"
      + " topology.nodes.${nodeName}.insecurePlaintextBoot = \"<reason>\".";
  };

  # ── disk layout ───────────────────────────────────────────────────────────
  # Each disk's own content plus each of its partitions' content: a pool leg can be
  # a whole disk as easily as a partition.
  layoutContents = lib.concatMap (
    disk:
    let
      content = disk.content or null;
    in
    lib.optional (content != null) content
    ++ lib.filter (c: c != null) (
      map (p: p.content or null) (lib.attrValues (content.partitions or { }))
    )
  ) (lib.attrValues config.disko.devices.disk);
  plainZfsLegs = lib.filter (c: c.type or null == "zfs") layoutContents;
  luksZfsLegs = lib.filter (
    c: c.type or null == "luks" && ((c.content or null).type or null) == "zfs"
  ) layoutContents;

  luksNames = lib.attrNames config.boot.initrd.luks.devices;
  emergencyAccess = config.boot.initrd.systemd.emergencyAccess;

  # ── accounts raw_exec could run as ────────────────────────────────────────
  # Nomad's denied_host_uids is 0-4095,4097-65535. It cannot be widened:
  # 0-4095,4097-4294967294 OOM-panics the agent, because idset.Parse materialises
  # the range. A raw_exec task names its account, and Nomad only checks that account
  # against those ranges, so the gap above 65535 is closed here instead: no account
  # that a task could name can exist in it, and uid 4096 is nomad-apps' alone.
  #
  # Not part of the boot opt-out. raw_exec's lockdown runs in a VM as well as
  # anywhere, so it holds on every node.
  badUidAccounts = lib.filter (
    u: u.uid != null && (u.uid >= 65536 || (u.uid == 4096 && u.name != "nomad-apps"))
  ) (lib.attrValues config.users.users);
in
{
  imports = [ ./boot-security-core.nix ];

  config = lib.mkMerge [
    {
      assertions = [
        {
          assertion = badUidAccounts == [ ];
          message =
            "users.users: raw_exec's denied_host_uids (0-4095,4097-65535) leaves uid 4096 for"
            + " nomad-apps and everything above 65535 uncovered, so neither may be configured."
            + " Offending accounts: "
            + lib.concatMapStringsSep ", " (u: "${u.name} (${toString u.uid})") badUidAccounts;
        }
      ];
    }

    # ── opted out ───────────────────────────────────────────────────────────
    #
    # Keeping client data off such a node protects nothing. Every node holds the fleet's
    # shared secrets whatever runs on it: the JuiceFS volume's key and passphrase
    # (juicefs-rsa), the S3 pair (ovh-s3), the restic password and the backup target's
    # credentials, all `share = true`. Their ciphertext is in the store on a plaintext
    # disk, and the machine's TPM decrypts it for whatever boots there: the node's age
    # identity is bound to the TPM and to no boot state. So a rescue-booted opted-out
    # node decrypts them and, with the bucket, reads every client's files and every
    # backup. So the opt-out takes a second, site-wide
    # reason that says exactly that (topology.insecureFleetKeysOnPlaintextDisk), as the
    # one-member etcd does, and the warning and BootSecurityOptedOut say it too.
    (lib.mkIf optedOut {
      cluster.boot.enable = false;
      warnings = [
        (
          "node ${nodeName} opted out of boot security (insecurePlaintextBoot): ${toString optOut}."
          + " Its disks are plaintext and it has no Secure Boot, and it holds the fleet's shared keys"
          + " (JuiceFS volume key, S3, restic, backup target) where anything booted on the machine"
          + " can have its TPM decrypt them: a rescue boot reads every client's files and backups,"
          + " whatever runs on it."
        )
      ];
      assertions = [
        {
          assertion = builtins.isString optOut && lib.trim optOut != "";
          message = "boot security: node ${nodeName}: insecurePlaintextBoot must be a non-empty string saying why this node holds plaintext.";
        }
        {
          assertion = builtins.isString fleetKeysAck && lib.trim fleetKeysAck != "";
          message =
            "boot security: node ${nodeName}: an opted-out node exposes every client's data, not only its own."
            + " It holds the fleet's shared keys (juicefs-rsa, ovh-s3, restic, backup-target) on a plaintext disk"
            + " beside the age key that decrypts them, so one pulled drive reads every client's files and backups."
            + " Install it encrypted, or accept that for the whole site with"
            + " topology.insecureFleetKeysOnPlaintextDisk = \"<reason>\".";
        }
      ];
    })

    # ── not opted out ───────────────────────────────────────────────────────
    (lib.mkIf (!optedOut) {
      # Partitioning secrets are the one exception to "a node decrypts what it reads
      # from its own closure" (modules/secrets.nix): they are needed only at install,
      # when whatever installs the node puts them there, never by the pull loop, and
      # they are rekeyed to no node. tests/security-policy.nix holds them to an exact
      # allowlist.
      #
      # `luks/passphrase` is the node's recovery key: the one thing besides its TPM that
      # opens its disks, and the one copy of it is this ciphertext, encrypted to the
      # operators. The install gives each leg a slot for it and never uses it to format
      # (modules/boot-security-core.nix); after that it is read only to recover.
      #
      # `luks` and `volume-identity` must never be regenerated once a node is
      # installed: the disks and the identity check are bound to these values. A
      # generator is stale when one of its files is missing or its validation hash
      # differs, so adding a file or a `validation` here replaces the values on the
      # next run.
      cluster.secrets.generators = {
        luks = {
          files.passphrase.neededFor = "partitioning";
          runtimeInputs = [
            pkgs.coreutils
            pkgs.openssl
          ];
          script = ''openssl rand -hex 32 | tr -d '\n' > "$out/passphrase"'';
        };
        volume-identity = {
          files.secret.neededFor = "partitioning";
          files.hash.secret = false;
          runtimeInputs = [
            pkgs.coreutils
            pkgs.openssl
          ];
          script = ''
            openssl rand -hex 32 | tr -d '\n' > "$out/secret"
            sha256sum < "$out/secret" | cut -d' ' -f1 | tr -d '\n' > "$out/hash"
          '';
        };
        initrd-ssh = {
          files."ssh_host_ed25519_key".neededFor = "partitioning";
          files."ssh_host_ed25519_key.pub".secret = false;
          runtimeInputs = [
            pkgs.openssh
            pkgs.coreutils
          ];
          script = ''ssh-keygen -q -t ed25519 -N "" -C initrd-host -f "$out/ssh_host_ed25519_key"'';
        };
        # The initrd's post-quantum host key (ssh-mldsa44-ed25519), which `avc boot unlock`
        # pins in place of the ed25519 one. A generator of its own, not a file more of
        # initrd-ssh: a generator with a file missing is made again whole, and a new
        # ed25519 key would no longer be the one on the node. Optional: a node is built
        # with it once it is in the repository. One installed before it is given it by
        # hand before the generation that names it can install (docs/security/encryption.md, "Post-quantum
        # SSH"); the boot contract and cluster-upgrade make sure of that.
        initrd-ssh-pq = {
          files."ssh_host_mldsa44_ed25519_key".neededFor = "partitioning";
          files."ssh_host_mldsa44_ed25519_key.pub".secret = false;
          runtimeInputs = [
            pkgs.openssh
            pkgs.coreutils
          ];
          script = ''ssh-keygen -q -t mldsa44-ed25519 -N "" -C initrd-host -f "$out/ssh_host_mldsa44_ed25519_key"'';
        };
        emergency-access = {
          files.password.deploy = false;
          files.hash.secret = false;
          runtimeInputs = [
            pkgs.coreutils
            pkgs.openssl
            pkgs.mkpasswd
          ];
          script = ''
            openssl rand -hex 32 | tr -d '\n' > "$out/password"
            mkpasswd -m sha-512 --stdin < "$out/password" | tr -d '\n' > "$out/hash"
          '';
        };
      };

      # Values that may not exist yet are left undefined, not given a stand-in: they
      # are read only once the toplevel is forced, which the assertions below refuse
      # first. A made-up identity hash must never have a way into an initrd.
      cluster.boot = {
        enable = true;
        identity.hash = lib.mkIf gens.volume-identity.files.hash.exists gens.volume-identity.files.hash.value;
        emergency.passwordHash = lib.mkIf gens.emergency-access.files.hash.exists gens.emergency-access.files.hash.value;
        ssh = {
          port = security.initrdSshPort or 2222;
          authorizedKeys = clusterSite.admins;
          hybridHostKeyPath = lib.mkIf hybridPub.exists hybridHostKeyPath;
          hybridHostKeyPub = lib.mkIf hybridPub.exists hybridPub.value;
        };
        network = {
          wan = {
            interface = node.wanInterface;
            address4 = node.publicIp4;
            gateway4 = node.publicGw4;
          };
          kernelModules = lib.mkIf (nicModules != [ ]) nicModules;
        };
        install = {
          recoveryKeyFile = gens.luks.files.passphrase.path;
          identitySecretFile = gens.volume-identity.files.secret.path;
          hostKeyFile = gens.initrd-ssh.files."ssh_host_ed25519_key".path;
          hybridHostKeyFile =
            lib.mkIf hybridPub.exists
              gens.initrd-ssh-pq.files."ssh_host_mldsa44_ed25519_key".path;
        };
      };

      assertions = [
        # ── wiring ────────────────────────────────────────────────────────────
        (refuseUnless config.cluster.boot.enable "cluster.boot.enable was forced off.")
        (refuseUnless (config.specialisation == { })
          "specialisation is set. loader.conf on the ESP is unsigned, so anyone with the disk can select any signed entry, and the protections a specialisation drops go with it."
        )

        # ── bootloader ────────────────────────────────────────────────────────
        (refuseUnless config.boot.lanzaboote.enable "boot.lanzaboote.enable must be true: no Secure Boot, no PCR 7 to seal to.")
        # The name is all that can be read here. Upstream's hook writes to whatever is at
        # /boot, so a host file putting it back would fill the root with the ESP unmounted
        # and report success (modules/boot-security-core.nix). With the core forced off
        # there is no hook to read, and the refusal above says why.
        (refuseUnless
          (
            !config.cluster.boot.enable
            || lib.hasInfix "lzbt-guarded" (toString config.boot.loader.external.installHook)
          )
          "boot.loader.external.installHook must be the guarded hook: upstream's writes to the root filesystem when the ESP is unmounted, and reports success."
        )
        (refuseUnless (!config.boot.loader.systemd-boot.editor)
          "boot.loader.systemd-boot.editor must be false: the boot menu's editor grants root through init=/bin/sh."
        )
        (refuseUnless (
          !config.boot.loader.efi.canTouchEfiVariables
        ) "boot.loader.efi.canTouchEfiVariables must be false.")

        # ── disks ─────────────────────────────────────────────────────────────
        (refuseUnless (
          plainZfsLegs == [ ]
        ) "disko.devices has a plain zfs partition: every leg of the pool must sit inside LUKS.")
        (refuseUnless (builtins.length luksZfsLegs >= 2)
          "disko.devices has fewer than two LUKS partitions holding zfs: the pool must be a mirror of encrypted legs."
        )
        (refuseUnless (
          builtins.length luksNames >= 2
        ) "boot.initrd.luks.devices has fewer than two devices.")
        (refuseUnless (lib.all (lib.hasPrefix "crypt-") luksNames) "boot.initrd.luks.devices has a name without the crypt- prefix: the vdev audit and boot.zfs.devNodes rely on it.")
        (refuseUnless (config.boot.zfs.devNodes == "/dev/mapper")
          "boot.zfs.devNodes must be /dev/mapper: otherwise a plaintext forged pool on the raw partitions gets scanned and imported."
        )
        (refuseUnless (lib.all (s: s.randomEncryption.enable)
          config.swapDevices
        ) "swapDevices has an entry without randomEncryption: plaintext swap holds whatever memory held.")

        # ── the root ─────────────────────────────────────────────────────────
        # Every signed generation stays bootable with PCR 7 intact for as long as the signing
        # keys are the same, and not only while it is on an ESP: anyone can copy one off and
        # put it back (configurationLimit bounds the ESP, not that). So one built without this
        # would let a forged root run until the keys change.
        # Running before initrd-root-fs.target is the part that matters: before switch-root
        # is too late, since prepare-root runs from the root inside the initrd.
        (refuseUnless
          (
            let
              check = config.boot.initrd.systemd.services.volume-identity-check or null;
            in
            check != null
            && check.enable
            && lib.elem "initrd-root-fs.target" check.before
            && lib.elem "initrd-root-fs.target" check.requiredBy
          )
          "boot.initrd.systemd.services.volume-identity-check must run, and before initrd-root-fs.target: without it the signed initrd boots a forged root."
        )

        # Same reasoning: every signed generation must carry the burn. A generation without
        # it hands whoever reaches its emergency shell the disk key, from the TPM, until the
        # signing keys change. requiredBy is the part that keeps a shell from starting when
        # the burn could not run.
        (refuseUnless
          (
            let
              burn = config.boot.initrd.systemd.services.emergency-pcr-burn or null;
            in
            burn != null
            && burn.enable
            && lib.all (u: lib.elem u burn.requiredBy && lib.elem u burn.before) [
              "emergency.service"
              "rescue.service"
            ]
          )
          "boot.initrd.systemd.services.emergency-pcr-burn must run, and be required by emergency.service and rescue.service: without it an initrd shell can ask the TPM for the disk key."
        )

        # ── unlock ────────────────────────────────────────────────────────────
        # Read from what the initrd's crypttab will hold, not from the layout that set it.
        (refuseUnless
          (lib.all (d: lib.elem "tpm2-device=auto" d.crypttabExtraOpts) (
            lib.attrValues config.boot.initrd.luks.devices
          ))
          "boot.initrd.luks.devices has a device without tpm2-device=auto in crypttabExtraOpts: that leg can ask for the passphrase before the TPM is there to answer."
        )
        (refuseUnless config.boot.initrd.systemd.tpm2.enable "boot.initrd.systemd.tpm2.enable must be true: without it the initrd cannot open a leg from its TPM slot.")
        # A crypt(3) hash, so never `true` (no password at all) and never "": nixpkgs
        # treats any string as access granted, and writes it as root's password
        # field, where an empty one again means no password.
        #
        # Not read until the hash exists. The core sets this option from
        # cluster.boot.emergency.passwordHash, which stays undefined until then on
        # purpose, and reading it here would turn "boot vars are missing" into a
        # missing-option error. Nothing is lost: that assertion refuses the node.
        (refuseUnless
          (
            !gens.emergency-access.files.hash.exists
            || (builtins.isString emergencyAccess && lib.hasPrefix "$" emergencyAccess)
          )
          "boot.initrd.systemd.emergencyAccess must be a crypt(3) hash: anything else is a shell with no password, or none at all."
        )
        (refuseUnless config.boot.initrd.network.flushBeforeStage2 "boot.initrd.network.flushBeforeStage2 must be true: initrd addresses must not leak into stage 2.")
        # Read from the sshd_config the initrd will hold, which takes the setting from
        # stage 2's (nixpkgs' initrd-ssh.nix): a site loosening services.openssh's key
        # exchange would loosen the initrd's with it.
        (refuseUnless
          (lib.hasInfix "\nKexAlgorithms ${lib.concatStringsSep "," ssh.kexAlgorithms}\n" (
            "\n" + config.boot.initrd.systemd.contents."/etc/ssh/sshd_config".text or ""
          ))
          "the initrd's sshd must offer post-quantum key exchange only (KexAlgorithms ${lib.concatStringsSep "," ssh.kexAlgorithms}): it takes services.openssh.settings.KexAlgorithms, and a session recorded under X25519 alone is read by whoever breaks it later."
        )
        (refuseUnless
          (lib.elem hybridHostKeyPath config.boot.initrd.network.ssh.hostKeys == hybridPub.exists)
          "boot.initrd.network.ssh.hostKeys must hold the initrd's ssh-mldsa44-ed25519 host key exactly when the repository has it (initrd-ssh-pq): `avc boot unlock` pins that key and no other."
        )

        # ── generated values ──────────────────────────────────────────────────
        (refuseUnless
          (
            gens.volume-identity.files.hash.exists
            && gens.emergency-access.files.hash.exists
            && gens.initrd-ssh.files."ssh_host_ed25519_key.pub".exists
          )
          "boot secrets are missing. Generate ${nodeName}'s secrets (luks, volume-identity, initrd-ssh, emergency-access), then git add secrets."
        )

        # ── topology ──────────────────────────────────────────────────────────
        (refuseUnless (builtins.isList nicModules && nicModules != [ ])
          "initrdNicModules must list the initrd's NIC drivers: they are hardware-specific and cannot be detected at eval."
        )
        (refuseUnless (topology.alerting.auditUrl or null != null)
          "topology.alerting.auditUrl is null: only an opted-out node may run without the off-host audit trail."
        )
      ];
    })
  ];
}
