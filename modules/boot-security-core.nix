# modules/boot-security-core.nix — boot security, with its values given.
#
# The mechanism is nixos-common's `bootSecurity` module, and its VM tests are there: the
# initrd that opens each leg from the TPM, Lanzaboote under the guarded ESP hook, the volume
# identity check, the PCR 7 burn, the seal tool and the audit. This keeps the library's own
# options and names, so topology, `avc`, the alerts and every node's boot stack
# (lib/boot-stack.nix) are what they were.
#
# The boot VM tests import this module directly with literal values;
# modules/boot-security.nix supplies secrets and topology on a real node.
{
  config,
  lib,
  options,
  ...
}:
let
  inherit (lib) mkOption types;

  cfg = config.cluster.boot;
  common = config.nixosCommon.bootSecurity;
  opt = options.cluster.boot;

  # Passes a value on only once it exists (modules/boot-security.nix leaves some undefined),
  # and unread: a wrong type is then an assertion's to report, not an error in evaluating it.
  inherit (lib) mkAliasDefinitions;
in
{
  options.cluster.boot = {
    enable = lib.mkEnableOption "boot security. Only modules/boot-security.nix sets this";

    espMounts = mkOption {
      type = types.nonEmptyListOf types.str;
      default = [
        "/boot"
        "/boot-fallback"
      ];
      description = "The ESPs. The first is efiSysMountPoint; the rest are extraEfiSysMountPoints.";
    };

    configurationLimit = mkOption {
      type = types.ints.between 2 5;
      default = 5;
      description = ''
        Generations kept on the ESP. This bounds only what stays on the ESP: a signed generation
        anyone copied off it still passes PCR 7 when put back, for as long as the Secure Boot
        signing keys are the same. Retiring a generation for good (an initrd authorized key
        removed, a fix to the boot path) needs new signing keys and a rebind.
      '';
    };

    pkiBundle = mkOption {
      type = types.str;
      default = "/var/lib/sbctl";
      description = "Secure Boot signing keys, on the encrypted root.";
    };

    enrollMicrosoftKeys = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Whether `cluster-boot-seal enroll` puts Microsoft's keys in db (`sbctl --microsoft`)
        rather than only the option ROMs this boot measured, by hash (`--tpm-eventlog`).
        Bind refuses either way when PCR 7 records an authority other than this node's own
        cert, so with Microsoft's CA enrolled and an option ROM it signed, the node can't
        be bound at all. Turning this on is a written risk acceptance: it lets
        Microsoft-signed software (a provider's rescue image, a revoked shim missing from
        dbx) run under Secure Boot on this node.
      '';
    };

    identity = {
      hash = mkOption {
        type = types.strMatching "[0-9a-f]{64}";
        description = "sha256 of the volume identity secret. Compiled into the signed initrd.";
      };
      path = mkOption {
        type = types.str;
        default = "/var/lib/volume-identity/secret";
        description = "Where the secret lives on the root dataset.";
      };
    };

    emergency.passwordHash = mkOption {
      type = types.str;
      description = "crypt(3) hash for boot.initrd.systemd.emergencyAccess.";
    };

    ssh = {
      port = mkOption {
        type = types.port;
        default = 2222;
        description = "Initrd sshd. Not 22, so the initrd host key never collides with the stage-2 one in known_hosts.";
      };
      hostKeyPath = mkOption {
        type = types.str;
        default = "/var/lib/initrd-ssh/ssh_host_ed25519_key";
        description = "Read by the bootloader installer at every new generation, so it must exist on the root.";
      };
      hybridHostKeyPath = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/lib/initrd-ssh/ssh_host_mldsa44_ed25519_key";
        description = ''
          The initrd's ssh-mldsa44-ed25519 host key, beside the ed25519 one, and what
          `avc boot unlock` pins once the repository has it. Like hostKeyPath, read by the
          bootloader installer at every new generation, so it must be on the root before a
          generation that names it is installed: the disko hook places it at install, and
          on a node installed before it the operator does (docs, "Post-quantum SSH").
          Null: the initrd has the ed25519 key only.
        '';
      };
      hybridHostKeyPub = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "ssh-mldsa44-ed25519 AAAA… initrd-host";
        description = ''
          The public half of the key at hybridHostKeyPath, as the repository holds it: the
          boot contract carries its hash (modules/pull-deploy.nix), and the pull deploy refuses a
          closure whose contract changes while the key on the root is not its pair
          (lib/cluster-upgrade.nix). Without it a new key that never reached the node would
          deploy, the initrd would keep the old one, and `avc boot unlock` would pin the
          new one. Null: only that the file exists is checked.
        '';
      };
      authorizedKeys = mkOption {
        type = types.nonEmptyListOf types.str;
        description = "Operators' SSH public keys.";
      };
    };

    network = {
      wan = {
        interface = mkOption {
          type = types.str;
          description = "Public NIC.";
        };
        address4 = mkOption {
          type = types.str;
          description = "Public address, as a /32 with an on-link gateway, like stage 2.";
        };
        gateway4 = mkOption {
          type = types.str;
          description = "On-link gateway for address4.";
        };
      };
      kernelModules = mkOption {
        type = types.nonEmptyListOf types.str;
        description = "NIC drivers for the initrd. Hardware-specific and not detectable at eval.";
      };
    };

    install = {
      recoveryKeyFile = mkOption {
        type = types.str;
        description = "Where the install finds this node's recovery key, which each leg is given a slot for.";
      };
      leg = mkOption {
        type = types.functionTo types.attrs;
        internal = true;
        readOnly = true;
        default = common.install.leg;
        defaultText = lib.literalMD "the install key's path and the hooks that enroll the TPM slot and the recovery key";
        description = "A mapping's name to what its leg's disko `luks` content gets at install (lib/mk-disk-layout.nix, `leg`).";
      };
      identitySecretFile = mkOption {
        type = types.str;
        description = "Where the disko hook reads the volume identity secret from.";
      };
      hostKeyFile = mkOption {
        type = types.str;
        description = "Where the disko hook reads the initrd SSH host key from.";
      };
      hybridHostKeyFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Where the disko hook reads the initrd's ssh-mldsa44-ed25519 host key from, when ssh.hybridHostKeyPath is set.";
      };
    };

    iommuParams = mkOption {
      type = types.listOf types.str;
      default = [
        "intel_iommu=on"
        "iommu.passthrough=0"
        "iommu.strict=1"
      ];
      description = "Hardware may need board-specific values and a BIOS switch.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = builtins.length (lib.attrNames config.boot.initrd.luks.devices) >= 2;
        message = "cluster.boot: needs at least two LUKS devices.";
      }
    ];

    nixosCommon.bootSecurity = {
      enable = true;
      names = {
        # What is on every node already: in the initrd, the metrics and the operators' hands.
        tool = "cluster-boot-seal";
        audit = "cluster-boot-audit";
        metricPrefix = "cluster";
        runDir = "/run/cluster-boot";
        stateDir = "/var/lib/cluster-boot";
        installDir = "/run/cluster-install";
      };
      inherit (cfg)
        configurationLimit
        enrollMicrosoftKeys
        espMounts
        pkiBundle
        ;
      kernelParams = cfg.iommuParams;
      # modules/boot-security.nix refuses a node that takes a protection away, and says what to do
      # about it. The boot tests, which import this alone, do take them away.
      weakened = true;
      zfs.pool = "rpool";
      identity = {
        inherit (cfg.identity) path;
        hash = mkAliasDefinitions opt.identity.hash;
      };
      emergency.passwordHash = mkAliasDefinitions opt.emergency.passwordHash;
      install = {
        inherit (cfg.install)
          recoveryKeyFile
          identitySecretFile
          hostKeyFile
          hybridHostKeyFile
          ;
      };
      initrdSsh = {
        enable = true;
        inherit (cfg.ssh)
          authorizedKeys
          hostKeyPath
          hybridHostKeyPath
          port
          ;
        inherit ((import ../lib/ssh.nix)) kexAlgorithms;
        network = {
          inherit (cfg.network) wan;
          kernelModules = mkAliasDefinitions opt.network.kernelModules;
        };
      };
      audit.extra = ''
        echo "cluster_iommu_groups $(find /sys/kernel/iommu_groups -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)"
        [ -e /dev/watchdog0 ] && r=1 || r=0
        echo "cluster_watchdog_device $r"
        [ "$(cat /proc/sys/kernel/core_pattern)" = "${import ../lib/core-pattern.nix}" ] && r=1 || r=0
        echo "cluster_core_pattern_ok $r"
      '';
    };

    disko.devices.zpool.rpool.datasets.root.postMountHook = common.install.rootHook;
  };
}
