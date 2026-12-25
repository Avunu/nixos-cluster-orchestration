# modules/filesystems.nix — a node supports the filesystems it mounts, and no others.
#
# The sets, and why each kept one is kept, are in lib/filesystems.nix. Here:
#
#   options     every unused filesystem is off by default, in stage 2 and in the initrd.
#               mkDefault, so a module that mounts one (nixpkgs' qemu-vm, for a test VM's
#               ext4 root) or a site that wants one on purpose turns it back on with a
#               plain definition, and tests/security-policy.nix sees it.
#   kernel      the stock kernel still builds every one as a module, and a mount loads the
#               one it names. Each is blacklisted, which stops that autoload, in stage 2
#               and in the initrd (its /etc/modprobe.d/nixos.conf is this one). Root can
#               still `modprobe` one by name, as it could insmod.
#   storage     bcache is a nixpkgs default nothing here uses: its tools and udev rules in
#               the system and the initrd go. LVM stays, though there is none: the lvm2
#               package nixpkgs' luksroot forces on also ships the device-mapper udev rules
#               (10-dm, 13-dm-disk, 95-dm-notify) that make /dev/mapper/crypt-*, which
#               the pool is imported from (boot.zfs.devNodes), and the boot audit's dmsetup.
#
# Not here: `loop` stays in boot.kernelModules (nixpkgs' default; a block device, not a
# filesystem, and nixos-common's boot tests use one).
{
  config,
  lib,
  pkgs,
  ...
}:
let
  fs = import ../lib/filesystems.nix { inherit lib; };
  off = lib.genAttrs (lib.attrNames fs.unused) (_: lib.mkDefault false);
in
{
  boot.supportedFilesystems = off;
  boot.initrd.supportedFilesystems = off;

  boot.blacklistedKernelModules = fs.blacklistFor config;

  boot.bcache.enable = lib.mkDefault false;

  # The kernel's own list of filesystem drivers: every `alias fs-<type> <module>` in the
  # modules tree must name a module the library keeps or blacklists. The library's lists
  # are written by hand, and a mount loads whatever an alias names, so a driver they miss,
  # or one a kernel bump adds, would stay loadable without this. A function of the known
  # modules so tests/boot-closure.nix can show one left out fails; built there, for the
  # same reason as initrdFilesystems below.
  system.build.filesystemAliasesFor =
    known:
    pkgs.runCommand "check-filesystem-aliases" { } ''
      cat ${config.system.modulesTree}/lib/modules/*/modules.alias \
        | awk '$1 == "alias" && $2 ~ /^fs-/ { print $3 }' | sort -u > found
      test -s found || { echo "no fs-* alias at all: is this the modules tree?"; exit 1; }
      printf '%s\n' ${lib.escapeShellArgs known} | sort -u > known
      missing=$(comm -23 found known)
      if [ -n "$missing" ]; then
        echo "NEITHER KEPT NOR BLACKLISTED:" $missing
        exit 1
      fi
      echo "fs-* aliases, every one kept or blacklisted:" $(cat found)
      touch $out
    '';
  system.build.filesystemAliases = config.system.build.filesystemAliasesFor (
    fs.keptModules ++ fs.aliasHelpers ++ fs.unusedModules
  );

  # The built initrd's own list: every filesystem driver in it (kernel/fs) must be one the
  # library allows there, autofs4 and efivarfs, which systemd needs. ZFS is out of tree,
  # under extra/. Not in system.checks, because a test VM's initrd rightly holds ext4,
  # virtiofs and overlay: tests/boot-closure.nix builds it for the secure fixture, and for
  # a node with vfat put back, which must fail.
  system.build.initrdFilesystems =
    pkgs.runCommand "check-initrd-filesystems"
      {
        nativeBuildInputs = [
          pkgs.zstd
          pkgs.cpio
        ];
      }
      ''
        zstd -dc ${config.system.build.initialRamdisk}/initrd | cpio -t --quiet 2>/dev/null \
          | grep -E '/kernel/fs/.*\.ko' | sed -E 's|.*/||; s|\.ko(\.[a-z]+)?$||' | sort -u > found
        test -s found || { echo "no kernel/fs module at all: is this the initrd's list?"; exit 1; }
        printf '%s\n' ${lib.escapeShellArgs fs.nodeInitrdModules} | sort -u > allowed
        extra=$(comm -23 found allowed)
        if [ -n "$extra" ]; then
          echo "UNEXPECTED in the initrd:" $extra
          exit 1
        fi
        echo "the initrd's filesystem drivers:" $(cat found)
        touch $out
      '';
}
