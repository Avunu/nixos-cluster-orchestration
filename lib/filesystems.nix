# Which filesystems this project's machines support, in one place.
#
# A node is ZFS on LUKS with two vfat ESPs. Its apps' files are JuiceFS (FUSE), mounted on
# the host and bound into nspawn containers. Nothing else is mounted, and nothing else
# should be loadable: the stock kernel builds nearly every filesystem as a module, and a
# `mount -t <type>` loads the one it names on demand. Each of those drivers parses
# whatever image it is handed, so they are kernel attack surface that buys nothing here.
#
#   node        modules/filesystems.nix: no NixOS option asks for any of `unused`, and
#               the kernel will not autoload one either (boot.blacklistedKernelModules).
#   container   `container`, in every app's guest: nothing to mount, so no tools for it.
#   installer   `installer`, for the installers the tests build (tests/install-node.nix,
#               tests/install-boot.nix): only what the install and the installer's own
#               root use.
#
# tests/security-policy.nix pins the node's and the containers' sets, and
# tests/boot-closure.nix the initrd's and the kernel's own list of fs-* aliases (every one
# must name a kept or a blacklisted module, so a kernel that adds one fails), so an input or a nixpkgs default that turns one
# back on fails a check instead of shipping.
{ lib }:
let
  # Every filesystem a node keeps, and why. Not blacklisted, and the only ones the pins
  # allow. tmpfs, ramfs, proc, sysfs, cgroup2, devtmpfs, securityfs, debugfs, hugetlbfs
  # and pstore are built into the kernel, so there is nothing to turn off.
  keep = {
    zfs = "rpool: the root, /nix, /state and every app's local state";
    vfat = "the two ESPs, /boot and /boot-fallback (stage 2 only: the initrd mounts no ESP)";
    fat = "what vfat is built on";
    fuse = "JuiceFS: /mnt/jfs and every app's /mnt/jfs-app/<app>";
    overlay = "podman's storage driver, for an app that runs an image (none in the catalogue since the FreeIPA kind went)";
    efivarfs = "Secure Boot: sbctl, Lanzaboote, bootctl and the boot audit read EFI variables";
    autofs4 = "systemd's automounts, in the initrd and after";
    configfs = "systemd mounts it at boot";
  };

  # Everything else the kernel builds, by the name boot.supportedFilesystems knows it by,
  # with the modules that implement it (fs-<type> aliases resolve to these). The helper
  # libraries some of them pull in (jbd2, mbcache, netfs, lockd, nls_*) are loaded only as
  # a dependency, never by a mount, so blacklisting the drivers is enough.
  unused = {
    "9p" = [ "9p" ];
    adfs = [ "adfs" ];
    affs = [ "affs" ];
    afs = [ "kafs" ];
    bcachefs = [ "bcachefs" ];
    befs = [ "befs" ];
    bfs = [ "bfs" ];
    btrfs = [ "btrfs" ];
    cachefiles = [ "cachefiles" ];
    ceph = [ "ceph" ];
    cifs = [ "cifs" ];
    coda = [ "coda" ];
    cramfs = [ "cramfs" ];
    cuse = [ "cuse" ];
    ecryptfs = [ "ecryptfs" ];
    efs = [ "efs" ];
    erofs = [ "erofs" ];
    exfat = [ "exfat" ];
    # No ext2 key of its own: nixpkgs' ext.nix reads `s.ext2 or s.ext3 or s.ext4`, so an
    # ext2 = false would hide a test VM's ext4 = true. ext4.ko mounts ext2 anyway.
    ext4 = [
      "ext4"
      "ext2"
    ];
    f2fs = [ "f2fs" ];
    freevxfs = [ "freevxfs" ];
    gfs2 = [ "gfs2" ];
    hfs = [ "hfs" ];
    hfsplus = [ "hfsplus" ];
    hpfs = [ "hpfs" ];
    iso9660 = [ "isofs" ];
    jffs2 = [ "jffs2" ];
    jfs = [ "jfs" ];
    ksmbd = [ "ksmbd" ];
    minix = [ "minix" ];
    msdos = [ "msdos" ];
    nfs = [
      "nfs"
      "nfsv2"
      "nfsv3"
      "nfsv4"
    ];
    nfsd = [ "nfsd" ];
    nilfs2 = [ "nilfs2" ];
    ntfs = [ "ntfs3" ];
    ocfs2 = [
      "ocfs2"
      "ocfs2_dlmfs"
    ];
    omfs = [ "omfs" ];
    orangefs = [ "orangefs" ];
    qnx4 = [ "qnx4" ];
    qnx6 = [ "qnx6" ];
    reiserfs = [ "reiserfs" ];
    romfs = [ "romfs" ];
    squashfs = [ "squashfs" ];
    ubifs = [ "ubifs" ];
    udf = [ "udf" ];
    ufs = [ "ufs" ];
    vboxsf = [ "vboxsf" ];
    virtiofs = [ "virtiofs" ];
    xfs = [ "xfs" ];
    zonefs = [ "zonefs" ];
  };

  # Filesystem drivers the kernel builds outside fs/, with no NixOS option of their own:
  # each registers an fs-<type> alias, so a mount would load it like any other. By the
  # alias's type, with the module it names.
  drivers = {
    functionfs = [ "usb_f_fs" ];
    gadgetfs = [ "gadgetfs" ];
    ibmasmfs = [ "ibmasm" ];
    xenfs = [ "xenfs" ];
  };

  # Every module that implements a kept filesystem, and the one helper a fs-* alias also
  # names (sunrpc, for rpc_pipefs: loaded by nfs and nfsd, both blacklisted).
  keptModules = [
    "autofs4"
    "configfs"
    "efivarfs"
    "fat"
    "fuse"
    "overlay"
    "vfat"
    "zfs"
  ];
  aliasHelpers = [ "sunrpc" ];

  unusedModules = lib.concatLists (lib.attrValues unused ++ lib.attrValues drivers);

  enabledIn = attrs: lib.attrNames (lib.filterAttrs (_: v: v) attrs);
in
{
  inherit
    keep
    unused
    drivers
    keptModules
    aliasHelpers
    unusedModules
    ;

  # The pins (tests/security-policy.nix). What a node's options may turn on: the ESPs and
  # the pool in stage 2, only the pool in the initrd.
  nodeSupported = [
    "vfat"
    "zfs"
  ];
  nodeInitrdSupported = [ "zfs" ];
  # The kernel/fs modules a node's initrd may hold (tests/boot-closure.nix). zfs is not
  # among them: it is an out-of-tree module, under extra/.
  nodeInitrdModules = [
    "autofs4"
    "efivarfs"
  ];

  inherit enabledIn;

  # The modules to blacklist on a machine with this config: every driver in `unused` and
  # `drivers`, less any the machine itself asks for. A test VM asks for ext4, virtiofs and 9p
  # (nixpkgs' qemu-vm), and a site may turn one on on purpose; either way it is enabled
  # through the options, and the pins are what notice it.
  blacklistFor =
    config:
    let
      wanted =
        enabledIn config.boot.supportedFilesystems ++ enabledIn config.boot.initrd.supportedFilesystems;
      asked =
        lib.concatMap (fs: unused.${fs} or [ ]) wanted
        ++ config.boot.kernelModules
        ++ config.boot.initrd.kernelModules
        ++ config.boot.initrd.availableKernelModules;
    in
    lib.subtractLists asked unusedModules;

  # Every app's nixos-container. It mounts nothing of its own (its files are the host's
  # bind mounts), so nixpkgs' unconditional dosfstools and default-on bcache-tools are
  # dead weight in each closure. mkForce: nixpkgs' tasks/filesystems.nix sets
  # system.fsPackages = [ dosfstools ] with no condition.
  container = {
    boot.bcache.enable = false;
    system.fsPackages = lib.mkForce [ ];
  };

  # An installer this project builds (tests/install-node.nix's kexec tarball, the VM
  # tests/install-boot.nix installs from). The install formats vfat ESPs and ZFS on
  # LUKS, and nothing else, so every filesystem in `unused` goes unless the installer's
  # own root mounts it (squashfs and overlay for the kexec image, ext4, virtiofs or 9p for
  # a test VM). mkForce, because nixos-images (nix/noninteractive.nix) and disko's test
  # library (lib/tests.nix) list theirs at normal priority. bcachefs's is mkDefault in
  # nixos-images, and its out-of-tree module does not build against this kernel.
  installer =
    { config, ... }:
    let
      mounted = lib.unique (lib.mapAttrsToList (_: fs: fs.fsType) config.fileSystems);
    in
    {
      boot.supportedFilesystems = lib.genAttrs (lib.subtractLists mounted (lib.attrNames unused)) (
        _: lib.mkForce false
      );
      boot.bcache.enable = false;
    };
}
