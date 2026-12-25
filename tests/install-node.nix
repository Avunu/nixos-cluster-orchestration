# VM test: a node installed the way `avc boot install` installs one, with nothing of that
# path replaced that a VM lets run.
#
#   operator  The operator's machine: avc (its `stage_node`, the function `avc boot stage`
#             is), nixos-install-helper's `deploy` app as mkProject builds it with a
#             pre-install hook, nixos-anywhere, age, and a site whose secrets are real
#             ciphertext under a master key (the fixture's: a file, where a site's is a
#             YubiKey). No TPM.
#   rescue    The machine as its provider hands it over: some Linux with sshd, two blank
#             disks, a TPM. Not the installer and not the node.
#   target    The same machine afterwards: the same disks, firmware variables and TPM,
#             booted from the disks.
#   installer A rescue boot of those disks on some other machine (tests/lib/boot-harness.nix).
#
# What runs is the real thing: `deploy` kexecs the rescue system into the NixOS installer,
# runs the hook, and then partitions and installs. The hook makes the node's post-quantum
# age identity and seals it with the machine's TPM, writes the recipient (and nothing of the
# identity) to the site, rekeys what the node reads, stages the sealed identity for the new
# root and decrypts the partitioning secrets into a tmpfs, from where nixos-anywhere sends
# them into the
# installer's memory. disko runs the layout's hooks there: a key that never leaves that
# memory formats each leg, enrolls a TPM slot bound to no PCR and adds the recovery key,
# and is removed.
#
# What a VM does not let run, and what stands in for it:
#
#   - `avc boot install` itself evaluates the site's flake (its preflight, and `nix run
#     .#install-<node>`), which a VM without a network cannot. The test runs what
#     `avc boot install` runs after its preflight, `install_pinned`: the rescue system's
#     host key read and held to a fingerprint, the keys the kexec carries read over that
#     connection, and the same `deploy` app under the pin. Its hook calls `stage_node`
#     with the site's export given instead of evaluated (tools/avc/tests/test_boot.py
#     holds `install` to that call, tools/avc/tests/test_install_pin.py the pin to what it
#     promises).
#   - The fingerprint is given (--host-key-fingerprint), read by the test on the rescue
#     VM, which is what an operator reads at the console: nobody is at a terminal here.
#     Likewise the hook answers the question about the new recipient, after printing it.
#   - Nobody else answers on the rescue system's address. The second control gives the
#     pin another machine's key instead, once the real one is verified: to ssh that is
#     the same thing, a far end whose key is not the pinned one, and what it shows is
#     that nixos-anywhere's own connections (which ask for no checking) are refused.
#   - The system is built before the test, so it cannot hold what was rekeyed during it.
#     The one secret the node reads is rekeyed by the hook to the identity it has just
#     made, and reaches the node beside the identity file; on a site it is in the closure,
#     built after the hook (tests/secrets-tpm.nix is that half). The node's agenix is the
#     library's (modules/secrets.nix): its identity path, its age, its /run/secrets.
#   - The rescue system is NixOS, not a provider's Debian. nixos-anywhere's kexec is the
#     same from either.
#
# Run: nix build .#checks.x86_64-linux.install-node -L   (needs KVM)
{
  pkgs,
  lib,
  diskoModule,
  lanzabooteModule,
  secretsModule,
  sealedAge,
  # The library's nixos-install-helper input, and the nixpkgs flake it builds with.
  installHelper,
  nixpkgs,
  # The operations tool (lib/avc.nix).
  avc,
  mutant ? "",
  extraModule ? { },
}:
let
  harness = import ./lib/boot-harness.nix {
    inherit
      pkgs
      lib
      diskoModule
      lanzabooteModule
      ;
  };
  system = pkgs.stdenv.hostPlatform.system;
  fixture = import ./fixtures/agenix;
  # What the hook copies to the installer to make and seal the node's identity (lib/age.nix).
  nodeAge = (import ../lib/age.nix { inherit pkgs sealedAge; }).node { };
  canary = "CANARY-install-node";
  site = "/root/site";
  # Where this test's node reads the one secret it is given. See the header.
  rekeyedOnNode = "/var/lib/install-test/canary.age";

  # nixos-anywhere's installer, as a tarball it can be given instead of downloading one
  # (a site's install downloads nixos-images' release). Built here from nixos-images'
  # own modules, on this flake's nixpkgs, with one of them replaced: see
  # ./lib/kexec-restore-remote-access.nix.
  nixosImages = installHelper.inputs.nixos-anywhere.inputs.nixos-images;
  #
  # makeInitrdNG is a callPackage of a function with `symlinks ? { }` (nixpkgs 3f1259cf,
  # "systemd-initrd: use a merged /usr layout"), so callPackage fills it with the
  # `symlinks` package, and netboot's ramdisk, which does not pass it, fails to build
  # ("invalid type: string ..., expected a map"). Nodes are unaffected: the systemd
  # initrd passes it. Drop this once nixpkgs passes or renames it.
  kexecPkgs = pkgs.extend (
    _: prev: {
      makeInitrdNG = args: prev.makeInitrdNG ({ symlinks = { }; } // args);
    }
  );
  kexecInstaller = "${
    (kexecPkgs.nixos [
      nixosImages.nixosModules.kexec-installer
      nixosImages.nixosModules.noninteractive
      {
        system.kexec-installer.name = "nixos-kexec-installer-noninteractive";
        disabledModules = [ "${nixosImages}/nix/restore-remote-access.nix" ];
        imports = [
          ./lib/kexec-restore-remote-access.nix
          # Only vfat and ZFS, which the install formats, and what the image's own root
          # mounts. This also drops nixos-images' bcachefs (mkDefault there), whose
          # out-of-tree module 1.39.7 does not build against Linux 6.18.64, which
          # backported the inode_state helpers it defines itself ("redefinition of
          # inode_state_read").
          (import ../lib/filesystems.nix { inherit lib; }).installer
        ];
      }
    ]).config.system.build.kexecInstallerTarball
  }/nixos-kexec-installer-noninteractive-${system}.tar.gz";

  # The site's `clusterSecrets`, as modules/secrets.nix exports it for a node that
  # declares these generators: what `avc boot stage` reads to know what to decrypt, and
  # where each file goes.
  exportFor =
    nodes:
    let
      file =
        rel: name: attrs:
        {
          secret = true;
          deploy = true;
          neededFor = "services";
          owner = "root";
          group = "root";
          mode = "0400";
          storedAs = "secrets/${rel}/${name}.age";
          path = "/run/secrets/${rel}/${name}";
        }
        // attrs;
      generator = share: name: files: {
        inherit share;
        dependencies = [ ];
        validationHash = null;
        validationStoredAs = "secrets/${rel share}/${name}/.validation-hash";
        prompts = { };
        files = lib.mapAttrs (n: a: file "${rel share}/${name}" n a) files;
      };
      rel = share: if share then "shared" else "per-machine/target";
      partitioning = path: {
        neededFor = "partitioning";
        inherit path;
      };
    in
    {
      target = {
        machine = "target";
        recipient = null;
        recipientStoredAs = "secrets/recipients/target.pub";
        inherit (nodes.target.cluster.secrets) identityPath sealedIdentityPath;
        masterIdentities = [
          {
            identity = "/root/master-identity.txt";
            pubkey = fixture.masterPubkey;
          }
        ];
        extraRecipients = [ ];
        generators = {
          luks = generator false "luks" { passphrase = partitioning harness.passwordFile; };
          volume-identity = generator false "volume-identity" {
            secret = partitioning harness.identitySecretFile;
          };
          initrd-ssh = generator false "initrd-ssh" {
            ssh_host_ed25519_key = partitioning harness.hostKeyFile;
          };
          initrd-ssh-pq = generator false "initrd-ssh-pq" {
            ssh_host_mldsa44_ed25519_key = partitioning harness.hybridHostKeyFile;
          };
          canary = generator true "canary" { value = { }; };
        };
      };
    };

  # The pre-install hook: `avc boot stage`, with the export given.
  stage =
    nodes:
    pkgs.writers.writePython3Bin "cluster-pre-install"
      {
        libraries = [ (pkgs.python3.pkgs.toPythonModule avc) ];
        flakeIgnore = [ "E501" ];
      }
      ''
        import json
        import os
        import shutil
        from pathlib import Path

        from avc.core import hostpin
        from avc.core.secretstore import Store
        from avc.flows import boot

        root = Path("${site}")
        export = json.loads(Path("${pkgs.writeText "install-node-export.json" (builtins.toJSON (exportFor nodes))}").read_text())
        store = Store(root, export)
        extra = Path(os.environ["IH_EXTRA_FILES"])
        keys = Path(os.environ["IH_DISK_KEYS"])


        def confirm(node, recipient, where):
            # An operator is asked here, at a terminal (tools/avc/tests/test_runner.py).
            rekeyed = list(store.rekeyed_dir(node).rglob("*.age"))
            print(f"new recipient shown: {recipient} from {where}; rekeyed by then: {len(rekeyed)}")


        # `avc boot stage`'s own entry: refuses unless nixos-anywhere's connections went
        # through the pin, and gives the pinned options.
        with boot.staging(extra, keys) as ssh_opts:
            pin = hostpin.Pin.load(Path(os.environ[hostpin.PIN_ENV]))
            print(f"pinned: {pin.uses()} connections before the hook, {len(pin.keys())} keys")
            installer = boot.Installer(os.environ["IH_TARGET"], ssh_opts, Path("/run/install-test-ssh"))
            try:
                print("installer host key: " + installer.run("cat /etc/ssh/ssh_host_ed25519_key.pub").stdout.strip())
                # No flake to evaluate here: the rekeyed files are the runner's own, which the
                # flake's `agenix rekey` would find already made (tests/secrets-tpm.nix).
                recipient = boot.stage_node(
                    store, "target", installer, extra, keys,
                    rekey=store.fill_rekeyed, confirm=confirm,
                )
            finally:
                installer.close()
        # This test's own: the system was built before this identity existed, so what
        # was rekeyed to it travels beside it. On a site it is in the closure.
        (rekeyed,) = store.rekeyed_dir("target").rglob("*.age")
        there = extra / "${lib.removePrefix "/" rekeyedOnNode}"
        there.parent.mkdir(parents=True)
        shutil.copy(rekeyed, there)
        print(f"staged for {recipient}")
      '';

  # `avc boot install`, after its preflight and less its `nix run`: the installer app is
  # given. With INSTALL_TEST_SOMEONE_ELSE (a public key), the pin holds that key from the
  # moment the real one is verified: someone else's machine, as ssh sees it.
  installRun =
    pkgs.writers.writePython3Bin "install-test-run"
      {
        libraries = [ (pkgs.python3.pkgs.toPythonModule avc) ];
        flakeIgnore = [ "E501" ];
      }
      ''
        import os
        import sys
        from pathlib import Path

        from avc.errors import AvcError
        from avc.flows import boot

        fingerprint, target, *argv = sys.argv[1:]
        someone_else = os.environ.get("INSTALL_TEST_SOMEONE_ELSE")
        if someone_else:

            def carry(pin, *a, **k):
                pin.known_hosts.write_text(f"{pin.alias} {someone_else}\n")
                return []

            boot.carry_host_key = carry
        try:
            boot.install_pinned(Path("${site}"), "target", target, argv, identity="/root/id", fingerprint=fingerprint)
        except AvcError as e:
            print(f"avc: {e}", file=sys.stderr)
            sys.exit(1)
      '';

  project =
    nodes:
    installHelper.lib.mkProject {
      inherit nixpkgs system;
      # Never evaluated: the system is handed over built (IH_STORE_PATHS).
      self = {
        outPath = "${pkgs.emptyDirectory}";
      };
      installModules = [ ];
      hostAttr = "target";
      diskName = null;
      questionnaire = false;
      lifecycle = false;
      guided = false;
      preInstall = stage nodes;
    };
in
harness.mkTest {
  name = "install-node";
  inherit mutant extraModule;

  extraNodes.rescue =
    { lib, ... }:
    {
      virtualisation = {
        memorySize = 4096;
        cores = 2;
        vlans = [ 1 ];
        qemu.drives = harness.drives;
        tpm.enable = true;
      };
      networking.interfaces.eth1.ipv4.addresses = lib.mkForce [
        {
          address = harness.wan.address4;
          prefixLength = 24;
        }
      ];
      networking.firewall.enable = false;
      services.openssh.enable = true;
      # The controls make, in a minute, the refused and unauthenticated connections of
      # several installs, and sshd (PerSourcePenalties) then resets the next ones from
      # this address for a while. One install makes a handful (the read of the host key).
      services.openssh.settings.PerSourcePenalties = "no";
      users.users.root.openssh.authorizedKeys.keys = [ harness.sshKeys.snakeOilEd25519PublicKey ];
      # kexec's tarball is unpacked in memory.
      boot.tmp.useTmpfs = false;
    };

  peerModule =
    { nodes, ... }:
    {
      virtualisation.memorySize = lib.mkForce 3072;
      virtualisation.cores = 2;
      # In the VM's Nix database, so that `nix copy` can send them to the installer.
      virtualisation.additionalPaths = [
        nodes.target.system.build.toplevel
        nodes.target.system.build.diskoScript
        nodeAge
      ];
      nix.settings.experimental-features = [ "nix-command" ];
      nix.settings.substituters = lib.mkForce [ ];
      environment.systemPackages = [
        pkgs.age
        pkgs.jq
      ];
      environment.etc."install-test/kexec-installer.tar.gz".source = kexecInstaller;
    };

  targetModule =
    { config, ... }:
    {
      imports = [ secretsModule ];
      # The library's agenix, as on a node: this identity path, this age, /run/secrets.
      cluster.secrets = {
        directory = "${pkgs.emptyDirectory}";
        machine = "target";
        masterIdentities = [
          {
            identity = "/var/empty/install-node-master";
            pubkey = fixture.masterPubkey;
          }
        ];
      };
      age.secrets."shared/canary/value".file = rekeyedOnNode;
    };

  prelude = nodes: ''
    DEPLOY = "${(project nodes).apps.${system}.deploy.program}"
    INSTALL_RUN = "${lib.getExe installRun}"
    KEXEC = "/etc/install-test/kexec-installer.tar.gz"
    NODE_AGE = "${nodeAge}"
    MASTER_IDENTITY = "${fixture.masterIdentity}"
    MASTER_PUB = "${fixture.masterPubkey}"
    SITE = "${site}"
    CANARY = "${canary}"
    CANARY_PATH = "${nodes.target.age.secrets."shared/canary/value".path}"
    NODE_IDENTITY_PATH = "${nodes.target.cluster.secrets.identityPath}"
    NODE_IDENTITY_TOOL = "${builtins.dirOf nodes.target.age.ageBin}/cluster-age-identity"
    REKEYED_ON_NODE = "${rekeyedOnNode}"
  '';

  script = builtins.readFile ./install-node.py;
}
