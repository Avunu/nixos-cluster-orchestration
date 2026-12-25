# A node bound to the TPM whose firmware has changed: the TPM refuses, and the passphrase
# prompt has to be there within seconds, on the serial console and over initrd SSH, with what
# this library puts on both: the WAN address, the post-quantum key exchange, the host keys the
# install placed, the kernel's parameters. Each boot says in its report that it was typed
# through, and the report counts the initrd SSH logins on the way.
#
# How the prompt treats a person (slow, wrong, on another console, with a FIDO2 key, behind a
# failed boot) is nixos-common's boot-fallback, on the same pins (shared-pins.nix).
{
  pkgs,
  lib,
  diskoModule,
  lanzabooteModule,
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
in
harness.mkTest {
  name = "boot-fallback";
  inherit mutant extraModule;
  # The boot report goes to the real Worker on the peer VM (report-passphrase,
  # report-initrd-ssh-logins).
  peerModule = harness.audit.peer;
  targetModule =
    { lib, pkgs, ... }:
    {
      imports = [ harness.audit.target ];
      # A stage-2 sshd, so that a login after the initrd can show it is not counted as one
      # during it (report-initrd-ssh-logins).
      services.openssh.enable = true;
      users.users.root.openssh.authorizedKeys.keys = [
        (import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs).snakeOilEd25519PublicKey
      ];
    };
  script = builtins.readFile ./lib/report-helpers.py + builtins.readFile ./boot-fallback.py;
}
