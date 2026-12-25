# Fresh install to a sealed node, in the order a real node goes through it (docs/nodes/installing.md,
# "Installing a node"), with the modules, the disk layout and the tools as this library sets
# them up: the real disko script on the machine's own TPM, with the keys it makes on the node;
# a first boot in Setup Mode that nobody types into; keys enrolled from the running OS; each
# leg bound to the TPM, sealed to PCR 7; and a new generation that still unlocks unattended.
# The node reports how it unlocked, to the real audit Worker on the peer VM.
#
# Dead disks, forged volumes, tampered boot files, refused binds, an absent network and another
# kernel are nixos-common's boot tests, on the same nixpkgs, disko and Lanzaboote (shared-pins.nix).
# The install through the real installer (nixos-anywhere, `avc boot stage`), the node's age
# identity and a TPM that is not the node's are tests/install-node.nix.
{
  pkgs,
  lib,
  diskoModule,
  lanzabooteModule,
  mutant ? "",
  extraModule ? { },
  sealEdit ? null,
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
  name = "boot-install";
  inherit mutant extraModule sealEdit;
  # The boot report goes to the real Worker on the peer VM (report-tpm).
  peerModule = harness.audit.peer;
  targetModule =
    { lib, pkgs, ... }:
    {
      imports = [ harness.audit.target ];
      # On the node's disk already, so a deploy needs nothing copied in.
      specialisation.newgen.configuration.environment.etc."test-newgen".text = "2";
    };
  script = builtins.readFile ./lib/report-helpers.py + builtins.readFile ./boot-install.py;
}
