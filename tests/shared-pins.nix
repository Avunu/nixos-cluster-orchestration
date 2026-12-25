# The boot attacks, dead disks and prompts, and the TPM-sealed identity, are tested in
# nixos-common, on its own nixpkgs, disko, Lanzaboote and agenix. That says something about a
# node only while these are the same ones.
{
  pkgs,
  lib,
  lock,
}:
let
  shared = [
    "nixpkgs"
    "disko"
    "lanzaboote"
    "agenix"
  ];
  inherit (lock.nodes.${lock.root}) inputs;
  own = lib.filter (
    name:
    inputs.${name} != [
      "nixos-common"
      name
    ]
  ) shared;
  # And nixos-common's are its own: an override here would change both at once, untested.
  common = lock.nodes.${inputs.nixos-common}.inputs;
  replaced = lib.filter (name: !lib.isString common.${name}) shared;
in
pkgs.runCommand "shared-pins" { } (
  if own == [ ] && replaced == [ ] then
    "touch $out"
  else
    ''
      echo "not nixos-common's: ${toString (own ++ replaced)}. Its tests ran on other revisions than the nodes would: set inputs.<name>.follows = \"nixos-common/<name>\", and override none of nixos-common's inputs." >&2
      exit 1
    ''
)
