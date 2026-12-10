# lib/age.nix — which age, and which plugins, encrypt and decrypt the site's secrets.
#
#   ages = import ./age.nix { inherit pkgs; };
#   ages.rekey                 # Go age with age-plugin-yubikey: agenix-rekey's
#   ages.operator              # the same and age-plugin-tpm: avc's
#   ages.age-plugin-yubikey    # 0.6.0, ahead of the nixpkgs pin
#
# Go age, never rage, on the operator's side: agenix-rekey's default is rage, and rage
# 0.12 has no post-quantum recipients (`age1pq1`, `age1tagpq1`); Go age 1.3 encrypts to
# both natively. avc and `agenix rekey` use the same binary, so the two never disagree
# on what a file is encrypted to.
#
# age-plugin-yubikey 0.6.0 is overridden here instead of bumping nixpkgs: it is the
# release that makes and reads a hybrid (ML-KEM-768 + P-256, `age1tagpq1`) identity on a
# YubiKey and writes the longer `AGE-PLUGIN-YUBIKEY-1..` identity files, and the nixpkgs
# revision that has it also has age 1.4 and rage 0.13, whose `p256tagv2` stanzas
# age-plugin-tpm 1.0.1 cannot read (checks.age-compat). Drop the override once the
# pin carries 0.6.0 and that check passes on it.
{ pkgs }:
let
  inherit (pkgs) lib;
  pinned = pkgs.age-plugin-yubikey;
  yubikey = "0.6.0";
in
rec {
  age-plugin-yubikey =
    if lib.versionAtLeast pinned.version yubikey then
      pinned
    else
      pinned.overrideAttrs (
        finalAttrs: _: {
          version = yubikey;
          src = pkgs.fetchFromGitHub {
            owner = "str4d";
            repo = "age-plugin-yubikey";
            tag = "v${finalAttrs.version}";
            hash = "sha256-BLiwOLXYR8cXV0RwB/mgGeYubAi3vwvvkHpnZz2FayY=";
          };
          cargoHash = "sha256-vtamtRysiB22GA40gaeScQiElH9+VZcSa97CjTodhHA=";
        }
      );

  # What `agenix rekey`, `edit` and `view` run (lib/mk-cluster.nix, agenix-rekey's
  # `agePackage`): the master identities are YubiKeys, and a node's recipient is
  # `age1tag1` (age-plugin-tpm's P-256 key), which Go age encrypts to with no plugin.
  # The wrapper puts the plugin first on PATH, ahead of an older one the operator has
  # installed, which could not read a 0.6.0 identity file.
  # agenix-rekey runs it by `lib.getExe`, which wants a mainProgram the wrapper lacks.
  rekey = lib.addMetaAttrs { mainProgram = "age"; } (
    pkgs.age.withPlugins (_: [ age-plugin-yubikey ])
  );

  # avc's (lib/avc.nix): the same, and a node's plugin beside the operators'.
  operator = lib.addMetaAttrs { mainProgram = "age"; } (
    pkgs.age.withPlugins (ps: [
      age-plugin-yubikey
      ps.age-plugin-tpm
    ])
  );
}
