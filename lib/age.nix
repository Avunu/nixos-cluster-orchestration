# lib/age.nix — which age, and which plugins, encrypt and decrypt the site's secrets.
#
#   ages = import ./age.nix { inherit pkgs sealedAge; };
#   ages.rekey                 # Go age with age-plugin-yubikey: agenix-rekey's
#   ages.operator              # the same, for avc
#   ages.age-plugin-yubikey    # 0.6.0, ahead of the nixpkgs pin
#   ages.node { }              # a node's: `age` (its ageBin) and `cluster-age-identity`
#
# Go age, never rage, on the operator's side: agenix-rekey's default is rage, and rage
# 0.12 has no post-quantum recipients (`age1pq1`, `age1tagpq1`); Go age 1.3 encrypts to
# both natively. avc and `agenix rekey` use the same binary, so the two never disagree
# on what a file is encrypted to.
#
# age-plugin-yubikey 0.6.0 is overridden here instead of bumping nixpkgs: it is the
# release that makes and reads a hybrid (ML-KEM-768 + P-256, `age1tagpq1`) identity on a
# YubiKey and writes the longer `AGE-PLUGIN-YUBIKEY-1..` identity files, and the nixpkgs
# revision that has it also has age 1.4. Drop the override once the pin carries 0.6.0
# and checks.age-compat passes on it.
#
# No TPM plugin anywhere: a node's identity is an `age1pq1` one sealed by its TPM with
# systemd-creds (`node` below), which age reads as a plain key once the wrapper has
# opened it. age-plugin-tpm's classical `age1tag1` keys are not supported.
{
  pkgs,
  # nixos-common's `lib.sealedAge`, for `node` alone.
  sealedAge ? throw "lib/age.nix: a node's age needs nixos-common's lib.sealedAge",
}:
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
  # `age1pq1`, which Go age encrypts to with no plugin.
  # The wrapper puts the plugin first on PATH, ahead of an older one the operator has
  # installed, which could not read a 0.6.0 identity file.
  # agenix-rekey runs it by `lib.getExe`, which wants a mainProgram the wrapper lacks.
  rekey = lib.addMetaAttrs { mainProgram = "age"; } (
    pkgs.age.withPlugins (_: [ age-plugin-yubikey ])
  );

  # avc's (lib/avc.nix): the same age as `agenix rekey`'s, so the two never disagree.
  operator = rekey;

  # The name inside every sealed identity, which systemd-creds checks as it opens one.
  credential = "cluster-secrets-identity";

  # A node's (modules/secrets.nix, `ageBin`), and what an install and `avc boot identity`
  # copy to the machine to make its identity (lib/avc.nix): `bin/age`, which opens a
  # `*.cred` identity through this machine's TPM, and `bin/cluster-age-identity`, which
  # makes one. nixos-common's lib/age.nix, which says how it is sealed and tests that.
  #
  # The names are the cluster's from before that was shared, and stay: the credential's is
  # inside every identity already sealed, which would not open under another.
  node =
    {
      systemd ? pkgs.systemd,
    }:
    sealedAge {
      inherit pkgs systemd credential;
      tool = "cluster-age-identity";
      name = "cluster-node-age";
    };
}
