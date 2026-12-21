# lib/age.nix — which age, and which plugins, encrypt and decrypt the site's secrets.
#
#   ages = import ./age.nix { inherit pkgs; };
#   ages.rekey                 # Go age with age-plugin-yubikey: agenix-rekey's
#   ages.operator              # the same and age-plugin-tpm: avc's
#   ages.age-plugin-tpm        # 1.0.1 and upstream PR 52: reads age 1.4's `p256tagv2`
#   ages.age-plugin-yubikey    # 0.6.0, ahead of the nixpkgs pin
#   ages.node { }              # a node's: `age` (its ageBin) and `cluster-age-identity`
#
# Go age, never rage, on the operator's side: agenix-rekey's default is rage, and rage
# 0.12 has no post-quantum recipients (`age1pq1`, `age1tagpq1`); Go age 1.3 encrypts to
# both natively. avc and `agenix rekey` use the same binary, so the two never disagree
# on what a file is encrypted to.
#
# age-plugin-yubikey 0.6.0 is overridden for a pin that has an older one: it is the
# release that makes and reads a hybrid (ML-KEM-768 + P-256, `age1tagpq1`) identity on a
# YubiKey and writes the longer `AGE-PLUGIN-YUBIKEY-1..` identity files. Drop the
# override once every supported pin carries it.
#
# age-plugin-tpm 1.0.1, the latest release, cannot read the `p256tagv2` stanzas age 1.4
# writes for an `age1tag1` recipient, and nixpkgs marks it broken beside age 1.4
# (https://github.com/Foxboron/age-plugin-tpm/issues/51). Until a release can, it is
# built from the commit of the unmerged https://github.com/Foxboron/age-plugin-tpm/pull/52:
# 1.0.1 and two commits, which read `p256tagv2` and still read `p256tag`. A node
# decrypts its secrets with this, so read the diff before moving `rev`. A release later
# than 1.0.1 in the pin replaces it, and checks.age-compat says whether that one reads
# what the operator's age writes.
{ pkgs }:
let
  inherit (pkgs) lib;
  pinned = pkgs.age-plugin-yubikey;
  yubikey = "0.6.0";
in
rec {
  age-plugin-tpm =
    if lib.versionOlder "1.0.1" pkgs.age-plugin-tpm.version then
      pkgs.age-plugin-tpm
    else
      pkgs.age-plugin-tpm.overrideAttrs (
        finalAttrs: old: {
          version = "1.0.1-unstable-2026-12-05";
          src = pkgs.fetchFromGitHub {
            owner = "leoncamel";
            repo = "age-plugin-tpm";
            rev = "e0a4714cc446448ca03f8a00f2d9f1568cf9ddf7";
            hash = "sha256-AtZv8N8E4Sg8dL4MlhBxvBKhT4zh0LAKXi3wKeTXj3w=";
          };
          vendorHash = "sha256-3mowMNt8brgxyxagoDRZpO2CFlyG2FbyPhTXnWBbWmU=";
          meta = old.meta // {
            broken = false;
            changelog = "https://github.com/Foxboron/age-plugin-tpm/pull/52";
          };
        }
      );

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
    pkgs.age.withPlugins (_: [
      age-plugin-yubikey
      age-plugin-tpm
    ])
  );

  # A node's (modules/secrets.nix, `ageBin`), and what an install and `avc boot identity`
  # copy to the machine to make its identity (lib/avc.nix):
  #
  #   bin/age                    age, with age-plugin-tpm. An identity file whose name ends
  #                              in `.cred` is a post-quantum identity sealed by this
  #                              machine's TPM: the wrapper opens it with `systemd-creds
  #                              decrypt` and hands it to age through a pipe, so its
  #                              plaintext is never a file. Any other identity is given to
  #                              age as it is (an age-plugin-tpm handle, a plain key).
  #   bin/cluster-age-identity   `new <path.cred>`: a new `age-keygen -pq` identity
  #                              (ML-KEM-768 + X25519), sealed to this machine's TPM at
  #                              <path.cred>; prints its `age1pq1` recipient.
  #                              `seal <path.cred>`: the same for the identity on stdin.
  #                              `recipient <path.cred>`: the recipient of a sealed one.
  #
  # The seal is `systemd-creds encrypt --with-key=tpm2`: AES-256-GCM under a key the TPM
  # derives and releases only to a caller on this TPM, so the file is useless on any
  # other machine and holds nothing a quantum computer could open. Not `host+tpm2`:
  # the install seals it in the installer, whose /var/lib/systemd/credential.secret is
  # gone with the installer. Bound to no PCR, as age-plugin-tpm's key is: PCR 7 moves
  # when the node enrolls its own Secure Boot keys after the install, and at firmware
  # and Secure Boot changes, and a PCR-bound identity would stop decrypting at each.
  # Root on the running node can open it, as root can use the plugin's key.
  #
  # `tpm2Pcrs` is for the mutant that proves the test sees a PCR binding
  # (tests/secrets-tpm.nix); nothing else sets it.
  node =
    {
      systemd ? pkgs.systemd,
      tpm2Pcrs ? "",
    }:
    let
      age = pkgs.age.withPlugins (_: [ age-plugin-tpm ]);
      # Embedded in the credential and checked when it is opened: a credential sealed
      # for something else is not taken for an identity.
      name = "cluster-secrets-identity";
      creds = "${systemd}/bin/systemd-creds";
      wrapper = pkgs.writeShellScriptBin "age" ''
        # age, for a node: an identity named *.cred is opened by the TPM (lib/age.nix)
        # and reaches age on its stdin, through a pipe. The ciphertext is then a file,
        # as agenix gives it; one sealed identity at a time.
        args=()
        cred=
        while [ $# -gt 0 ]; do
          case "$1" in
            -i | --identity | --identity=*)
              if [ "$1" = "''${1#--identity=}" ]; then
                [ $# -ge 2 ] || break
                f=$2
                n=2
              else
                f=''${1#--identity=}
                n=1
              fi
              if [[ $f == *.cred ]]; then
                if [ -n "$cred" ]; then
                  echo "age: error: one sealed identity (*.cred) at a time" >&2
                  exit 1
                fi
                cred=$f
                args+=(-i -)
                shift "$n"
                continue
              fi
              ;;
            --)
              args+=("$@")
              break
              ;;
          esac
          args+=("$1")
          shift
        done
        if [ -z "$cred" ]; then
          exec ${age}/bin/age "''${args[@]}"
        fi
        ${creds} decrypt --name=${name} "$cred" - | ${age}/bin/age "''${args[@]}"
      '';
      identity = pkgs.writeShellScriptBin "cluster-age-identity" ''
        set -euo pipefail
        usage() {
          echo "usage: cluster-age-identity new <path.cred> | seal <path.cred> | recipient <path.cred>" >&2
          exit 2
        }
        [ $# -eq 2 ] || usage
        cred=$2
        [[ $cred == *.cred ]] || { echo "cluster-age-identity: $cred: a sealed identity's name ends in .cred (the node's age opens it by that)" >&2; exit 2; }
        recipient() {
          ${creds} decrypt --name=${name} "$1" - | ${pkgs.age}/bin/age-keygen -y
        }
        seal() {
          # The identity is read from stdin and goes nowhere but the TPM-sealed file.
          umask 077
          mkdir -p "$(dirname "$cred")"
          tmp=$(mktemp "$cred.XXXXXX")
          trap 'rm -f "$tmp"' EXIT
          ${creds} encrypt --name=${name} --with-key=tpm2 \
            --tpm2-pcrs=${tpm2Pcrs} --tpm2-public-key-pcrs= - "$tmp"
          chmod 0400 "$tmp"
          # It opens, here, before it takes the name.
          r=$(recipient "$tmp")
          case "$r" in age1*) ;; *) echo "cluster-age-identity: what was sealed is not an age identity" >&2; exit 1 ;; esac
          mv -f "$tmp" "$cred"
          trap - EXIT
          echo "$r"
        }
        case "$1" in
          new)
            if [ -e "$cred" ]; then
              echo "cluster-age-identity: $cred exists: a node's identity is never overwritten" >&2
              exit 1
            fi
            ${pkgs.age}/bin/age-keygen -pq 2>/dev/null | seal
            ;;
          seal) seal ;;
          recipient) recipient "$cred" ;;
          *) usage ;;
        esac
      '';
    in
    pkgs.symlinkJoin {
      name = "cluster-node-age";
      paths = [
        wrapper
        identity
      ];
      passthru = { inherit name; };
      meta.mainProgram = "age";
    };
}
