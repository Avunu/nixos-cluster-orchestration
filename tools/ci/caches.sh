#!/usr/bin/env bash
# tools/ci/caches.sh — have the job's later steps read the binary caches flake.nix names.
#
# build.sh builds .drv files, and Nix applies a flake's nixConfig only when it builds from the
# flake, so they go into NIX_CONFIG. Only the caches and their keys: no other setting of a pull
# request's flake.nix is taken. Nix heeds them because the runner's user is a trusted one.
set -euo pipefail

setting() { nix eval --raw --file flake.nix "nixConfig.$1" --apply 'builtins.concatStringsSep " "'; }
substituters=$(setting extra-substituters)
keys=$(setting extra-trusted-public-keys)
{
  echo "NIX_CONFIG<<END_OF_NIX_CONFIG"
  [ -z "${NIX_CONFIG:-}" ] || printf '%s\n' "$NIX_CONFIG"
  echo "extra-substituters = $substituters"
  echo "extra-trusted-public-keys = $keys"
  echo "END_OF_NIX_CONFIG"
} >> "$GITHUB_ENV"
