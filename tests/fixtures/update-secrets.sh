#!/usr/bin/env bash
# Writes one placeholder per secret the fixture catalogue declares, under
# tests/fixtures/secrets/, in the layout of lib/secrets-layout.nix.
#
# The placeholders are not ciphertext and hold nothing. They exist because a secret
# with no file in the repository is not given to a node (modules/secrets.nix), and
# lib/mk-app-container.nix asserts that every secret an app mounts was generated, which
# it can only do by looking for the file; nothing ever decrypts them. No fixture node
# has a recipient, so nothing is rekeyed either. The VM tests replace the activation
# step and write fixture values to the same paths (tests/lib/cluster-harness.nix).
#
# The public files beside them (wg-ctrl/public, wordpress-dev-restore-key/recipient)
# are real values, and are kept; a public file that is missing gets a placeholder.
#
# Run it from the repository root after adding a secret to a fixture app:
#   tests/fixtures/update-secrets.sh && git add tests/fixtures/secrets
set -euo pipefail

dir=tests/fixtures
find "$dir/secrets" -name '*.age' -delete
for machine in node1 node2 node3; do
  nix eval --json ".#clusterSecrets.$machine.generators" \
    | jq -r '.[].files[] | select(.secret) | .storedAs'
done | {
  cat
  # Not in the fixture catalogue: the caches tests/niks3.nix declares for itself
  # (modules/kinds/niks3.nix), whose generators exist only with them.
  for c in cluster alpha beta; do
    printf 'secrets/shared/cache-%s/%s.age\n' "$c-signing" secret "$c-admin" token "$c-path" path \
      "$c-s3" access-key "$c-s3" secret-key
  done
  # And the probe's own secret in tests/cluster.nix, which its `secrets-follow` changes.
  printf 'secrets/shared/%s.age\n' ci-app-secret/token
} | sort -u | while read -r path; do
  mkdir -p "$dir/$(dirname "$path")"
  echo "fixture placeholder, not ciphertext" > "$dir/$path"
done
# A public file is kept when it is there. One that is not gets a placeholder too: the
# sambaDc kind's certificates are only mounted from the repository, never read at
# evaluation, and the VM test makes real ones (tests/samba-dc-container.nix).
for machine in node1 node2 node3; do
  nix eval --json ".#clusterSecrets.$machine.generators" \
    | jq -r '.[].files[] | select(.secret | not) | .storedAs'
done | sort -u | while read -r path; do
  [ -e "$dir/$path" ] && continue
  mkdir -p "$dir/$(dirname "$path")"
  echo "fixture placeholder, not a certificate" > "$dir/$path"
done
find "$dir/secrets" -type d -empty -delete
