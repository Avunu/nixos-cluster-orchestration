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
# are real values, and are kept.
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
  # Not in the fixture catalogue: the binary cache app tests/attic.nix declares
  # for itself (modules/kinds/attic.nix), whose generators exist only with it.
  printf 'secrets/shared/%s.age\n' cache-token/hs256.key cache-signing/secret cache-push/token \
    cache-s3/access-key cache-s3/secret-key
  # The same for tests/niks3.nix's caches (modules/kinds/niks3.nix).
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
find "$dir/secrets" -type d -empty -delete
