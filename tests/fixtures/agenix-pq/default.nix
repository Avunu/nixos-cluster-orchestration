# tests/fixtures/agenix with node1 moved to a sealed, post-quantum identity
# (modules/secrets.nix, `identityKind = "sealed"`), for checks.secrets-tpm-sealed. Its own
# directory, because a node's rekeyed files are named by its recipient and are read at
# evaluation: the same sources cannot carry both node1s' files.
#
#   secrets/recipients/node1.pub        ../agenix/pq/recipient.pub: the `age1pq1` recipient
#                                       of ../agenix/pq/identity.txt (`age-keygen -pq`),
#                                       which the test seals with the node's TPM at its
#                                       first boot (`cluster-age-identity seal`)
#   secrets/shared/canary/value.age,
#   secrets/per-machine/node1/wg-ctrl/  copies of ../agenix's, the same ciphertext
#   secrets/rekeyed/node1/              what `agenix rekey` made of the two for this node1
#
# Everything else (the master key, the software TPM's state, the values) is ../agenix's.
# After changing a source or the recipient, copy the sources again, then rekey and
# commit the result:
#
#   nix build .#legacyPackages.x86_64-linux.fixtures.secrets-tpm-sealed-rekeyed
#   rm -rf tests/fixtures/agenix-pq/secrets/rekeyed/node1
#   cp -rL --no-preserve=mode result tests/fixtures/agenix-pq/secrets/rekeyed/node1
import ../agenix
// {
  directory = ./.;
}
