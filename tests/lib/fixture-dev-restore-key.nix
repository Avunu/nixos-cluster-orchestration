# The WordPress dev-restore dumps' age key for the VM tests (modules/kinds/wordpress.nix,
# `wordpress-dev-restore-key`). A throwaway post-quantum identity made once with
# `age-keygen -pq` for this repository: no site uses it, and it opens nothing but what
# a test encrypted to it. Committed, like tests/lib/fixture-wg.nix, so that its recipient
# is a public file of the fixture (tests/fixtures/secrets/shared/wordpress-dev-restore-key/recipient)
# that a node reads at evaluation, as on a real site; a key made at build time would be
# import-from-derivation.
{
  identity = "AGE-SECRET-KEY-PQ-1FWTZXU40CUDKWMMMSVM5JP8RSKU7DS9JKLKT549JH8XXXECCNPDSLMLHQK";
}
