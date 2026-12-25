# VM test: what `agenix rekey` writes today, a node's age can read, and it is
# post-quantum.
#
# A node decrypts with its own `age` (modules/secrets.nix, `ageBin`: lib/age.nix's
# wrapper around Go age, no plugin); the operator's machine encrypts with the age the
# library pins for `agenix rekey` and avc (lib/age.nix). Today they are the same
# release, but what is committed was written by an older one, and nothing else holds a
# toolchain bump to keep reading it: a new stanza type, or an old one dropped, would
# rekey every node's secrets into files the nodes cannot open, or strand the files
# already in a closure, and each node's `cluster-secrets` would fail and hold Nomad at
# its next switch.
#
# So this rekeys from nothing at the current lock, with agenix-rekey's own app (the
# site's `agenix rekey`) and with avc's runner (tests/secrets-tpm.nix builds both), and
# decrypts every file with the fixture node's own `ageBin` and its post-quantum
# identity, here as the plain key it is before the TPM seals it (the wrapper hands any
# identity not named *.cred to age as it is; tests/secrets-tpm.nix tests the seal). The
# committed files must still open too, and every file must be post-quantum by its
# header. checks.secrets-tpm proves the whole path at boot; this is the small, fast
# part of it that a toolchain bump breaks, and it is a check, so the merge gate of
# every flake update runs it.
#
# And the same app rekeys node1's secrets to the other post-quantum recipient a site
# uses, `age1tagpq1` (a hybrid YubiKey's; here age's own test plugin's fixed one), each
# file then post-quantum by its header and opened by the matching identity.
# agenix-rekey's default, rage 0.12, cannot do either.
#
# Mutant: `age-unreadable-stanza` renames the fresh files' stanza type to one the node's
# age does not know, and `rekeyed-now-decrypts` must fail.
#
# Run: nix build .#checks.x86_64-linux.age-compat -L   (needs KVM)
{
  pkgs,
  lib,
  mkCluster,
  fixtureTopology,
  harness,
  avc,
  sealedAge,
  mutant ? "",
  # { from; to; }: a rewrite of the fresh ciphertexts' headers, for the mutant.
  rewrite ? null,
}:
let
  fixture = import ./fixtures/agenix;
  secretsTpm =
    args:
    import ./secrets-tpm.nix (
      {
        inherit
          pkgs
          lib
          mkCluster
          fixtureTopology
          harness
          avc
          sealedAge
          ;
      }
      // args
    );
  st = secretsTpm { };
  node = st.node;

  # The fresh files as the test reads them.
  fresh =
    name: drv:
    pkgs.runCommand "age-compat-${name}" { } (
      ''
        cp -r --no-preserve=mode ${drv} $out
      ''
      + lib.optionalString (rewrite != null) ''
        find $out -name '*.age' -exec sed -i 's/^-> ${rewrite.from} /-> ${rewrite.to} /' {} +
        ! grep -rq '^-> ${rewrite.from} ' $out
      ''
    );
  sets = {
    agenix-rekey = fresh "agenix-rekey" st.rekeyed;
    avc = fresh "avc" st.avcRekeyed;
  };

  # node1 given another post-quantum recipient than its own: agenix-rekey's app, as above.
  pqSet =
    recipient: decrypt:
    let
      s = secretsTpm { hostPubkey = recipient; };
    in
    {
      dir = "${s.rekeyed}";
      files = s.node.names;
      inherit decrypt;
    };
  pq = {
    # age's test plugin, age-plugin-tagtest, beside `age` in the package, holds the
    # identity of this one fixed recipient.
    age1tagpq1 = pqSet fixture.tagpqRecipient "-j tagtest";
  };
in
pkgs.testers.runNixOSTest {
  name = "age-compat";

  nodes.node.virtualisation.memorySize = 768;

  testScript = ''
    import json

    MUTANT = "${mutant}"
    ${builtins.readFile ./lib/control.py}

    AGE = "${node.ageBin}"
    IDENTITY = "${fixture.pqIdentity}"
    RECIPIENT = "${node.recipient}"
    COMMITTED = ${builtins.toJSON node.committed}
    assert COMMITTED == ${builtins.toJSON node.names}, "agenix-rekey's names are not computed as the test computes them"
    SETS = ${builtins.toJSON sets}
    PQ = ${builtins.toJSON pq}
    GO_AGE = "${pkgs.age}/bin"
    COMMITTED_DIR = "${builtins.path { path = ./fixtures/agenix/secrets/rekeyed/node1; }}"
    CANARY = "${node.canaryValue}"
    WG_PUBLIC = "${node.wgPublic}"
    WG = "${pkgs.wireguard-tools}/bin/wg"

    def stanzas(path):
        out = node.succeed(f"sed -n '/^---/q;s/^-> \\([^ ]*\\).*/\\1/p' {path}").split()
        return sorted(t for t in set(out) if not t.endswith("-grease"))

    def why(out):
        lines = [l for l in out.strip().splitlines() if "error" in l.lower()] or out.strip().splitlines() or [""]
        return lines[0]

    def opened(directory, files, cmd):
        """Each file's plaintext, or why it could not be opened."""
        got = {}
        for c in files:
            rc, out = node.execute(f"{cmd} {directory}/{c} 2>&1")
            got[c] = (rc, out, stanzas(f"{directory}/{c}"))
        return got

    def right(got):
        canary = [o for c, (rc, o, _) in got.items() if rc == 0 and c.endswith("shared/canary/value.age")]
        keys = [o for c, (rc, o, _) in got.items() if rc == 0 and c.endswith("wg-ctrl/private.age")]
        pub = node.succeed(f"echo {keys[0].strip()} | {WG} pubkey").strip() if keys else None
        return all(rc == 0 for rc, _, _ in got.values()) and canary == [CANARY] and pub == WG_PUBLIC

    def describe(got):
        return "; ".join(
            f"{c}: {'opened' if rc == 0 else 'refused: ' + why(out)} ({', '.join(s)})"
            for c, (rc, out, s) in got.items()
        )

    def postquantum(directory, files):
        return {
            json.loads(node.succeed(f"{GO_AGE}/age-inspect --json {directory}/{c}"))["postquantum"]
            for c in files
        }

    def main():
        assert RECIPIENT.startswith("age1pq1"), RECIPIENT
        node.start()
        node.wait_for_unit("multi-user.target")
        own = f"{AGE} -d -i {IDENTITY}"

        with subtest("what is committed still opens with the node's age"):
            got = opened(COMMITTED_DIR, COMMITTED, own)
            verdicts = postquantum(COMMITTED_DIR, COMMITTED)
            detail = f"{describe(got)}; age-inspect: {sorted(verdicts)}"
            print(detail)
            control("committed-decrypts", right(got) and verdicts == {"yes"}, detail)

        with subtest("what agenix rekey and avc write now opens with the node's age, and is post-quantum"):
            results = {name: opened(path, COMMITTED, own) for name, path in SETS.items()}
            verdicts = {name: postquantum(path, COMMITTED) for name, path in SETS.items()}
            detail = " | ".join(f"{name}: {describe(got)}; age-inspect: {sorted(verdicts[name])}" for name, got in results.items())
            print(detail)
            control(
                "rekeyed-now-decrypts",
                all(right(got) for got in results.values()) and all(v == {"yes"} for v in verdicts.values()),
                detail,
            )

        with subtest("agenix rekey to a hybrid YubiKey's recipient: post-quantum, and it opens"):
            ok, details = True, []
            for name, s in PQ.items():
                got = opened(s["dir"], s["files"], f"PATH={GO_AGE}:$PATH age -d {s['decrypt']}")
                verdicts = postquantum(s["dir"], s["files"])
                ok = ok and len(got) == 2 and right(got) and verdicts == {"yes"}
                details.append(f"{name}: {describe(got)}; age-inspect: {sorted(verdicts)}")
            print(" | ".join(details))
            control("rekeys-to-post-quantum", ok, " | ".join(details))

    run_main(main)
  '';
}
