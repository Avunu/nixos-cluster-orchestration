# VM test: what `agenix rekey` writes today, a node's age plugin can read, and it can
# write it to a post-quantum recipient.
#
# A node decrypts with age-plugin-tpm (modules/secrets.nix, `ageBin`); the operator's
# machine encrypts with whatever age the library pins (lib/age.nix). The two are
# different programs, released apart, and nothing else forces them to agree on the
# stanza between them: age 1.4 and rage 0.13 write `p256tagv2` for an `age1tag1`
# recipient, and age-plugin-tpm 1.0.1 reads only `p256tag` (lib/age.nix builds one that
# reads both). A flake update that parted them would rekey every node's secrets into files the nodes cannot open, and each
# node's `cluster-secrets` would fail and hold Nomad at its next switch.
#
# So this rekeys from nothing at the current lock, with agenix-rekey's own app (the
# site's `agenix rekey`) and with avc's runner (tests/secrets-tpm.nix builds both), and
# decrypts every file on the fixture node's software TPM with that node's own `ageBin`
# and identity. The committed files, written by an older age, must still open too: a
# plugin bump must not strand what is already in a closure. checks.secrets-tpm proves
# the whole path at boot; this is the small, fast part of it that a toolchain bump
# breaks, and it is a check, so the merge gate of every flake update runs it.
#
# And the same app rekeys node1's secrets to the two post-quantum recipients a site will
# use: `age1pq1` (`age-keygen -pq`) and `age1tagpq1` (a hybrid YubiKey's; here age's own
# test plugin's fixed one), each file then post-quantum by its header and opened by the
# matching identity. agenix-rekey's default, rage 0.12, cannot do either.
#
# Mutant: `age-unreadable-stanza` renames the fresh files' stanza type to one the
# plugin does not know, as age 1.4's was to 1.0.1, and `rekeyed-now-decrypts` must fail.
#
# Run: nix build .#checks.x86_64-linux.age-compat -L   (needs KVM)
{
  pkgs,
  lib,
  mkCluster,
  fixtureTopology,
  harness,
  avc,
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

  # node1 given a post-quantum recipient instead of its TPM's: agenix-rekey's app, as above.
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
    age1pq1 = pqSet fixture.pqRecipient "-i ${fixture.pqIdentity}";
    # age's test plugin, age-plugin-tagtest, beside `age` in the package, holds the
    # identity of this one fixed recipient.
    age1tagpq1 = pqSet fixture.tagpqRecipient "-j tagtest";
  };
in
pkgs.testers.runNixOSTest {
  name = "age-compat";

  nodes.node = {
    # Its TPM state is named by the system's name (qemu-vm.nix): the fixture's is node1's.
    networking.hostName = "node1";
    virtualisation.memorySize = 768;
    virtualisation.tpm.enable = true;
  };

  testScript = ''
    import json, os, shutil

    MUTANT = "${mutant}"
    ${builtins.readFile ./lib/control.py}

    AGE = "${node.ageBin}"
    IDENTITY = "${node.identity}"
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
            # Stdout alone when it opens: age 1.4 warns on stderr about a classical key.
            rc, out = node.execute(f"{cmd} {directory}/{c} 2>/run/age.err || {{ cat /run/age.err; false; }}")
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

    def main():
        assert RECIPIENT.startswith("age1tag1"), RECIPIENT
        d = node.state_dir / "node1-swtpm"
        os.makedirs(d)
        shutil.copy("${node.tpmState}", d / "tpm2-00.permall")
        os.chmod(d / "tpm2-00.permall", 0o600)
        node.start()
        node.wait_for_unit("multi-user.target")
        node.succeed("test -c /dev/tpmrm0")
        tpm = f"{AGE} -d -i {IDENTITY}"

        with subtest("what is committed still opens with the node's plugin"):
            got = opened(COMMITTED_DIR, COMMITTED, tpm)
            print(describe(got))
            control("committed-decrypts", right(got), describe(got))

        with subtest("what agenix rekey and avc write now opens with the node's plugin"):
            results = {name: opened(path, COMMITTED, tpm) for name, path in SETS.items()}
            detail = " | ".join(f"{name}: {describe(got)}" for name, got in results.items())
            print(detail)
            control("rekeyed-now-decrypts", all(right(got) for got in results.values()), detail)

        with subtest("agenix rekey to a post-quantum recipient: post-quantum, and it opens"):
            ok, details = True, []
            for name, s in PQ.items():
                got = opened(s["dir"], s["files"], f"PATH={GO_AGE}:$PATH age -d {s['decrypt']}")
                verdicts = {
                    c: json.loads(node.succeed(f"{GO_AGE}/age-inspect --json {s['dir']}/{c}"))["postquantum"]
                    for c in s["files"]
                }
                ok = ok and len(got) == 2 and right(got) and set(verdicts.values()) == {"yes"}
                details.append(f"{name}: {describe(got)}; age-inspect: {sorted(set(verdicts.values()))}")
            print(" | ".join(details))
            control("rekeys-to-post-quantum", ok, " | ".join(details))

    run_main(main)
  '';
}
