# The rules of Avunu/nix-hardening on a node of this library: off until a site turns them
# on, and what a site that does is told. Eval only.
# Run: nix build .#checks.<system>.hardening
{
  pkgs,
  lib,
  # The fixture cluster's node1.
  node,
}:
let
  # An organization's deviation from DISA's three ciphers, recorded.
  choices.hardening.rules.V-268089 = {
    level = "enforce";
    deviation = {
      ciphers = [
        "chacha20-poly1305@openssh.com"
        "aes256-gcm@openssh.com"
        "aes128-gcm@openssh.com"
      ];
      reason = "No FIPS mode";
      decidedBy = "the fixture's operator";
      reviewBy = "2027-12-29";
    };
  };

  site = modules: (node.extendModules { inherit modules; }).config;
  refusals =
    config:
    map (a: a.message) (
      builtins.filter (a: !a.assertion && lib.hasPrefix "hardening:" a.message) config.assertions
    );

  # A host file that sets a cipher no list allows.
  weak.services.openssh.settings.Ciphers = lib.mkForce [ "3des-cbc" ];

  failures = lib.runTests {
    testANodeChecksNothingUntilItsSiteTurnsARuleOn = {
      expr = node.config.hardening.results;
      expected = { };
    };

    testTheCiphersANodeShipsWithMeetTheList = {
      expr =
        let
          config = site [ choices ];
        in
        [
          (refusals config)
          config.hardening.results.V-268089
        ];
      expected = [
        [ ]
        "accepted deviation: No FIPS mode (the fixture's operator, review by 2027-12-29)"
      ];
    };

    testAReportedRuleStillBuildsAndIsRecorded = {
      expr =
        let
          config = site [
            choices
            { hardening.rules.V-268089.level = lib.mkForce "report"; }
            weak
          ];
        in
        [
          (refusals config)
          config.hardening.results.V-268089
          (builtins.any (lib.hasInfix "3des-cbc") config.warnings)
        ];
      expected = [
        [ ]
        "failed: SSH offers ciphers that are not allowed: 3des-cbc"
        true
      ];
    };

    testAHostFileSettingAWeakCipherIsRefused = {
      expr = refusals (site [
        choices
        weak
      ]);
      expected = [ "hardening: V-268089: SSH offers ciphers that are not allowed: 3des-cbc" ];
    };
  };
in
pkgs.runCommand "hardening-tests" { } (
  if failures == [ ] then "touch $out" else throw "hardening: ${lib.generators.toPretty { } failures}"
)
