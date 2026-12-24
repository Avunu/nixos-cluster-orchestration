# The asterisk kind (modules/kinds/asterisk.nix) on the fixture node1, as an app added to the
# fixture's, with telephones for its directory's users. The calls are tests/asterisk-vm.nix's.
#
# Run: nix build .#checks.<system>.asterisk
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  extended = modules: (nodeSystem.extendModules { inherit modules; }).config;
  # The directory's own container is not read here, so its users need no such attributes in
  # the samba-nix this is locked to.
  base =
    { lib, ... }:
    {
      clusterApps.demo-idm.sambaDc.server.users = {
        alice = {
          displayName = "Alice Example";
          ipPhone = "101";
          telephoneNumber = "+15555550101";
        };
        bob = {
          ipPhone = "102";
          disabled = lib.mkDefault false;
        };
        carol.mail = "carol@example.com";
      };
      clusterApps.demo-pbx = {
        asterisk = {
          hostname = "pbx.example.com";
          acmeEmail = "postmaster@example.com";
          ringGroups."100" = {
            members = [
              "alice"
              "bob"
            ];
            number = "+15555550100";
            voicemail = "101";
          };
          trunk = {
            host = "example.pstn.example.net";
            username = "demo";
            inboundAddresses = [ "198.51.100.0/30" ];
            callerId = "+15555550100";
          };
        };
        oidc.idp = "demo-idm";
        network = {
          publicIPv4 = "203.0.113.2";
          hostOctet = 6;
        };
      };
    };
  c = extended [ base ];
  app = c.clusterApps.demo-pbx;
  guest = c.containers.demo-pbx.config;
  conf = guest.services.asterisk.confFiles;
  gens = c.cluster.secrets.generators;
  changed =
    m:
    extended [
      base
      m
    ];
  bobGone = changed {
    clusterApps.demo-idm.sambaDc.server.users.bob.disabled = true;
    clusterApps.demo-pbx.asterisk.ringGroups = lib.mkForce { };
  };
  # The fixture has no secrets for an app that only this test adds.
  refusals =
    cfg:
    lib.filter (m: lib.hasPrefix "clusterApps.demo-pbx: " m && !(lib.hasInfix "no generated value" m)) (
      map (a: a.message) (lib.filter (a: !a.assertion) cfg.assertions)
    );
  refuses = m: needle: lib.any (lib.hasInfix needle) (refusals (changed m));
  pbx = x: { clusterApps.demo-pbx = x; };

  checks = [
    {
      name = "a telephone and a password for each user with an extension, and no other";
      ok =
        lib.attrNames guest.services.cluster-asterisk.users == [
          "alice"
          "bob"
        ]
        && gens ? demo-pbx-sip-alice
        && gens ? demo-pbx-sip-bob
        && !(gens ? demo-pbx-sip-carol)
        && app.secrets.sip-alice.generator == "demo-pbx-sip-alice";
    }
    {
      name = "a disabled user has none";
      ok =
        !(bobGone.cluster.secrets.generators ? demo-pbx-sip-bob)
        && !(lib.hasInfix "[bob]"
          bobGone.containers.demo-pbx.config.services.asterisk.confFiles."pjsip.conf"
        );
    }
    {
      name = "the ports of a TLS trunk and SRTP on the app's own address, its name in DNS, no tunnel";
      ok =
        lib.sort lib.lessThan app.network.ingressPorts == [
          80
          443
          5061
        ]
        && app.network.ingressUDPPorts == [ ]
        &&
          app.network.ingressUDPPortRanges == [
            {
              from = 16384;
              to = 16583;
            }
          ]
        && app.network.publicHostnames == [ "pbx.example.com" ]
        && app.tunnel.ingress == { }
        && lib.hasInfix "external_media_address=203.0.113.2" conf."pjsip.conf";
    }
    {
      name = "no password in the configuration, which includes them from outside the store";
      ok =
        !(lib.hasInfix "password=" conf."pjsip.conf") && lib.hasInfix "#include /run/" conf."pjsip.conf";
    }
    {
      name = "authentik has the client, and both read one secret";
      ok =
        app.secrets.oidc-client-secret == c.clusterApps.demo-idm.secrets.authentik-oidc-demo-pbx
        && c.clusterApps.demo-pbx.oidc.redirectUris == [ "https://pbx.example.com/oauth2/callback" ];
    }
    {
      name = "what can't work is refused";
      ok =
        refusals c == [ ]
        && refuses (pbx { network.publicIPv4 = lib.mkForce null; }) "needs network.publicIPv4"
        && refuses (pbx { preview.slots = 1; }) "has no previews"
        && refuses (pbx { asterisk.ringGroups."101".members = [ "bob" ]; }) "extension 101 is given twice"
        && refuses (pbx {
          asterisk.ringGroups."103" = {
            members = [ "bob" ];
            number = "+15555550101";
          };
        }) "+15555550101 is given twice"
        && refuses (pbx { asterisk.ringGroups."911".members = [ "bob" ]; }) "emergency"
        && refuses (pbx { asterisk.ringGroups."103".members = [ "carol" ]; }) "carol, who has no extension"
        && refuses (pbx {
          asterisk.trunk = {
            register = true;
            username = lib.mkForce null;
          };
        }) "register needs"
        && refuses {
          clusterApps.demo-idm.sambaDc.server.users.trunk.ipPhone = "104";
        } "can't have the login";
    }
  ];
  failed = map (x: x.name) (lib.filter (x: !x.ok) checks);
in
if failed != [ ] then
  throw "asterisk: ${lib.concatStringsSep "; " failed}"
else
  pkgs.runCommand "asterisk-kind" { } "touch $out"
