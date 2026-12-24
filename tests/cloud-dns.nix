# The DNS records of lib/dns.nix, planned and applied by the real OpenTofu and Cloudflare
# provider against a stand-in for its API (tests/cloud-dns.py), from zones that hold
# nothing, someone else's records, the same records made by hand, and our own.
#
# lib/cloud.nix reads only the reference node's `cluster.nomadApps` and the site's name,
# so the apps here are plain attribute sets of the fields it reads.
#
# Run: nix build .#checks.<system>.cloud-dns
{
  pkgs,
  lib,
  clusterLib,
}:
let
  topology = {
    nodes.node1 = {
      index = 1;
      tags = [ "nomad-server" ];
    };
    publicBlocks = {
      v4 = {
        cidr = "203.0.113.0/29";
        gateway = "203.0.113.6";
        ovhBlock = "203.0.113.0/29";
      };
      # Not said to be OVH's: no reverse name is made.
      v6 = {
        cidr = "2001:db8:e::/64";
        gateway = "2001:db8:e::1";
      };
    };
    cloud.cloudflare = {
      accountId = "00000000000000000000000000000000";
      zones = {
        "example.com" = "11111111111111111111111111111111";
        # No id: looked up by name.
        "example.net" = null;
      };
      records = [
        {
          name = "example.com";
          type = "TXT";
          content = "site-verification=\${not-a-template}";
        }
      ];
    };
  };
  tunnel = {
    accountId = null;
    credentials = null;
    id = "";
    ingress = { };
  };
  apps = {
    web = {
      tunnel = tunnel // {
        id = "00000000-0000-4000-8000-000000000020";
        ingress."www.example.com" = "unix:/run/app.sock";
      };
    };
    mail = {
      inherit tunnel;
      network = {
        publicIPv4 = "203.0.113.1";
        publicIPv6 = "2001:db8:e::5";
        publicHostnames = [ "mail.example.net" ];
      };
      dns = clusterLib.dns.mailRecords {
        domain = "example.net";
        hostname = "mail.example.net";
        spf = "v=spf1 ip4:203.0.113.1 -all";
        dkim = [
          {
            selector = "cluster";
            publicKey = lib.concatStrings (lib.genList (_: "ABCDEFGHIJ") 39);
          }
        ];
        dmarc = "v=DMARC1; p=quarantine";
        mtaStsId = "abc";
        services = [
          {
            service = "imaps";
            port = 993;
          }
        ];
      };
    };
  };
  cloudWith =
    topology: apps:
    import ../lib/cloud.nix {
      inherit lib topology clusterLib;
      nixosConfigurations.node1 = {
        config.cluster.nomadApps = apps;
        _module.specialArgs.clusterSite.name = "site";
      };
    };
  adopting = topology // {
    cloud.cloudflare = topology.cloud.cloudflare // {
      adopt = [ "example.net MX" ];
    };
  };
  reverse =
    (import ../lib/cloud.nix {
      inherit lib clusterLib;
      topology = topology // {
        objectStorage = {
          juicefsBucket = "b";
          endpoint = "https://s3.example.net";
        };
        backup = { };
        cloud = topology.cloud // {
          ovh = {
            endpoint = "ovh-eu";
            project = "p";
            region = "GRA";
          };
        };
      };
      nixosConfigurations.node1 = {
        config = {
          cluster.nomadApps = { inherit (apps) mail; };
          clusterApps = { };
        };
        _module.specialArgs.clusterSite.name = "site";
      };
    }).config.resource.ovh_ip_reverse;
  twice = cloudWith topology (apps // { other = apps.mail; });
  refused = !(builtins.tryEval (builtins.deepSeq twice.config true)).success;
in
assert lib.assertMsg refused "two apps with one DNS record were accepted";
assert lib.assertMsg (
  lib.attrNames reverse == [ "mail_a" ]
  && reverse.mail_a.reverse == "mail.example.net."
  && reverse.mail_a.ip_reverse == "203.0.113.1"
  && reverse.mail_a.depends_on == [ "cloudflare_dns_record.mail_example_net_a" ]
) "the reverse name: ${builtins.toJSON reverse}";
pkgs.runCommand "cloud-dns-check"
  {
    nativeBuildInputs = [
      (pkgs.opentofu.withPlugins (ps: [
        ps.cloudflare_cloudflare
        ps.hashicorp_random
      ]))
      pkgs.python3
    ];
    plain = builtins.toJSON (cloudWith topology apps).config;
    adopting = builtins.toJSON (cloudWith adopting apps).config;
    passAsFile = [
      "plain"
      "adopting"
    ];
  }
  ''
    python3 -I ${./cloud-dns.py} "$plainPath" "$adoptingPath"
    touch $out
  ''
