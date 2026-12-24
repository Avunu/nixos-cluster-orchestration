# VM test: an app's public addresses (clusterApps.<n>.network.publicIPv4
# and publicIPv6), with the REAL modules/overlay-network.nix on two nodes and a
# stand-in for the provider's side of the vRack.
#
#   e1, e2   nodes of one site. Their trunk (vrack0) carries the three VLANs tagged and
#            the egress blocks untagged, as OVH's vRack delivers a public block.
#   gw       the provider: the WAN gateways (192.0.2.254, 2001:db8:0:ff::1) on the
#            WAN segment, the blocks' gateways (203.0.113.6 of 203.0.113.0/29,
#            2001:db8:e::1 of 2001:db8:e::/64) on the vRack segment, and "the
#            internet": 198.51.100.1 and 2001:db8:ff::1, which answer every TCP
#            connection on port 80 with the address it came from.
#
# The apps are stand-ins as in checks.jumbo-mtu: a network namespace whose veth is
# named as the app's bridge port (vb-<name>), on br-app, declared to the real ruleset
# (cluster.appFirewall.apps). Their lifecycle is a stand-in container@<name> unit, so
# cluster-egress@<name> starts and stops with it as on a fleet node.
#
#   egress-falls-open           before any node holds the address, the app leaves
#                               from its node's own address, like any other app
#   egress-claimed              starting the app's container takes the address: the
#                               app leaves from it, another app on the node still
#                               from the node's, the host can send from it, and a
#                               second app with its own address from that one; the
#                               app's traffic to the cluster still takes main's routes
#   egress-refused-while-held   the app started on a second node while the first
#                               still holds the address: the claim fails (and says
#                               so), the container stays up, and that copy leaves
#                               from its own node's address
#   egress-follows-the-app      the first node's container stops, which lets go; the
#                               second takes it, and the gateway sends the address's
#                               traffic there at once
#   egress-sync                 a container already running when its claim isn't
#                               (a deploy added the address) takes it through
#                               cluster-egress-sync
#   egress-survives-node-death  the holder dies without letting go; the other node
#                               takes the address over
#   ingress-reachable           ctr's ingressPorts (993) on its address reach its
#                               container from the internet, on its fixed address,
#                               and the reply comes from the address; a port it
#                               didn't list (994, on which it also listens) doesn't
#   ingress-not-stolen          another container on the node takes ctr's fixed
#                               address and announces it: connections still reach ctr
#   ingress-follows-the-app     after the move, they reach e2's copy
#   egress-eval                 the refusals (evaluation), a tagged block's VLAN, the
#                               rules, and a preview slot without the address or ports
#
# ctr has an IPv6 address as well (2001:db8:e::5), and each subtest checks it beside
# the IPv4 one as egress6-* and ingress6-*: the host masquerades its IPv6 behind the
# node's own until a node holds it, the kernel's duplicate address detection refuses
# it while another node does, and its unsolicited advert moves it at once. In
# ingress6-not-stolen, web takes ctr's ULA and solicits the host from it.
#
# Mutants (flake.nix): `no-egress-snat` (the app's packets leave the holder link from
# its private address, which nothing routes back: egress-claimed fails);
# `no-egress6-snat` (the same for IPv6, from its ULA: egress6-claimed fails);
# `no-ingress-forward` (the forward accept for ingressPorts is gone: ingress-reachable
# fails).
#
# Run: nix build .#checks.x86_64-linux.app-egress -L   (needs KVM; ~3 GB RAM)
{
  pkgs,
  lib,
  mutant ? "",
  extraModule ? { },
}:
let
  clusterLib = import ../lib { inherit lib; };
  net = clusterLib.net;

  # 1500 everywhere: the test VDE switch drops larger frames (checks.jumbo-mtu).
  vlans = {
    control = {
      id = 10;
      subnet = "10.10.0.0/24";
      mtu = 1500;
    };
    app = {
      id = 20;
      subnet = "10.20.0.0/16";
      mtu = 1500;
    };
    storage = {
      id = 30;
      subnet = "10.30.0.0/24";
      mtu = 1500;
    };
  };

  mkNodeData = index: {
    inherit index;
    tags = [ "worker" ];
    hostName = "e${toString index}";
    wanInterface = "wan0";
    vrackInterface = "vrack0";
    publicIp4 = "192.0.2.${toString (10 + index)}";
    publicGw4 = "192.0.2.254";
    public6Prefix = "2001:db8:0:${toString index}";
    publicIp6 = "2001:db8:0:${toString index}::1";
    publicPrefix6 = 64;
    publicGw6 = "2001:db8:0:ff::1";
    controlIp = "10.10.0.${toString (10 + index)}";
    storageIp = "10.30.0.${toString (10 + index)}";
    appBridgeIp = "10.20.${toString index}.1";
    appSubnet = "10.20.${toString index}.0/24";
    appDhcpPoolOffset = 10;
    appDhcpPoolSize = 100;
  };

  block = {
    cidr = "203.0.113.0/29";
    gateway = "203.0.113.6";
  };
  # The IPv6 block: the part of it on the vRack segment, as OVH bridges the first /64
  # of a /56, with its gateway at ::1.
  block6 = {
    cidr = "2001:db8:e::/64";
    gateway = "2001:db8:e::1";
  };
  topology = {
    datacenter = "dc1";
    inherit vlans;
    privateServices = "10.21.0.0/24";
    mesh.subnet = "10.25.0.0/24";
    stateVersion = "25.11";
    publicBlocks = {
      test = block;
      test6 = block6;
    };
    nodes = {
      e1 = mkNodeData 1;
      e2 = mkNodeData 2;
    };
  };

  internet = "198.51.100.1";
  internet6 = "2001:db8:ff::1";
  addr = {
    ctr = "203.0.113.1";
    two = "203.0.113.2";
  };
  addr6.ctr = "2001:db8:e::5";
  # What every node declares: two apps with reserved addresses, one without. ctr has
  # an IPv6 one as well, and its ingressPorts are open on both.
  apps = {
    ctr = {
      publicIPv4 = addr.ctr;
      publicIPv6 = addr6.ctr;
      ingressPorts = [
        25
        993
      ];
      ingressUDPPortRanges = [
        {
          from = 16384;
          to = 16387;
        }
      ];
      hostOctet = 5;
    };
    two.publicIPv4 = addr.two;
    web = { };
  };
  markOf = n: net.appMark apps n;

  mkNode =
    name:
    { config, pkgs, ... }:
    let
      node = topology.nodes.${name};
    in
    {
      imports = [
        ../modules/overlay-network.nix
        extraModule
      ];
      _module.args = {
        inherit topology node clusterLib;
        nodeName = name;
      };
      cluster.appFirewall.apps = apps;

      # The stand-in containers: their lifecycle, which cluster-egress@ follows.
      systemd.services =
        lib.genAttrs (map (n: "container@${n}") (lib.attrNames apps)) (_: {
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${pkgs.coreutils}/bin/true";
          };
        })
        # Two tries, not twenty: the refusal is under test, not its patience.
        // lib.genAttrs [ "cluster-egress@ctr" "cluster-egress@two" "cluster-egress6@ctr" ] (_: {
          environment.CLUSTER_EGRESS_DAD_TRIES = "2";
        });

      networking.useNetworkd = true;
      networking.useDHCP = false;
      virtualisation = {
        memorySize = 768;
        vlans = lib.mkForce [ ];
        interfaces = {
          ${node.wanInterface} = {
            vlan = 1;
            assignIP = false;
          };
          ${node.vrackInterface} = {
            vlan = 2;
            assignIP = false;
          };
        };
      };
      environment.systemPackages = [ pkgs.socat ];
    };

  # ── evaluation-level ────────────────────────────────────────────────────────
  egressEval =
    {
      topo ? topology,
      appSet ? apps,
    }:
    lib.nixosSystem {
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        ../modules/overlay-network.nix
        {
          _module.args = {
            topology = topo;
            inherit clusterLib;
            nodeName = "e1";
            node = topo.nodes.e1;
          };
          cluster.appFirewall.apps = appSet;
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "/dev/null";
            fsType = "ext4";
          };
          system.stateVersion = "25.11";
        }
      ];
    };
  failed = sys: map (a: a.message) (lib.filter (a: !a.assertion) sys.config.assertions);
  refusedFor =
    args: needle:
    let
      f = failed (egressEval args);
    in
    {
      ok = lib.any (lib.hasInfix needle) f;
      detail = f;
    };
  withBlock =
    b:
    topology
    // {
      publicBlocks = topology.publicBlocks // {
        test = b;
      };
    };
  withBlock6 =
    b:
    topology
    // {
      publicBlocks = topology.publicBlocks // {
        test6 = b;
      };
    };
  tagged = egressEval { topo = withBlock (block // { vlan = 40; }); };
  untagged = egressEval { };
  allRules = untagged.config.systemd.network.networks."15-vrack".routingPolicyRules;
  rules = lib.filter (r: !(r ? Family)) allRules;
  rules6 = lib.filter (r: (r.Family or null) == "ipv6") allRules;

  # A preview slot of an app with an address: modules/apps.nix over an apps directory,
  # with clusterApps as plain data (the real option type needs the whole cluster).
  slotEval =
    (lib.evalModules {
      specialArgs = {
        inputs = { };
        inherit pkgs;
        clusterSite.appsDir = pkgs.writeTextDir "demo.nix" ''
          { ... }: {
            network.publicIPv4 = "${addr.ctr}";
            network.publicIPv6 = "${addr6.ctr}";
            network.ingressPorts = [ 993 ];
            network.ingressUDPPorts = [ 5060 ];
            network.publicHostnames = [ "demo.example.com" ];
            network.hostOctet = 5;
            network.hostAccess = [ 3100 ];
            preview.slots = 1;
          }
        '';
      };
      modules = [
        ../modules/apps.nix
        {
          options.clusterApps = lib.mkOption { type = lib.types.attrsOf lib.types.raw; };
          options.cluster.secrets.generators = lib.mkOption { type = lib.types.raw; };
        }
      ];
    }).config.clusterApps;

  evalChecks = {
    "egress-eval" = {
      "the test's own topology and apps are accepted" = {
        ok = failed untagged == [ ];
        detail = failed untagged;
      };
      "a block off its network address" = refusedFor {
        topo = withBlock (block // { cidr = "203.0.113.1/29"; });
      } "is not a network address";
      "a block smaller than a /30" = refusedFor {
        topo = withBlock {
          cidr = "203.0.113.0/31";
          gateway = "203.0.113.1";
        };
      } "smaller than a /30";
      "a gateway outside the block" = refusedFor {
        topo = withBlock (block // { gateway = "203.0.113.9"; });
      } "must be inside";
      "a block without its gateway" = refusedFor {
        topo = withBlock { inherit (block) cidr; };
      } "needs `cidr`";
      "a block on a VLAN the fabric uses" = refusedFor {
        topo = withBlock (block // { vlan = 20; });
      } "`vlan` is null";
      "two blocks that overlap" = refusedFor {
        topo = topology // {
          publicBlocks = {
            test = block;
            other = {
              cidr = "203.0.113.0/30";
              gateway = "203.0.113.2";
            };
          };
        };
        appSet = { };
      } "two blocks overlap";
      "an address in no block" = refusedFor {
        appSet = apps // {
          ctr.publicIPv4 = "203.0.113.9";
        };
      } "is in none of topology.publicBlocks";
      "the block's gateway as an address" = refusedFor {
        appSet = apps // {
          ctr.publicIPv4 = block.gateway;
        };
      } "network, broadcast or gateway";
      "the block's broadcast address" = refusedFor {
        appSet = apps // {
          ctr.publicIPv4 = "203.0.113.7";
        };
      } "network, broadcast or gateway";
      "not an address at all" = refusedFor {
        appSet = apps // {
          ctr.publicIPv4 = "nope";
        };
      } "is not an IPv4 address";
      "one address for two apps" = refusedFor {
        appSet = apps // {
          two.publicIPv4 = addr.ctr;
        };
      } "is given to more than one app";
      "a name nspawn would shorten" = refusedFor {
        appSet = {
          thirteen-char.publicIPv4 = addr.ctr;
        };
      } "at most 12 characters";
      "a long name on a peerAccess port is accepted" =
        let
          f = failed (egressEval {
            appSet = {
              thirteen-char = {
                publicIPv4 = addr.ctr;
                peerAccess = [
                  {
                    app = "thirteen-char";
                    port = 8080;
                  }
                ];
              };
            };
          });
        in
        {
          ok = !(lib.any (lib.hasInfix "at most 12 characters") f);
          detail = f;
        };
      "a tagged block gets its VLAN at 1500, on the trunk" = {
        ok =
          failed tagged == [ ]
          && tagged.config.systemd.network.netdevs."25-vrack0.40".vlanConfig.Id == 40
          && tagged.config.systemd.network.netdevs."25-vrack0.40".netdevConfig.MTUBytes == "1500"
          && builtins.elem "vrack0.40" tagged.config.systemd.network.networks."15-vrack".vlan
          && lib.hasInfix "parent=vrack0.40" tagged.config.systemd.services."cluster-egress@ctr".script;
        detail = {
          failed = failed tagged;
          vlans = tagged.config.systemd.network.networks."15-vrack".vlan;
        };
      };
      "an untagged block's holder is on the trunk itself" = {
        ok = lib.hasInfix "parent=vrack0\n" untagged.config.systemd.services."cluster-egress@ctr".script;
        detail = untagged.config.systemd.services."cluster-egress@ctr".script;
      };
      "three rules per app with an address, none for the one without" = {
        ok =
          builtins.length rules == 6
          && lib.all (r: r.Priority < 32766) rules
          && builtins.elem {
            FirewallMark = markOf "ctr";
            Table = "main";
            SuppressPrefixLength = 0;
            Priority = net.egressRulePriority;
          } rules
          && builtins.elem {
            From = "${addr.two}/32";
            Table = net.egressTable "two";
            Priority = net.egressRulePriority + 5;
          } rules
          && !(untagged.config.systemd.services ? "cluster-egress@web");
        detail = rules;
      };
      "three IPv6 rules for the app with an IPv6 address, in that family" = {
        ok =
          builtins.length rules6 == 3
          && builtins.elem {
            Family = "ipv6";
            From = "${addr6.ctr}/128";
            Table = net.egressTable "ctr";
            Priority = net.egressRulePriority + 2;
          } rules6
          && untagged.config.systemd.services ? "cluster-egress6@ctr"
          && !(untagged.config.systemd.services ? "cluster-egress6@two")
          && lib.hasInfix "parent=vrack0\n" untagged.config.systemd.services."cluster-egress6@ctr".script
          &&
            builtins.elem "${net.appUla6Gw topology.nodes.e1}/64"
              untagged.config.systemd.network.networks."40-br-app".address;
        detail = {
          inherit rules6;
          brApp = untagged.config.systemd.network.networks."40-br-app".address;
        };
      };
      "no IPv6 on br-app when no app has an IPv6 address" =
        let
          sys = egressEval {
            appSet = apps // {
              ctr = removeAttrs apps.ctr [ "publicIPv6" ];
            };
          };
        in
        {
          ok =
            failed sys == [ ]
            &&
              sys.config.systemd.network.networks."40-br-app".address == [ (net.appBridgeCidr topology.nodes.e1) ]
            && !(sys.config.boot.kernel.sysctl ? "net.ipv6.conf.all.forwarding");
          detail = sys.config.systemd.network.networks."40-br-app".address;
        };
      "an IPv6 block off its network address" = refusedFor {
        topo = withBlock6 (block6 // { cidr = "2001:db8:e::1/64"; });
      } "is not a network address";
      "an IPv6 block wider than one segment" = refusedFor {
        topo = withBlock6 (block6 // { cidr = "2001:db8:e::/56"; });
      } "must be from a /64 to a /126";
      "an IPv6 gateway outside the block" = refusedFor {
        topo = withBlock6 (block6 // { gateway = "2001:db8:f::1"; });
      } "must be inside";
      "an IPv6 gateway of the other family" = refusedFor {
        topo = withBlock6 (block6 // { gateway = "203.0.113.6"; });
      } "needs `cidr`";
      "an IPv6 address in no block" = refusedFor {
        appSet = apps // {
          ctr = apps.ctr // {
            publicIPv6 = "2001:db8:f::5";
          };
        };
      } "is in none of the IPv6 topology.publicBlocks";
      "the IPv6 block's gateway as an address" = refusedFor {
        appSet = apps // {
          ctr = apps.ctr // {
            publicIPv6 = "2001:db8:e:0::0001";
          };
        };
      } "own address (Subnet-Router anycast) or the gateway";
      "the IPv6 block's own address" = refusedFor {
        appSet = apps // {
          ctr = apps.ctr // {
            publicIPv6 = "2001:db8:e::";
          };
        };
      } "own address (Subnet-Router anycast) or the gateway";
      "not an IPv6 address at all" = refusedFor {
        appSet = apps // {
          ctr = apps.ctr // {
            publicIPv6 = "203.0.113.1";
          };
        };
      } "is not an IPv6 address";
      "one IPv6 address for two apps, spelt two ways" = refusedFor {
        appSet = apps // {
          two.publicIPv6 = "2001:DB8:E:0:0:0:0:05";
        };
      } "network.publicIPv6 is given to more than one app";
      "an IPv6 address on a name nspawn would shorten" = refusedFor {
        appSet = {
          thirteen-char.publicIPv6 = addr6.ctr;
        };
      } "network.publicIPv6 needs a name of at most 12";
      "ingressPorts on an IPv6 address alone need no fixed IPv4 address" =
        let
          f = failed (egressEval {
            appSet = apps // {
              ctr = {
                publicIPv6 = addr6.ctr;
                ingressPorts = [ 993 ];
              };
            };
          });
        in
        {
          ok = f == [ ];
          detail = f;
        };
      "ingressPorts without an egress address" = refusedFor {
        appSet = apps // {
          web = {
            ingressPorts = [ 993 ];
            hostOctet = 6;
          };
        };
      } "needs network.publicIPv4";
      "ingressPorts without a fixed address" = refusedFor {
        appSet = apps // {
          ctr = removeAttrs apps.ctr [ "hostOctet" ];
        };
      } "needs network.hostOctet";
      "UDP ports without a public address" = refusedFor {
        appSet = apps // {
          web.ingressUDPPorts = [ 5060 ];
        };
      } "needs network.publicIPv4";
      "a UDP range the wrong way round" = refusedFor {
        appSet = apps // {
          ctr = apps.ctr // {
            ingressUDPPortRanges = [
              {
                from = 20;
                to = 10;
              }
            ];
          };
        };
      } "must not be above";
      "the old names still work, and say so" =
        let
          sys = egressEval {
            topo = removeAttrs topology [ "publicBlocks" ] // {
              egressBlocks = topology.publicBlocks;
            };
            appSet = apps // {
              ctr =
                removeAttrs apps.ctr [
                  "publicIPv4"
                  "publicIPv6"
                ]
                // {
                  egressIPv4 = addr.ctr;
                  egressIPv6 = addr6.ctr;
                };
            };
          };
          w = sys.config.warnings;
        in
        {
          ok =
            failed sys == [ ]
            &&
              sys.config.system.build.clusterNftablesRuleset
              == untagged.config.system.build.clusterNftablesRuleset
            && lib.any (lib.hasInfix "topology.publicBlocks now") w
            && lib.any (lib.hasInfix "clusterApps.ctr: network.egressIPv4 is called network.publicIPv4 now") w
            && lib.any (lib.hasInfix "network.publicIPv6 now") w
            && !(lib.any (lib.hasInfix "publicIPv4 now") untagged.config.warnings);
          detail = w;
        };
      "a fixed address in the DHCP pool" = refusedFor {
        appSet = apps // {
          ctr = apps.ctr // {
            hostOctet = 10;
          };
        };
      } "inside a node's DHCP pool";
      "one fixed address for two apps" = refusedFor {
        appSet = apps // {
          web.hostOctet = 5;
        };
      } "is given to more than one app";
      "a fixed address on a name nspawn would shorten" = refusedFor {
        appSet = apps // {
          thirteen-char.hostOctet = 6;
        };
      } "network.hostOctet needs a name of at most 12";
      "a preview slot does not take its app's address" = {
        ok =
          (slotEval.demo.network.publicIPv4 or null) == addr.ctr
          && slotEval.demo.network.ingressPorts == [ 993 ]
          && (slotEval.demo.network.publicIPv6 or null) == addr6.ctr
          && !(slotEval.demo-pv1.network ? publicIPv4)
          && !(slotEval.demo-pv1.network ? publicIPv6)
          && !(slotEval.demo-pv1.network ? ingressPorts)
          && !(slotEval.demo-pv1.network ? ingressUDPPorts)
          && !(slotEval.demo-pv1.network ? publicHostnames)
          && !(slotEval.demo-pv1.network ? hostOctet)
          && slotEval.demo-pv1.network.hostAccess == [ 3100 ];
        detail = {
          app = slotEval.demo.network;
          slot = slotEval.demo-pv1.network;
        };
      };
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "app-egress";

  nodes = {
    e1 = mkNode "e1";
    e2 = mkNode "e2";
    gw =
      { pkgs, ... }:
      {
        virtualisation = {
          vlans = lib.mkForce [ ];
          interfaces = {
            gwwan = {
              vlan = 1;
              assignIP = false;
            };
            gwvrack = {
              vlan = 2;
              assignIP = false;
            };
          };
        };
        networking = {
          useDHCP = false;
          firewall.enable = false;
          interfaces = {
            gwwan.ipv4.addresses = [
              {
                address = "192.0.2.254";
                prefixLength = 24;
              }
            ];
            # The nodes' IPv6 gateway, off their prefixes as OVH's is, and their
            # prefixes on-link here.
            gwwan.ipv6.addresses = [
              {
                address = "2001:db8:0:ff::1";
                prefixLength = 64;
              }
            ];
            gwwan.ipv6.routes =
              map
                (i: {
                  address = "2001:db8:0:${toString i}::";
                  prefixLength = 64;
                })
                [
                  1
                  2
                ];
            gwvrack.ipv4.addresses = [
              {
                address = block.gateway;
                prefixLength = 29;
              }
            ];
            gwvrack.ipv6.addresses = [
              {
                address = block6.gateway;
                prefixLength = 64;
              }
            ];
            lo.ipv4.addresses = [
              {
                address = internet;
                prefixLength = 32;
              }
            ];
            lo.ipv6.addresses = [
              {
                address = internet6;
                prefixLength = 128;
              }
            ];
          };
        };
        # "The internet": says which address each connection came from.
        systemd.services.whoami = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP-LISTEN:80,bind=${internet},reuseaddr,fork SYSTEM:'echo $SOCAT_PEERADDR'";
        };
        # Another mail server's port 25, on both families.
        systemd.services.mx = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP6-LISTEN:25,ipv6only=0,reuseaddr,fork SYSTEM:'echo $SOCAT_PEERADDR'";
        };
        systemd.services.whoami6 = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig = {
            ExecStart = "${pkgs.socat}/bin/socat TCP6-LISTEN:80,bind=[${internet6}],reuseaddr,fork SYSTEM:'echo $SOCAT_PEERADDR'";
            # Until lo has the address.
            Restart = "on-failure";
            RestartSec = 1;
          };
        };
        environment.systemPackages = [
          pkgs.iproute2
          pkgs.socat
        ];
      };
  };

  testScript = ''
    import ipaddress
    import json

    MUTANT = "${mutant}"
    ${builtins.readFile ./lib/control.py}

    INTERNET = "${internet}"
    ADDR = json.loads('${builtins.toJSON addr}')
    NODE_IP = {"e1": "192.0.2.11", "e2": "192.0.2.12"}
    IDX = {"e1": 1, "e2": 2}
    HOST = {"ctr": 5, "two": 51, "web": 52}
    MARKS = json.loads('${builtins.toJSON (lib.genAttrs (lib.attrNames apps) markOf)}')
    LINK = json.loads('${builtins.toJSON (lib.genAttrs (lib.attrNames addr) net.egressIf)}')
    EVAL = json.loads(r"""${builtins.toJSON evalChecks}""")
    INTERNET6 = "${internet6}"
    ADDR6 = "${addr6.ctr}"
    NODE_IP6 = {"e1": "2001:db8:0:1::1", "e2": "2001:db8:0:2::1"}
    ULA = json.loads('${builtins.toJSON (lib.mapAttrs (_: nd: net.appUla6 nd "ctr") topology.nodes)}')
    ULA_GW = json.loads('${builtins.toJSON (lib.mapAttrs (_: nd: net.appUla6Gw nd) topology.nodes)}')
    LINK6 = "${net.egress6If "ctr"}"

    def container(n, app):
        """A stand-in for app's container on n: a namespace on br-app through vb-<app>."""
        i, h = IDX[n.name], HOST[app]
        n.succeed(
            f"ip netns add {app}"
            f" && ip link add vb-{app} type veth peer name eth0 netns {app}"
            f" && ip link set vb-{app} master br-app up"
            f" && ip -n {app} addr add 10.20.{i}.{h}/24 dev eth0"
            f" && ip -n {app} link set lo up && ip -n {app} link set eth0 up"
            f" && ip -n {app} route add default via 10.20.{i}.1"
        )
        n.wait_until_succeeds(f"ip netns exec {app} ping -c1 -W2 10.20.{i}.1", timeout=60)
        if app == "ctr":
            # Its ULA and IPv6 default route through the host, as lib/mk-app-container.nix
            # gives an app with network.publicIPv6.
            n.succeed(f"ip -n ctr addr add {ULA[n.name]}/64 dev eth0 nodad"
                      f" && ip -n ctr -6 route add default via {ULA_GW[n.name]}")
            n.wait_until_succeeds(f"ip netns exec ctr ping -6 -c1 -W2 {ULA_GW[n.name]}", timeout=60)

    def listen(n, app, port, says):
        """app's container answers every connection on port with `says`."""
        n.succeed(f"systemd-run --unit listen-{app}-{port} ip netns exec {app}"
                  f" ${pkgs.socat}/bin/socat TCP6-LISTEN:{port},ipv6only=0,reuseaddr,fork SYSTEM:'echo {says}'")
        n.wait_until_succeeds(f"ip netns exec {app} ss -Htln | grep -q ':{port} '", timeout=30)

    def dial(port):
        """What the internet gets from ctr's address on port."""
        rc, out = gw.execute(f"timeout 10 socat -u TCP:{ADDR['ctr']}:{port},bind={INTERNET},connect-timeout=5 - 2>&1")
        return out.strip() if rc == 0 else f"(failed: {out.strip()})"

    def seen(n, app=None, bind=None):
        """The address `the internet` sees a connection from: app's, or the host's own."""
        pre = f"ip netns exec {app} " if app else ""
        b = f",bind={bind}" if bind else ""
        rc, out = n.execute(f"{pre}timeout 10 socat -u TCP:{INTERNET}:80,connect-timeout=5{b} - 2>&1")
        return out.strip() if rc == 0 else f"(failed: {out.strip()})"

    def mail(n, app):
        """The address another mail server sees app's connection to its port 25 from."""
        out = []
        for dest in (f"TCP4:{INTERNET}", f"TCP6:[{INTERNET6}]"):
            rc, got = n.execute(f"ip netns exec {app} timeout 6 socat -u {dest}:25,connect-timeout=4 - 2>&1")
            out.append(norm6(got).removeprefix("::ffff:") if rc == 0 else "refused")
        return out

    def dial_udp(port, six=False):
        """What the internet gets back for a datagram to ctr's address on port."""
        dest = f"UDP6:[{ADDR6}]:{port},bind=[{INTERNET6}]" if six else f"UDP4:{ADDR['ctr']}:{port},bind={INTERNET}"
        # socat sends an empty datagram too when its input ends, and may be answered twice.
        return " ".join(sorted(set(gw.execute(f"echo hello | timeout 6 socat -t 3 - {dest} 2>&1")[1].split())))

    def norm6(out):
        """socat writes the peer's address in full: 2001:0db8:0000:... ."""
        try:
            return str(ipaddress.ip_address(out.strip().strip("[]")))
        except ValueError:
            return out.strip()

    def dial6(port):
        """What the internet gets from ctr's IPv6 address on port."""
        rc, out = gw.execute(f"timeout 10 socat -u TCP6:[{ADDR6}]:{port},bind=[{INTERNET6}],connect-timeout=5 - 2>&1")
        return out.strip() if rc == 0 else f"(failed: {out.strip()})"

    def seen6(n, app=None, bind=None):
        """The address `the internet` sees an IPv6 connection from."""
        pre = f"ip netns exec {app} " if app else ""
        b = f",bind=[{bind}]" if bind else ""
        rc, out = n.execute(f"{pre}timeout 10 socat -u TCP6:[{INTERNET6}]:80,connect-timeout=5{b} - 2>&1")
        return norm6(out) if rc == 0 else f"(failed: {out.strip()})"

    def state(n, unit):
        return n.execute(f"systemctl show -p ActiveState --value {unit}")[1].strip()

    def main():
        start_all()
        gw.wait_for_unit("whoami.service")
        gw.wait_until_succeeds(f"ss -Htln | grep -qF '[{INTERNET6}]:80'", timeout=60)
        for n in (e1, e2):
            n.wait_for_unit("multi-user.target")
            n.wait_until_succeeds(f"ip rule | grep -q 'fwmark {hex(MARKS['ctr'])}'", timeout=60)
            n.wait_until_succeeds("ping -c1 -W2 192.0.2.254", timeout=60)
            container(n, "ctr")
            listen(n, "ctr", 993, f"ctr-on-{n.name}")
            listen(n, "ctr", 994, f"ctr-on-{n.name}")
            for port in (16385, 16400):
                n.succeed(f"systemd-run --unit listen-ctr-udp-{port} ip netns exec ctr"
                          f" ${pkgs.socat}/bin/socat UDP6-RECVFROM:{port},ipv6only=0,fork SYSTEM:'echo ctr-on-{n.name}'")
        container(e1, "two")
        container(e1, "web")

        with subtest("egress-falls-open: no node holds the address, so the app leaves as any app does"):
            got = {n.name: seen(n, "ctr") for n in (e1, e2)}
            print(f"egress-falls-open: {got}; rules on e1:\n{e1.succeed('ip rule')}")
            control("egress-falls-open", got == NODE_IP, f"want {NODE_IP}, got {got}")
            got6 = {n.name: seen6(n, "ctr") for n in (e1, e2)}
            print(f"egress6-falls-open: {got6}")
            control("egress6-falls-open", got6 == NODE_IP6, f"want {NODE_IP6}, got {got6}")
            # But no mail: ctr takes mail (25 in ingressPorts), so it sends none from a node's address.
            ctr_mail, web_mail = mail(e1, "ctr"), mail(e1, "web")
            print(f"mail-falls-closed: ctr {ctr_mail}, web {web_mail}")
            control("mail-falls-closed", ctr_mail == ["refused", "refused"] and web_mail[0] == NODE_IP["e1"],
                    f"ctr {ctr_mail}, web {web_mail}")

        with subtest("egress-claimed: the app's container takes its address on e1"):
            e1.succeed("systemctl start container@ctr.service")
            e1.wait_until_succeeds("systemctl is-active cluster-egress@ctr.service", timeout=60)
            ctr, web, two_before = seen(e1, "ctr"), seen(e1, "web"), seen(e1, "two")
            host = seen(e1, bind=ADDR["ctr"])
            e1.succeed("systemctl start container@two.service")
            e1.wait_until_succeeds("systemctl is-active cluster-egress@two.service", timeout=60)
            two, ctr_after = seen(e1, "two"), seen(e1, "ctr")
            m = MARKS["ctr"]
            h = HOST["ctr"]
            to_internet = e1.succeed(f"ip -o route get {INTERNET} from 10.20.1.{h} iif br-app mark {m}")
            to_cluster = e1.succeed(f"ip -o route get 10.20.2.{h} from 10.20.1.{h} iif br-app mark {m}")
            detail = (f"ctr {ctr}, web {web}, two before its claim {two_before}, the host from ctr's address {host},"
                      f" two after {two}, ctr after {ctr_after}; route to the internet: {to_internet.strip()};"
                      f" to the other node's containers: {to_cluster.strip()}")
            print(f"egress-claimed: {detail}")
            control("egress-claimed",
                    ctr == ADDR["ctr"] and web == NODE_IP["e1"] and two_before == NODE_IP["e1"]
                    and host == ADDR["ctr"] and two == ADDR["two"] and ctr_after == ADDR["ctr"]
                    and f"dev {LINK['ctr']}" in to_internet
                    and "via 10.20.0.2 dev vrack0.20" in to_cluster,
                    detail)
            e1.wait_until_succeeds("systemctl is-active cluster-egress6@ctr.service", timeout=60)
            ctr6, web6, host6 = seen6(e1, "ctr"), seen6(e1, "web"), seen6(e1, bind=ADDR6)
            log6 = e1.succeed("journalctl -u cluster-egress6@ctr.service --no-pager")
            detail6 = f"ctr {ctr6}, the host from ctr's IPv6 address {host6}, web {web6!r}"
            print(f"egress6-claimed: {detail6}\n{log6}")
            # web has no IPv6 at all here: the stand-in gets none, and the host routes none
            # for an app without network.publicIPv6.
            control("egress6-claimed", ctr6 == ADDR6 and host6 == ADDR6 and web6.startswith("(failed"), detail6)

        with subtest("ingress-reachable: the internet reaches ctr's listed port on its address, and no other"):
            listed, unlisted = dial(993), dial(994)
            # How ctr saw the connection: from the internet's own address, not NATed.
            peers = e1.succeed("ip netns exec ctr ss -Htna '( sport = :993 )'").strip()
            detail = f"993: {listed!r}, 994: {unlisted!r}; ctr's side: {peers!r}"
            print(f"ingress-reachable: {detail}")
            control("ingress-reachable",
                    listed == "ctr-on-e1" and unlisted.startswith("(failed") and INTERNET in peers,
                    detail)
            listed6, unlisted6 = dial6(993), dial6(994)
            peers6 = e1.succeed("ip netns exec ctr ss -Htna '( sport = :993 )'").strip()
            detail6 = f"993: {listed6!r}, 994: {unlisted6!r}; ctr's side: {peers6!r}"
            print(f"ingress6-reachable: {detail6}")
            control("ingress6-reachable",
                    listed6 == "ctr-on-e1" and unlisted6.startswith("(failed") and INTERNET6 in peers6,
                    detail6)

        with subtest("ingress-udp: a datagram reaches ctr on a listed UDP port, and on no other"):
            got = {p: (dial_udp(p), dial_udp(p, six=True)) for p in (16385, 16400)}
            print(f"ingress-udp: {got}")
            control("ingress-udp", got[16385] == ("ctr-on-e1", "ctr-on-e1") and "ctr-on" not in "".join(got[16400]), str(got))
            sent = mail(e1, "ctr")
            print(f"mail-from-own-address: {sent}")
            control("mail-from-own-address", sent == [ADDR["ctr"], ADDR6], str(sent))

        with subtest("ingress-not-stolen: web takes ctr's fixed address, connections still reach ctr"):
            fixed = f"10.20.1.{HOST['ctr']}"
            e1.succeed(f"ip -n web addr add {fixed}/32 dev eth0")
            listen(e1, "web", 993, "web")
            e1.execute(f"ip netns exec web arping -U -c 3 -I eth0 {fixed}")
            e1.execute(f"ip neigh flush dev br-app to {fixed}")
            got = [dial(993) for _ in range(3)]
            neigh = e1.succeed(f"ip neigh show dev br-app to {fixed}").strip()
            # And ctr's ULA: web takes it, and solicits the host's from it, which carries
            # web's MAC as the ULA's and would make the host's neighbour entry web's.
            ula = ULA["e1"]
            e1.succeed(f"ip -n web addr add {ula}/64 dev eth0 nodad")
            e1.execute(f"ip neigh flush dev br-app to {ula}")
            e1.execute(f"ip netns exec web ping -6 -c 2 -W 1 -I {ula} {ULA_GW['e1']}")
            got6 = [dial6(993) for _ in range(3)]
            neigh6 = e1.succeed(f"ip -6 neigh show dev br-app to {ula}").strip()
            e1.succeed(f"systemctl stop listen-web-993 && ip -n web addr del {fixed}/32 dev eth0"
                       f" && ip -n web addr del {ula}/64 dev eth0")
            detail = f"answers {got}, the host's neighbour entry {neigh!r}"
            print(f"ingress-not-stolen: {detail}")
            control("ingress-not-stolen", got == ["ctr-on-e1"] * 3, detail)
            detail6 = f"answers {got6}, the host's neighbour entry {neigh6!r}"
            print(f"ingress6-not-stolen: {detail6}")
            control("ingress6-not-stolen", got6 == ["ctr-on-e1"] * 3, detail6)

        with subtest("egress-refused-while-held: e2 can't take an address e1 still holds"):
            e2.succeed("systemctl start container@ctr.service")
            # Settled one way or the other: two tries of about 6 s each.
            e2.wait_until_succeeds(
                "systemctl show -p ActiveState --value cluster-egress@ctr.service | grep -qx -e active -e failed",
                timeout=120)
            unit = state(e2, "cluster-egress@ctr.service")
            log = e2.succeed("journalctl -u cluster-egress@ctr.service --no-pager")
            container_up = state(e2, "container@ctr.service")
            on_e2, on_e1 = seen(e2, "ctr"), seen(e1, "ctr")
            detail = f"e2's claim {unit}, its container {container_up}; e2's copy {on_e2}, e1's {on_e1}"
            print(f"egress-refused-while-held: {detail}\n{log}")
            control("egress-refused-while-held",
                    unit == "failed" and "still answered for" in log and container_up == "active"
                    and on_e2 == NODE_IP["e2"] and on_e1 == ADDR["ctr"],
                    detail)
            e2.wait_until_succeeds(
                "systemctl show -p ActiveState --value cluster-egress6@ctr.service | grep -qx -e active -e failed",
                timeout=120)
            unit6 = state(e2, "cluster-egress6@ctr.service")
            log6 = e2.succeed("journalctl -u cluster-egress6@ctr.service --no-pager")
            on_e2_6, on_e1_6 = seen6(e2, "ctr"), seen6(e1, "ctr")
            detail6 = f"e2's claim {unit6}; e2's copy {on_e2_6}, e1's {on_e1_6}"
            print(f"egress6-refused-while-held: {detail6}\n{log6}")
            control("egress6-refused-while-held",
                    unit6 == "failed" and "still answered for" in log6
                    and on_e2_6 == NODE_IP6["e2"] and on_e1_6 == ADDR6,
                    detail6)

        with subtest("egress-follows-the-app: e1's container stops, e2's takes the address"):
            e1.succeed("systemctl stop container@ctr.service")
            released = state(e1, "cluster-egress@ctr.service")
            link_gone = e1.execute(f"ip link show {LINK['ctr']}")[0] != 0
            on_e1 = seen(e1, "ctr")
            link6_gone = e1.execute(f"ip link show {LINK6}")[0] != 0
            e2.succeed("systemctl reset-failed cluster-egress@ctr.service cluster-egress6@ctr.service"
                       " && systemctl restart container@ctr.service")
            e2.wait_until_succeeds("systemctl is-active cluster-egress@ctr.service", timeout=60)
            # At once: the gateway last sent this address's traffic to e1's port.
            on_e2 = seen(e2, "ctr")
            gw_neigh = gw.succeed(f"ip neigh show {ADDR['ctr']}").strip()
            e2_mac = e2.succeed("cat /sys/class/net/vrack0/address").strip()
            detail = (f"e1's claim after its container stopped: {released}, its link gone: {link_gone}, e1's copy then {on_e1};"
                      f" e2's copy {on_e2}; the gateway's neighbour entry {gw_neigh!r}, e2's MAC {e2_mac}")
            print(f"egress-follows-the-app: {detail}")
            control("egress-follows-the-app",
                    released == "inactive" and link_gone and on_e1 == NODE_IP["e1"]
                    and on_e2 == ADDR["ctr"] and e2_mac in gw_neigh,
                    detail)
            moved = dial(993)
            print(f"ingress-follows-the-app: 993 after the move: {moved!r}")
            control("ingress-follows-the-app", moved == "ctr-on-e2", f"993 after the move: {moved!r}")
            e2.wait_until_succeeds("systemctl is-active cluster-egress6@ctr.service", timeout=60)
            # At once, again: the kernel's unsolicited advert after its duplicate check.
            on_e2_6 = seen6(e2, "ctr")
            gw_neigh6 = gw.succeed(f"ip -6 neigh show {ADDR6}").strip()
            detail6 = (f"e1's holder link gone: {link6_gone}; e2's copy {on_e2_6};"
                       f" the gateway's neighbour entry {gw_neigh6!r}, e2's MAC {e2_mac}")
            print(f"egress6-follows-the-app: {detail6}")
            control("egress6-follows-the-app", link6_gone and on_e2_6 == ADDR6 and e2_mac in gw_neigh6, detail6)
            moved6 = dial6(993)
            print(f"ingress6-follows-the-app: 993 after the move: {moved6!r}")
            control("ingress6-follows-the-app", moved6 == "ctr-on-e2", f"993 after the move: {moved6!r}")

        with subtest("egress-sync: a running container whose claim isn't takes it"):
            e1.succeed("systemctl stop cluster-egress@two.service")
            before = seen(e1, "two")
            e1.succeed("systemctl restart cluster-egress-sync.service")
            e1.wait_until_succeeds("systemctl is-active cluster-egress@two.service", timeout=60)
            after = seen(e1, "two")
            # And none for an app that isn't running here.
            ctr_on_e1 = state(e1, "cluster-egress@ctr.service")
            detail = f"two before {before}, after {after}; ctr's claim on e1, where it isn't running: {ctr_on_e1}"
            print(f"egress-sync: {detail}")
            control("egress-sync",
                    before == NODE_IP["e1"] and after == ADDR["two"] and ctr_on_e1 == "inactive",
                    detail)

        with subtest("egress-survives-node-death: e2 dies holding the address, e1 takes it over"):
            e2.crash()
            e1.succeed("systemctl start container@ctr.service")
            e1.wait_until_succeeds("systemctl is-active cluster-egress@ctr.service", timeout=60)
            on_e1 = seen(e1, "ctr")
            detail = f"e1's copy after e2 died: {on_e1}"
            print(f"egress-survives-node-death: {detail}")
            control("egress-survives-node-death", on_e1 == ADDR["ctr"], detail)
            e1.wait_until_succeeds("systemctl is-active cluster-egress6@ctr.service", timeout=60)
            on_e1_6 = seen6(e1, "ctr")
            print(f"egress6-survives-node-death: e1's copy after e2 died: {on_e1_6}")
            control("egress6-survives-node-death", on_e1_6 == ADDR6, f"e1's copy after e2 died: {on_e1_6}")

        with subtest("egress-eval: refusals, a tagged block, the rules, and a preview slot"):
            for name, cases in EVAL.items():
                for case, r in cases.items():
                    print(f"{name}: {case}: {r['ok']} {r['detail']}")
                control(name, all(r["ok"] for r in cases.values()),
                        json.dumps({c: r for c, r in cases.items() if not r["ok"]}))

    run_main(main)
  '';
}
