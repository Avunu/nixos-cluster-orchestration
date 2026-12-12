# VM test: an app's reserved egress address (clusterApps.<n>.network.egressIPv4),
# with the REAL modules/overlay-network.nix on two nodes and a stand-in for the
# provider's side of the vRack.
#
#   e1, e2   nodes of one site. Their trunk (vrack0) carries the three VLANs tagged and
#            the egress block untagged, as OVH's vRack delivers a public block.
#   gw       the provider: the WAN gateway (192.0.2.254) on the WAN segment, the
#            block's gateway (203.0.113.6 of 203.0.113.0/29) on the vRack segment,
#            and "the internet": 198.51.100.1, which answers every TCP connection on
#            port 80 with the address it came from.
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
# Mutants (flake.nix): `no-egress-snat` (the app's packets leave the holder link from
# its private address, which nothing routes back: egress-claimed fails);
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
  topology = {
    datacenter = "dc1";
    inherit vlans;
    privateServices = "10.21.0.0/24";
    mesh.subnet = "10.25.0.0/24";
    stateVersion = "25.11";
    egressBlocks.test = block;
    nodes = {
      e1 = mkNodeData 1;
      e2 = mkNodeData 2;
    };
  };

  internet = "198.51.100.1";
  addr = {
    ctr = "203.0.113.1";
    two = "203.0.113.2";
  };
  # What every node declares: two apps with reserved addresses, one without.
  apps = {
    ctr = {
      egressIPv4 = addr.ctr;
      ingressPorts = [ 993 ];
      hostOctet = 5;
    };
    two.egressIPv4 = addr.two;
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
      systemd.services = lib.genAttrs (map (n: "container@${n}") (lib.attrNames apps)) (_: {
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.coreutils}/bin/true";
        };
      })
      # Two tries, not twenty: the refusal is under test, not its patience.
      // lib.genAttrs [ "cluster-egress@ctr" "cluster-egress@two" ] (_: {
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
  withBlock = b: topology // { egressBlocks.test = b; };
  tagged = egressEval { topo = withBlock (block // { vlan = 40; }); };
  untagged = egressEval { };
  rules = untagged.config.systemd.network.networks."15-vrack".routingPolicyRules;

  # A preview slot of an app with an address: modules/apps.nix over an apps directory,
  # with clusterApps as plain data (the real option type needs the whole cluster).
  slotEval =
    (lib.evalModules {
      specialArgs = {
        inputs = { };
        inherit pkgs;
        clusterSite.appsDir = pkgs.writeTextDir "demo.nix" ''
          { ... }: {
            network.egressIPv4 = "${addr.ctr}";
            network.ingressPorts = [ 993 ];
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
          egressBlocks = {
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
          ctr.egressIPv4 = "203.0.113.9";
        };
      } "is in none of topology.egressBlocks";
      "the block's gateway as an address" = refusedFor {
        appSet = apps // {
          ctr.egressIPv4 = block.gateway;
        };
      } "network, broadcast or gateway";
      "the block's broadcast address" = refusedFor {
        appSet = apps // {
          ctr.egressIPv4 = "203.0.113.7";
        };
      } "network, broadcast or gateway";
      "not an address at all" = refusedFor {
        appSet = apps // {
          ctr.egressIPv4 = "nope";
        };
      } "is not an IPv4 address";
      "one address for two apps" = refusedFor {
        appSet = apps // {
          two.egressIPv4 = addr.ctr;
        };
      } "is given to more than one app";
      "a name nspawn would shorten" = refusedFor {
        appSet = {
          thirteen-char.egressIPv4 = addr.ctr;
        };
      } "at most 12 characters";
      "a long name on a peerAccess port is accepted" =
        let
          f = failed (egressEval {
            appSet = {
              thirteen-char = {
                egressIPv4 = addr.ctr;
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
      "ingressPorts without an egress address" = refusedFor {
        appSet = apps // {
          web = {
            ingressPorts = [ 993 ];
            hostOctet = 6;
          };
        };
      } "needs network.egressIPv4";
      "ingressPorts without a fixed address" = refusedFor {
        appSet = apps // {
          ctr = removeAttrs apps.ctr [ "hostOctet" ];
        };
      } "needs network.hostOctet";
      "port 25" = refusedFor {
        appSet = apps // {
          ctr = apps.ctr // {
            ingressPorts = [ 25 ];
          };
        };
      } "never includes 25";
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
          (slotEval.demo.network.egressIPv4 or null) == addr.ctr
          && slotEval.demo.network.ingressPorts == [ 993 ]
          && !(slotEval.demo-pv1.network ? egressIPv4)
          && !(slotEval.demo-pv1.network ? ingressPorts)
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
            gwvrack.ipv4.addresses = [
              {
                address = block.gateway;
                prefixLength = 29;
              }
            ];
            lo.ipv4.addresses = [
              {
                address = internet;
                prefixLength = 32;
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
        environment.systemPackages = [
          pkgs.iproute2
          pkgs.socat
        ];
      };
  };

  testScript = ''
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

    def listen(n, app, port, says):
        """app's container answers every connection on port with `says`."""
        n.succeed(f"systemd-run --unit listen-{app}-{port} ip netns exec {app}"
                  f" ${pkgs.socat}/bin/socat TCP-LISTEN:{port},reuseaddr,fork SYSTEM:'echo {says}'")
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

    def state(n, unit):
        return n.execute(f"systemctl show -p ActiveState --value {unit}")[1].strip()

    def main():
        start_all()
        gw.wait_for_unit("whoami.service")
        for n in (e1, e2):
            n.wait_for_unit("multi-user.target")
            n.wait_until_succeeds(f"ip rule | grep -q 'fwmark {hex(MARKS['ctr'])}'", timeout=60)
            n.wait_until_succeeds("ping -c1 -W2 192.0.2.254", timeout=60)
            container(n, "ctr")
            listen(n, "ctr", 993, f"ctr-on-{n.name}")
            listen(n, "ctr", 994, f"ctr-on-{n.name}")
        container(e1, "two")
        container(e1, "web")

        with subtest("egress-falls-open: no node holds the address, so the app leaves as any app does"):
            got = {n.name: seen(n, "ctr") for n in (e1, e2)}
            print(f"egress-falls-open: {got}; rules on e1:\n{e1.succeed('ip rule')}")
            control("egress-falls-open", got == NODE_IP, f"want {NODE_IP}, got {got}")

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

        with subtest("ingress-reachable: the internet reaches ctr's listed port on its address, and no other"):
            listed, unlisted = dial(993), dial(994)
            # How ctr saw the connection: from the internet's own address, not NATed.
            peers = e1.succeed("ip netns exec ctr ss -Htna '( sport = :993 )'").strip()
            detail = f"993: {listed!r}, 994: {unlisted!r}; ctr's side: {peers!r}"
            print(f"ingress-reachable: {detail}")
            control("ingress-reachable",
                    listed == "ctr-on-e1" and unlisted.startswith("(failed") and INTERNET in peers,
                    detail)

        with subtest("ingress-not-stolen: web takes ctr's fixed address, connections still reach ctr"):
            fixed = f"10.20.1.{HOST['ctr']}"
            e1.succeed(f"ip -n web addr add {fixed}/32 dev eth0")
            listen(e1, "web", 993, "web")
            e1.execute(f"ip netns exec web arping -U -c 3 -I eth0 {fixed}")
            e1.execute(f"ip neigh flush dev br-app to {fixed}")
            got = [dial(993) for _ in range(3)]
            neigh = e1.succeed(f"ip neigh show dev br-app to {fixed}").strip()
            e1.succeed(f"systemctl stop listen-web-993 && ip -n web addr del {fixed}/32 dev eth0")
            detail = f"answers {got}, the host's neighbour entry {neigh!r}"
            print(f"ingress-not-stolen: {detail}")
            control("ingress-not-stolen", got == ["ctr-on-e1"] * 3, detail)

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

        with subtest("egress-follows-the-app: e1's container stops, e2's takes the address"):
            e1.succeed("systemctl stop container@ctr.service")
            released = state(e1, "cluster-egress@ctr.service")
            link_gone = e1.execute(f"ip link show {LINK['ctr']}")[0] != 0
            on_e1 = seen(e1, "ctr")
            e2.succeed("systemctl reset-failed cluster-egress@ctr.service && systemctl restart container@ctr.service")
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

        with subtest("egress-eval: refusals, a tagged block, the rules, and a preview slot"):
            for name, cases in EVAL.items():
                for case, r in cases.items():
                    print(f"{name}: {case}: {r['ok']} {r['detail']}")
                control(name, all(r["ok"] for r in cases.values()),
                        json.dumps({c: r for c, r in cases.items() if not r["ok"]}))

    run_main(main)
  '';
}
