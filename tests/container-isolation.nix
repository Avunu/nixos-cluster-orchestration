# VM test: container default-deny (design WS9, Appendix E), on two real nodes: node1
# (every singleton, the metrics node) and node2, an installed worker. Their real
# machine modules, as tests/cluster.nix boots them, with the fixture catalogue and
# four probe apps besides:
#
#   gprobe        network.hostAccess = [ Loki, Prometheus ], held to node1 by the test (a
#                 metrics node). Its identity is nspawn's veth vb-gprobe.
#   a-long-named-wordpress-site
#                 27 characters, network.peerAccess to dbprobe on 3306: the shape of an
#                 app and a database it shares with others (D23). Runs on both nodes.
#   dbprobe       the target: serves 3306 (declared) and 3307 (not), on node1.
#   plain         declares nothing. Serves 3306 and 8080, on both nodes.
#
# and the fixture's real `demo-grafana` (modules/kinds/grafana.nix), which must read
# Loki and Prometheus through the mesh address with nothing but its kind's
# declaration. The containers are started by hand (systemctl), not by Nomad: the
# nodes are in node pool `ci-hold` so no catalogue app is placed, and the fence is
# off, because a container Nomad didn't place would otherwise be fenced.
#
#   name-too-long-assertion       (evaluation) hostAccess on a 13+ character name is
#                                 refused; 12 is accepted. With the other refusals:
#                                 hostAccess off a metrics node, and the real kinds'
#                                 own declarations (grafana's hostAccess, and none
#                                 for wordpress, whose database is its own)
#   dhcp-dns-egress-work          after a restart: a DHCP lease from the gateway, DNS
#                                 from its stub, IPv4 egress through the NAT and IPv6
#                                 egress from the container's own GUA, through a
#                                 gateway that answers only the node's MAC
#   same-node-declared-works      the long-named source reaches dbprobe:3306 across
#                                 the bridge, on its vp-<iid> veth
#   spoofed-marked-source-refused plain takes a marked app's IP and MAC: gprobe's (to
#                                 the host's Loki port), and the long-named source's
#                                 (to dbprobe, on the same node and from node2). All
#                                 refused: identity is the bridge port
#   host-ports-denied             every TCP port either node listens on, at every
#                                 address of both, from three apps: only what each
#                                 declared answers (DNS on the gateway for all, and
#                                 Loki and Prometheus for gprobe); a UDP echo on every
#                                 address of node1 answers none of them
#   marked-reaches-only-declared  gprobe reads Loki and Prometheus on node1's mesh
#                                 address; demo-grafana's datasources answer through
#                                 Grafana's own proxy, from its container
#   unmarked-times-out            the same two ports from plain and from the
#                                 long-named source: a timeout (dropped), not a refusal
#   same-node-l2-denied           every other pair on node1, and the declared source on
#                                 a port or a target it did not declare
#   cross-node-declared-only      node2's long-named source reaches dbprobe:3306 on
#                                 node1; not 3307, not plain:3306 on node1 (the target
#                                 is the bridge port, whatever the address), not
#                                 node1's transit, gateway or control addresses; and
#                                 node2's plain reaches nothing there
#   other-node-public-ip-denied   another node's public IPv4 (and this node's) is not
#                                 "the internet" for a container; the internet is
#   dhcp-spoof-dropped            a container's DHCP server replies, gateway ARP claims
#                                 and packets from the gateway's address never reach
#                                 br-app; a rogue DHCP server doesn't hand out leases
#   gateway-is-ovh-faithful       the stand-in gateway answers only the node's own MAC,
#                                 as OVH's does: a veth on br-wan with a MAC of its
#                                 own (the containers' old WAN link) gets no neighbour
#                                 advert for fe80::1 and no IPv6 at all, while the node
#                                 and every container on its ipvlan link have both. As
#                                 the node has it, that veth's frames never leave
#                                 br-wan: it takes frames from its NIC alone
#   wan-link-is-ipvlan            each container's WAN link is an L2 ipvlan slave of
#                                 br-wan, with br-wan's MAC (the topology's wanMac) and
#                                 only its own fixed link-local address
#   host-addresses-reserved       wan-rsv holds the host's public IPv4, IPv6 and
#                                 link-local address, down; a
#                                 container that adds any of them, or another running
#                                 app's GUA, to its own slave is refused
#   host-traffic-intact           with wan-rsv and the containers up, the node's SSH and
#                                 ping answer the internet on both public addresses, and
#                                 the node reaches the internet over IPv4 and IPv6
#   host-deaf-to-containers       a container that sends to br-wan's own MAC: neither
#                                 SSH on the node's public IPv6 address answers it, nor
#                                 does its forged advert for fe80::1 move the node's
#                                 gateway, while the internet reaches that SSH
#   gateway-neighbour-pinned      in a container, fe80::1 is a permanent neighbour at
#                                 the gateway's MAC, and stays so through another
#                                 container's forged adverts for it (which do arrive);
#                                 its IPv6 egress still works
#   wan-segment-l2-denied         plain to gprobe's GUA on the WAN link (ping, and TCP to
#                                 a port gprobe opens there), even with its neighbour
#                                 entry given, and back: nothing, while the internet
#                                 reaches that port and plain's own GUA reaches the
#                                 internet
#
# Mutants (flake.nix): `no-bridge-guard` (the bridge table removed:
# spoofed-marked-source-refused fails, a stolen IP and MAC reach dbprobe),
# `br-app-accept-all` (the default-deny on br-app accepts: host-ports-denied fails),
# `no-wan-reserve` (wan-rsv holds no address: host-addresses-reserved fails),
# `wan-port-not-private` (the ipvlan port without `private`: wan-segment-l2-denied
# fails), `no-wan-ingress-drop` (br-wan's ingress filter removed:
# host-deaf-to-containers fails) and `no-gateway-pin` (no permanent neighbour for
# the gateway in gprobe: gateway-neighbour-pinned fails).
#
# Run: nix build .#checks.x86_64-linux.container-isolation -L   (needs KVM; ~7 GB RAM)
{
  pkgs,
  lib,
  mkSite,
  topology,
  harnessFor,
  secretsModule,
  mutant ? "",
  extraModule ? { },
}:
let
  testTopology = lib.recursiveUpdate topology {
    nodes.node2.provisioned = true;
  };
  site = mkSite testTopology;
  harness = harnessFor testTopology;
  clusterLib = import ../lib { inherit lib; };
  net = clusterLib.net;
  machines = site.nixosConfigurations;
  n1 = testTopology.nodes.node1;
  n2 = testTopology.nodes.node2;

  longApp = "a-long-named-wordpress-site";

  # A probe's container: a TCP server answering "<app> <port> from <peer>" on each
  # port, its guest firewall open for them on eth0 (the br-app link), and the tools
  # the test drives from inside.
  probeModule =
    name: ports:
    { pkgs, ... }:
    let
      serve = pkgs.writeText "ci-serve.py" ''
        import socket, sys, threading
        name = sys.argv[1]
        def serve(port):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))
            s.listen(16)
            while True:
                c, a = s.accept()
                try:
                    c.sendall(f"{name} {port} from {a[0]}\n".encode())
                finally:
                    c.close()
        for p in sys.argv[2:]:
            threading.Thread(target=serve, args=(int(p),), daemon=True).start()
        threading.Event().wait()
      '';
      # open <first line the server sent> | timeout (dropped) | unreachable (no ARP or
      # ND answer: dropped at the bridge) | refused (an RST or ICMP refusal came back).
      reach = pkgs.writeShellScriptBin "ci-reach" ''
        ip=$1 port=$2 t=''${3:-6}
        err=$(timeout "$t" bash -c "exec 3<>/dev/tcp/$ip/$port" 2>&1)
        rc=$?
        if [ "$rc" = 0 ]; then
          banner=$(timeout 3 bash -c "exec 3<>/dev/tcp/$ip/$port; head -n1 <&3" 2>/dev/null)
          echo "open $banner"
        elif [ "$rc" = 124 ]; then
          echo timeout
        elif echo "$err" | grep -qi 'no route to host'; then
          echo unreachable
        else
          echo "refused ($err)"
        fi
      '';
      # ND messages from inside a container, as a compromised one would send them:
      # `ci-nd IFACE na TARGET MAC DST [N [GAP]]` an unsolicited neighbour advert with
      # the override flag (TARGET is at MAC), `ci-nd IFACE ra - MAC DST [N [GAP]]` a
      # router advert. Hop limit 255, as ND requires; the kernel fills in the checksum.
      nd = pkgs.writeText "ci-nd.py" ''
        import socket, struct, sys, time
        iface, kind, target, mac, dst = sys.argv[1:6]
        n = int(sys.argv[6]) if len(sys.argv) > 6 else 5
        gap = float(sys.argv[7]) if len(sys.argv) > 7 else 0.2
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
        lla = bytes.fromhex(mac.replace(":", ""))
        if kind == "na":
            body = (struct.pack("!BBHI", 136, 0, 0, 0x20000000)
                    + socket.inet_pton(socket.AF_INET6, target) + struct.pack("!BB", 2, 1) + lla)
        else:
            body = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + struct.pack("!BB", 1, 1) + lla
        for _ in range(n):
            scope = socket.if_nametoindex(iface) if dst.startswith(("ff02", "fe80")) else 0
            s.sendto(body, (dst, 0, 0, scope))
            time.sleep(gap)
      '';
      ndTool = pkgs.writeShellScriptBin "ci-nd" ''exec ${pkgs.python3}/bin/python3 ${nd} "$@"'';
      wanIf = net.appWanIf;
    in
    {
      networking.firewall.interfaces.eth0.allowedTCPPorts = ports;
      # A port on the WAN link's GUA, for wan-segment-l2-denied: the internet reaches
      # it (the positive control), another container on the node must not.
      networking.firewall.interfaces.${wanIf}.allowedTCPPorts = [ 8081 ];
      systemd.services.ci-serve6 = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP6-LISTEN:8081,ipv6only=1,fork,reuseaddr SYSTEM:'echo ${name} 8081'";
      };
      environment.systemPackages = [
        reach
        ndTool
        pkgs.nmap
        pkgs.curl
        pkgs.iproute2
        pkgs.iputils
        pkgs.dnsmasq
        pkgs.python3
        pkgs.jq
        pkgs.socat
        pkgs.tcpdump
      ];
      systemd.services.ci-serve = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${serve} ${name} ${
          lib.concatMapStringsSep " " toString ports
        }";
      };
    };

  probe =
    name: ports: extra:
    {
      module = probeModule name ports;
      resources = {
        cpu = 100;
        memoryMB = 256;
      };
    }
    // extra;

  # Nomad's own way to say where: what a test that needs an app on one node uses.
  onNode = name: [
    {
      LTarget = "\${node.unique.name}";
      Operand = "=";
      RTarget = name;
    }
  ];

  ciApps = {
    clusterApps = {
      gprobe = probe "gprobe" [ 8080 ] {
        # Any node would do, each having Loki and Prometheus; the script looks on node1.
        nomad.constraints = onNode "node1";
        network.hostAccess = [
          net.lokiPort
          net.prometheusPort
        ];
      };
      ${longApp} = probe longApp [ 8080 ] {
        network.peerAccess = [
          {
            app = "dbprobe";
            port = 3306;
          }
        ];
      };
      dbprobe = probe "dbprobe" [
        3306
        3307
      ] { nomad.constraints = onNode "node1"; };
      plain = probe "plain" [
        3306
        8080
      ] { };
    };
  };

  # ── evaluation-level ────────────────────────────────────────────────────────
  # The two modules that make and police containers, on node1, with no catalogue:
  # small enough to evaluate here for each refusal.
  evalNode =
    apps:
    lib.nixosSystem {
      inherit (pkgs.stdenv.hostPlatform) system;
      specialArgs = {
        topology = testTopology;
        node = n1;
        nodeName = "node1";
        inherit clusterLib;
      };
      modules = [
        secretsModule
        ../modules/app-container.nix
        ../modules/overlay-network.nix
        {
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "/dev/null";
            fsType = "ext4";
          };
          system.stateVersion = testTopology.stateVersion;
          cluster.secrets = {
            machine = "node1";
            directory = toString ../.;
            masterIdentities = import ./fixtures/master-identities.nix;
          };
          clusterApps = apps;
        }
      ];
    };
  failed = sys: map (a: a.message) (lib.filter (a: !a.assertion) sys.config.assertions);
  hostAccessApp = name: {
    ${name} = {
      module = { };
      network.hostAccess = [ net.lokiPort ];
    };
  };
  tooLong = failed (evalNode (hostAccessApp "grafana-thirteen"));
  twelve = failed (evalNode (hostAccessApp "twelve-chars"));
  # Where a job may run, as its rendered constraints say: the node names it is held to.
  heldTo =
    sys: app:
    map (k: k.RTarget) (
      lib.filter (k: (k.LTarget or "") == "\${node.unique.name}")
        (lib.head sys.config.system.build.nomadJobSpecs.${app}.Job.TaskGroups).Constraints
    );

  # The real kinds, as the fixture catalogue declares them, on this test's node1.
  c1 = machines.node1.config;
  grafanaDs =
    c1.containers.demo-grafana.config.services.grafana.provision.datasources.settings.datasources;
  evalChecks = {
    tooLong = {
      refused = lib.any (m: lib.hasInfix "needs a name of at most 12 characters" m) tooLong;
      messages = tooLong;
    };
    twelve = {
      # Only this module's refusal counts: the bare system may have unrelated ones.
      refused = lib.any (m: lib.hasInfix "network.hostAccess" m) twelve;
      messages = twelve;
    };
    # A hostAccess app is held to no node: every node has what it reaches.
    onMetrics = heldTo (evalNode (hostAccessApp "twelve-chars")) "twelve-chars";
    kinds = {
      grafanaHostAccess = c1.clusterApps.demo-grafana.network.hostAccess;
      grafanaHome = heldTo machines.node1 "demo-grafana";
      grafanaUrls = map (d: d.url) grafanaDs;
      meshUrls = [
        "http://${net.meshIp testTopology n1}:${toString net.lokiPort}"
        "http://${net.meshIp testTopology n1}:${toString net.prometheusPort}"
      ];
      # One container with its own MariaDB: nothing to reach, so nspawn's own veth.
      sitePeers = c1.clusterApps.demo-site.network.peerAccess;
      siteVeth = c1.containers.demo-site.extraFlags;
      siteBridge = c1.containers.demo-site.hostBridge;
      peerVeth = "--network-veth-extra=${net.appPeerPort "demo-site"}:eth0";
    };
  };

  # Every address of both nodes a container might aim at.
  hostIps = node: [
    node.appBridgeIp
    node.controlIp
    node.storageIp
    (net.appTransitIp node)
    (net.meshIp testTopology node)
    node.publicIp4
  ];

  # The stand-in internet (tests/lib/cluster-harness.nix, with IPv6 and OVH's
  # gateway), and echo services that say who connected.
  internet6 = harness.internet6;
  wanModule =
    { pkgs, ... }:
    {
      imports = [ harness.wanNode ];
      environment.systemPackages = [ pkgs.socat ];
      systemd.services.ci-echo4 = {
        wantedBy = [ "multi-user.target" ];
        script = "exec ${pkgs.socat}/bin/socat TCP4-LISTEN:7000,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR'";
      };
      systemd.services.ci-echo6 = {
        wantedBy = [ "multi-user.target" ];
        script = "exec ${pkgs.socat}/bin/socat TCP6-LISTEN:7000,ipv6only=1,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR'";
      };
    };

  nodeModule = name: memoryMB: {
    imports = [
      site.machineModules.${name}
      (harness.nodeModule { inherit memoryMB; })
      ciApps
      extraModule
    ];
    services.nomad.settings.client.node_pool = "ci-hold";
    # The containers here are started by the test, which the fence would stop as
    # orphans: Nomad placed none of them.
    systemd.timers.nomad-fence.wantedBy = lib.mkForce [ ];
    environment.systemPackages = [
      pkgs.tcpdump
      pkgs.socat
      pkgs.jq
    ];
  };
in
pkgs.testers.runNixOSTest {
  name = "container-isolation";

  node.pkgs = lib.mkForce null;
  node.specialArgs = removeAttrs machines.node1._module.specialArgs [ "modulesPath" ];

  nodes = {
    wan = wanModule;
    node1 = nodeModule "node1" 4096;
    node2 = nodeModule "node2" 2048;
  };

  testScript = ''
    import ipaddress
    import re
    import shlex
    import time

    ${harness.pythonHelpers}

    MUTANT = "${mutant}"
    ${builtins.readFile ./lib/control.py}

    EVAL = json.loads(r"""${builtins.toJSON evalChecks}""")
    LONG = "${longApp}"
    M1 = MESH["node1"]
    LOKI, PROM = ${toString net.lokiPort}, ${toString net.prometheusPort}
    GW1, GW2 = "${n1.appBridgeIp}", "${n2.appBridgeIp}"
    TRANSIT1 = "${net.appTransitIp n1}"
    CTRL1 = "${n1.controlIp}"
    PUB4_1, PUB4_2 = "${n1.publicIp4}", "${n2.publicIp4}"
    PUB6_1 = "${n1.publicIp6}"
    S3 = "198.51.100.10"
    NET6 = "${internet6}"
    HOST_IPS = ${builtins.toJSON (hostIps n1 ++ hostIps n2)}
    IID = dict(${
      builtins.toJSON (
        map
          (a: [
            a
            (net.gua6Iid a)
          ])
          [
            "gprobe"
            longApp
            "dbprobe"
            "plain"
          ]
      )
    })
    PREFIX = {"node1": "${n1.public6Prefix}", "node2": "${n2.public6Prefix}"}
    PLEN = ${toString n1.publicPrefix6}
    # Each probe's fixed link-local address on its WAN link (lib/net.nix).
    WAN_LL = ${
      builtins.toJSON (lib.genAttrs [ "gprobe" longApp "dbprobe" "plain" ] (a: net.appWanLinkLocal a))
    }
    GW6 = "${n1.publicGw6}"
    GW6_MAC = "${lib.toLower n1.publicGw6Mac}"
    # br-wan's MAC, and so every container's on its WAN link.
    NODE_MAC = "${lib.toLower n1.wanMac}"
    # Canonical form, as the kernel and socat print it.
    GUA = {(node, app): str(ipaddress.ip_address(f"{PREFIX[node]}::{iid}")) for node in PREFIX for app, iid in IID.items()}
    WAN_IF = "${net.appWanIf}"

    def run(n, app, cmd):
        """`cmd` in a shell INSIDE the container (pipes and `;` included)."""
        return n.succeed(f"nixos-container run {app} -- bash -c {shlex.quote(cmd)}").strip()

    def try_in(n, app, cmd):
        return n.execute(f"nixos-container run {app} -- bash -c {shlex.quote(cmd)}")

    def reach(n, app, ip, port, t=6):
        """open <banner> | timeout | refused, from inside the container."""
        return run(n, app, f"ci-reach {ip} {port} {t}")

    def is_open(r):
        return r.startswith("open")

    def ip4(n, app):
        return run(n, app, "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1")

    def mac(n, app):
        return json.loads(run(n, app, "ip -j link show eth0"))[0]["address"]

    def start(n, app):
        n.succeed(f"systemctl start container@{app}.service")
        n.wait_for_unit(f"container@{app}.service", timeout=300)
        n.wait_until_succeeds(f"nixos-container run {app} -- ip -4 -o addr show eth0 | grep -q 'inet 10.20.'", timeout=120)

    def scan(n, app, ips, ports):
        """nmap SYN scan from inside a container: the (ip, port) pairs that answered."""
        out = run(n, app, f"nmap -n -Pn -sS -T4 --max-retries 1 --host-timeout 240s -p {','.join(map(str, ports))}"
                          f" -oG - {' '.join(ips)}")
        found = set()
        for line in out.splitlines():
            if "Ports:" not in line:
                continue
            ip = line.split()[1]
            for entry in line.split("Ports:", 1)[1].split(","):
                f = entry.strip().split("/")
                if len(f) > 1 and f[1] == "open":
                    found.add((ip, int(f[0])))
        return sorted(found)

    def main():
        with subtest("name-too-long-assertion: hostAccess on a name nspawn would shorten is refused"):
            ev = EVAL["tooLong"]
            print(f"name-too-long-assertion: 16 characters refused={ev['refused']} {ev['messages']};"
                  f" 12 characters: {EVAL['twelve']['messages']}")
            control("name-too-long-assertion", ev["refused"] and EVAL["twelve"]["messages"] == [],
                    f"16 characters: {ev['messages']}; 12 characters: {EVAL['twelve']['messages']}")
            control("hostaccess-held-to-no-node", EVAL["onMetrics"] == [], f"{EVAL['onMetrics']}")
            k = EVAL["kinds"]
            print(f"real kinds: {k}")
            control("real-kinds-declare-their-flows",
                    k["grafanaHostAccess"] == [LOKI, PROM] and k["grafanaHome"] == []
                    and sorted(k["grafanaUrls"]) == sorted(k["meshUrls"])
                    and k["sitePeers"] == []
                    and k["siteBridge"] == "br-app" and k["peerVeth"] not in k["siteVeth"],
                    f"{k}")

        wan.start()
        node1.start()
        node2.start()
        wan.wait_for_unit("s3.service")
        wan.wait_for_unit("ci-echo4.service")
        wan.wait_for_unit("ci-echo6.service")
        for n in (node1, node2):
            n.wait_for_unit("multi-user.target")
            n.wait_for_unit(f"{MESH_IF}-ready.service")
            n.wait_for_unit("nftables.service")
        node1.wait_until_succeeds(f"curl -fsS http://{M1}:{LOKI}/ready", timeout=240)
        node1.wait_until_succeeds(f"curl -fsS http://{M1}:{PROM}/-/ready", timeout=240)

        with subtest("the probes and demo-grafana start, each on its own bridge port"):
            for app in ("gprobe", LONG, "dbprobe", "plain"):
                start(node1, app)
            for app in (LONG, "plain"):
                start(node2, app)
            for n, app, port in ((node1, "gprobe", "vb-gprobe"), (node1, LONG, "${net.appPeerPort longApp}"),
                                 (node1, "dbprobe", "${net.appPeerPort "dbprobe"}"), (node1, "plain", "vb-plain"),
                                 (node2, LONG, "${net.appPeerPort longApp}"), (node2, "plain", "vb-plain")):
                n.wait_until_succeeds(f"ip -d link show {port} | grep -q 'master br-app'", timeout=60)
            for app in ("gprobe", LONG, "dbprobe", "plain"):
                node1.wait_until_succeeds(f"nixos-container run {app} -- systemctl is-active ci-serve.service", timeout=120)
            node2.wait_until_succeeds(f"nixos-container run {LONG} -- systemctl is-active ci-serve.service", timeout=120)
            node2.wait_until_succeeds("nixos-container run plain -- systemctl is-active ci-serve.service", timeout=120)
            # Its long name never reaches nspawn's vb-: it has no such veth at all.
            node1.fail("ip -o link | grep -q 'vb-a-long'")
            IP = {(n.name, a): ip4(n, a) for n, a in ((node1, "gprobe"), (node1, LONG), (node1, "dbprobe"),
                                                       (node1, "plain"), (node2, LONG), (node2, "plain"))}
            print(f"container addresses: {IP}")
            node1.succeed("systemctl start container@demo-grafana.service")

        with subtest("dhcp-dns-egress-work: after a restart, a lease, DNS, and both kinds of egress"):
            node1.succeed("systemctl restart container@plain.service")
            node1.wait_for_unit("container@plain.service")
            node1.wait_until_succeeds("nixos-container run plain -- ip -4 -o addr show eth0 | grep -q 'inet 10.20.1.'", timeout=120)
            IP[("node1", "plain")] = ip4(node1, "plain")
            route = run(node1, "plain", "ip -4 route show default")
            dns = try_in(node1, "plain", "getent ahostsv4 s3.example.net")[1].strip()
            v4 = reach(node1, "plain", S3, 443)
            node1.wait_until_succeeds(f"nixos-container run plain -- ping -6 -c1 -W2 {NET6}", timeout=60)
            v6 = try_in(node1, "plain", f"timeout 5 bash -c 'exec 3<>/dev/tcp/{NET6}/7000; head -n1 <&3'")[1].strip()
            v4_from = try_in(node1, "plain", f"timeout 5 bash -c 'exec 3<>/dev/tcp/{S3}/7000; head -n1 <&3'")[1].strip()
            v6_from = v6.strip("[]")
            v6_ok = False
            try:
                v6_ok = ipaddress.ip_address(v6_from) == ipaddress.ip_address(GUA[("node1", "plain")])
            except ValueError:
                pass
            detail = (f"address {IP[('node1', 'plain')]}, {route!r}; DNS s3.example.net: {dns!r}; v4 to {S3}:443: {v4};"
                      f" v4 echo says {v4_from!r} (NAT to {PUB4_1}); v6 echo says {v6!r} (own GUA {GUA[('node1', 'plain')]})")
            print(f"dhcp-dns-egress-work: {detail}")
            control("dhcp-dns-egress-work",
                    IP[("node1", "plain")].startswith("10.20.1.") and f"default via {GW1}" in route
                    and S3 in dns and is_open(v4) and PUB4_1 in v4_from and v6_ok,
                    detail)

        with subtest("same-node-declared-works: a 27-character source reaches its target, on the declared port"):
            db1 = IP[("node1", "dbprobe")]
            r = reach(node1, LONG, db1, 3306)
            print(f"same-node-declared-works: {LONG} -> dbprobe {db1}:3306: {r}")
            control("same-node-declared-works", r.startswith("open dbprobe 3306 from " + IP[("node1", LONG)]), r)

        with subtest("spoofed-marked-source-refused: a stolen IP and MAC is not a stolen identity"):
            # Loki answers node1 itself: a refusal below is the firewall, not a dead Loki.
            node1.succeed(f"curl -fsS http://{M1}:{LOKI}/ready")
            # The same-node flow works for the real owner of the identity being stolen.
            own = reach(node1, LONG, IP[("node1", "dbprobe")], 3306)
            db_mac = mac(node1, "dbprobe")
            def steal(n, victim):
                """plain takes victim's IPv4 address and MAC, the victim's link down so the
                bridge learns the MAC on plain's port alone."""
                v_ip, v_mac = IP[(n.name, victim)], mac(n, victim)
                run(n, victim, "ip link set eth0 down")
                run(n, "plain", "systemctl mask --runtime systemd-networkd.service systemd-networkd.socket >/dev/null;"
                                " systemctl stop systemd-networkd.socket; systemctl stop systemd-networkd.service;"
                                " ! systemctl is-active --quiet systemd-networkd.service")
                run(n, "plain", f"ip link set eth0 down; ip link set eth0 address {v_mac}; ip addr flush dev eth0;"
                                f" ip addr add {v_ip}/24 dev eth0; ip link set eth0 up;"
                                f" ip route replace default via {GW1 if n is node1 else GW2}")
                return v_ip, v_mac
            def give_back(n, victim):
                n.succeed("systemctl restart container@plain.service")
                n.wait_until_succeeds("nixos-container run plain -- ip -4 -o addr show eth0 | grep -q 'inet 10.20.'", timeout=120)
                run(n, victim, "ip link set eth0 up")
                n.wait_until_succeeds(f"nixos-container run {victim} -- ip -4 -o addr show eth0 | grep -q 'inet 10.20.'", timeout=120)
                IP[(n.name, "plain")] = ip4(n, "plain")
                IP[(n.name, victim)] = ip4(n, victim)
            # 1. gprobe's identity, to the two host ports gprobe may use.
            g_ip, g_mac = steal(node1, "gprobe")
            as_gprobe = {p: reach(node1, "plain", M1, p) for p in (LOKI, PROM)}
            give_back(node1, "gprobe")
            # 2. The long-named source's identity, to its target on the same node; the
            #    target's MAC given, so not even ARP is needed.
            l_ip, l_mac = steal(node1, LONG)
            run(node1, "plain", f"ip neigh replace {IP[('node1', 'dbprobe')]} lladdr {db_mac} dev eth0 nud permanent")
            as_long = reach(node1, "plain", IP[("node1", "dbprobe")], 3306)
            give_back(node1, LONG)
            # 3. The same, from node2, across the app VLAN.
            steal(node2, LONG)
            as_long_x = reach(node2, "plain", IP[("node1", "dbprobe")], 3306)
            give_back(node2, LONG)
            detail = (f"the real {LONG}: {own}; as gprobe ({g_ip} {g_mac}) to {M1}: {as_gprobe};"
                      f" as {LONG} ({l_ip} {l_mac}) to dbprobe:3306 on node1: {as_long!r}; and from node2: {as_long_x!r}")
            print(f"spoofed-marked-source-refused: {detail}")
            control("spoofed-marked-source-refused",
                    is_open(own) and not any(is_open(v) for v in as_gprobe.values())
                    and not is_open(as_long) and not is_open(as_long_x),
                    detail)

        # Every TCP port either node listens on, at every address of both.
        port_set: set = set()
        for n in (node1, node2):
            for line in n.succeed("ss -Htln | awk '{print $4}'").split():
                port_set.add(int(line.rsplit(":", 1)[1]))
        ports = sorted(port_set)
        print(f"host TCP ports: {ports}; addresses: {HOST_IPS}")

        with subtest("host-ports-denied: from a container, only what it declared answers"):
            want = {"plain": [(GW1, 53)], LONG: [(GW1, 53)], "gprobe": sorted([(GW1, 53), (M1, LOKI), (M1, PROM)])}
            got = {app: scan(node1, app, HOST_IPS, ports) for app in want}
            # UDP: an echo on every address of node1; it answers node1 and no container.
            # Stopped with SIGKILL: a forked socat child can sit out SIGTERM, and the stop then
            # times out and leaves a failed unit for the last subtest to find.
            node1.succeed("systemd-run --unit=ci-udp-echo -p KillSignal=SIGKILL -p SuccessExitStatus=SIGKILL ${pkgs.socat}/bin/socat UDP4-RECVFROM:5999,fork EXEC:${pkgs.coreutils}/bin/cat")
            node1.wait_until_succeeds("echo local | timeout 3 socat - UDP4:127.0.0.1:5999 | grep -q local", timeout=30)
            udp: dict = {}
            for app in want:
                udp[app] = [ip for ip in HOST_IPS[:6]
                            if try_in(node1, app, f"echo x | timeout 3 socat - UDP4:{ip}:5999 | grep -q x")[0] == 0]
            node1.succeed("systemctl stop ci-udp-echo.service")
            sshd_listens = 22 in ports
            detail = f"open (want {want}): {got}; UDP 5999 answered: {udp}; sshd listening={sshd_listens}"
            print(f"host-ports-denied: {detail}")
            control("host-ports-denied",
                    sshd_listens and all(sorted(got[a]) == sorted(want[a]) for a in want)
                    and not any(udp.values()),
                    detail)

        with subtest("marked-reaches-only-declared: gprobe and the real Grafana read Loki and Prometheus"):
            loki = run(node1, "gprobe", f"curl -fsS --max-time 10 http://{M1}:{LOKI}/ready")
            prom = run(node1, "gprobe", f"curl -fsS --max-time 10 http://{M1}:{PROM}/-/ready")
            others = {p: reach(node1, "gprobe", M1, p) for p in (9100, 9633, 9598, 2379, 5432, 5433, 8008, 22)}
            # demo-grafana (modules/kinds/grafana.nix, as the fixture declares it): its
            # datasources, health-checked by Grafana itself, from inside its container.
            node1.wait_for_unit("container@demo-grafana.service", timeout=300)
            node1.wait_until_succeeds("nixos-container run demo-grafana -- test -S /run/grafana/grafana.sock", timeout=300)
            def via_grafana(uid, path):
                """Grafana's datasource proxy: Grafana itself, in its container, fetches
                <datasource url><path>, at the URL its kind provisioned. curl is the host
                store's (the container shares it): the guest has none."""
                return try_in(node1, "demo-grafana",
                              "${pkgs.curl}/bin/curl -sS --max-time 30 --unix-socket /run/grafana/grafana.sock"
                              " -u admin:$(cat /run/secrets/grafana-admin-password)"
                              f" 'http://localhost/api/datasources/proxy/uid/{uid}{path}'")[1].strip()
            def ok(body):
                try:
                    return json.loads(body).get("status") == "success"
                except ValueError:
                    return False
            # The kind's own provisioned URLs, from its container, over its own bridge port.
            urls = EVAL["kinds"]["grafanaUrls"]
            direct = {u: try_in(node1, "demo-grafana",
                                f"${pkgs.curl}/bin/curl -sS -o /dev/null -w '%{{http_code}}' --max-time 10 {u}"
                                + ("/ready" if u.endswith(f":{LOKI}") else "/-/ready"))[1].strip()
                      for u in urls}
            hl = hp = ""
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                hl = via_grafana("loki", "/loki/api/v1/labels")
                hp = via_grafana("prometheus", "/api/v1/query?query=up")
                if ok(hl) and ok(hp):
                    break
                time.sleep(5)
            if not (ok(hl) and ok(hp)):
                print("demo-grafana's datasource plugins: "
                      + try_in(node1, "demo-grafana",
                               "${pkgs.curl}/bin/curl -sS --unix-socket /run/grafana/grafana.sock"
                               " -u admin:$(cat /run/secrets/grafana-admin-password)"
                               " 'http://localhost/api/plugins?type=datasource' | ${pkgs.jq}/bin/jq -c '[.[].id]'")[1].strip())
                print("demo-grafana's log on plugins: "
                      + try_in(node1, "demo-grafana",
                               "journalctl -u grafana --no-pager -o cat | grep -iE 'plugin|loki|prometheus' | tail -n 25")[1])
            detail = (f"gprobe: Loki {loki!r}, Prometheus {prom!r}, other mesh and host ports {others};"
                      f" demo-grafana's container to its provisioned URLs: {direct};"
                      f" through Grafana's datasource proxy: loki {hl[:200]}; prometheus {hp[:200]}")
            print(f"marked-reaches-only-declared: {detail}")
            control("marked-reaches-only-declared",
                    loki == "ready" and "Ready" in prom and not any(is_open(v) for v in others.values())
                    and len(direct) == 2 and all(v == "200" for v in direct.values()),
                    detail)
            control("grafana-reads-through-its-datasources", ok(hl) and ok(hp), detail)

        with subtest("unmarked-times-out: the same two ports from apps that did not declare them"):
            res = {app: {p: reach(node1, app, M1, p, 8) for p in (LOKI, PROM)} for app in ("plain", LONG, "dbprobe")}
            print(f"unmarked-times-out: {res}")
            control("unmarked-times-out", all(v == "timeout" for r in res.values() for v in r.values()), f"{res}")

        with subtest("same-node-l2-denied: nothing between two containers but the declared flow"):
            ip = {a: IP[("node1", a)] for a in ("gprobe", LONG, "dbprobe", "plain")}
            tries = {
                "plain->dbprobe:3306": reach(node1, "plain", ip["dbprobe"], 3306),
                "plain->gprobe:8080": reach(node1, "plain", ip["gprobe"], 8080),
                f"plain->{LONG}:8080": reach(node1, "plain", ip[LONG], 8080),
                "gprobe->plain:8080": reach(node1, "gprobe", ip["plain"], 8080),
                "gprobe->dbprobe:3306": reach(node1, "gprobe", ip["dbprobe"], 3306),
                f"{LONG}->dbprobe:3307": reach(node1, LONG, ip["dbprobe"], 3307),
                f"{LONG}->plain:3306": reach(node1, LONG, ip["plain"], 3306),
                f"dbprobe->{LONG}:8080": reach(node1, "dbprobe", ip[LONG], 8080),
            }
            pings = {f"{a}->{b}": try_in(node1, a, f"ping -c1 -W2 {ip[b]}")[0] == 0
                     for a, b in (("plain", "gprobe"), ("gprobe", "plain"), ("plain", "dbprobe"))}
            # The positive control, again: the declared flow still works.
            declared = reach(node1, LONG, ip["dbprobe"], 3306)
            detail = f"{tries}; pings {pings}; declared {LONG}->dbprobe:3306: {declared}"
            print(f"same-node-l2-denied: {detail}")
            control("same-node-l2-denied",
                    is_open(declared) and not any(is_open(v) for v in tries.values()) and not any(pings.values()),
                    detail)

        with subtest("cross-node-declared-only: node2's source reaches its target on node1, and nothing else"):
            db1, plain1 = IP[("node1", "dbprobe")], IP[("node1", "plain")]
            declared = reach(node2, LONG, db1, 3306)
            tries = {
                f"{LONG}->dbprobe:3307": reach(node2, LONG, db1, 3307),
                f"{LONG}->plain:3306 (the declared port, another app)": reach(node2, LONG, plain1, 3306),
                f"{LONG}->transit {TRANSIT1}:22": reach(node2, LONG, TRANSIT1, 22),
                f"{LONG}->gateway {GW1}:22": reach(node2, LONG, GW1, 22),
                f"{LONG}->gateway {GW1}:3306": reach(node2, LONG, GW1, 3306),
                f"{LONG}->control {CTRL1}:4646": reach(node2, LONG, CTRL1, 4646),
                "plain->dbprobe:3306": reach(node2, "plain", db1, 3306),
                "plain->plain:8080": reach(node2, "plain", plain1, 8080),
            }
            detail = f"declared {LONG}@node2->dbprobe@node1:3306: {declared}; {tries}"
            print(f"cross-node-declared-only: {detail}")
            control("cross-node-declared-only",
                    declared.startswith("open dbprobe 3306 from " + IP[("node2", LONG)])
                    and not any(is_open(v) for v in tries.values()),
                    detail)

        with subtest("dhcp-spoof-dropped: no DHCP reply, gateway claim or gateway source from a container"):
            pm, pip = mac(node1, "plain"), IP[("node1", "plain")]
            node1.succeed(f"systemd-run --unit=ci-cap -p SuccessExitStatus=143 ${pkgs.tcpdump}/bin/tcpdump -i br-app -n -e -U -w /tmp/brapp.pcap ether src {pm}")
            time.sleep(2)
            send = ("python3 -c 'import socket,sys; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM);"
                    " s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1); s.bind((\"\", int(sys.argv[1])));"
                    " [s.sendto(b\"ci-dhcp-spoof\", (\"255.255.255.255\", 68)) for _ in range(3)]'")
            run(node1, "plain", f"{send} 67")
            run(node1, "plain", f"{send} 6767")
            # The gateway's address on plain: an unsolicited ARP claiming it, and a ping
            # from it (to gprobe, whose MAC plain is given, so ARP isn't what stops it).
            run(node1, "plain", f"ip addr add {GW1}/32 dev eth0")
            try_in(node1, "plain", f"arping -U -c 2 -I eth0 -s {GW1} {GW1}")
            run(node1, "plain", f"ip neigh replace {IP[('node1', 'gprobe')]} lladdr {mac(node1, 'gprobe')} dev eth0 nud permanent")
            try_in(node1, "plain", f"ping -c 2 -W1 -I {GW1} {IP[('node1', 'gprobe')]}")
            run(node1, "plain", f"ip addr del {GW1}/32 dev eth0; ip neigh del {IP[('node1', 'gprobe')]} dev eth0")
            # The control: an ordinary ARP request, from plain's own address.
            try_in(node1, "plain", f"arping -c 2 -I eth0 {GW1}")
            # A rogue DHCP server, then a victim asking for a lease.
            run(node1, "plain", "systemd-run --unit=ci-rogue-dhcp -p SuccessExitStatus=143 ${pkgs.dnsmasq}/bin/dnsmasq --no-daemon --port=0 --interface=eth0"
                                " --bind-interfaces --dhcp-authoritative --leasefile-ro"
                                " --dhcp-range=10.20.1.240,10.20.1.250,2m --dhcp-option=3,10.20.1.66")
            time.sleep(2)
            run(node1, "gprobe", "networkctl reconfigure eth0")
            node1.wait_until_succeeds("nixos-container run gprobe -- ip -4 -o addr show eth0 | grep -q 'inet 10.20.1.'", timeout=60)
            time.sleep(3)
            v_addr = ip4(node1, "gprobe")
            v_route = run(node1, "gprobe", "ip -4 route show default")
            v_gw_mac = try_in(node1, "gprobe", f"ip neigh show {GW1}")[1].strip()
            run(node1, "plain", "systemctl stop ci-rogue-dhcp.service")
            time.sleep(1)
            node1.succeed("systemctl stop ci-cap.service")
            cap = node1.succeed("tcpdump -r /tmp/brapp.pcap -n -e 2>/dev/null")
            br_mac = json.loads(node1.succeed("ip -j link show br-app"))[0]["address"]
            def count(pattern):
                return sum(1 for l in cap.splitlines() if re.search(pattern, l))
            g, me = re.escape(GW1), re.escape(pip)
            seen = {
                "sport 67": count(r"\.67 > 255\.255\.255\.255\.68"),
                "sport 6767 (control)": count(r"\.6767 > 255\.255\.255\.255\.68"),
                f"ARP from {GW1}": count(rf"ARP.*(tell {g},|Reply {g} is-at)"),
                f"ARP request from {pip} (control)": count(rf"ARP.*tell {me},"),
                f"IPv4 from {GW1}": count(rf" {g} > "),
            }
            detail = (f"on br-app from plain: {seen}; victim after a rogue server: {v_addr}, {v_route!r},"
                      f" gateway neighbour {v_gw_mac!r} (br-app is {br_mac})")
            print(f"dhcp-spoof-dropped: {detail}")
            control("dhcp-spoof-dropped",
                    seen["sport 67"] == 0 and seen["sport 6767 (control)"] > 0 and seen[f"ARP from {GW1}"] == 0
                    and seen[f"ARP request from {pip} (control)"] > 0 and seen[f"IPv4 from {GW1}"] == 0
                    and not v_addr.startswith("10.20.1.24") and not v_addr.startswith("10.20.1.25")
                    and f"default via {GW1}" in v_route and (br_mac in v_gw_mac or v_gw_mac == ""),
                    detail)
            IP[("node1", "gprobe")] = v_addr

        with subtest("other-node-public-ip-denied: the cluster's own public addresses are not the internet"):
            from_wan = wan.execute(f"nc -z -w5 {PUB4_2} 22")[0] == 0
            res = {f"{PUB4_2}:22": reach(node1, "plain", PUB4_2, 22), f"{PUB4_1}:22": reach(node1, "plain", PUB4_1, 22),
                   f"{PUB4_2}:22 from gprobe": reach(node1, "gprobe", PUB4_2, 22)}
            internet = reach(node1, "plain", S3, 443)
            detail = f"from the internet {PUB4_2}:22: {from_wan}; from containers: {res}; the internet {S3}:443: {internet}"
            print(f"other-node-public-ip-denied: {detail}")
            control("other-node-public-ip-denied",
                    from_wan and is_open(internet) and not any(is_open(v) for v in res.values()),
                    detail)

        # ── The containers' WAN link: ipvlan on br-wan (lib/mk-app-container.nix) ──
        def host_lls():
            return node1.succeed("ip -6 -o addr show dev br-wan scope link | awk '{print $4}' | cut -d/ -f1").split()

        def neigh(n, app, ip, dev):
            """(lladdr, state) of one neighbour entry, on the host (app None) or in a container."""
            cmd = f"ip -6 -j neigh show {ip} dev {dev}"
            out = json.loads((n.succeed(cmd) if app is None else run(n, app, cmd)) or "[]")
            return (out[0].get("lladdr", ""), out[0].get("state", [])) if out else ("", [])

        with subtest("gateway-is-ovh-faithful: the gateway answers br-wan's MAC and no other, as OVH's does"):
            # The containers' old WAN link, as it was: a veth on br-wan with a MAC of its
            # own, an address from the node's prefix, and fe80::1 on-link.
            node1.succeed("ip netns add ci-old && ip link add ci-old0 type veth peer name ci-old1"
                          " && ip link set ci-old1 netns ci-old && ip link set ci-old0 master br-wan up"
                          " && ip -n ci-old link set lo up"
                          " && ip -n ci-old link set ci-old1 address 02:76:77:01:00:b0 up"
                          f" && ip -n ci-old -6 addr add {PREFIX['node1']}::b0/{PLEN} dev ci-old1 nodad"
                          " && ip -n ci-old -6 route add default via fe80::1 dev ci-old1 onlink")
            node1.wait_until_succeeds("ip -n ci-old -6 -o addr show dev ci-old1 scope link | grep -qv tentative", timeout=30)

            # What reaches the gateway from this veth's MAC, counted on the gateway.
            wan.succeed("nft insert rule netdev ovh in ether saddr 02:76:77:01:00:b0 counter")

            def gw_dropped():
                out = wan.succeed("nft list chain netdev ovh in")
                m = re.search(r"ether saddr 02:76:77:01:00:b0 counter packets (\d+)", out)
                assert m, out
                return int(m.group(1))

            # First as the node has it: br-wan takes frames from its NIC alone, so this
            # veth's (a container's from before the ipvlan link, until it restarts)
            # never reach the gateway at all.
            before = gw_dropped()
            host_out = node1.execute(f"ip netns exec ci-old ping -6 -c3 -W2 {NET6}")[0] == 0
            host_drop = gw_dropped() - before
            # Then let it through the node, to see what the gateway itself does with it.
            node1.succeed('nft insert rule bridge guard prerouting iifname "ci-old0" accept')
            node1.succeed("ip -n ci-old -6 neigh flush dev ci-old1")
            before = gw_dropped()
            old_out = node1.execute(f"ip netns exec ci-old ping -6 -c3 -W2 {NET6}")[0] == 0
            gw_drop = gw_dropped() - before
            old_gw = node1.succeed(f"ip -n ci-old -6 neigh show {GW6} dev ci-old1").strip()
            handle = node1.succeed("nft -a list chain bridge guard prerouting"
                                   " | awk '/iifname \"ci-old0\" accept/ {print $NF}'").strip()
            node1.succeed(f"nft delete rule bridge guard prerouting handle {handle}")
            node1.succeed("ip netns del ci-old")
            node_out = node1.execute(f"ping -6 -c2 -W2 {NET6}")[0] == 0
            ctr_out = try_in(node1, "plain", f"ping -6 -c2 -W2 {NET6}")[0] == 0
            detail = (f"a veth on br-wan as the node has it: egress {host_out}, {host_drop} frames dropped at the"
                      f" gateway; let through the node: egress {old_out}, {gw_drop} frames dropped at the gateway,"
                      f" its neighbour entry for {GW6} {old_gw!r}; the node: {node_out};"
                      f" plain on its ipvlan link: {ctr_out}")
            print(f"gateway-is-ovh-faithful: {detail}")
            control("gateway-is-ovh-faithful",
                    not host_out and host_drop == 0
                    and not old_out and gw_drop > 0 and "lladdr" not in old_gw
                    and node_out and ctr_out, detail)

        with subtest("wan-link-is-ipvlan: an L2 ipvlan slave with br-wan's MAC and its own link-local address"):
            br_mac = json.loads(node1.succeed("ip -j link show br-wan"))[0]["address"]
            link = {a: run(node1, a, f"ip -d link show {WAN_IF}") for a in ("gprobe", "plain")}
            macs = {a: json.loads(run(node1, a, f"ip -j link show {WAN_IF}"))[0]["address"] for a in link}
            ll = {a: run(node1, a, f"ip -6 -o addr show dev {WAN_IF} scope link | awk '{{print $4}}' | cut -d/ -f1").split()
                  for a in link}
            detail = (f"br-wan {br_mac} (wanMac {NODE_MAC}); slaves' MACs {macs}; link-local {ll} (want"
                      f" {WAN_LL['gprobe']}, {WAN_LL['plain']}); links: {link}")
            print(f"wan-link-is-ipvlan: {detail}")
            control("wan-link-is-ipvlan",
                    br_mac == NODE_MAC and all(m == NODE_MAC for m in macs.values())
                    and all(re.search(r"ipvlan\s+mode l2", t) for t in link.values())
                    and all([ipaddress.ip_address(x) for x in ll[a]] == [ipaddress.ip_address(WAN_LL[a])] for a in ll),
                    detail)

        with subtest("host-addresses-reserved: no container can take the host's addresses on its slave"):
            lls = host_lls()
            rsv = node1.succeed("ip -d link show wan-rsv")
            held = {ipaddress.ip_address(a.split("/")[0])
                    for a in node1.succeed("ip -o addr show dev wan-rsv | awk '{print $4}'").split()}
            want = [PUB4_1, PUB6_1] + lls
            claims: dict = {}
            for a in want + [GUA[("node1", "gprobe")]]:
                v6 = ":" in a
                cmd = f"ip {'-6' if v6 else '-4'} addr add {a}/{128 if v6 else 32} dev {WAN_IF}{' nodad' if v6 else ""} 2>&1"
                claims[a] = try_in(node1, "plain", cmd)
            # The control: an address nobody holds is taken, and given back.
            free = f"{PREFIX['node1']}::bad1"
            free_rc, free_out = try_in(node1, "plain", f"ip -6 addr add {free}/128 dev {WAN_IF} nodad 2>&1")
            try_in(node1, "plain", f"ip -6 addr del {free}/128 dev {WAN_IF}")
            detail = (f"wan-rsv: {rsv.strip()}; holds {sorted(map(str, held))} (want {want});"
                      f" plain's claims: { {a: (rc, out.strip()) for a, (rc, out) in claims.items()} };"
                      f" an unheld address: rc {free_rc} {free_out.strip()!r}")
            print(f"host-addresses-reserved: {detail}")
            control("host-addresses-reserved",
                    "state DOWN" in rsv and re.search(r"ipvlan\s+mode l2", rsv) is not None
                    and len(lls) > 0 and all(ipaddress.ip_address(a) in held for a in want)
                    and all(rc != 0 and "ipvlan" in out for rc, out in claims.values())
                    and free_rc == 0,
                    detail)

        with subtest("host-traffic-intact: the node's own addresses work with wan-rsv and the containers up"):
            ssh4 = wan.execute(f"nc -z -w5 {PUB4_1} 22")[0] == 0
            ssh6 = wan.execute(f"nc -6 -z -w5 {PUB6_1} 22")[0] == 0
            ping4 = wan.execute(f"ping -c2 -W2 {PUB4_1}")[0] == 0
            ping6 = wan.execute(f"ping -6 -c2 -W2 {PUB6_1}")[0] == 0
            out4 = node1.execute(f"timeout 5 bash -c 'exec 3<>/dev/tcp/{S3}/7000; head -n1 <&3'")[1].strip()
            out6 = node1.execute(f"timeout 5 bash -c 'exec 3<>/dev/tcp/{NET6}/7000; head -n1 <&3'")[1].strip().strip("[]")
            out6_ok = False
            try:
                out6_ok = ipaddress.ip_address(out6) == ipaddress.ip_address(PUB6_1)
            except ValueError:
                pass
            detail = (f"internet -> node1: ssh v4 {ssh4}, v6 {ssh6}, ping v4 {ping4}, v6 {ping6};"
                      f" node1 -> internet: v4 echo says {out4!r}, v6 echo says {out6!r}")
            print(f"host-traffic-intact: {detail}")
            control("host-traffic-intact", ssh4 and ssh6 and ping4 and ping6 and PUB4_1 in out4 and out6_ok, detail)

        with subtest("host-deaf-to-containers: nothing a container sends to br-wan's own MAC reaches the host"):
            ll1 = host_lls()[0]
            node1.succeed(f"ping -6 -c1 -W2 {NET6}")
            gw_before = neigh(node1, None, GW6, "br-wan")
            from_wan = wan.execute(f"nc -6 -z -w5 {PUB6_1} 22")[0] == 0
            # plain is given br-wan's MAC for the node's addresses: ND is not what stops it.
            run(node1, "plain", f"ip -6 neigh replace {PUB6_1} lladdr {NODE_MAC} dev {WAN_IF} nud permanent;"
                                f" ip -6 neigh replace {ll1} lladdr {NODE_MAC} dev {WAN_IF} nud permanent")
            ssh_ctr = {a: reach(node1, a, PUB6_1, 22) for a in ("plain",)}
            # A forged advert to the node: its gateway is at a MAC of plain's choosing.
            run(node1, "plain", f"ci-nd {WAN_IF} na {GW6} 02:66:66:66:66:66 {ll1} 5")
            gw_after = neigh(node1, None, GW6, "br-wan")
            node_out = node1.execute(f"ping -6 -c2 -W2 {NET6}")[0] == 0
            gw_end = neigh(node1, None, GW6, "br-wan")
            run(node1, "plain", f"ip -6 neigh del {PUB6_1} dev {WAN_IF}; ip -6 neigh del {ll1} dev {WAN_IF}")
            tc = node1.succeed("tc -s filter show dev br-wan ingress")
            detail = (f"internet -> [{PUB6_1}]:22: {from_wan}; from a container: {ssh_ctr}; the node's neighbour"
                      f" {GW6} before {gw_before}, after the forged advert {gw_after}, after its own egress {gw_end}"
                      f" ({node_out}); br-wan's ingress filter: {tc}")
            print(f"host-deaf-to-containers: {detail}")
            control("host-deaf-to-containers",
                    from_wan and not any(is_open(v) for v in ssh_ctr.values())
                    and gw_before[0] == GW6_MAC and gw_after[0] == GW6_MAC and gw_end[0] == GW6_MAC and node_out,
                    detail)

        with subtest("gateway-neighbour-pinned: another container's forged adverts don't move a container's gateway"):
            # gprobe has used its gateway, so an entry is there to be moved, pinned or not.
            run(node1, "gprobe", f"ping -6 -c1 -W2 {NET6}")
            before = neigh(node1, "gprobe", GW6, WAN_IF)
            run(node1, "gprobe", "systemd-run --unit=ci-na-cap -p SuccessExitStatus=143"
                                 f" ${pkgs.tcpdump}/bin/tcpdump -i {WAN_IF} -n -U -w /tmp/na.pcap icmp6")
            time.sleep(2)
            # To all nodes on the link, as an attacker would: the ipvlan driver hands
            # multicast to every slave, whatever the port's flags.
            run(node1, "plain", f"ci-nd {WAN_IF} na {GW6} 02:66:66:66:66:66 ff02::1 5")
            time.sleep(1)
            run(node1, "gprobe", "systemctl stop ci-na-cap.service")
            cap = run(node1, "gprobe", "${pkgs.tcpdump}/bin/tcpdump -r /tmp/na.pcap -n -v 2>/dev/null")
            forged = len(re.findall(rf"neighbor advertisement.*\n?.*tgt is {re.escape(GW6)}\b", cap))
            after = neigh(node1, "gprobe", GW6, WAN_IF)
            g_out = try_in(node1, "gprobe", f"ping -6 -c2 -W2 {NET6}")[0] == 0
            detail = (f"gprobe's {GW6}: before {before}, after {after} (gateway {GW6_MAC}); forged adverts it"
                      f" received: {forged}; its IPv6 egress after: {g_out}")
            print(f"gateway-neighbour-pinned: {detail}")
            control("gateway-neighbour-pinned",
                    before == (GW6_MAC, ["PERMANENT"]) and after == before and forged > 0 and g_out,
                    detail)

        with subtest("wan-segment-l2-denied: one container's GUA is not reachable from another's on the WAN link"):
            g6, p6 = GUA[("node1", "gprobe")], GUA[("node1", "plain")]
            node1.wait_until_succeeds("nixos-container run gprobe -- systemctl is-active ci-serve6.service", timeout=120)
            # Positive controls: the internet reaches gprobe's port on its GUA, and
            # plain's own GUA reaches the internet. So a refusal below is the port.
            wan.wait_until_succeeds(f"nc -6 -z -w5 {g6} 8081", timeout=60)
            from_wan = wan.execute(f"nc -6 -z -w5 {g6} 8081")[0] == 0
            plain_out = try_in(node1, "plain", f"ping -6 -c2 -W2 -I {p6} {NET6}")[0] == 0
            # Each is given the other's MAC (br-wan's, as every slave's), so neighbour
            # discovery is not what stops them.
            for a, other in (("plain", g6), ("gprobe", p6), (LONG, g6)):
                run(node1, a, f"ip -6 neigh replace {other} lladdr {NODE_MAC} dev {WAN_IF} nud permanent")
            tries = {
                "plain->gprobe ping": try_in(node1, "plain", f"ping -6 -c2 -W2 {g6}")[0] == 0,
                "plain->gprobe tcp 8081": is_open(reach(node1, "plain", g6, 8081)),
                "gprobe->plain ping": try_in(node1, "gprobe", f"ping -6 -c2 -W2 {p6}")[0] == 0,
                f"{LONG}->gprobe ping": try_in(node1, LONG, f"ping -6 -c2 -W2 {g6}")[0] == 0,
            }
            for a, other in (("plain", g6), ("gprobe", p6), (LONG, g6)):
                run(node1, a, f"ip -6 neigh del {other} dev {WAN_IF}")
            detail = f"internet -> gprobe [{g6}]:8081: {from_wan}; plain's own GUA to the internet: {plain_out}; between containers: {tries}"
            print(f"wan-segment-l2-denied: {detail}")
            control("wan-segment-l2-denied", from_wan and plain_out and not any(tries.values()), detail)

        with subtest("no failed units on either node"):
            for n in (node1, node2):
                no_failed_units(n)

    run_main(main)
  '';
}
