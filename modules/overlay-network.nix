# modules/overlay-network.nix — the vRack L2 fabric (Phase 2), generated per
# node from the topology in the nixos-router style.
#
# Containers are DUAL-STACK: a private DHCPv4 address on br-app (masqueraded,
# still needed for IPv4-only destinations) plus a routable IPv6 GUA on an ipvlan
# slave of br-wan, so the bulk of egress leaves without traversing the NAT hook.
# Nothing needs to reach a container inbound — each carries its own outbound
# Cloudflare Tunnel.
#
# Layout (no VXLAN — the OVH vRack carries tagged VLANs on the trunk NIC):
#   WAN NIC            -> port on br-wan (no addresses of its own)
#   br-wan bridge      -> host public IPv4 (/32, on-link gw) + IPv6 (::1),
#                         and the ipvlan parent of every container's WAN link
#   vRack trunk NIC    -> carries VLANs: control / app / storage
#     control VLAN     -> node.controlIp/24: Nomad (mTLS), and the WireGuard
#                         control mesh (modules/mesh-control-core.nix) that
#                         every other cluster service listens on
#     storage VLAN     -> node.storageIp/24 (nothing on the host listens there)
#     app VLAN         -> transit 10.20.0.<index>/24 + static routes to every
#                         OTHER node's container /24 (cross-node reachability)
#   br-app bridge      -> node.appBridgeIp/24, built-in networkd DHCP server for
#                         this node's local containers (no central DHCP, no SPOF)
#
# The host runs resolved with a stub listener on br-app so containers get a
# working resolver via DHCP option 6.
#
# MTU (design D25): each VLAN takes `vlans.<v>.mtu` (9000 on a real vRack), and
# the trunk the largest of them, because a VLAN can't exceed its parent. br-wan
# (and so every container's ipvlan slave of it), br-app and the container veths
# stay at 1500: the internet path is 1500, and a
# container needs no more. The initrd sets no MTU at all (modules/boot-security-core.nix):
# it brings up only the WAN NIC, for someone to type the passphrase over SSH.
#
# A VLAN that doesn't really carry its MTU is a silent blackhole: small packets
# pass, large ones vanish, so every handshake looks healthy while transfers hang.
# PMTU discovery can't help on one L2 segment. Hence tcp_mtu_probing here, and
# vrack-mtu-probe with VrackJumboBroken (modules/mesh-control-core.nix).
{
  config,
  lib,
  pkgs,
  topology,
  node,
  nodeName,
  clusterLib,
  ...
}:
let
  net = clusterLib.net;
  vl = topology.vlans;
  vrack = node.vrackInterface;

  ctrlIf = net.vlanChild vrack vl.control.id;
  appIf = net.vlanChild vrack vl.app.id;
  stgIf = net.vlanChild vrack vl.storage.id;

  # app-VLAN transit addressing: node uplink = 10.20.0.<index>/24; each node's
  # containers live on br-app = 10.20.<index>.0/24. Routes below stitch them.
  appTransitIp = net.appTransitIp node;
  appTransitCidr = "${appTransitIp}/24";

  others = lib.filterAttrs (n: _: n != nodeName) topology.nodes;
  containerRoutes = lib.mapAttrsToList (_n: o: {
    Destination = o.appSubnet;
    Gateway = net.appTransitIp o;
  }) others;

  # A VLAN can't exceed its parent, so the trunk carries the largest.
  trunkMtu = lib.foldl' lib.max 0 (lib.mapAttrsToList (_: v: v.mtu) vl);

  meshIf = net.meshIf;
  meshIp = net.meshIp topology node;
  meshSubnet = topology.mesh.subnet;
  meshPorts = lib.concatMapStringsSep ", " toString (
    net.meshPortsFor node ++ config.cluster.mesh.extraPorts
  );

  # ── Container default-deny (design WS9, Appendix E) ─────────────────────────
  # What each app declares it may reach (clusterApps.<n>.network, set by
  # modules/app-container.nix). Every node declares every app, so these rules are
  # the same set everywhere but for the node's own addresses.
  apps = config.cluster.appFirewall.apps;
  appNames = lib.attrNames apps;
  portOf = net.appPortFor apps;
  hex = m: "0x${lib.toLower (lib.toHexString m)}";
  markOf = n: hex (net.appMark apps n);
  peerIn = hex net.peerInMark;
  lines = lib.concatStringsSep "\n";

  hostAccessApps = lib.filter (n: apps.${n}.hostAccess != [ ]) appNames;
  peerSources = lib.filter (n: apps.${n}.peerAccess != [ ]) appNames;
  markedApps = lib.unique (hostAccessApps ++ peerSources ++ egressApps ++ egress6Apps);

  # ── Apps' public addresses (design note in lib/net.nix) ─────────────────
  # A public block the provider routes to the vRack, not to a server, so any node
  # can hold any of its addresses. Each app with network.publicIPv4 gets, on EVERY
  # node, because Nomad may put it on any:
  #   - its bridge mark (bridgeGuard), the identity a container can't forge;
  #   - three policy rules (networkd, static): its marked packets look up main
  #     WITHOUT main's default route (suppress_prefixlength 0), so its traffic to the
  #     cluster still takes main's specific routes, then the app's own table; and
  #     anything the host itself sends from the address looks up that table too;
  #   - a forward accept and an SNAT to the address, out of its holder link.
  # And on the node that runs it, only while it runs (cluster-egress@<app>): the
  # holder link with the address, and the table's default route via the block's
  # gateway. Elsewhere the table is empty, a lookup in an empty table falls through
  # to the next rule, and the app's packets take main's default and the masquerade
  # like any app's: fail-open, so a node that can't take the address costs the app
  # the API that wants it, and not the rest of its internet.
  blocks = net.publicBlocks topology;
  blockNames = lib.attrNames blocks;
  egressApps = lib.filter (n: (apps.${n}.publicIPv4 or null) != null) appNames;
  addrOf = n: apps.${n}.publicIPv4;
  addrValid = n: net.ip4Valid (addrOf n);
  # A block is IPv4 or IPv6 by its cidr: an IPv6 one has colons.
  isBlock6 = b: net.isCidr6 (blocks.${b}.cidr or null);
  blockValid =
    b:
    if isBlock6 b then
      net.cidr6Valid blocks.${b}.cidr && net.ip6Valid (blocks.${b}.gateway or null)
    else
      net.cidr4Valid (blocks.${b}.cidr or null) && net.ip4Valid (blocks.${b}.gateway or null);
  goodBlocks = lib.filter (b: blockValid b && !(isBlock6 b)) blockNames;
  goodBlocks6 = lib.filter (b: blockValid b && isBlock6 b) blockNames;
  # The block an app's address is in, or null. Only over valid blocks and addresses,
  # so a typo is an assertion's message and not an evaluation error.
  blockOf =
    n:
    if addrValid n then lib.findFirst (b: net.cidrContains blocks.${b}.cidr (addrOf n)) null goodBlocks else null;
  egressParentOf = b: net.egressParent node blocks.${b};
  egressVlans = lib.unique (
    lib.filter (v: v != null) (map (b: blocks.${b}.vlan or null) blockNames)
  );
  egressVlanIfs = map (net.vlanChild vrack) egressVlans;
  # Only the apps whose address is in a block: the assertions refuse the rest, and
  # nothing is rendered for them.
  placedEgressApps = lib.filter (n: blockOf n != null) egressApps;
  egressIdx = n: lib.lists.findFirstIndex (x: x == n) 0 placedEgressApps;
  egressPriority = n: net.egressRulePriority + 3 * egressIdx n;
  egressRules = lib.concatMap (
    n:
    let
      p = egressPriority n;
      mark = net.appMark apps n;
      table = net.egressTable n;
    in
    [
      {
        FirewallMark = mark;
        Table = "main";
        SuppressPrefixLength = 0;
        Priority = p;
      }
      {
        FirewallMark = mark;
        Table = table;
        Priority = p + 1;
      }
      {
        From = "${addrOf n}/32";
        Table = table;
        Priority = p + 2;
      }
    ]
  ) placedEgressApps;
  egressForwardAccepts = lines (
    map (
      n:
      ''iifname "br-app" oifname "${net.egressIf n}" meta mark ${markOf n} ip daddr != { ${setOf notInternet4} } accept''
    ) placedEgressApps
  );
  egressSnats = lines (
    map (
      n: ''oifname "${net.egressIf n}" meta mark ${markOf n} snat ip to ${addrOf n}''
    ) placedEgressApps
  );

  # ── Inbound ports on a reserved address (ingressPorts, ingressUDP*) ─────────────
  # The one hole inward, for what a tunnel can't carry. Rendered on every node and
  # keyed on the holder link, which exists only where the address is held, while the
  # app runs there: so the rules come and go with cluster-egress@<app> without being
  # loaded or unloaded, and match nothing on any other node. On the holder:
  #   - inet nat prerouting: the listed ports of the address, DNATed to the
  #     container's fixed address (network.hostOctet) in this node's app subnet;
  #   - inet forward: from the holder link to br-app, only those, only DNATed,
  #     marked for the bridge;
  #   - bridge output: a marked packet reaches only the app's own port. And bridge
  #     prerouting: no other port sends from, or answers ARP for, its fixed address.
  #     A container holds CAP_NET_ADMIN and could take that address; it would get
  #     nothing addressed to it.
  # The replies need nothing more: they carry the app's bridge mark, so its table
  # routes them out of the holder link, and conntrack undoes the DNAT, so they leave
  # from the address (the SNAT is for new connections only).
  staticApps = lib.filter (n: (apps.${n}.hostOctet or null) != null) appNames;
  staticIp = n: net.appHostIp node apps.${n}.hostOctet;
  ingressApps = lib.filter (
    n: net.hasIngress apps.${n} && builtins.elem n staticApps
  ) placedEgressApps;
  ingressIn = hex net.ingressInMark;
  # One rule for each protocol the app opens ports of: `rule proto ports`.
  perProto = n: rule: lib.mapAttrsToList (proto: ports: rule proto (setOf ports)) (net.ingressSets apps.${n});
  ingressDnats = lines (
    lib.concatMap (
      n:
      perProto n (proto: ports: ''iifname "${net.egressIf n}" ip daddr ${addrOf n} ${proto} dport { ${ports} } dnat ip to ${staticIp n}'')
    ) ingressApps
  );
  ingressForwardAccepts = lines (
    lib.concatMap (
      n:
      perProto n (proto: ports: ''iifname "${net.egressIf n}" oifname "br-app" ip daddr ${staticIp n} ${proto} dport { ${ports} } ct status dnat meta mark set ${ingressIn} accept'')
    ) ingressApps
  );
  ingressDelivers = lines (
    lib.concatMap (
      n:
      perProto n (proto: ports: ''meta mark ${ingressIn} oifname "${portOf n}" ether type ip ip daddr ${staticIp n} ${proto} dport { ${ports} } accept'')
    ) ingressApps
  );
  # A mail server's port 25: from its public address, or not at all (ingressPorts, 25). Its
  # other traffic falls back to the node's own address where no node holds the app's.
  mailApps = lib.filter (n: builtins.elem 25 (apps.${n}.ingressPorts or [ ])) (
    lib.unique (placedEgressApps ++ placedEgress6Apps)
  );
  mailFromOwnAddress = lines (
    map (n: ''iifname "br-app" oifname "br-wan" meta mark ${markOf n} tcp dport 25 drop'') mailApps
  );
  staticGuards = lines (
    lib.concatMap (n: [
      ''meta ibrname "br-app" iifname != "${portOf n}" arp saddr ip ${staticIp n} drop''
      ''meta ibrname "br-app" iifname != "${portOf n}" ip saddr ${staticIp n} drop''
    ]) staticApps
  );

  # ── Reserved IPv6 addresses (network.publicIPv6) ───────────────────────────
  # The same as the IPv4 address, from an IPv6 block on the vRack, with one
  # difference: the container's IPv6 normally leaves from its own WAN link, which
  # the host doesn't route. So an app with one of these takes a private address on
  # br-app as well (lib/net.nix appUla6, the same /64 per node for every such app,
  # the host at ::1), and its IPv6 default route through the host (lib/mk-app-container.nix).
  # On every node, then:
  #   - the app's bridge mark, and the ULA /64 on br-app;
  #   - three policy rules, as for IPv4, in the IPv6 family, to the same table number;
  #   - a forward accept and an SNAT to the address out of its holder link, and, for
  #     when no node holds it, a forward accept and a masquerade out of br-wan;
  #   - for its ingressPorts: a DNAT to its ULA on its holder link, a forward accept
  #     marked for the bridge, the bridge's delivery to its port only; and no other
  #     port sends from its ULA or answers for it.
  # And on the node running it (cluster-egress6@<app>): the holder link with the
  # address, and the table's default route via the block's gateway. The kernel's
  # duplicate address detection is the claim: an address another node still holds
  # comes up `dadfailed`. On success it sends the unsolicited neighbour advert
  # (ndisc_notify), so the gateway moves the address here at once.
  egress6Apps = lib.filter (n: (apps.${n}.publicIPv6 or null) != null) appNames;
  addr6Of = n: apps.${n}.publicIPv6;
  addr6Valid = n: net.ip6Valid (addr6Of n);
  block6Of =
    n:
    if addr6Valid n then
      lib.findFirst (b: net.cidr6Contains blocks.${b}.cidr (addr6Of n)) null goodBlocks6
    else
      null;
  placedEgress6Apps = lib.filter (n: block6Of n != null) egress6Apps;
  egress6Priority =
    n: net.egressRulePriority + 3 * lib.lists.findFirstIndex (x: x == n) 0 placedEgress6Apps;
  egress6Rules = lib.concatMap (
    n:
    let
      p = egress6Priority n;
      mark = net.appMark apps n;
      table = net.egressTable n;
    in
    [
      {
        Family = "ipv6";
        FirewallMark = mark;
        Table = "main";
        SuppressPrefixLength = 0;
        Priority = p;
      }
      {
        Family = "ipv6";
        FirewallMark = mark;
        Table = table;
        Priority = p + 1;
      }
      {
        Family = "ipv6";
        From = "${addr6Of n}/128";
        Table = table;
        Priority = p + 2;
      }
    ]
  ) placedEgress6Apps;
  ula = n: net.appUla6 node n;
  ulaCidr = net.appUla6Cidr node;
  ulaGw = net.appUla6Gw node;
  # The internet, for a container's IPv6: not loopback, link-local, multicast or
  # private space, and not this cluster's own public prefixes or blocks.
  notInternet6 = [
    "::/127"
    "fc00::/7"
    "fe80::/10"
    "ff00::/8"
  ]
  ++ lib.unique (
    lib.mapAttrsToList (_: o: "${o.public6Prefix}::/${toString o.publicPrefix6}") topology.nodes
  )
  ++ map (b: blocks.${b}.cidr) goodBlocks6;
  egress6ForwardAccepts = lines (
    lib.concatMap (n: [
      ''iifname "br-app" oifname "${net.egress6If n}" meta mark ${markOf n} ip6 saddr ${ulaCidr} ip6 daddr != { ${setOf notInternet6} } accept''
      # No node holds it (or another node does): the internet from the node's own.
      ''iifname "br-app" oifname "br-wan" meta mark ${markOf n} ip6 saddr ${ulaCidr} ip6 daddr != { ${setOf notInternet6} } accept''
    ]) placedEgress6Apps
  );
  egress6Snats = lines (
    map (
      n: ''oifname "${net.egress6If n}" meta mark ${markOf n} snat ip6 to ${addr6Of n}''
    ) placedEgress6Apps
    ++ lib.optional (
      placedEgress6Apps != [ ]
    ) ''ip6 saddr ${ulaCidr} oifname "br-wan" masquerade''
  );
  ingress6Apps = lib.filter (n: net.hasIngress apps.${n}) placedEgress6Apps;
  ingress6Dnats = lines (
    lib.concatMap (
      n:
      perProto n (proto: ports: ''iifname "${net.egress6If n}" ip6 daddr ${addr6Of n} ${proto} dport { ${ports} } dnat ip6 to ${ula n}'')
    ) ingress6Apps
  );
  ingress6ForwardAccepts = lines (
    lib.concatMap (
      n:
      perProto n (proto: ports: ''iifname "${net.egress6If n}" oifname "br-app" ip6 daddr ${ula n} ${proto} dport { ${ports} } ct status dnat meta mark set ${ingressIn} accept'')
    ) ingress6Apps
  );
  ingress6Delivers = lines (
    lib.concatMap (
      n:
      perProto n (proto: ports: ''meta mark ${ingressIn} oifname "${portOf n}" ether type ip6 ip6 daddr ${ula n} ${proto} dport { ${ports} } accept'')
    ) ingress6Apps
  );
  # As for a fixed IPv4 address: only the app's port sends from its ULA or answers
  # neighbour solicitations for it, no port for the host's, and no container
  # advertises itself as a router.
  ula6Guards = lines (
    lib.concatMap (n: [
      ''meta ibrname "br-app" iifname != "${portOf n}" ip6 saddr ${ula n} drop''
      ''meta ibrname "br-app" iifname != "${portOf n}" icmpv6 type nd-neighbor-advert icmpv6 taddr ${ula n} drop''
    ]) egress6Apps
    ++ lib.optionals (egress6Apps != [ ]) [
      ''meta ibrname "br-app" ip6 saddr ${ulaGw} drop''
      ''meta ibrname "br-app" icmpv6 type nd-neighbor-advert icmpv6 taddr ${ulaGw} drop''
      ''meta ibrname "br-app" icmpv6 type nd-router-advert drop''
    ]
  );
  # The host's side: neighbour discovery with the containers on br-app (their
  # default route is the host's ULA), and on the holder links, where the kernel's
  # duplicate address detection and the gateway's solicitations arrive.
  ula6InputAccepts = lib.optionalString (egress6Apps != [ ]) (
    lines [
      ''iifname "br-app" icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept''
      ''iifname "br-app" ip6 daddr ${ulaGw} icmpv6 type echo-request accept''
      ''iifname "e6-*" icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept''
    ]
  );

  # What cluster-egress6@<app> runs. As the IPv4 claim, with the kernel's duplicate
  # address detection for arping: a fresh holder link (never a link-local address
  # of its own on the vRack), the address on it, and the outcome read back, until
  # it is free or the tries run out.
  egress6ClaimScript =
    n:
    let
      b = block6Of n;
    in
    ''
      link=${net.egress6If n}
      parent=${egressParentOf b}
      addr=${addr6Of n}
      gw=${blocks.${b}.gateway}
      table=${toString (net.egressTable n)}
      tries=''${CLUSTER_EGRESS_DAD_TRIES:-20}

      state() { ip -6 -o addr show dev "$link" to "$addr/128" 2>/dev/null; }
      held() {
        s=$(state)
        [ -n "$s" ] && ! printf '%s' "$s" | grep -qE 'tentative|dadfailed'
      }

      if ! held; then
        free=
        for i in $(seq "$tries"); do
          ip link del "$link" 2>/dev/null || true
          ip link add "$link" link "$parent" type ipvlan mode l2
          c=/proc/sys/net/ipv6/conf/$link
          echo 1 > "$c/addr_gen_mode"
          echo 0 > "$c/accept_ra"
          echo 0 > "$c/autoconf"
          echo 1 > "$c/accept_dad"
          echo 2 > "$c/dad_transmits"
          echo 1 > "$c/ndisc_notify"
          echo 1 > "$c/forwarding"
          # It holds no IPv4 address, so it answers no ARP for the host's others.
          echo 1 > "/proc/sys/net/ipv4/conf/$link/arp_ignore"
          ip link set dev "$link" mtu 1500 up
          ip -6 addr add "$addr/128" dev "$link"
          # Two probes a second apart, then settled one way or the other.
          for _ in $(seq 40); do
            case "$(state)" in
              *dadfailed*) break ;;
              *tentative*) sleep 0.25 ;;
              *) break ;;
            esac
          done
          if held; then
            free=1
            break
          fi
          echo "cluster-egress6: $addr is still answered for on $parent (try $i of $tries)" >&2
          ip link del "$link" 2>/dev/null || true
          sleep 3
        done
        if [ -z "$free" ]; then
          echo "cluster-egress6: giving up on $addr: ${n}'s IPv6 leaves from this node's own address until it is free" >&2
          exit 1
        fi
      fi
      ip -6 route replace default via "$gw" dev "$link" onlink mtu 1500 table "$table"
      ping -6 -q -c 2 -W 3 -I "$addr" "$gw" >/dev/null \
        || echo "cluster-egress6: the block's gateway $gw does not answer on $parent" >&2
      echo "cluster-egress6: ${n} holds $addr here"
    '';
  egress6ReleaseScript = n: ''
    ip -6 route del default table ${toString (net.egressTable n)} 2>/dev/null || true
    ip link del ${net.egress6If n} 2>/dev/null || true
  '';

  # What cluster-egress@<app> runs. Claim: unless this node already holds the address
  # (a restart), ask the block's segment whether anyone does (ARP duplicate address
  # detection) and wait while someone answers: the node the app last ran on, if it
  # hasn't let go yet. A node that is down answers nothing; one that is up stops
  # holding the address when its container stops. Then the holder link, the address,
  # the table's default route, and an unsolicited ARP, so the gateway sends the
  # address's traffic here at once rather than to the last holder's port until its
  # cache expires (`egress-follows-the-app` in checks.app-egress). Release: the link
  # goes, and the route with it.
  egressClaimScript =
    n:
    let
      b = blockOf n;
    in
    ''
      link=${net.egressIf n}
      parent=${egressParentOf b}
      addr=${addrOf n}
      gw=${blocks.${b}.gateway}
      table=${toString (net.egressTable n)}
      tries=''${CLUSTER_EGRESS_DAD_TRIES:-20}

      held() { ip -4 -o addr show dev "$link" 2>/dev/null | grep -qF " $addr/32"; }

      if ! held; then
        ip link del "$link" 2>/dev/null || true
        free=
        for i in $(seq "$tries"); do
          # 0: nobody answered. 1: someone holds it. 2: arping itself failed.
          rc=0
          arping -D -q -c 2 -w 3 -I "$parent" "$addr" || rc=$?
          if [ "$rc" = 0 ]; then
            free=1
            break
          fi
          echo "cluster-egress: $addr is still answered for on $parent (arping $rc, try $i of $tries)" >&2
          sleep 3
        done
        if [ -z "$free" ]; then
          echo "cluster-egress: giving up on $addr: ${n} egresses from this node's own address until it is free" >&2
          exit 1
        fi
        ip link add "$link" link "$parent" type ipvlan mode l2
        # Never an IPv6 address of its own on the vRack, and routed: the replies to
        # the app arrive on this link and are forwarded to br-app, past a loose
        # reverse-path check (the route back to the internet is br-wan's).
        echo 1 > "/proc/sys/net/ipv6/conf/$link/disable_ipv6"
        echo 1 > "/proc/sys/net/ipv4/conf/$link/forwarding"
        echo 2 > "/proc/sys/net/ipv4/conf/$link/rp_filter"
        ip link set dev "$link" mtu 1500 up
        ip -4 addr add "$addr/32" dev "$link"
      fi
      ip -4 route replace default via "$gw" dev "$link" onlink mtu 1500 table "$table"
      arping -U -q -c 3 -I "$link" "$addr" || echo "cluster-egress: the unsolicited ARP for $addr failed" >&2
      arping -q -c 2 -w 3 -I "$link" "$gw" \
        || echo "cluster-egress: the block's gateway $gw does not answer on $parent" >&2
      echo "cluster-egress: ${n} egresses from $addr here"
    '';
  peerApps = net.peerAppNames apps;
  vlanIds = lib.mapAttrsToList (_: v: v.id) vl;
  egressAssertions =
    lib.concatMap (
      b:
      let
        bl = blocks.${b};
        where = "topology.publicBlocks.${b}";
      in
      [
        {
          assertion = blockValid b;
          message =
            "${where}: needs `cidr`, an IPv4 block such as \"203.0.113.0/29\" or an IPv6 one"
            + " such as \"2001:db8:e::/64\", and `gateway`, an address of the same family in it,"
            + " as the provider gave them.";
        }
        {
          assertion =
            (bl.vlan or null) == null
            || (builtins.isInt bl.vlan && bl.vlan >= 1 && bl.vlan <= 4094 && !(builtins.elem bl.vlan vlanIds));
          message =
            "${where}: `vlan` is null (the block's traffic arrives untagged on the vRack trunk)"
            + " or a VLAN id from 1 to 4094 that no `vlans` entry uses.";
        }
      ]
      ++ lib.optionals (blockValid b && isBlock6 b) [
        {
          assertion = net.cidr6IsNetwork bl.cidr;
          message = "${where}: ${bl.cidr} is not a network address: every bit past its prefix must be zero.";
        }
        {
          # One segment: the part of the provider's block it bridges to the vRack, where
          # any node can answer for any address. OVH bridges the first /64 of a /56 and
          # routes the rest only to a fixed next hop, which can't follow an app.
          assertion = net.cidrPrefix bl.cidr >= 64 && net.cidrPrefix bl.cidr <= 126;
          message =
            "${where}: ${bl.cidr} must be from a /64 to a /126: the part of the provider's block on"
            + " the vRack segment itself (OVH: the first /64 of the /56), not the whole block.";
        }
        {
          assertion =
            net.cidr6Contains bl.cidr bl.gateway
            && net.ip6Groups bl.gateway != net.cidr6Groups bl.cidr;
          message = "${where}: gateway ${bl.gateway} must be inside ${bl.cidr}, and not its own address (OVH's is ::1 of it).";
        }
      ]
      ++ lib.optionals (blockValid b && !(isBlock6 b)) (
        let
          r = net.cidrRange bl.cidr;
          gw = net.ip4ToInt bl.gateway;
        in
        [
          {
            assertion = net.ip4ToInt (lib.head (lib.splitString "/" bl.cidr)) == lib.head r;
            message = "${where}: ${bl.cidr} is not a network address; the block is ${net.int4ToIp (lib.head r)}/${toString (net.cidrPrefix bl.cidr)}.";
          }
          {
            assertion = net.cidrPrefix bl.cidr <= 30;
            message =
              "${where}: ${bl.cidr} is smaller than a /30, so it has no usable address beside its"
              + " network, gateway and broadcast addresses.";
          }
          {
            assertion = gw > lib.head r && gw < lib.last r;
            message =
              "${where}: gateway ${bl.gateway} must be inside ${bl.cidr}, and neither its network nor"
              + " its broadcast address (OVH's is the penultimate address).";
          }
        ]
      )
    ) blockNames
    ++ [
      {
        assertion =
          lib.all (
            i:
            lib.all (j: !(net.cidrsOverlap blocks.${i}.cidr blocks.${j}.cidr)) (
              lib.filter (j: j > i) goodBlocks
            )
          ) goodBlocks
          && lib.all (
            i:
            lib.all (j: !(net.cidrs6Overlap blocks.${i}.cidr blocks.${j}.cidr)) (
              lib.filter (j: j > i) goodBlocks6
            )
          ) goodBlocks6;
        message = "topology.publicBlocks: two blocks overlap.";
      }
    ]
    ++ lib.concatMap (
      n:
      let
        where = "clusterApps.${n}: network.publicIPv4";
        b = blockOf n;
        x = net.ip4ToInt (addrOf n);
        r = net.cidrRange blocks.${b}.cidr;
      in
      [
        {
          assertion = addrValid n;
          message = "${where} \"${toString (addrOf n)}\" is not an IPv4 address.";
        }
        {
          assertion = !(addrValid n) || b != null;
          message =
            "${where} ${toString (addrOf n)} is in none of topology.publicBlocks ("
            + lib.concatMapStringsSep ", " (b: blocks.${b}.cidr) goodBlocks
            + "). Only a block the provider routes to the vRack can follow the app between nodes.";
        }
        {
          assertion =
            b == null || (x != lib.head r && x != lib.last r && x != net.ip4ToInt blocks.${b}.gateway);
          message =
            "${where} ${toString (addrOf n)} is the network, broadcast or gateway address of"
            + " topology.publicBlocks.${toString b}, not one an app can hold.";
        }
        {
          # Its identity on the host is its bridge port, as for hostAccess.
          assertion = builtins.elem n peerApps || lib.stringLength n <= 12;
          message =
            "clusterApps.${n}: network.publicIPv4 needs a name of at most 12 characters"
            + " (this one has ${toString (lib.stringLength n)}). The host marks the app's packets by"
            + " its veth, vb-<name>, and nspawn shortens a longer one unpredictably, so its traffic"
            + " would never be sent from the address. Rename the app.";
        }
      ]
    ) egressApps
    ++ (
      let
        addrs = map addrOf egressApps;
        dupes = net.duplicates addrs;
      in
      [
        {
          assertion = dupes == [ ];
          message =
            "clusterApps: network.publicIPv4 "
            + lib.concatStringsSep ", " dupes
            + " is given to more than one app ("
            + lib.concatStringsSep ", " (lib.filter (n: builtins.elem (addrOf n) dupes) egressApps)
            + "). An address names one app to whoever registered it.";
        }
      ]
    )
    ++ lib.concatMap (
      n:
      let
        where = "clusterApps.${n}: network.publicIPv6";
        b = block6Of n;
      in
      [
        {
          assertion = addr6Valid n;
          message = "${where} \"${toString (addr6Of n)}\" is not an IPv6 address.";
        }
        {
          assertion = !(addr6Valid n) || b != null;
          message =
            "${where} ${toString (addr6Of n)} is in none of the IPv6 topology.publicBlocks ("
            + lib.concatMapStringsSep ", " (b: blocks.${b}.cidr) goodBlocks6
            + "). Only a block on the vRack segment can follow the app between nodes.";
        }
        {
          assertion =
            b == null
            || (
              net.ip6Groups (addr6Of n) != net.cidr6Groups blocks.${b}.cidr
              && net.ip6Groups (addr6Of n) != net.ip6Groups blocks.${b}.gateway
            );
          message =
            "${where} ${toString (addr6Of n)} is the own address (Subnet-Router anycast) or the gateway of"
            + " topology.publicBlocks.${toString b}, not one an app can hold.";
        }
        {
          assertion = builtins.elem n peerApps || lib.stringLength n <= 12;
          message =
            "clusterApps.${n}: network.publicIPv6 needs a name of at most 12 characters"
            + " (this one has ${toString (lib.stringLength n)}). The host marks the app's packets by"
            + " its veth, vb-<name>, and nspawn shortens a longer one unpredictably. Rename the app.";
        }
      ]
    ) egress6Apps
    ++ (
      let
        valid = lib.filter addr6Valid egress6Apps;
        # Compared as groups: 2001:db8::5 and 2001:DB8:0::05 are one address.
        key = n: toString (net.ip6Groups (addr6Of n));
        dupes = net.duplicates (map key valid);
      in
      [
        {
          assertion = dupes == [ ];
          message =
            "clusterApps: network.publicIPv6 is given to more than one app ("
            + lib.concatStringsSep ", " (lib.filter (n: builtins.elem (key n) dupes) valid)
            + "). An address names one app.";
        }
      ]
    );

  ingressAssertions =
    lib.concatMap (
      n:
      let
        a = apps.${n};
        h = a.hostOctet or null;
        where = "clusterApps.${n}:";
      in
      lib.optionals (net.hasIngress a) [
        {
          assertion = (a.publicIPv4 or null) != null || (a.publicIPv6 or null) != null;
          message = "${where} network.ingressPorts (and the UDP ones) needs network.publicIPv4 or network.publicIPv6: the ports are opened on those addresses, the only ones that follow the app between nodes.";
        }
        {
          assertion = (a.publicIPv4 or null) == null || h != null;
          message = "${where} network.ingressPorts (and the UDP ones) on network.publicIPv4 needs network.hostOctet, the container's fixed address the ports are forwarded to (a DHCP lease is not known in advance).";
        }
        {
          assertion = lib.all (r: r.from <= r.to) (a.ingressUDPPortRanges or [ ]);
          message = "${where} network.ingressUDPPortRanges: a range's `from` must not be above its `to`.";
        }
      ]
      ++ lib.optionals (h != null) [
        {
          assertion = lib.all (o: o.appDhcpPoolOffset > h && h != lib.toInt (lib.last (lib.splitString "." o.appBridgeIp))) (lib.attrValues topology.nodes);
          message = "${where} network.hostOctet ${toString h} is inside a node's DHCP pool (nodes.<n>.appDhcpPoolOffset) or is its bridge's own address.";
        }
        {
          assertion = builtins.elem n peerApps || lib.stringLength n <= 12;
          message =
            "${where} network.hostOctet needs a name of at most 12 characters"
            + " (this one has ${toString (lib.stringLength n)}): only the app's veth, vb-<name>, may send from"
            + " its fixed address, and nspawn shortens a longer one unpredictably. Rename the app.";
        }
      ]
    ) appNames
    ++ (
      let
        octets = map (n: apps.${n}.hostOctet) staticApps;
        dupes = net.duplicates octets;
      in
      [
        {
          assertion = dupes == [ ];
          message =
            "clusterApps: network.hostOctet "
            + lib.concatMapStringsSep ", " toString dupes
            + " is given to more than one app ("
            + lib.concatStringsSep ", " (lib.filter (n: builtins.elem apps.${n}.hostOctet dupes) staticApps)
            + "), and any two may share a node.";
        }
      ]
    );

  egressReleaseScript = n: ''
    ip -4 route del default table ${toString (net.egressTable n)} 2>/dev/null || true
    ip link del ${net.egressIf n} 2>/dev/null || true
  '';
  # (source, target, port), once each.
  peerFlows = lib.unique (
    lib.concatMap (
      s:
      map (p: {
        inherit s;
        t = p.app;
        inherit (p) port;
      }) apps.${s}.peerAccess
    ) peerSources
  );
  peerTargets = lib.unique (map (f: f.t) peerFlows);
  portsTo = t: lib.unique (map (f: toString f.port) (lib.filter (f: f.t == t) peerFlows));
  portsFrom = s: lib.unique (map (f: toString f.port) (lib.filter (f: f.s == s) peerFlows));
  setOf = xs: lib.concatStringsSep ", " xs;

  otherSubnets = lib.mapAttrsToList (_: o: o.appSubnet) others;
  # The internet, for a container: not the fabric, and not this cluster's own public
  # addresses (a container must not reach another node's SSH through the NAT).
  allPublic4 = lib.unique (lib.mapAttrsToList (_: n: n.publicIp4) topology.nodes);
  notInternet4 = [
    "10.0.0.0/8"
    "172.16.0.0/12"
    "192.168.0.0/16"
    "169.254.0.0/16"
    "100.64.0.0/10"
  ]
  ++ allPublic4
  # The reserved egress addresses are this cluster's own too.
  ++ map (b: blocks.${b}.cidr) goodBlocks;

  # Bridge prerouting: the mark that names a declared app's frames.
  marks = lines (map (n: ''iifname "${portOf n}" meta mark set ${markOf n}'') markedApps);
  # Bridge forward: a declared same-node flow, port to port. ARP both ways (or
  # neither end finds the other), the declared port one way, and only the replies
  # back: from that port, never a SYN, so the target can't open a connection to its
  # source. Stateless on purpose: the bridge then needs no conntrack of its own.
  samenodePeerAccepts = lines (
    lib.unique (
      lib.concatMap (
        f:
        let
          s = net.appPeerPort f.s;
          t = net.appPeerPort f.t;
          p = toString f.port;
        in
        lib.optionals (f.s != f.t) [
          ''iifname "${s}" oifname "${t}" ether type arp accept''
          ''iifname "${t}" oifname "${s}" ether type arp accept''
          ''iifname "${s}" oifname "${t}" ether type ip tcp dport ${p} accept''
          ''iifname "${t}" oifname "${s}" ether type ip tcp sport ${p} tcp flags & (syn | ack) != syn accept''
        ]
      ) peerFlows
    )
  );
  # Bridge output: a connection routed in from another node to a declared peer port
  # (marked in the inet forward chain below) reaches only an app declared for that
  # port, whatever address it was sent to.
  peerInDelivers = lines (
    map (
      t:
      ''meta mark ${peerIn} oifname "${net.appPeerPort t}" ether type ip tcp dport { ${setOf (portsTo t)} } accept''
    ) peerTargets
  );

  # inet input: a declared app's own ports on this node's mesh address, by mark. On
  # every node: each runs Loki and Prometheus, and a container reaches the mesh
  # address of the node it is on and no other, so the app finds them wherever Nomad
  # put it.
  markedHostAccepts = lines (
    map (
      n:
      ''iifname "br-app" meta mark ${markOf n} ip daddr ${meshIp} tcp dport { ${
        setOf (map toString (lib.unique apps.${n}.hostAccess))
      } } accept''
    ) hostAccessApps
  );
  # inet forward: cross-node peer flows. Out: by the source's mark, to the other
  # nodes' container subnets (never a transit or host address), on its declared
  # ports. In: from another node's container subnet to this one's, on a declared
  # port, marked for the bridge's output chain, which picks the target.
  crossNodeAccepts = lib.optionalString (otherSubnets != [ ] && peerFlows != [ ]) (
    lines (
      map (
        s:
        ''iifname "br-app" oifname "${appIf}" meta mark ${markOf s} ip daddr { ${setOf otherSubnets} } tcp dport { ${setOf (portsFrom s)} } accept''
      ) peerSources
      ++ [
        ''iifname "${appIf}" oifname "br-app" ip saddr { ${setOf otherSubnets} } ip daddr ${node.appSubnet} tcp dport { ${
          setOf (lib.unique (map (f: toString f.port) peerFlows))
        } } meta mark set ${peerIn} accept''
      ]
    )
  );

  # Identity by bridge port. A container with CAP_NET_ADMIN can change its IP and
  # MAC, but not which veth its frames arrive on. The bridge family sees every
  # frame between two ports, which the inet tables never do (no br_netfilter), and
  # every frame a container sends the host, before the inet tables see the packet.
  bridgeGuard = ''
    table bridge guard {
      chain prerouting {
        type filter hook prerouting priority -300; policy accept;
        # A container's own mark can't cross its veth (the kernel scrubs it), but
        # say so: every frame from br-app's ports starts unmarked.
        meta ibrname "br-app" meta mark set 0x0
    ${marks}
        # No container answers DHCP, or claims the gateway, on br-app.
        meta ibrname "br-app" ether type ip udp sport 67 drop
        meta ibrname "br-app" arp saddr ip ${node.appBridgeIp} drop
        meta ibrname "br-app" ip saddr ${node.appBridgeIp} drop
        # Nor sends from, or answers for, an app's fixed address but that app's port.
    ${staticGuards}
        # Nor an app's ULA, nor the host's (network.publicIPv6).
    ${ula6Guards}
        # br-wan has one port, the WAN NIC; the containers' WAN links are ipvlan slaves,
        # not ports. A frame from any other port is dropped here, before the bridge
        # learns its source MAC. A container started before the ipvlan link came in
        # keeps its bridged veth on br-wan until it next starts, and nothing else
        # polices that veth any more: from it, a container that sent as the gateway's
        # MAC would move the gateway onto its own port in br-wan's forwarding table,
        # and the host's own traffic to the gateway with it.
        meta ibrname "br-wan" iifname != "${node.wanInterface}" drop
      }

      chain forward {
        type filter hook forward priority 0; policy accept;
        # Declared same-node flows ride the deterministic vp-<iid> veths, not the
        # nspawn-truncated vb-<name>, so a 22-character app name still matches (D23).
    ${samenodePeerAccepts}
        # Nothing else between two containers: vb-, vp- and any other port of br-app.
        # (Their WAN links are no bridge ports: see wan-reserve below.)
        meta ibrname "br-app" drop
      }

      chain output {
        type filter hook output priority 0; policy accept;
    ${peerInDelivers}
        meta mark ${peerIn} drop
        # A connection forwarded in to an app's ingressPorts: that app's port only.
    ${ingressDelivers}
    ${ingress6Delivers}
        meta mark ${ingressIn} drop
      }
    }
  '';

  # ── The containers' WAN link: what the host keeps for itself ───────────────
  # Every container's WAN interface is an ipvlan slave of br-wan in L2 mode
  # (lib/mk-app-container.nix). All of them have br-wan's MAC, and the driver hands an
  # inbound frame to whichever slave holds its destination address, BEFORE the host's
  # own IP stack sees it. Nothing stops a container's root from adding an address to
  # its slave, so a container that added the host's public address would receive the
  # host's inbound traffic: its SSH, and the replies to everything it sends.
  #
  # wan-rsv is a slave of the host's own, kept DOWN, holding every address the host
  # has on br-wan: its public IPv4 and IPv6 and its link-local address. The driver
  # refuses an address one slave already holds to any other ("Address already
  # assigned to an ipvlan device"), so no container can take them. Being down, it is
  # in none of the driver's lookups, so the host's own traffic to and from those
  # addresses is untouched (`host-addresses-reserved` and `host-traffic-intact` in
  # checks.container-isolation). It also sets the port's `private` flag, which the
  # containers' slaves share: no unicast between two containers on this link.
  #
  # And the host hears nothing from its containers over this link. A slave's frame
  # whose destination MAC is its own source MAC (br-wan's, as every slave's is) goes
  # nowhere but up br-wan's own receive path: a container's root could talk to the
  # host on its public addresses there, and override the host's neighbour entry for
  # its gateway with a forged advert, cutting the node off. No frame from outside
  # carries br-wan's own MAC as its source, nor a multicast one, so both are dropped
  # at br-wan's ingress (`host-deaf-to-containers`). In tc rather than the nftables
  # ruleset: the hook is bound to the device, which the ruleset is loaded before, and
  # every reload of the ruleset flushes it.
  #
  # All of it dies with br-wan, so the unit is bound to the device and runs again
  # whenever it is made. Idempotent, and never deletes wan-rsv: a restart (a deploy
  # that changes this script) must not leave a moment with nothing held.
  wanReserveScript = ''
    # The link-local address networkd's br-wan makes once it is up.
    for _ in $(seq 120); do
      ip -6 -o addr show dev br-wan scope link | grep -q ' fe80:' && break
      sleep 0.5
    done
    ip link show dev wan-rsv >/dev/null 2>&1 || ip link add wan-rsv link br-wan type ipvlan mode l2 private
    ip link set dev wan-rsv type ipvlan mode l2 private
    ip link set dev wan-rsv down
    ip -4 addr replace ${node.publicIp4}/32 dev wan-rsv
    ip -6 addr replace ${node.publicIp6}/128 dev wan-rsv nodad
    lls=$(ip -6 -o addr show dev br-wan scope link | awk '{print $4}' | cut -d/ -f1)
    [ -n "$lls" ] || echo "wan-reserve: br-wan has no link-local address yet; only its public addresses are held" >&2
    for a in $lls; do
      ip -6 addr replace "$a"/128 dev wan-rsv nodad
    done

    mac=$(cat /sys/class/net/br-wan/address)
    tc qdisc replace dev br-wan clsact
    tc filter replace dev br-wan ingress pref 1 handle 1 protocol all flower src_mac "$mac" action drop
    tc filter replace dev br-wan ingress pref 2 handle 2 protocol all flower src_mac 01:00:00:00:00:00/01:00:00:00:00:00 action drop
  '';

  ruleset = ''
    ${bridgeGuard}
    table inet filter {
      chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state { established, related } accept

        # Declared container flows to this node's mesh address, by bridge port (the
        # mark). Before the weak-host drop: Grafana is local to the node it asks.
    ${markedHostAccepts}

        # Weak host model: the kernel answers for an address on ANY interface, so an
        # attacker on the VLAN with a route to a mesh address reached every service on
        # it, key or no key, before the mesh accepts below were scoped to the mesh
        # interface [RAN, design 1.14]. With those scoped, this drop is defence in
        # depth: without it such an attacker gets ICMP echo from the mesh address and
        # the Nomad ports the control VLAN accepts anyway, not the mesh's services.
        # Mesh addresses are reached through the mesh and nowhere else; and it keeps a
        # future accept that forgets `iifname` from opening a mesh service to the VLAN.
        # `weak-host-route-refused` (checks.control-plane-attack) shows the ICMP half
        # (mutant `no-weak-host-rule`).
        iifname != "${meshIf}" ip daddr ${meshSubnet} drop

        # The mesh: what this node's roles serve (lib/net.nix meshPortsFor).
        iifname "${meshIf}" ip saddr ${meshSubnet} tcp dport { ${meshPorts} } accept
        # Alertmanager's gossip probes its peers over UDP as well.
        iifname "${meshIf}" ip saddr ${meshSubnet} udp dport ${toString net.alertmanagerClusterPort} accept
        iifname "${meshIf}" icmp type echo-request accept

        # Control VLAN: Nomad under mTLS, and the mesh's own transport. Nothing else:
        # no SSH, no exporter, no database (`vlan-only-nomad-and-wg-open`).
        iifname "${ctrlIf}" ip saddr ${vl.control.subnet} udp dport ${toString (net.meshPort topology)} accept
        iifname "${ctrlIf}" ip saddr ${vl.control.subnet} tcp dport { ${toString net.nomadHttpPort}, ${toString net.nomadServerPort}, 4648 } accept
        iifname "${ctrlIf}" ip saddr ${vl.control.subnet} udp dport 4648 accept
        iifname "${ctrlIf}" icmp type echo-request accept
        # App VLAN is transit, storage VLAN carries nothing to the host: ICMP only.
        # vrack-mtu-probe pings both.
        iifname { ${
          net.nftSet [
            appIf
            stgIf
          ]
        } } icmp type echo-request accept

        # Containers: DHCP, DNS and ping on the gateway. Default deny for the rest,
        # logged at a rate a chatty container can't flood (LLMNR did [RAN]).
        iifname "br-app" udp sport 68 udp dport 67 accept
        iifname "br-app" ip daddr ${node.appBridgeIp} udp dport 53 accept
        iifname "br-app" ip daddr ${node.appBridgeIp} tcp dport 53 accept
        iifname "br-app" ip daddr ${node.appBridgeIp} icmp type echo-request accept
        # Apps with a reserved IPv6 address: neighbour discovery with the host, on
        # br-app and on their holder links.
    ${ula6InputAccepts}
        iifname "br-app" limit rate 5/minute log prefix "container-to-host-drop "
        iifname "br-app" drop

        # Public arrives on br-wan now, NOT on ${node.wanInterface} — that NIC is
        # a bridge port. Nothing but SSH is served: every workload is reached
        # through its own outbound tunnel, so 80/443 are closed.
        iifname "br-wan" tcp dport 22 accept
        # mosh's UDP session range (programs.mosh default), v4 and v6 alike.
        iifname "br-wan" udp dport 60000-61000 accept
        iifname "br-wan" icmp type { echo-request } accept

        # IPv6 needs more than echo: without NDP the segment does not work at
        # all, and without the error types PMTU discovery silently breaks.
        iifname "br-wan" icmpv6 type {
          echo-request,
          nd-neighbor-solicit, nd-neighbor-advert,
          nd-router-solicit, nd-router-advert,
          destination-unreachable, packet-too-big,
          time-exceeded, parameter-problem
        } accept
      }

      chain forward {
        type filter hook forward priority filter; policy drop;
        # Replies, and the ICMP errors of a flow: among them the fragmentation-needed
        # a 9000-byte VLAN sends back to a 1500-byte bridge (D25).
        ct state { established, related } accept
        # A mail server's mail to other servers never leaves from the node's address.
    ${mailFromOwnAddress}
        # Containers -> internet over IPv4 (masqueraded below): the internet only,
        # not the fabric's private ranges and not this cluster's public addresses.
        # Their IPv6 never reaches this chain: it leaves from each container's own
        # ipvlan slave of br-wan, in the container's namespace, and is not routed by
        # the host. The exception is an app with a reserved IPv6 address, below.
        iifname "br-app" oifname "br-wan" ip daddr != { ${setOf notInternet4} } accept
        # An app with a reserved egress address, to the internet from it, while this
        # node holds it (its table routes it out of its holder link only then).
    ${egressForwardAccepts}
        # The internet, to an app's ingressPorts on its reserved address (DNATed).
    ${ingressForwardAccepts}
        # An app with a reserved IPv6 address: its IPv6 to the internet, from the
        # address while this node holds it and from the node's own otherwise; and the
        # internet to its ingressPorts on the address.
    ${egress6ForwardAccepts}
    ${ingress6ForwardAccepts}
        # Cross-node container traffic over the app-VLAN transit: declared peerAccess
        # only, to container subnets only.
    ${crossNodeAccepts}
        iifname "br-app" limit rate 5/minute log prefix "container-forward-drop "
      }

      chain output {
        type filter hook output priority 0; policy accept;
        # raw_exec tasks run as nomad-apps and need no network at all: their only
        # job is asking systemd, over D-Bus, to start or stop a container. Every
        # packet that uid sends is refused, loopback and the VLANs included, and
        # root is untouched. A stolen submit-job token can't reach Nomad, the
        # metadata engine or the internet from a task (`task-has-no-network`).
        # By number, not name: the build checks this ruleset in a sandbox, which
        # has no such account.
        meta skuid ${toString clusterLib.nomad.appsUid} reject
      }
    }

    table inet nat {
      chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        # An app's ingressPorts on its reserved address, to its fixed address.
    ${ingressDnats}
    ${ingress6Dnats}
      }

      chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        # IPv4 only, and only for the private container subnet: IPv6 egress leaves
        # from the containers' own GUAs, unNATted, which is the point of giving
        # containers one.
        # IPv4 stays because it is still needed for v4-only destinations —
        # github.com and wordpress.org publish no AAAA.
        ip saddr ${node.appSubnet} oifname "br-wan" masquerade
        # A reserved egress address: the app's own, never the node's.
    ${egressSnats}
        # A reserved IPv6 address the same, and an app with one behind the node's own
        # IPv6 address where no node holds it.
    ${egress6Snats}
      }
    }
  '';
in
{
  # What the host's ruleset lets each container reach. Set from clusterApps by
  # modules/app-container.nix; a test with no containers sets it directly.
  imports = [ ./app-network-option.nix ];

  # A mesh port that follows from what the site declares and not from a node's tags:
  # the binary cache's, when an app serves the nodes one (modules/kinds/niks3.nix).
  options.cluster.mesh.extraPorts = lib.mkOption {
    type = lib.types.listOf lib.types.port;
    default = [ ];
    description = "TCP ports this node accepts on the mesh interface, besides lib/net.nix meshPortsFor.";
  };

  config = lib.mkMerge [
  {
    # A peerAccess flow between two nodes is routed over the app VLAN as it is: not
    # through wg-ctrl, so nothing encrypts it but what the app does itself. The
    # provider's vRack sees it, and can keep it.
    warnings =
    lib.optional (topology ? egressBlocks) "topology.egressBlocks is called topology.publicBlocks now: its addresses take inbound ports too. The old name will be refused in a later major."
    ++ lib.concatMap (
      n:
      map (v: "clusterApps.${n}: network.egressIP${v} is called network.publicIP${v} now: the address takes inbound ports too. The old name will be refused in a later major.") (
        lib.filter (v: (apps.${n}."egressIP${v}" or null) != null) [ "v4" "v6" ]
      )
    ) appNames
    ++ lib.optional (otherSubnets != [ ] && peerFlows != [ ]) (
      "clusterApps: network.peerAccess "
      + lib.concatMapStringsSep ", " (f: "${f.s} -> ${f.t}:${toString f.port}") peerFlows
      + ": when Nomad puts the two apps on different nodes, this traffic crosses the app VLAN"
      + " in cleartext (it does not go through the encrypted control mesh). Use TLS between"
      + " the apps, or run them as one app."
    );

    assertions = [
      {
        assertion = lib.all (t: builtins.elem t appNames) peerTargets;
        message =
          "clusterApps: network.peerAccess names "
          + lib.concatStringsSep ", " (lib.filter (t: !(builtins.elem t appNames)) peerTargets)
          + ", which no app is called. A flow to an app that doesn't exist would be a rule"
          + " that never matches, so it is refused instead.";
      }
      {
        # The cross-node delivery mark must be no app's mark.
        assertion = net.appMarkBase + builtins.length appNames < net.peerInMark;
        message = "clusterApps: more apps than the host firewall's marks can name (lib/net.nix appMark).";
      }
    ]
    ++ egressAssertions
    ++ ingressAssertions;

    systemd.network = {
      enable = true;

      netdevs = {
        # br-wan bridges the WAN NIC, and carries the host's public addresses. Each
        # container's WAN link is an ipvlan slave of it (lib/mk-app-container.nix),
        # on the same L2 segment as the provider's gateway, with an address from the
        # node's routed prefix. Not of the NIC itself: a bridge port takes no ipvlan
        # (the kernel answers EBUSY), and br-wan, as a bridge, has no receive handler
        # of its own for ipvlan to displace. Plain networkd; nothing here needs Open
        # vSwitch.
        #
        # Its MAC is the WAN NIC's. A provider that filters by source MAC (OVH does: a
        # frame from any MAC but the server's own is dropped) sees the bridge as that
        # NIC, as it saw the NIC before. Left to networkd, a bridge takes a MAC made
        # from the machine-id, and the node boots with no network at all; left to the
        # kernel, it takes the lowest of its ports'. The topology says it (wanMac), since
        # the NIC's own is not known at evaluation; `avc boot install` checks it against the machine before it wipes.
        "05-br-wan".netdevConfig = {
          Name = "br-wan";
          Kind = "bridge";
        }
        // lib.optionalAttrs ((node.wanMac or null) != null) { MACAddress = lib.toLower node.wanMac; };
        "10-br-app".netdevConfig = {
          Name = "br-app";
          Kind = "bridge";
        };
        "20-${ctrlIf}" = {
          netdevConfig = {
            Name = ctrlIf;
            Kind = "vlan";
            MTUBytes = toString vl.control.mtu;
          };
          vlanConfig.Id = vl.control.id;
        };
        "20-${appIf}" = {
          netdevConfig = {
            Name = appIf;
            Kind = "vlan";
            MTUBytes = toString vl.app.mtu;
          };
          vlanConfig.Id = vl.app.id;
        };
        "20-${stgIf}" = {
          netdevConfig = {
            Name = stgIf;
            Kind = "vlan";
            MTUBytes = toString vl.storage.mtu;
          };
          vlanConfig.Id = vl.storage.id;
        };
      }
      # A reserved egress block that arrives tagged: its VLAN, at the internet's 1500.
      // lib.listToAttrs (
        map (
          v:
          lib.nameValuePair "25-${net.vlanChild vrack v}" {
            netdevConfig = {
              Name = net.vlanChild vrack v;
              Kind = "vlan";
              MTUBytes = "1500";
            };
            vlanConfig.Id = v;
          }
        ) egressVlans
      );

      networks = {
        # WAN NIC — a bridge port only; all addressing lives on br-wan.
        "05-wan-port" = {
          matchConfig.Name = node.wanInterface;
          networkConfig = {
            Bridge = "br-wan";
            LinkLocalAddressing = "no";
          };
          linkConfig.RequiredForOnline = "enslaved";
        };

        # br-wan — the host's public addressing, and the parent of the containers'
        # ipvlan slaves.
        # Both OVH gateways are off-subnet, so both default routes are on-link
        # (GatewayOnLink), IPv4 via the /32 pattern OVH requires.
        "10-br-wan" = {
          matchConfig.Name = "br-wan";
          address = [
            "${node.publicIp4}/32"
            "${node.publicIp6}/${toString node.publicPrefix6}"
          ];
          routes = [
            {
              Gateway = node.publicGw4;
              GatewayOnLink = true;
            }
            {
              Gateway = node.publicGw6;
              GatewayOnLink = true;
            }
          ];
          networkConfig = {
            IPv4Forwarding = true;
            IPv6Forwarding = true;
            IPv4ReversePathFilter = "strict";
            # OVH sends no RAs here and container addresses are static, so accepting
            # RAs would only invite surprises.
            IPv6AcceptRA = false;
            # Host resolver for nix / juicefs S3 / etc. (containers use br-app stub).
            DNS = [
              "9.9.9.9"
              "149.112.112.112"
              "2620:fe::fe"
            ];
          };
          linkConfig.RequiredForOnline = "routable";
        };

        # vRack trunk — carries the VLAN children, no IP of its own. At the largest
        # VLAN MTU: the kernel refuses a VLAN larger than its parent.
        "15-vrack" = {
          matchConfig.Name = vrack;
          networkConfig.LinkLocalAddressing = "no";
          vlan = [
            ctrlIf
            appIf
            stgIf
          ]
          ++ egressVlanIfs;
          # The reserved egress addresses' rules (egressRules above). Policy rules
          # belong to no link; networkd adds them with this one and, managing foreign
          # rules, would delete any it didn't make, so they are here and not in
          # cluster-egress@<app>.
          routingPolicyRules = egressRules ++ egress6Rules;
          linkConfig = {
            RequiredForOnline = "no";
            MTUBytes = toString trunkMtu;
          };
        };

        # Control VLAN — cluster/DB traffic.
        "20-control" = {
          matchConfig.Name = ctrlIf;
          address = [ "${node.controlIp}/24" ];
          networkConfig.IPv4Forwarding = true;
          linkConfig = {
            RequiredForOnline = "no";
            MTUBytes = toString vl.control.mtu;
          };
        };

        # Storage VLAN — JuiceFS<->S3 + DB base-backup/SST.
        "20-storage" = {
          matchConfig.Name = stgIf;
          address = [ "${node.storageIp}/24" ];
          linkConfig = {
            RequiredForOnline = "no";
            MTUBytes = toString vl.storage.mtu;
          };
        };

        # App VLAN — transit /24 + static routes to other nodes' container subnets.
        "20-app" = {
          matchConfig.Name = appIf;
          address = [ appTransitCidr ];
          networkConfig = {
            IPv4Forwarding = true;
            IPv4ReversePathFilter = "no"; # cross-node container traffic is multi-source
          };
          routes = containerRoutes;
          linkConfig = {
            RequiredForOnline = "no";
            MTUBytes = toString vl.app.mtu;
          };
        };

        # br-app — container gateway + BUILT-IN DHCP server for local containers.
        "40-br-app" = {
          matchConfig.Name = "br-app";
          # And the host's ULA, the IPv6 default route of an app with a reserved IPv6
          # address (network.publicIPv6), when any app has one: on every node.
          address = [
            (net.appBridgeCidr node)
          ]
          ++ lib.optional (egress6Apps != [ ]) "${ulaGw}/64";
          networkConfig = {
            ConfigureWithoutCarrier = true;
            DHCPServer = true;
            IPv4Forwarding = true;
            IPv4ReversePathFilter = "no";
          }
          // lib.optionalAttrs (egress6Apps != [ ]) {
            IPv6Forwarding = true;
            # The containers' addresses are static, and no container is a router.
            IPv6AcceptRA = false;
            IPv6SendRA = false;
          };
          dhcpServerConfig = {
            PoolOffset = node.appDhcpPoolOffset;
            PoolSize = node.appDhcpPoolSize;
            EmitDNS = true;
            DNS = [ node.appBridgeIp ]; # host resolved stub (below)
            EmitRouter = true;
          };
          linkConfig.RequiredForOnline = "no";
        };

        # A tagged reserved egress block's VLAN: no address of its own. The holder link
        # of the app running here is an ipvlan slave of it (cluster-egress@<app>).
      }
      // lib.listToAttrs (
        map (
          i:
          lib.nameValuePair "25-${i}" {
            matchConfig.Name = i;
            networkConfig.LinkLocalAddressing = "no";
            linkConfig = {
              RequiredForOnline = "no";
              MTUBytes = "1500";
            };
          }
        ) egressVlanIfs
      )
      // {
        # nspawn veth host-ends -> enslave to br-app.
        "50-veth" = {
          matchConfig.Name = "ve-*";
          networkConfig.Bridge = "br-app";
          linkConfig.RequiredForOnline = "no";
        };

        # The br-app veth of an app in a peerAccess flow, vp-<iid> (lib/net.nix
        # appPeerPort): named by this repo, not by nspawn, so the ruleset can name it.
        # nspawn creates it (lib/mk-app-container.nix) but does not bridge it.
        "52-veth-peer" = {
          matchConfig.Name = "vp-*";
          networkConfig = {
            Bridge = "br-app";
            LinkLocalAddressing = "no";
          };
          linkConfig.RequiredForOnline = "no";
        };
      };
    };

    # Ordered before every unit that binds the control VLAN address (lib/net.nix
    # controlBoundUnit): Nomad. network-online.target means br-wan here
    # (modules/cluster-common.nix), and the control VLAN is RequiredForOnline=no
    # without ConfigureWithoutCarrier, so its address arrives only once the vRack
    # trunk has carrier, which can be seconds after br-wan is routable (the trunk
    # comes up in stage 2, and many NICs reset when their MTU is set).
    # Nomad exits at once on an address it can't bind, and the nixpkgs unit allows 3
    # starts in 10 s, so without this a late VLAN left Nomad failed until someone
    # restarted it. Never fails: a VLAN that is down for longer is a different problem,
    # and the bound units retry (controlBoundUnit has no start limit) until it is back
    # (`control-vlan-late-nomad-waits` in checks.control-plane-failure).
    systemd.services.control-vlan-ready = {
      description = "Wait for the control VLAN address";
      wantedBy = [ "multi-user.target" ];
      after = [ "systemd-networkd.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      path = [
        pkgs.iproute2
        pkgs.gnugrep
        pkgs.coreutils
      ];
      script = ''
        for _ in $(seq 60); do
          ip -4 -o addr show dev ${ctrlIf} 2>/dev/null | grep -qF ' ${node.controlIp}/' && exit 0
          sleep 0.5
        done
        echo "control-vlan-ready: no ${node.controlIp} on ${ctrlIf} after 30s; bound services will retry" >&2
      '';
    };

    # What the host keeps for itself on the containers' WAN link (wanReserveScript
    # above). container@ is ordered after it, and won't start unless it succeeded
    # (lib/mk-app-container.nix).
    systemd.services.wan-reserve = {
      description = "Hold the host's own addresses back from the containers' WAN link";
      wantedBy = [
        "multi-user.target"
        "sys-subsystem-net-devices-br\\x2dwan.device"
      ];
      bindsTo = [ "sys-subsystem-net-devices-br\\x2dwan.device" ];
      after = [
        "sys-subsystem-net-devices-br\\x2dwan.device"
        "systemd-networkd.service"
      ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      path = [
        pkgs.iproute2
        pkgs.gnugrep
        pkgs.gawk
        pkgs.coreutils
      ];
      script = wanReserveScript;
    };

    # Host resolver reachable by containers on br-app (DHCP hands out node.appBridgeIp).
    # No LLMNR or mDNS: both answered on every internal address, which an attacker on
    # the VLAN enumerated [RAN, design Appendix O], and nothing here resolves names
    # that way.
    services.resolved = {
      enable = true;
      settings.Resolve = {
        DNSStubListenerExtra = node.appBridgeIp;
        LLMNR = "no";
        MulticastDNS = "no";
      };
    };

    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 1;
      # A VLAN that drops jumbo frames without saying so (D25): TCP notices the
      # retransmissions and probes down to a size that passes, instead of hanging
      # (`blackhole-tcp-recovers` in checks.jumbo-mtu). 1 = only once a blackhole is
      # suspected, so a healthy 9000-byte path keeps its full segment size.
      "net.ipv4.tcp_mtu_probing" = 1;
    }
    # The host routes the IPv6 of an app with a reserved IPv6 address (br-app to its
    # holder link or br-wan), which takes forwarding on the whole: the kernel forwards
    # IPv6 by net.ipv6.conf.all.forwarding, not by the link a packet came in on.
    // lib.optionalAttrs (egress6Apps != [ ]) { "net.ipv6.conf.all.forwarding" = 1; };

    # nftables is authoritative; disable the scripted firewall.
    networking.firewall.enable = false;
    networking.nftables = {
      enable = true;
      inherit ruleset;
    };
    # The same text, for a mutant that must remove one rule from it (flake.nix,
    # `no-skuid-rule`): an option's own value can't be read back to edit it.
    system.build.clusterNftablesRuleset = ruleset;
    # The bridge table alone, which mutant `no-bridge-guard` removes from that text.
    system.build.clusterNftablesBridgeGuard = bridgeGuard;
    # wan-reserve's script, for the mutants that take one of its lines out.
    system.build.clusterWanReserveScript = wanReserveScript;
  }

  # The reserved egress addresses' holders (egressClaimScript above).
  {
    systemd.services =
      lib.listToAttrs (
        map (
          n:
          lib.nameValuePair "cluster-egress@${n}" {
            description = "Hold ${addrOf n}, ${n}'s reserved egress address, while it runs here";
            # Started with the container and stopped with it, wherever Nomad starts it.
            # Not before it: the app starts at once and egresses from the node's own
            # address for the seconds the claim takes (or for as long as another node
            # still answers for the address), rather than waiting on it.
            wantedBy = [ "container@${n}.service" ];
            partOf = [ "container@${n}.service" ];
            after = [
              "container@${n}.service"
              "systemd-networkd.service"
            ];
            path = [
              pkgs.iproute2
              pkgs.iputils
              pkgs.gnugrep
              pkgs.coreutils
            ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              # 20 tries of about 6 s: the time a node that still holds it has to let go.
              TimeoutStartSec = 300;
              ExecStop = pkgs.writeShellScript "cluster-egress-release-${n}" (egressReleaseScript n);
            };
            script = egressClaimScript n;
          }
        ) placedEgressApps
      )
      // lib.listToAttrs (
        map (
          n:
          lib.nameValuePair "cluster-egress6@${n}" {
            description = "Hold ${addr6Of n}, ${n}'s reserved IPv6 address, while it runs here";
            # As cluster-egress@<app>.
            wantedBy = [ "container@${n}.service" ];
            partOf = [ "container@${n}.service" ];
            after = [
              "container@${n}.service"
              "systemd-networkd.service"
            ];
            path = [
              pkgs.iproute2
              pkgs.iputils
              pkgs.gnugrep
              pkgs.coreutils
            ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              TimeoutStartSec = 300;
              ExecStop = pkgs.writeShellScript "cluster-egress6-release-${n}" (egress6ReleaseScript n);
            };
            script = egress6ClaimScript n;
          }
        ) placedEgress6Apps
      )
      // lib.optionalAttrs (placedEgressApps != [ ] || placedEgress6Apps != [ ]) {
        # A container that was already running when its app got an address, or a new
        # one (a deploy changed it), takes it now and not at its next start. Restarted
        # by any deploy that changes the apps' addresses, since they are in its script.
        cluster-egress-sync = {
          description = "Hold the reserved egress address of every app already running here";
          wantedBy = [ "multi-user.target" ];
          after = [ "systemd-networkd.service" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          path = [ config.systemd.package ];
          script = lines (
            map (n: ''
              # ${n}: ${addrOf n}
              if systemctl is-active --quiet container@${n}.service; then
                systemctl start --no-block cluster-egress@${n}.service
              fi
            '') placedEgressApps
            ++ map (n: ''
              # ${n}: ${addr6Of n}
              if systemctl is-active --quiet container@${n}.service; then
                systemctl start --no-block cluster-egress6@${n}.service
              fi
            '') placedEgress6Apps
          );
        };
      };
  }
  ];
}
