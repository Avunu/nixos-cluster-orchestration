# lib/net.nix — pure networking/topology helper functions (nixos-router style).
#
# These take the topology attrset (mkCluster's `topology`) and/or plain lists
# and return derived values used by the networking, etcd, DB and Nomad modules.
# No `pkgs`; only `lib`.
{ lib }:
let
  inherit (lib)
    concatStringsSep
    concatMapStringsSep
    mapAttrsToList
    attrValues
    attrNames
    ;
in
rec {
  # Render a list of strings as the *body* of an nftables anonymous set, so it
  # can be used as:  iifname { ${nftSet ifs} }   =>   iifname { "br-app", "wg-ctrl" }
  nftSet = items: concatMapStringsSep ", " (i: ''"${i}"'') items;

  # kernel 8021q VLAN sub-interface naming: <parent>.<vid>
  vlanChild = parent: vid: "${parent}.${toString vid}";

  # Node helpers ---------------------------------------------------------------
  nodeNames = topology: attrNames topology.nodes;
  nodeList = topology: attrValues topology.nodes;

  # Map over nodes producing a list: f name node -> x
  mapNodesToList = topology: f: mapAttrsToList f topology.nodes;

  # Control-VLAN IPs of every node (for gossip peers, DB replication, etc.).
  controlIps = topology: map (n: n.controlIp) (nodeList topology);

  # ── Role membership by tag ──────────────────────────────────────────────────
  # Cluster roles live in `topology.nodes.<n>.tags` (see docs/reference/topology.md).
  # Everything quorum- or singleton-shaped derives from these, so adding a
  # client-only or storage-only node is a data change rather than a code change.
  #
  # This replaces `head (attrNames topology.nodes)`, which made whichever node
  # sorted first the leader — invisibly, and wrongly the moment a node was
  # renamed or one sorting before it was added.
  taggedNames = topology: tag: lib.filter (n: hasTag tag topology.nodes.${n}) (nodeNames topology);
  taggedNodes = topology: tag: lib.filter (hasTag tag) (nodeList topology);
  hasTag = tag: node: builtins.elem tag (node.tags or [ ]);

  # ── The control mesh (modules/mesh-control-core.nix) ──────────────────────
  # Every service but Nomad listens on a WireGuard interface carried over the
  # control VLAN (design D1): a machine on the VLAN reaches nothing there without
  # a key a node lists. Nomad stays on the VLAN under its own mTLS, so the two are
  # separate failure domains.
  #
  # The interface's name, in one place. Nothing outside this file spells it: the
  # ruleset's weak-host rule, the netdev, the readiness unit and the tests all read
  # it from here, so renaming the interface (say, to `wg0`) is this one line. It
  # has no other effect.
  meshIf = "wg-ctrl";
  meshDefaultPort = 51820;
  # What WireGuard adds to a packet at most: 40 (IPv6 header) + 8 (UDP) + 32. The
  # mesh runs over IPv4 (60), so a mesh MTU of the VLAN's minus this always fits.
  meshOverhead = 80;
  meshPrefix = 24;
  meshPort = topology: topology.mesh.port or meshDefaultPort;
  # The generator of the preshared key of the link between two nodes
  # (modules/mesh-control.nix): one per pair, the same name from either end.
  meshPskGenerator =
    a: b:
    let
      s = lib.sort lib.lessThan [
        a
        b
      ];
    in
    "wg-ctrl-psk-${lib.elemAt s 0}-${lib.elemAt s 1}";
  # The default follows the control VLAN: 8920 at 9000, 1420 at 1500 (D25).
  meshMtu = topology: topology.mesh.mtu or (topology.vlans.control.mtu - meshOverhead);
  # <first three octets of mesh.subnet>.<index>. The subnet is asserted to be a /24
  # (modules/mesh-control-core.nix), and the index 1 to 254.
  meshIp =
    topology: node:
    let
      octets = lib.take 3 (lib.splitString "." (lib.head (lib.splitString "/" topology.mesh.subnet)));
    in
    concatStringsSep "." (octets ++ [ (toString node.index) ]);

  # The TCP ports a node serves on the mesh, by role. Appendix E of the design:
  # every node its exporters, its log shipper, its app state, and its Loki, Prometheus
  # and Alertmanager gossip (each node runs the whole of monitoring);
  # and its member of the JuiceFS metadata database (PostgreSQL and Patroni's API);
  # `etcd` etcd. The host firewall accepts exactly these on the mesh interface, and
  # nothing of them anywhere else.
  meshPortsFor =
    node:
    [
      nodeExporterPort
      smartctlExporterPort
      vectorMetricsPort
      statePort
      lokiPort
      prometheusPort
      alertmanagerClusterPort
      jfsPgPort
      patroniPort
    ]
    ++ lib.optionals (hasTag "etcd" node) [
      etcdClientPort
      etcdPeerPort
    ];

  # A unit that binds a mesh address, or talks to one at start: ordered after the
  # address exists, and retrying for as long as it takes. A node whose mesh key is
  # missing boots anyway (wg-ctrl-ready never fails), and these units then retry
  # every few seconds instead of hitting systemd's start limit and staying failed
  # once the key is repaired. Merge it into `systemd.services.<unit>`.
  meshBoundUnit = {
    after = [ "${meshIf}-ready.service" ];
    wants = [ "${meshIf}-ready.service" ];
    # Defaults, so a unit's own (Vector's 5 starts in 10s) still wins: at one start
    # every 5s, that limit is never reached either.
    unitConfig.StartLimitIntervalSec = lib.mkDefault 0;
    serviceConfig.RestartSec = lib.mkDefault 5;
  };

  # A unit that binds the node's control VLAN address (Nomad: bind_addr = controlIp):
  # ordered after the address exists (control-vlan-ready, modules/overlay-network.nix),
  # and retrying for as long as it takes once that gives up. The same shape as
  # meshBoundUnit, at a priority above a plain definition, because the nixpkgs Nomad
  # unit sets StartLimitIntervalSec = 10, StartLimitBurst = 3 and RestartSec = 2 at
  # normal priority: with those, a control address 6 s late left Nomad failed for
  # good. Merge it into `systemd.services.<unit>`.
  controlVlanReady = "control-vlan-ready.service";
  controlBoundUnit = {
    after = [ controlVlanReady ];
    wants = [ controlVlanReady ];
    unitConfig.StartLimitIntervalSec = lib.mkOverride 90 0;
    serviceConfig.RestartSec = lib.mkOverride 90 5;
  };

  # The app VLAN's transit address of a node: its uplink there. Each node's
  # containers live behind it (modules/overlay-network.nix).
  appTransitIp = node: "10.20.0.${toString node.index}";

  # ── JuiceFS metadata ────────────────────────────────────────────────────────
  # One PostgreSQL cluster with a member on every node, led by Patroni
  # (modules/storage-juicefs-pg.nix). `jfsPgPort` is each member, on the mesh;
  # `patroniPort` is its Patroni, which says whether that member is the primary. A
  # JuiceFS client asks neither: it asks its own node's loopback
  # (lib/juicefs.nix metaHost:metaPort), where HAProxy passes it to the primary.
  jfsPgPort = 5433;
  patroniPort = 8008;

  # ── etcd ────────────────────────────────────────────────────────────────────
  # http, on the mesh: WireGuard authenticates the machine (D1), and etcd has no
  # per-client authorization worth adding on top. Peers and clients both.
  etcdScheme = "http";
  etcdPeerPort = 2380;
  etcdClientPort = 2379;
  etcdMembers = topology: taggedNames topology "etcd";
  etcdPeerUrl = topology: node: "${etcdScheme}://${meshIp topology node}:${toString etcdPeerPort}";
  etcdClientUrl =
    topology: node: "${etcdScheme}://${meshIp topology node}:${toString etcdClientPort}";
  etcdInitialCluster =
    topology:
    map (name: "${name}=${etcdPeerUrl topology topology.nodes.${name}}") (etcdMembers topology);
  etcdClientUrls =
    topology: map (name: etcdClientUrl topology topology.nodes.${name}) (etcdMembers topology);

  # ── Nomad ───────────────────────────────────────────────────────────────────
  nomadServerPort = 4647; # RPC
  nomadHttpPort = 4646;
  # bootstrap_expect = number of raft voters, i.e. nodes tagged nomad-server.
  serverCount = topology: builtins.length (taggedNames topology "nomad-server");

  # One machine's name, for what needs any one evaluation and not a place to run:
  # the app catalogue (the same on every node) and the shared vars (one value for all
  # of them). A Nomad server, because the servers declare every shared generator
  # (`nomad-acl` is on no worker). The first by name; nothing runs there for being it.
  referenceNode =
    topology:
    let
      servers = taggedNames topology "nomad-server";
    in
    if servers == [ ] then throw "topology: no node is tagged nomad-server" else lib.head servers;

  # The local agent's API address. NOT 127.0.0.1: modules/cluster-common.nix
  # sets `bind_addr = node.controlIp`, so Nomad listens ONLY on the control
  # VLAN and every loopback client gets "connection refused".
  #
  # That mismatch was silent in three different ways at once — nomad-bootstrap
  # burned its full 5-minute leadership wait then failed, jfs-nomad-meta
  # retried forever, and nomad-fence hit its `|| exit 0` fail-safe and simply
  # stopped fencing. Deriving the address in one place is what stops a fourth.
  #
  # https, by address: every agent certificate carries IP:<controlIp> for exactly
  # this (lib/nomad-pki.nix), and every caller presents a client certificate.
  nomadAddr = node: "https://${node.controlIp}:${toString nomadHttpPort}";

  # ── App state ───────────────────────────────────────────────────────────────
  # Where each node answers its peers about the app state it holds, and sends it
  # (modules/app-state.nix). On the mesh, like everything but Nomad.
  statePort = 8731;

  # ── Binary cache ────────────────────────────────────────────────────────────
  # modules/kinds/niks3.nix. `cachePort` is each node's own loopback, where Nix asks;
  # `cacheMeshPort` is where a node passes requests on to the cache when the cache is
  # one of its containers; `cacheGuestPort` is the caches' nginx, in that container.
  cachePort = 8732;
  cacheMeshPort = 8733;
  cacheGuestPort = 8080;

  # ── Observability ───────────────────────────────────────────────────────────
  # Named here rather than in the modules because the exporter port is bound by
  # the per-node half (modules/monitoring.nix) and scraped by the singleton half
  # (modules/monitoring-server.nix); they must not drift apart.
  nodeExporterPort = 9100;
  smartctlExporterPort = 9633;
  prometheusPort = 9090;
  # Loki on every node (modules/logging-server.nix), pushed to by every
  # node's Vector (modules/logging.nix), which exposes its own health here.
  lokiPort = 3100;
  vectorMetricsPort = 9598;
  # Alertmanager's gossip between the nodes' instances (modules/alerting.nix), TCP and
  # UDP: what makes N of them send one email.
  alertmanagerClusterPort = 9094;

  # ── Galera (per-client MariaDB) ─────────────────────────────────────────────
  # gcomm connection string from a list of member IPs.
  gcomm = memberIps: "gcomm://${concatStringsSep "," memberIps}";

  # ── Convenience: the /24 gateway + CIDR for a node's container bridge. ──────
  appBridgeCidr = node: "${node.appBridgeIp}/24";

  # ── Container IPv6 (GUA from the node's prefix) ─────────────────────────────
  # Each container takes an address on the WAN segment, statically, from the node's
  # routed prefix: OVH sends no RAs there, so SLAAC is not an option. The interface
  # identifier is DERIVED from the app name rather than assigned by hand — the
  # address is never referenced by anything (the tunnel route is a socket path),
  # so it only has to be unique on the segment, and deriving it keeps the "no IP
  # registry" property that dropping static IPv4 just won.
  #
  # 16 bits keeps it legible in logs (2001:db8:0:1::a3f1). Uniqueness is
  # asserted at eval time by guaAssertions rather than trusted.
  gua6Iid = name: lib.substring 0 4 (builtins.hashString "sha256" name);
  gua6 = node: name: "${node.public6Prefix}::${gua6Iid name}";

  # ── Container identity on the host's bridges (design 1.12, Appendix E) ─────
  # A container holds CAP_NET_ADMIN in its own namespace, so it can change its IP
  # and MAC at will, but not which host-side veth its frames arrive on. The host's
  # firewall therefore names containers on br-app by that veth: the "bridge port".
  #
  # WAN side: not a bridge port at all. Each container has an ipvlan slave of br-wan
  # (L2 mode), which nspawn creates and names iv-br-wan inside the container, so the
  # name is the same in every container. Every slave has br-wan's MAC, which is the WAN
  # NIC's: a provider that answers only the server's own MAC (OVH's gateway does) then
  # answers the containers too, where a bridged veth with a MAC of its own got no
  # neighbour advert from the gateway and no IPv6 at all (lib/mk-app-container.nix).
  appWanIf = "iv-br-wan";
  # Its link-local address: fixed per app, and the same identifier as its GUA, so
  # fe80::a3f1 beside 2001:db8:0:1::a3f1. The kernel would otherwise make one from
  # the slave's MAC, which is br-wan's, and so the host's own link-local address.
  # Unique on the node because the identifiers are (guaAssertions), and never ::0 or
  # ::1 for the same reason.
  appWanLinkLocal = name: "fe80::${gua6Iid name}";
  # br-app, for an app in no peerAccess relation: nspawn's own veth, vb-<name>.
  # nspawn shortens a name that doesn't fit, unpredictably (`probe-longer-name`
  # became `vb-probe-lo_Dxt` [RAN, design 1.12]), so this is the identity only up to
  # 12 characters, which modules/app-container.nix asserts for an app that needs it.
  appBridgePort = name: "vb-${name}";
  # br-app, for an app that is a peerAccess source or target: a veth this repo names,
  # vp-<iid>, always 7 characters, whatever the app's name (design D23). It REPLACES
  # nspawn's vb-<name> for that app: the container's eth0 is its far end
  # (lib/mk-app-container.nix), because a second link on the same segment would never
  # carry the traffic (the kernel routes by destination, and the subnet is eth0's).
  appPeerPort = name: "vp-${gua6Iid name}";
  # The apps whose br-app port is vp-<iid>: every peerAccess source and every app one
  # names. `apps` is <name> -> { peerAccess; ... } (clusterApps.<n>.network).
  peerAppNames =
    apps:
    let
      sources = lib.filter (n: apps.${n}.peerAccess != [ ]) (attrNames apps);
      targets = lib.concatMap (n: map (p: p.app) apps.${n}.peerAccess) (attrNames apps);
    in
    lib.unique (sources ++ targets);
  appPortFor =
    apps: name: if builtins.elem name (peerAppNames apps) then appPeerPort name else appBridgePort name;
  # What the host's bridge stamps on a declared app's frames (meta mark), by its
  # place among ALL the app names, sorted: every node declares every app, so the
  # same app has the same mark everywhere, which is what a cross-node rule needs.
  appMarkBase = 256;
  appMark = apps: name: appMarkBase + lib.lists.findFirstIndex (n: n == name) 0 (attrNames apps);
  # A frame routed in from another node to a declared peer port, on its way to the
  # bridge: the bridge's output chain lets it reach only that port's declared target.
  # Above every app mark (asserted in modules/overlay-network.nix).
  peerInMark = 65536;
  # A connection forwarded in to an app's ingressPorts (DNAT on its egress holder
  # link): the bridge's output chain lets it reach only that app's own port.
  ingressInMark = 65537;
  # Host number h in a node's app subnet (a /24, as appBridgeCidr says).
  appHostIp =
    node: h:
    lib.concatStringsSep "." (lib.take 3 (lib.splitString "." node.appBridgeIp) ++ [ (toString h) ]);

  # ── user namespaces (clusterApps.<name>.userNamespace) ──────────────────────
  # The host ids an app's container has as its 0 and up: a range of its own, from the
  # app's name, so that it is the same on every node (what the app writes in its scratch
  # dataset is owned by them). 1024 ranges of 2^20 ids, from 2^29: below 2^31, and above
  # every account, DynamicUser and subordinate range NixOS hands out.
  userNsIdCount = 1048576;
  userNsSlot = name: lib.mod (lib.fromHexString (gua6Iid name)) 1024;
  userNsIdBase = slot: 536870912 + slot * userNsIdCount;

  # ::0 is the Subnet-Router anycast address (RFC 4291 2.6.1) and ::1 is the
  # host itself, so neither may be handed to a container.
  gua6Reserved = [
    "0000"
    "0001"
  ];

  # The elements that occur more than once in a list, once each. (Not
  # `subtractLists (unique xs) xs`, which removes every occurrence and so is always
  # empty: guaAssertions read it that way, and refused no collision.)
  duplicates = xs: lib.unique (lib.filter (x: lib.count (y: y == x) xs > 1) xs);

  # Collision and reserved-address checks over one node's app set.
  guaAssertions =
    appNames:
    let
      iids = map gua6Iid appNames;
      dupes = duplicates iids;
      clashing = lib.filter (n: builtins.elem (gua6Iid n) gua6Reserved) appNames;
    in
    [
      {
        assertion = dupes == [ ];
        message =
          "clusterApps: derived IPv6 interface identifiers collide (${concatStringsSep ", " dupes})."
          + " Rename one of the apps, or widen gua6Iid in lib/net.nix.";
      }
      {
        assertion = clashing == [ ];
        message =
          "clusterApps: ${concatStringsSep ", " clashing} derive a reserved IPv6 identifier"
          + " (::0 is Subnet-Router anycast, ::1 is the host). Rename the app.";
      }
    ];

  # IPv4 arithmetic ------------------------------------------------------------
  # Enough to check address plans at eval time: an address as an integer, a
  # CIDR as its [first, last] integer range.
  ip4ToInt = ip: lib.foldl' (acc: o: acc * 256 + lib.toInt o) 0 (lib.splitString "." ip);
  cidrPrefix = cidr: lib.toInt (lib.last (lib.splitString "/" cidr));
  cidrRange =
    cidr:
    let
      base = ip4ToInt (lib.head (lib.splitString "/" cidr));
      size = lib.foldl' (acc: _: acc * 2) 1 (lib.range 1 (32 - cidrPrefix cidr));
      first = base - lib.mod base size;
    in
    [
      first
      (first + size - 1)
    ];
  cidrContains =
    cidr: ip:
    let
      r = cidrRange cidr;
      x = ip4ToInt ip;
    in
    x >= lib.head r && x <= lib.last r;
  cidrsOverlap =
    a: b:
    let
      ra = cidrRange a;
      rb = cidrRange b;
    in
    lib.head ra <= lib.last rb && lib.head rb <= lib.last ra;
  # Whether a string is a dotted-quad IPv4 address (no leading zeros, every octet
  # 0 to 255), and a CIDR one with a prefix from 0 to 32. What the egress
  # assertions check before any arithmetic above, which would throw on garbage.
  ip4Valid =
    s:
    builtins.isString s
    && (
      let
        m = builtins.match "(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})" s;
      in
      m != null && lib.all (o: lib.toInt o <= 255) m
    );
  cidr4Valid =
    s:
    builtins.isString s
    && (
      let
        parts = lib.splitString "/" s;
        m = builtins.match "(0|[1-9][0-9]?)" (lib.last parts);
      in
      builtins.length parts == 2
      && ip4Valid (lib.head parts)
      && m != null
      && lib.toInt (lib.last parts) <= 32
    );
  int4ToIp =
    x:
    concatStringsSep "." (
      map (s: toString (lib.mod (x / s) 256)) [
        16777216
        65536
        256
        1
      ]
    );

  # IPv6 arithmetic ------------------------------------------------------------
  # An address as its eight 16-bit groups, or null when it isn't one: hex groups of
  # one to four digits, at most one `::`. No embedded IPv4 and no zone, which no
  # address plan here needs. What the IPv6 egress assertions check before comparing.
  ip6Groups =
    s:
    let
      halves = lib.splitString "::" s;
      groupsOf = str: if str == "" then [ ] else lib.splitString ":" str;
      left = groupsOf (lib.head halves);
      right = if builtins.length halves == 2 then groupsOf (lib.last halves) else [ ];
      given = left ++ right;
      n = builtins.length given;
      hexOk = g: builtins.match "[0-9a-fA-F]{1,4}" g != null;
      full =
        if builtins.length halves == 1 then
          (if n == 8 then given else null)
        else if n <= 7 then
          left ++ lib.genList (_: "0") (8 - n) ++ right
        else
          null;
    in
    if !(builtins.isString s) then
      null
    else if builtins.length halves > 2 || full == null || !(lib.all hexOk given) then
      null
    else
      map lib.fromHexString full;
  ip6Valid = s: builtins.isString s && ip6Groups s != null;
  cidr6Valid =
    s:
    builtins.isString s
    && (
      let
        parts = lib.splitString "/" s;
        m = builtins.match "(0|[1-9][0-9]{0,2})" (lib.last parts);
      in
      builtins.length parts == 2
      && ip6Valid (lib.head parts)
      && m != null
      && lib.toInt (lib.last parts) <= 128
    );
  # An address's groups with every bit past the first p cleared.
  ip6Masked =
    p: g:
    lib.genList (
      i:
      let
        bits = lib.max 0 (lib.min 16 (p - 16 * i));
        unit = lib.foldl' (acc: _: acc * 2) 1 (lib.range 1 (16 - bits));
      in
      builtins.elemAt g i / unit * unit
    ) 8;
  cidr6Groups = cidr: ip6Groups (lib.head (lib.splitString "/" cidr));
  cidr6Contains =
    cidr: ip:
    ip6Masked (cidrPrefix cidr) (cidr6Groups cidr) == ip6Masked (cidrPrefix cidr) (ip6Groups ip);
  # Whether every bit past the prefix is zero, as a block's own address is.
  cidr6IsNetwork = cidr: ip6Masked (cidrPrefix cidr) (cidr6Groups cidr) == cidr6Groups cidr;
  cidrs6Overlap =
    a: b:
    let
      p = lib.min (cidrPrefix a) (cidrPrefix b);
    in
    ip6Masked p (cidr6Groups a) == ip6Masked p (cidr6Groups b);
  # A block of either family: an IPv6 one has colons.
  isCidr6 = cidr: builtins.isString cidr && lib.hasInfix ":" cidr;

  # ── Public addresses of an app's own (clusterApps.<n>.network.publicIPv4) ──
  # The blocks they come from. `egressBlocks` is the name this had before the addresses
  # took inbound ports too; still read, with a warning (modules/overlay-network.nix).
  publicBlocks = topology: (topology.egressBlocks or { }) // (topology.publicBlocks or { });
  # What an app opens to the internet, by protocol, as nftables set elements: [ ] for a
  # protocol it opens nothing of.
  ingressSets =
    a:
    lib.filterAttrs (_: xs: xs != [ ]) {
      tcp = map toString (lib.unique (a.ingressPorts or [ ]));
      udp =
        map toString (lib.unique (a.ingressUDPPorts or [ ]))
        ++ map (r: "${toString r.from}-${toString r.to}") (a.ingressUDPPortRanges or [ ]);
    };
  hasIngress = a: ingressSets a != { };
  #
  # The names below keep `egress`: they are the names of links, tables and units on the
  # running nodes, and a node that renamed one would drop the address to do it.
  #
  # An app with one leaves for the internet over IPv4 from that address, wherever
  # Nomad puts it: an address from a public block the provider routes to the vRack
  # (topology.publicBlocks), held by whichever node runs the app
  # (modules/overlay-network.nix).
  #
  # The host's link that holds the address while the app runs here: an ipvlan slave
  # of the block's interface, which networkd doesn't manage, so a networkd restart
  # leaves it and its routes alone. Named by the app's interface identifier, so it is
  # always 7 characters, and unique per app (guaAssertions).
  egressIf = name: "eg-${gua6Iid name}";
  # The routing table its default route goes in: the app's own, from the same
  # identifier, so it never moves when another app is added (an index would), and
  # clear of the kernel's reserved tables (253 to 255).
  egressTable = name: 70000 + lib.fromHexString (gua6Iid name);
  # The first of the policy rules, three per app (modules/overlay-network.nix).
  # Below main's 32766, and clear of anything else on the host, which has none.
  egressRulePriority = 7000;
  # A block's interface: the trunk itself when its traffic arrives untagged, or a
  # VLAN on it.
  egressParent =
    node: block:
    if (block.vlan or null) == null then
      node.vrackInterface
    else
      vlanChild node.vrackInterface block.vlan;

  # ── Reserved IPv6 addresses (clusterApps.<n>.network.publicIPv6) ──────────
  # The same for IPv6: an address from an IPv6 block on the vRack segment, held by
  # whichever node runs the app, on a holder link of its own, since the two
  # addresses are claimed and released apart. Its routes go in the same table number
  # as the IPv4 address's: each family has its own tables.
  egress6If = name: "e6-${gua6Iid name}";
  # The container's address on br-app, through which the host routes the IPv6 of an
  # app with one of these (its WAN link's GUA depends on the node). A ULA /64 per
  # node, taken from that node's app bridge address as its app subnet is: 10.20.1.1
  # gives fd00:a14:1:0::/64. It never leaves the node: the host translates it to the
  # reserved address, or masquerades it behind its own. The interface identifier is
  # the app's (gua6Iid), so it is unique on the node and never ::0 or ::1
  # (guaAssertions). ::1 is the host's.
  appUla6Prefix =
    node:
    let
      o = map lib.toInt (lib.splitString "." node.appBridgeIp);
      hex = x: lib.toLower (lib.toHexString x);
    in
    "fd00:${hex (builtins.elemAt o 0 * 256 + builtins.elemAt o 1)}:${hex (builtins.elemAt o 2)}:0";
  appUla6Cidr = node: "${appUla6Prefix node}::/64";
  appUla6Gw = node: "${appUla6Prefix node}::1";
  appUla6 = node: name: "${appUla6Prefix node}::${gua6Iid name}";
}
