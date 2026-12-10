# Eval-level check for the container/tunnel wiring (lib/mk-app-container.nix,
# modules/app-container.nix, modules/overlay-network.nix).
#
# Deliberately NOT a VM test: it asserts what this repo *generates*, and building
# a real app container would drag in a full WordPress/PHP or ERPNext closure for
# no extra confidence. The payload flakes carry the runtime tests; what can
# regress here is the wiring, and every property below was a bug at some point
# during the tunnel refactor.
#
# Run: nix build .#checks.<system>.container-tunnel
{
  pkgs,
  lib,
  topology,
  clusterLib,
  secretsModule,
  appContainerModule,
  overlayNetworkModule,
}:
let
  node = topology.nodes.node1;

  # A stand-in payload: the wiring under test is indifferent to what runs inside,
  # and a stub keeps this an evaluation rather than a distro build.
  stubApp = {
    systemd.services.stub.script = "sleep infinity";
  };

  # A function of the node, for the one check that needs it without a gateway MAC.
  sysFor =
    node:
    lib.nixosSystem {
      system = pkgs.stdenv.hostPlatform.system;
      specialArgs = {
        inherit topology clusterLib node;
        nodeName = "node1";
      };
      modules = [
        # modules/secrets.nix supplies cluster.secrets.*, which the secret bind mounts
        # resolve through.
        secretsModule
        appContainerModule
        overlayNetworkModule
        {
          boot.loader.grub.devices = [ "/dev/null" ];
          fileSystems."/" = {
            device = "/dev/null";
            fsType = "ext4";
          };
          system.stateVersion = topology.stateVersion;
          # Normally supplied by mkCluster; this fixture builds a bare nixosSystem.
          cluster.secrets = {
            machine = "node1";
            # A string: see tests/fixtures/default.nix.
            directory = toString ../.;
            masterIdentities = import ./fixtures/master-identities.nix;
          };

          # A stand-in generator. Nothing is actually generated in a test fixture,
          # so every `.path` here resolves to the "/no-such-path" sentinel — which
          # is exactly why the assertions below check the GUEST side (mount points,
          # credentialsFile) rather than host paths. What can regress in this file
          # is the wiring, and the wiring is guest-side.
          cluster.secrets.generators.probe = {
            files.cloudflared = { };
            files.token = { };
            script = "";
          };

          clusterApps.probe = {
            tier = "monolith";
            module = stubApp;
            secrets.token = {
              generator = "probe";
              file = "token";
            };
            tunnel = {
              id = "00000000-0000-4000-8000-000000000010";
              credentials = {
                generator = "probe";
                file = "cloudflared";
              };
              ingress."probe.example.com" = "unix:/run/probe/app.sock";
              socketGroups = [ "probe" ];
            };
          };
        }
      ];
    };

  sys = sysFor node;
  c = sys.config;
  inner = c.containers.probe.config;
  iid = clusterLib.net.gua6Iid "probe";
  # Written out here rather than asked of lib/net.nix: nspawn's name for an ipvlan
  # slave of br-wan, and fe80:: with the app's identifier.
  wanIf = "iv-br-wan";
  wanLinkLocal = "fe80::${iid}";
  wanNet = inner.systemd.network.networks."20-${wanIf}";
  unit = "cloudflared-tunnel-00000000-0000-4000-8000-000000000010";
  wanReserve = c.systemd.services.wan-reserve;

  ruleset = c.networking.nftables.ruleset;
  hasRule = s: lib.hasInfix s ruleset;
  appIf = "${node.vrackInterface}.${toString topology.vlans.app.id}";

  # The same node with a peerAccess flow added (container default-deny, design WS9):
  # a long-named source and its target. Its ports are 3306 and 3307, so nothing in
  # this ruleset says `dport 80` (the WAN check above reads the probe-only one).
  peerSys = sys.extendModules {
    modules = [
      {
        clusterApps.a-twenty-two-char-site = {
          module = stubApp;
          network.peerAccess = [
            {
              app = "peerdb";
              port = 3306;
            }
          ];
        };
        clusterApps.peerdb = {
          module = stubApp;
          network.peerAccess = [ ];
        };
        clusterApps.plainapp.module = stubApp;
      }
    ];
  };
  pc = peerSys.config;
  peerRuleset = pc.networking.nftables.ruleset;
  hasPeerRule = s: lib.hasInfix s peerRuleset;
  vp = clusterLib.net.appPeerPort;
  srcPort = vp "a-twenty-two-char-site";
  dbPort = vp "peerdb";
  srcMark = "0x${lib.toLower (lib.toHexString (clusterLib.net.appMark pc.cluster.appFirewall.apps "a-twenty-two-char-site"))}";

  checks = [
    # ── the connector lives in the container, against a socket ──────────────
    {
      name = "connector runs inside the container";
      ok = inner.services.cloudflared.enable;
    }
    {
      name = "route is a socket path, not an address";
      ok =
        inner.services.cloudflared.tunnels.${c.clusterApps.probe.tunnel.id}.ingress == {
          "probe.example.com" = "unix:/run/probe/app.sock";
        };
    }
    {
      name = "credentials come from the auto-appended tunnel secret";
      ok =
        inner.services.cloudflared.tunnels.${c.clusterApps.probe.tunnel.id}.credentialsFile
        == "/run/secrets/cloudflared";
    }
    {
      name = "credentials secret is bind-mounted into the container";
      ok = c.containers.probe.bindMounts ? "/run/secrets/cloudflared";
    }
    {
      name = "declared secrets are bind-mounted read-only";
      ok =
        (c.containers.probe.bindMounts ? "/run/secrets/token")
        && c.containers.probe.bindMounts."/run/secrets/token".isReadOnly
        && c.containers.probe.bindMounts."/run/secrets/cloudflared".isReadOnly;
    }
    {
      # The container must never hold a decryption key: sops-nix decrypts on the
      # HOST at activation and only the plaintext is bind-mounted in.
      name = "no secret machinery leaks into the container";
      ok = !(inner ? sops) || inner.sops.secrets == { };
    }
    {
      # From the container's own GUA, through no NAT: tunnel.edgeIPVersion's default,
      # which the nixpkgs module passes to cloudflared as TUNNEL_EDGE_IP_VERSION.
      name = "connector dials the edge over IPv6 by default";
      ok =
        c.clusterApps.probe.tunnel.edgeIPVersion == "6"
        && inner.services.cloudflared.tunnels.${c.clusterApps.probe.tunnel.id}.edgeIPVersion == "6"
        && inner.systemd.services.${unit}.environment.TUNNEL_EDGE_IP_VERSION == "6";
    }
    {
      name = "an app may send its tunnel over IPv4 instead";
      ok =
        let
          v4 =
            (sys.extendModules {
              modules = [ { clusterApps.probe.tunnel.edgeIPVersion = "4"; } ];
            }).config;
        in
        v4.containers.probe.config.systemd.services.${unit}.environment.TUNNEL_EDGE_IP_VERSION == "4";
    }
    {
      # tunnel.postQuantum: no classical fallback in the key exchange with the
      # edge, over QUIC and HTTP/2 alike (cloudflared 2026.5.0 and later). Off by
      # default, until a live tunnel has been checked with it; on, per app.
      name = "connector refuses a key exchange that is not post-quantum when the app says so, and only then";
      ok =
        let
          on =
            (sys.extendModules {
              modules = [ { clusterApps.probe.tunnel.postQuantum = true; } ];
            }).config;
        in
        !c.clusterApps.probe.tunnel.postQuantum
        && !(inner.systemd.services.${unit}.environment ? TUNNEL_POST_QUANTUM)
        && lib.versionAtLeast on.containers.probe.config.services.cloudflared.package.version "2026.5.0"
        && on.containers.probe.config.systemd.services.${unit}.environment.TUNNEL_POST_QUANTUM == "true";
    }
    {
      # cloudflared runs under DynamicUser, so without this it cannot open the
      # app's socket at all.
      name = "connector gets the app's group";
      ok = inner.systemd.services.${unit}.serviceConfig.SupplementaryGroups == [ "probe" ];
    }

    # ── no static addressing survives ───────────────────────────────────────
    {
      name = "container has no static IPv4";
      ok = c.containers.probe.localAddress == null;
    }
    # (The Nomad service can no longer carry an Address: the `address` option
    # does not exist, so there is nothing to assert against.)

    # ── dual-stack ──────────────────────────────────────────────────────────
    {
      # An ipvlan slave of br-wan, which has the WAN NIC's MAC, not a bridged veth with
      # a MAC of its own: OVH's gateway answers the server's MAC and nothing else.
      name = "the WAN link is an ipvlan slave of br-wan, with no MAC of its own";
      ok =
        builtins.elem "--network-ipvlan=br-wan" c.containers.probe.extraFlags
        && c.containers.probe.extraVeths == { }
        && !(wanNet.linkConfig ? MACAddress);
    }
    {
      # And its fixed link-local address beside it, nothing else.
      name = "container takes a derived GUA from the node's prefix, and a fixed link-local address";
      ok =
        wanNet.address == [
          "${node.public6Prefix}::${iid}/64"
          "${wanLinkLocal}/64"
        ]
        && wanNet.networkConfig.LinkLocalAddressing == "no"
        && wanNet.networkConfig.IPv6AcceptRA == false;
    }
    {
      # The gateway sits outside the prefix, so without this there is no route.
      name = "IPv6 gateway is on-link";
      ok =
        (builtins.head wanNet.routes).GatewayOnLink
        && (builtins.head wanNet.routes).Gateway == node.publicGw6;
    }
    {
      # A sibling's forged advert can't move it.
      name = "the gateway's MAC is pinned, from the topology";
      ok =
        wanNet.neighbors == [
          {
            Address = node.publicGw6;
            LinkLayerAddress = node.publicGw6Mac;
          }
        ];
    }
    {
      name = "with no gateway MAC in the topology, nothing is pinned";
      ok =
        (sysFor (node // { publicGw6Mac = null; }))
        .config.containers.probe.config.systemd.network.networks."20-${wanIf}".neighbors == [ ];
    }
    {
      name = "derived identifier avoids the reserved ones";
      ok = !(builtins.elem iid clusterLib.net.gua6Reserved);
    }
    {
      # The ipvlan driver hands a frame for the container's GUA to its slave before
      # the host's IP stack sees it, so the container must filter for itself or its
      # WAN interface is unprotected.
      name = "container firewalls its own WAN interface";
      ok = inner.networking.firewall.enable;
    }

    # ── host: WAN is a bridge port, and the surface is closed ───────────────
    {
      name = "WAN NIC is a port on br-wan";
      ok = c.systemd.network.networks."05-wan-port".networkConfig.Bridge == "br-wan";
    }
    {
      name = "br-wan is dual-stack";
      ok =
        c.systemd.network.networks."10-br-wan".address == [
          "${node.publicIp4}/32"
          "${node.publicIp6}/64"
        ];
    }
    {
      name = "host address is not the subnet-router anycast address";
      ok = node.publicIp6 != "${node.public6Prefix}::";
    }
    {
      name = "SSH is reachable on br-wan";
      ok = hasRule ''iifname "br-wan" tcp dport 22 accept'';
    }
    {
      name = "no HTTP/HTTPS on the WAN surface";
      ok = !(hasRule "dport 80") && !(hasRule "dport 443") && !(hasRule "dport { 80");
    }
    {
      # Without NDP the segment does not work; without the error types PMTU
      # discovery breaks silently.
      name = "ICMPv6 is permitted";
      ok = hasRule "icmpv6 type" && hasRule "nd-neighbor-solicit" && hasRule "packet-too-big";
    }
    {
      name = "IPv4 egress is still masqueraded";
      ok = hasRule "masquerade";
    }

    # ── container default-deny (design WS9, Appendix E) ─────────────────────
    {
      name = "the bridge guard table is in the ruleset";
      ok = hasRule "table bridge guard {";
    }
    {
      # Container to host: DHCP, DNS and ping on the gateway, then drop.
      name = "br-app is default-deny to the host";
      ok =
        hasRule ''iifname "br-app" ip daddr ${node.appBridgeIp} udp dport 53 accept''
        && hasRule ''iifname "br-app" drop''
        && !(hasRule ''iifname "br-app" accept'');
    }
    {
      name = "no container reaches another over br-app, whatever its port";
      ok = hasRule ''meta ibrname "br-app" drop'';
    }
    {
      name = "no container answers DHCP or claims the gateway";
      ok =
        hasRule ''meta ibrname "br-app" ether type ip udp sport 67 drop''
        && hasRule ''meta ibrname "br-app" arp saddr ip ${node.appBridgeIp} drop'';
    }
    {
      # Before any container: the host's own addresses, held on a down slave so no
      # container can take them on its own, and the port private.
      name = "the host holds its addresses back from the ipvlan port before any container starts";
      ok =
        lib.hasInfix "type ipvlan mode l2 private" wanReserve.script
        && lib.hasInfix "${node.publicIp4}/32 dev wan-rsv" wanReserve.script
        && lib.hasInfix "${node.publicIp6}/128 dev wan-rsv" wanReserve.script
        && lib.hasInfix "ip link set dev wan-rsv down" wanReserve.script
        && builtins.elem "sys-subsystem-net-devices-br\\x2dwan.device" wanReserve.wantedBy
        && builtins.elem "sys-subsystem-net-devices-br\\x2dwan.device" wanReserve.bindsTo
        && builtins.elem "wan-reserve.service" c.systemd.services."container@probe".after
        && builtins.elem "wan-reserve.service" c.systemd.services."container@probe".wants
        &&
          lib.any (lib.hasInfix "is-active --quiet wan-reserve.service")
            c.systemd.services."container@probe".serviceConfig.ExecStartPre
        # Wants, so a restart of wan-reserve restarts no app.
        && !(builtins.elem "wan-reserve.service" (c.systemd.services."container@probe".requires or [ ]));
    }
    {
      # A container's frame to br-wan's own MAC goes up br-wan's receive path.
      name = "the host hears nothing from its containers over br-wan";
      ok =
        lib.hasInfix ''flower src_mac "$mac" action drop'' wanReserve.script
        && lib.hasInfix "flower src_mac 01:00:00:00:00:00/01:00:00:00:00:00 action drop" wanReserve.script;
    }
    {
      name = "no bridged WAN veth is left";
      ok =
        !(hasRule "vw-")
        # and br-wan takes frames from its NIC alone: a veth a container started
        # before the ipvlan link still has there is dropped before the bridge learns.
        && hasRule ''meta ibrname "br-wan" iifname != "${node.wanInterface}" drop''
        && !(c.systemd.network.networks ? "51-veth-wan")
        && lib.all (net: !(lib.hasInfix "vw-" (net.matchConfig.Name or ""))) (
          lib.attrValues c.systemd.network.networks
        );
    }
    {
      # It declares nothing, so nothing names it: no mark, no accept.
      name = "an app with no network declaration is unmarked and keeps nspawn's veth";
      ok =
        !(hasRule "meta mark set 0x1")
        && c.containers.probe.hostBridge == "br-app"
        && !(lib.hasInfix "network-veth-extra" (toString c.containers.probe.extraFlags));
    }
    {
      name = "IPv4 egress is the internet only: not the fabric, not the cluster's public addresses";
      ok =
        hasRule ''iifname "br-app" oifname "br-wan" ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10''
        && lib.all (n: hasRule n.publicIp4) (lib.attrValues topology.nodes);
    }
    {
      name = "no blanket container forwarding across the app VLAN";
      ok =
        !(hasRule ''iifname "br-app" oifname "${appIf}" accept'')
        && !(hasRule ''iifname "${appIf}" oifname "br-app" accept'');
    }
    {
      name = "raw_exec's uid still has no network";
      ok = hasRule "meta skuid ${toString clusterLib.nomad.appsUid} reject";
    }
    {
      # Both ends of a flow get the deterministic veth, eth0 inside; the others don't.
      name = "a peerAccess source and target ride vp-<iid>, eth0 inside, not nspawn's vb-<name>";
      ok =
        pc.containers.a-twenty-two-char-site.hostBridge == null
        && pc.containers.peerdb.hostBridge == null
        && builtins.elem "--network-veth-extra=${srcPort}:eth0" pc.containers.a-twenty-two-char-site.extraFlags
        && builtins.elem "--network-veth-extra=${dbPort}:eth0" pc.containers.peerdb.extraFlags
        && pc.containers.plainapp.hostBridge == "br-app"
        && pc.systemd.network.networks."52-veth-peer".networkConfig.Bridge == "br-app";
    }
    {
      name = "same node: the declared port one way, replies only back, ARP both ways";
      ok =
        hasPeerRule ''iifname "${srcPort}" oifname "${dbPort}" ether type ip tcp dport 3306 accept''
        && hasPeerRule ''iifname "${dbPort}" oifname "${srcPort}" ether type ip tcp sport 3306 tcp flags & (syn | ack) != syn accept''
        && hasPeerRule ''iifname "${srcPort}" oifname "${dbPort}" ether type arp accept''
        && hasPeerRule ''iifname "${dbPort}" oifname "${srcPort}" ether type arp accept''
        && !(lib.hasInfix "3307" peerRuleset);
    }
    {
      name = "cross node: by the source's mark out, and only to the declared target in";
      ok =
        hasPeerRule ''iifname "${srcPort}" meta mark set ${srcMark}''
        && hasPeerRule ''iifname "br-app" oifname "${appIf}" meta mark ${srcMark} ip daddr {''
        && hasPeerRule ''meta mark 0x10000 oifname "${dbPort}" ether type ip tcp dport { 3306 } accept''
        && hasPeerRule "meta mark 0x10000 drop";
    }
    {
      name = "a flow to an app that doesn't exist is refused";
      ok =
        let
          bad = sys.extendModules {
            modules = [
              {
                clusterApps.lonely = {
                  module = stubApp;
                  network.peerAccess = [
                    {
                      app = "nobody";
                      port = 3306;
                    }
                  ];
                };
              }
            ];
          };
        in
        lib.any (
          a: !a.assertion && lib.hasInfix "names nobody, which no app is called" a.message
        ) bad.config.assertions;
    }

    # ── a tunnel in another Cloudflare account (tunnel.accountId) ───────────
    {
      # Its DNS is made where the tunnel was made, so `avc cloud` must not make a
      # record for any of its hostnames: none may be in the cluster's zones.
      name = "a tunnel in another account may not serve a hostname in the cluster's zones";
      ok =
        let
          withAccount =
            accountId: hosts:
            (sys.extendModules {
              modules = [
                {
                  clusterApps.client = {
                    module = stubApp;
                    tunnel = {
                      id = "00000000-0000-4000-8000-000000000011";
                      inherit accountId;
                      credentials = {
                        generator = "probe";
                        file = "cloudflared";
                      };
                      ingress = lib.genAttrs hosts (_: "unix:/run/probe/app.sock");
                    };
                  };
                }
              ];
            }).config.assertions;
          failing = as: lib.filter (a: !a.assertion && lib.hasInfix "tunnel.accountId" a.message) as;
          other = "11111111111111111111111111111111";
          clash = failing (
            withAccount other [
              "client.example.org"
              "www.example.com"
            ]
          );
        in
        lib.length clash == 1
        && lib.hasInfix "www.example.com" (lib.head clash).message
        && !(lib.hasInfix "client.example.org" (lib.head clash).message)
        # Outside the zones: fine. In the cluster's own account, or none named: fine.
        && failing (withAccount other [ "client.example.org" ]) == [ ]
        && failing (withAccount topology.cloud.cloudflare.accountId [ "www.example.com" ]) == [ ]
        && failing (withAccount null [ "www.example.com" ]) == [ ];
    }

    # ── one app's failure is not the node's failure ─────────────────────────
    {
      # Upstream's ExecReload propagates the guest switch's exit status, which
      # fails the host's switch-to-configuration for every other app too.
      name = "container reload is ours, not the status-propagating one";
      ok = lib.hasInfix "container-reload-probe" "${c.systemd.services."container@probe".serviceConfig.ExecReload
      }";
    }
    {
      # nixos-containers' 1min default kills a reload -- i.e. a deploy -- whose
      # guest is still migrating a database.
      name = "a deploy may take longer than nixos-containers' 1min default";
      ok = c.systemd.services."container@probe".serviceConfig.TimeoutStartSec == "30min";
    }
    {
      # A unit that fails during a switch fails the host's switch, even one
      # the reload started itself -- so degraded is a metric, not a unit.
      name = "no deploy-health unit for a switch to trip over";
      ok = !(c.systemd.services ? "app-deploy-probe");
    }

    # ── a changed secret restarts the app ───────────────────────────────────
    {
      # Every start of the container writes the record first; every stop or restart of
      # it takes the record along; a switch never writes it, which would describe the
      # node's new secrets and not what the container mounts.
      name = "each start records what the container mounts, in a unit a switch never restarts";
      ok =
        let
          r = c.systemd.services."cluster-app-secrets@probe";
        in
        r.wantedBy == [ "container@probe.service" ]
        && lib.elem "container@probe.service" r.before
        && r.partOf == [ "container@probe.service" ]
        && !r.restartIfChanged;
    }
    {
      # container@ is restartIfChanged = false: any change to its unit file but its
      # reload triggers makes a switch skip it, reload and all.
      name = "container@probe's own unit names nothing of the record";
      ok = !(lib.hasInfix "cluster-app-secrets" c.systemd.units."container@probe.service".text);
    }
    {
      # Started by every switch (multi-user.target is started again), and done
      # starting as soon as it runs, so the switch never waits on it.
      name = "the follower runs after every switch, and the switch does not wait for it";
      ok =
        let
          f = c.systemd.services.cluster-app-secrets-follow;
        in
        f.wantedBy == [ "multi-user.target" ] && f.serviceConfig.Type == "exec" && f.restartIfChanged;
    }
  ];

  failed = lib.filter (c': !c'.ok) checks;

  # Two properties of the reload script that only its text can show: it runs
  # the guest switch, and whatever that returns it reports rather than fails.
  reloadAssertions = ''
    reload=${c.systemd.services."container@probe".serviceConfig.ExecReload}
    for want in 'switch-to-configuration test' 'the host deploy is NOT failed by this' 'app-deploy-metric-probe'; do
      grep -q "$want" "$reload" || { echo "FAILED: reload script lacks: $want" >&2; exit 1; }
    done
    ! grep -q 'systemctl" start' "$reload" \
      || { echo "FAILED: reload script starts a unit -- one that fails would fail the host's switch" >&2; exit 1; }
    last=$(awk 'NF { line = $0 } END { print line }' "$reload")
    [ "$last" = "exit 0" ] \
      || { echo "FAILED: reload script ends in '$last', not 'exit 0' — a guest failure would fail the host" >&2; exit 1; }
  '';

  # The follower's text: it names the probe's digest, which covers both of the probe's
  # mounts by guest and host path, and it reads switch-to-configuration's lock without
  # ever taking it (a switch that found it taken would fail).
  followAssertions = ''
    follow=$(sed -n 's/^ExecStart=//p' ${
      c.systemd.units."cluster-app-secrets-follow.service".unit
    }/cluster-app-secrets-follow.service | tr -d ' ')
    table=$(grep -o '/nix/store/[^ ]*-app-secrets-digests' "$follow")
    digest=$(awk '$1 == "probe" { print $2 }' "$table")
    [ -n "$digest" ] || { echo "FAILED: the follower has no digest for probe" >&2; exit 1; }
    for want in 'add /run/secrets/token /run/secrets/per-machine/node1/probe/token' \
                'add /run/secrets/cloudflared /run/secrets/per-machine/node1/probe/cloudflared'; do
      grep -qF "$want" "$digest" || { echo "FAILED: probe's digest lacks: $want" >&2; exit 1; }
    done
    grep -q '/proc/locks' "$follow" || { echo "FAILED: the follower does not wait for a switch" >&2; exit 1; }
    ! grep -v '^ *#' "$follow" | grep -q 'flock' \
      || { echo "FAILED: the follower takes switch-to-configuration's lock" >&2; exit 1; }
  '';
in
pkgs.runCommand "container-tunnel-checks" { } (
  reloadAssertions
  + followAssertions
  + (
    if failed == [ ] then
      ''
        echo "${toString (builtins.length checks)} wiring checks passed"
        touch $out
      ''
    else
      ''
        echo "FAILED:" >&2
        ${lib.concatMapStringsSep "\n" (c': ''echo "  - ${c'.name}" >&2'') failed}
        exit 1
      ''
  )
)
