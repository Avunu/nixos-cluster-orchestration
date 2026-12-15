# lib/app-network-type.nix — the per-app `network` option (clusterApps.<n>.network):
# what a container may reach besides the internet, its node's DHCP and DNS.
#
# Its own file because two modules declare it: modules/app-container.nix, for
# `clusterApps.<n>.network`, and modules/overlay-network.nix, for the internal
# `cluster.appFirewall.apps` it renders the host ruleset from. A test that runs the
# real overlay-network without containers (tests/jumbo-mtu.nix) sets the latter with
# the same schema, rather than a copy.
#
# Container to host is default-deny (design WS9, Appendix E). Everything here is a
# hole in it, named by the container's bridge port, not its address: a container
# holds CAP_NET_ADMIN and can take any address and MAC it likes.
{ lib }:
let
  inherit (lib) mkOption types;
in
types.submodule {
  options = {
    hostAccess = mkOption {
      type = types.listOf types.port;
      default = [ ];
      example = [
        3100
        9090
      ];
      description = ''
        TCP ports this app may reach on the mesh address of the node it runs on
        (Loki, Prometheus, which every node has). A container is routed to its own
        node's mesh address and no other's. The app's name must be at most 12
        characters, because its identity is nspawn's veth `vb-<name>`, which nspawn
        shortens unpredictably beyond that (asserted).
      '';
    };
    peerAccess = mkOption {
      type = types.listOf (
        types.submodule {
          options = {
            app = mkOption {
              type = types.str;
              description = "The app reached: a clusterApps name.";
            };
            port = mkOption {
              type = types.port;
              description = "The TCP port it serves this app on.";
            };
          };
        }
      );
      default = [ ];
      example = [
        {
          app = "shared-db";
          port = 3306;
        }
      ];
      description = ''
        Other apps this app may reach, each on one TCP port: on the same node over
        the bridge, and on any other node over the app VLAN. Nothing else between
        containers is allowed, and nothing in the other direction but the replies.
        Both ends get a br-app veth named `vp-<iid>` (lib/net.nix appPeerPort) in
        place of nspawn's `vb-<name>`, so any name length works. Over the app VLAN
        the traffic is not encrypted by the cluster (it does not ride wg-ctrl): use
        TLS between the apps. The evaluation warns about each flow.
      '';
    };
    egressIPv4 = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "203.0.113.1";
      description = ''
        A public IPv4 address this app reaches the internet from, on whichever node
        it runs: for an API that only answers addresses registered with it in
        advance. It must be a usable address of one of `topology.egressBlocks`
        (not the block's network, gateway or broadcast address), and no other app's.

        The node running the app holds the address on the block's interface for as
        long as the app runs there (`cluster-egress@<name>`), and the app's IPv4 to
        the internet is sent from it; nothing changes for its traffic to the
        cluster. If no node can take the address (another still answers for it),
        the unit fails, `UnitFailed` fires, and the app egresses from its node's
        own address as any other app does, which the API will refuse.

        IPv4 only: for IPv6, see `egressIPv6`. Without one, the app's IPv6 leaves
        from its own GUA, which depends on the node, so the app has to reach such
        an API over IPv4. Preview slots don't take the address. Like `hostAccess`,
        the app's name must be at most 12 characters unless it is in a
        `peerAccess` flow (asserted).
      '';
    };
    egressIPv6 = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "2001:db8:e::5";
      description = ''
        A public IPv6 address of the app's own, on whichever node it runs: one for
        an AAAA record, with `ingressPorts` opened on it, and the one its IPv6
        reaches the internet from. It must be in one of the IPv6
        `topology.egressBlocks` (not the block's own address or gateway), and no
        other app's.

        As `egressIPv4` does, the node running the app holds the address while
        the app runs there (`cluster-egress6@<name>`). The kernel checks first that
        no other node still answers for it, then announces it to the gateway. The
        app's IPv6 then goes through the host instead of its WAN link: the
        container gets a private address on br-app (lib/net.nix appUla6), which
        the host translates to this one. Where no node holds the address, the
        host masquerades the app's IPv6 behind the node's own, as it does for an
        app's IPv4. Preview slots don't take the address. The app's name must be
        at most 12 characters unless it is in a `peerAccess` flow (asserted).
      '';
    };
    ingressPorts = mkOption {
      type = types.listOf types.port;
      default = [ ];
      example = [
        993
        465
      ];
      description = ''
        TCP ports on the app's reserved addresses, `egressIPv4` and `egressIPv6`,
        that the internet may connect to, for what a Cloudflare tunnel can't carry
        (a mail server's IMAP and submission). The one exception to "no inbound
        port for any app", and asserted: it needs one of the two addresses,
        `hostOctet` along with `egressIPv4`, and never port 25 (MX belongs to the
        mail relay in front of the cluster, not to a node's address).

        The node holding an address forwards these ports to the container's fixed
        address on br-app: `hostOctet` for IPv4, its ULA for IPv6. The
        container's firewall opens them on its br-app side, and the connection's
        replies leave from the address. Where no node holds the address, a
        connection to it is refused or times out: unlike egress, there is no
        fallback. Never on the app's WAN GUA, which depends on its node. Preview
        slots get nothing.
      '';
    };
    hostOctet = mkOption {
      type = types.nullOr (types.ints.between 2 254);
      default = null;
      example = 5;
      description = ''
        A fixed address for the container in the app subnet of whichever node runs
        it (that subnet's network part, then this), in place of its DHCP lease:
        what `ingressPorts` on `egressIPv4` forwards to. Below every node's DHCP pool
        (`appDhcpPoolOffset`), and no other app's, the binary cache's
        `attic.hostOctet` included (asserted); the niks3 kind sets this one. Only the app's own bridge port may
        send from it or answer for it.
      '';
    };
  };
}
