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
types.submodule (
  { config, ... }:
  {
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
      # Renamed: the address is the app's in both directions. Kept as names for a while, so
      # that a site which still sets one is told (modules/overlay-network.nix warns), and
      # refused in a later major.
      egressIPv4 = mkOption {
        type = types.nullOr types.str;
        default = null;
        visible = false;
      };
      egressIPv6 = mkOption {
        type = types.nullOr types.str;
        default = null;
        visible = false;
      };
      publicIPv4 = mkOption {
        type = types.nullOr types.str;
        default = config.egressIPv4;
        defaultText = lib.literalExpression "null";
        example = "203.0.113.1";
        description = ''
          A public IPv4 address of the app's own, on whichever node it runs. The app's
          IPv4 reaches the internet from it (for an API that only answers addresses
          registered with it in advance, or a mail server's reputation), and the
          internet reaches the app at it, on `ingressPorts` and the UDP ports beside
          them and nothing else. It must be a usable address of one of
          `topology.publicBlocks` (not the block's network, gateway or broadcast
          address), and no other app's.

          The node running the app holds the address on the block's interface for as
          long as the app runs there (`cluster-egress@<name>`); nothing changes for the
          app's traffic to the cluster. If no node can take the address (another still
          answers for it), the unit fails, `UnitFailed` fires, and the app reaches the
          internet from its node's own address as any other app does, except to port 25
          for an app that takes mail (`ingressPorts`); nothing reaches it from there.

          IPv4 only: for IPv6, see `publicIPv6`. Without one, the app's IPv6 leaves
          from its own GUA, which depends on the node, so the app has to reach such
          an API over IPv4. Preview slots don't take the address. Like `hostAccess`,
          the app's name must be at most 12 characters unless it is in a
          `peerAccess` flow (asserted).
        '';
      };
      publicIPv6 = mkOption {
        type = types.nullOr types.str;
        default = config.egressIPv6;
        defaultText = lib.literalExpression "null";
        example = "2001:db8:e::5";
        description = ''
          A public IPv6 address of the app's own, on whichever node it runs: the one its
          IPv6 reaches the internet from, and the one the internet reaches it at, on the
          same ports as `publicIPv4`. It must be in one of the IPv6
          `topology.publicBlocks` (not the block's own address or gateway), and no
          other app's.

          As `publicIPv4` does, the node running the app holds the address while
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
      publicHostnames = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "mail.example.com" ];
        description = ''
          The names of the app's public addresses. `avc cloud` makes an A record for each
          with `publicIPv4` and an AAAA record with `publicIPv6`, not proxied, in the zones
          of `topology.cloud.cloudflare.zones` (lib/cloud.nix). The first is the addresses'
          reverse name (PTR) too, where the block says who sets those
          (`publicBlocks.<b>.ovhBlock`). A kind that serves names of its own there adds them.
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
          TCP ports on the app's public addresses, `publicIPv4` and `publicIPv6`,
          that the internet may connect to, for what a Cloudflare tunnel can't carry
          (a mail server's SMTP and IMAP, a telephone system's SIP). With the UDP ports
          below, the one exception to "no inbound port for any app", and asserted: it
          needs one of the two addresses, and `hostOctet` along with `publicIPv4`.

          The node holding an address forwards these ports to the container's fixed
          address on br-app: `hostOctet` for IPv4, its ULA for IPv6. The
          container's firewall opens them on its br-app side, and the connection's
          replies leave from the address. Where no node holds the address, a
          connection to it is refused or times out: unlike outbound, there is no
          fallback. Never on the app's WAN GUA, which depends on its node. Preview
          slots get nothing.

          With 25 among them the app is a mail server, and what it sends to port 25
          through the host leaves from its public address or not at all: from a node's
          own address, which its SPF record and reverse name don't cover, the mail would be
          refused or cost the node's address its reputation. Its queue waits instead.
        '';
      };
      ingressUDPPorts = mkOption {
        type = types.listOf types.port;
        default = [ ];
        example = [ 5060 ];
        description = "UDP ports on the app's public addresses that the internet may reach, as `ingressPorts` for TCP.";
      };
      ingressUDPPortRanges = mkOption {
        type = types.listOf (
          types.submodule {
            options = {
              from = mkOption { type = types.port; };
              to = mkOption { type = types.port; };
            };
          }
        );
        default = [ ];
        example = [
          {
            from = 16384;
            to = 16583;
          }
        ];
        description = "Ranges of UDP ports, both ends included, as `ingressUDPPorts`: a telephone system's media (RTP).";
      };
      hostOctet = mkOption {
        type = types.nullOr (types.ints.between 2 254);
        default = null;
        example = 5;
        description = ''
          A fixed address for the container in the app subnet of whichever node runs
          it (that subnet's network part, then this), in place of its DHCP lease:
          what the ports opened on `publicIPv4` are forwarded to. Below every node's DHCP pool
          (`appDhcpPoolOffset`), and no other app's, the binary cache's
          the niks3 kind's included (asserted). Only the app's own bridge port may
          send from it or answer for it.
        '';
      };
    };
  }
)
