# modules/mesh-control.nix — the control mesh's keys, from the site's secrets.
#
# The mesh itself is modules/mesh-control-core.nix. This supplies what only the
# repository knows: this node's private key (the `wg-ctrl` generator, modules/vars.nix),
# its ciphertext (so a rotation restarts networkd), every other node's public key, and
# the preshared key of each of its links (declared here).
#
# Public keys are read from the repository, where each node's `wg-ctrl/public` is
# committed in the clear (lib/secrets-layout.nix): no node reads another's secret. A
# peer whose file is missing is a peer whose secrets were never generated: skipped if
# it is a placeholder, refused if it is installed (the core's assertion). Generating a
# placeholder's secrets before it is installed lists it on every node from the start,
# so its arrival changes nothing. Skipping that is no longer possible: every node
# declares the preshared key of its link to every node in the topology, placeholders
# included, and a key not in the repository fails the build (cluster.secrets
# requireProvisioned). So a node added to topology.nix needs `avc secrets provision`
# in the same change, or no node builds.
#
# ── preshared keys ──────────────────────────────────────────────────────────
# One `wg genpsk` key per pair of nodes, `wg-ctrl-psk-<a>-<b>` (the two names sorted,
# lib/net.nix meshPskGenerator). A shared generator that only those two nodes declare:
# one value, made once, and rekeyed to and deployed on those two and no other, so a
# node holds the keys of its own links and of no one else's. Owned by systemd-network,
# which reads it with the netdev. Every pair of the topology has one, placeholders
# included, so a node installed later finds its links' keys already there.
#
# A pair is down while one end has a key the other has not (a first rollout, or a
# rotation): WireGuard's handshake fails both ways and says nothing more. The docs
# (docs/operations/secrets.md, rotation notes; and docs/operations/upgrading.md) have the order.
{
  config,
  lib,
  pkgs,
  topology,
  nodeName,
  clusterLib,
  ...
}:
let
  layout = import ../lib/secrets-layout.nix;
  net = clusterLib.net;
  dir = config.cluster.secrets.directory;
  gen = config.cluster.secrets.generators.wg-ctrl;
  pubPath = name: layout.public dir "per-machine/${name}/wg-ctrl" "public";
  key = gen.files.private;

  peers = lib.filter (n: n != nodeName) (lib.attrNames topology.nodes);
  psk = peer: config.cluster.secrets.generators.${net.meshPskGenerator nodeName peer}.files.psk;

  # Two pairs must never share a generator: names with dashes could, in principle
  # ("a" with "b-c", "a-b" with "c"), and the four nodes would share one key.
  names = lib.attrNames topology.nodes;
  allPairs = lib.concatMap (a: map (b: net.meshPskGenerator a b) (lib.filter (b: a < b) names)) names;
in
{
  imports = [ ./mesh-control-core.nix ];

  assertions = [
    {
      assertion = lib.length (lib.unique allPairs) == lib.length allPairs;
      message = "mesh: two pairs of node names make the same preshared-key generator name (wg-ctrl-psk-<a>-<b>); rename a node.";
    }
  ];

  cluster.secrets.generators = lib.genAttrs (map (net.meshPskGenerator nodeName) peers) (_: {
    share = true;
    files.psk.owner = "systemd-network";
    runtimeInputs = [ pkgs.wireguard-tools ];
    script = ''wg genpsk > "$out/psk"'';
  });

  cluster.mesh = {
    privateKeyFile = key.path;
    publicKeys = builtins.mapAttrs (
      name: _: if builtins.pathExists (pubPath name) then builtins.readFile (pubPath name) else null
    ) topology.nodes;
    keyCiphertext = if key.exists then key.source else null;
    presharedKeyFiles = lib.genAttrs peers (p: (psk p).path);
    presharedKeyCiphertexts = map (p: (psk p).source) (lib.filter (p: (psk p).exists) peers);
  };
}
