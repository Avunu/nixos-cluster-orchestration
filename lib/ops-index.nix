# lib/ops-index.nix — what the operations tool (avc, tools/avc) needs to know
# about the cluster, as one JSON-able attrset: `nix eval --json .#opsIndex`.
#
# Derived, never edited: nodes come from the topology and apps from the
# evaluated clusterApps of one node, so the tool cannot drift from what is
# actually deployed. One eval instead of the tool scraping apps/ and topology,
# and the only place that knows which app consumes which generator —
# which is how a rotation knows what to restart.
{
  lib,
  topology,
  clusterLib,
  nixosConfigurations,
}:
let
  # The catalogue is identical on every node (modules/apps.nix reads appsDir), so
  # any node's view will do.
  reference = clusterLib.net.referenceNode topology;
  # Without the preview slots: they are no Nomad job, and nothing here is theirs to do.
  apps = nixosConfigurations.${reference}.config.cluster.nomadApps;

  # The kinds an app can be (modules/kinds/); each is a nullable namespace.
  kinds = [
    "wordpress"
    "odoo"
    "frappe"
    "sambaDc"
    "grafana"
    "niks3"
    "rakazo"
    "stalwart"
    "asterisk"
    "vaultwarden"
    "devDataServer"
    "githubRunner"
  ];

  secretRefs =
    a:
    lib.mapAttrsToList (_: s: { inherit (s) generator file; }) a.secrets
    ++ lib.optional (a.tunnel.credentials != null) { inherit (a.tunnel.credentials) generator file; };
in
{
  # A machine to read and write shared secrets through, and whose evaluation the
  # catalogue above came from. Not a node anything runs on: avc asks whichever
  # node answers.
  inherit reference;
  flakeUrl = topology.deploy.flakeUrl;
  # What github-repos.json must say (lib/github-repos.nix): `avc ci repos` writes it.
  githubRepos = clusterLib.githubRepos.collect nixosConfigurations;

  nodes = lib.mapAttrs (
    name: node:
    let
      cfg = nixosConfigurations.${name}.config;
    in
    {
      inherit (node) fqdn tags deployHost;
      # Who root's sshd lets in: `avc node connect` finds the operator's key by it.
      sshKeys = cfg.users.users.root.openssh.authorizedKeys.keys;
      # The WAN NIC's MAC, which br-wan takes (modules/overlay-network.nix): `avc boot
      # install` refuses a machine whose NICs do not have it.
      wanMac = node.wanMac or null;
      # Paths on the node: avc runs the CLI there over SSH. The certificate is that
      # node's own CLI one; the API refuses a handshake without one. The token is the
      # node's `avc` login (modules/nomad-acl.nix): status, logs and restarts in the
      # apps namespace, never a submit, and never the management token, which only the
      # Nomad servers hold.
      nomad =
        let
          tls = clusterLib.nomadPki.cliTlsFor cfg.cluster.secrets.generators;
        in
        {
          addr = clusterLib.net.nomadAddr node;
          inherit (tls) caCert clientCert clientKey;
          namespace = clusterLib.nomad.appsNamespace;
          tokenPath = "${clusterLib.nomadPki.tokenDir}/avc";
        };
      # What `avc boot` needs to reach the initrd (modules/boot-security.nix). The host key
      # is public, and is how `avc boot unlock` knows it is talking to this node's initrd.
      # It is readable on the ESP too, so it stops accidents, not someone who read the disk.
      # The hybrid (ssh-mldsa44-ed25519) one, once the repository has it, is the one
      # `avc boot unlock` pins, alone: with the ed25519 key pinned beside it, whoever can
      # forge Ed25519 would only have to offer that one.
      boot =
        let
          gens = cfg.cluster.secrets.generators;
          value =
            gen: file:
            if gens ? ${gen} && gens.${gen}.files.${file}.exists then gens.${gen}.files.${file}.value else null;
        in
        {
          enabled = cfg.cluster.boot.enable;
          sshPort = cfg.cluster.boot.ssh.port;
          hostKeyPub = value "initrd-ssh" "ssh_host_ed25519_key.pub";
          hybridHostKeyPub = value "initrd-ssh-pq" "ssh_host_mldsa44_ed25519_key.pub";
        };
      # What `avc audit` prints for the watchdog Worker's secrets (modules/audit-ship.nix):
      # whether this node ships at all, and whether it ships Nomad's ACL changes too.
      audit = {
        enabled = cfg.cluster.audit.enable;
        nomadAcl = cfg.cluster.audit.enable && cfg.cluster.audit.nomadAcl.enable;
      };
      # Whether this node's agent talks to the cluster-ci Worker (modules/ci-agent.nix),
      # which then needs its `ci/token` in AGENT_TOKENS (`avc ci tokens`).
      ci.enabled = cfg.cluster.ci.enable;
    }
  ) topology.nodes;

  # The site's binary caches (modules/kinds/niks3.nix), for `avc cache`: the app that
  # serves them, its hostname, and each cache's bucket, key name and push rule. Not the
  # paths: they are secrets, which avc reads from the repository when asked to.
  caches =
    let
      served = lib.filterAttrs (_: a: (a.niks3 or null) != null) apps;
    in
    if served == { } then
      null
    else
      let
        app = lib.head (lib.attrNames served);
        n = served.${app}.niks3;
      in
      {
        inherit app;
        inherit (n) hostname nodeCache;
        caches = lib.mapAttrs (_: c: {
          inherit (c)
            bucket
            keyName
            retentionDays
            public
            ;
          push = {
            inherit (c.push)
              repositories
              ownerId
              refs
              events
              audience
              ;
          };
        }) n.caches;
      };

  apps = lib.mapAttrs (name: a: {
    kind = lib.findFirst (k: (a.${k} or null) != null) null kinds;
    job = "app-${name}";
    tunnel = a.tunnel.id;
    hostnames = lib.attrNames a.tunnel.ingress;
    generators = lib.unique (map (s: s.generator) (secretRefs a));
    secrets = secretRefs a;
    # A sambaDc app's smart cards, for `avc idp enrol`: the generator of each card's
    # certificate and the name it carries, as modules/kinds/samba-dc.nix makes them.
    pkinit =
      let
        dc = a.sambaDc or null;
      in
      if dc == null || !dc.pkinit.enable then
        null
      else
        {
          inherit (dc) realm;
          cards = lib.mapAttrs (login: serial: {
            inherit serial;
            upn = "${login}@${if dc.upnSuffix != null then dc.upnSuffix else dc.realm}";
            generator = "${name}-card-${login}";
          }) dc.pkinit.cards;
        };
  }) apps;
}
