# modules/kinds/stalwart.nix — clusterApps.<name>.stalwart: a Stalwart mail server.
#
#   stalwart = { hostname; domains; plan; package; cliPackage; };
#
# A Tier-0 monolith: Stalwart 1.x in one container on whichever node Nomad picks, sending and
# receiving through Cloudflare, so like every app it opens no inbound port:
#
#   inbound   MX is Cloudflare Email Routing. The Cloudflare email relay (Avunu/cloudflare-email)
#             stores each message and pushes it, signed, to https://<hostname>/inbound/<key> on
#             the app's tunnel; cloudflare-email-lmtp in the container verifies it and delivers it
#             to Stalwart over LMTP on loopback.
#   outbound  Every message for a domain that is not local leaves through Cloudflare's SMTP
#             endpoint, smtp.mx.cloudflare.net:465, with an Email Sending token. Cloudflare signs
#             it (DKIM), so Stalwart does not.
#   clients   The web UI, JMAP and CalDAV/CardDAV are on the tunnel, at `hostname`. IMAP and SMTP
#             submission are not: a tunnel carries HTTPS only. Listeners for them can be added in
#             `plan`, and need a way in from outside that the library does not give an app yet.
#
# Stalwart keeps its settings in its own database. The guest (modules/kinds/stalwart-guest.nix)
# applies a declarative plan before every start: the kind's own settings, then `plan`. The
# database (RocksDB: mail, accounts and settings) is local state, in the app's own dataset, so
# it follows the app from node to node, and loses at most the replication interval on a node's
# death (docs/architecture.md, "Where an app runs"). Mail the relay pushed in that interval is still in the
# relay's R2 bucket for the tenant's retention, and its ops API can push it again.
#
# No preview: a copy of the app would be a second mail server with the same accounts and the
# same outbound queue, and would send what is queued.
#
# Secrets, per app:
#   <name>          admin-password (generated): the break-glass administrator `admin`, with
#                   which the plan is applied; relay-key and relay-secret (generated): the
#                   inbound URL's key and the relay's signing secret, which the relay's tenant
#                   entry takes as its inboundUrl and secret.
#   <name>-email    cloudflare-token (prompted): a Cloudflare API token with Email Sending: Edit
#                   on the account the domains are onboarded in. Issued by Cloudflare, so asked.
#
# What the relay needs for the tenant: platform "lmtp", the app's domains, inboundUrl
# https://<hostname>/inbound/<relay-key>, and secret <relay-secret>.
{
  inputs,
  lib,
  pkgs,
  config,
  ...
}:
let
  inherit (lib) mkOption types;

  stalwartType = types.submodule {
    options = {
      hostname = mkOption {
        type = types.str;
        example = "mail.example.com";
        description = ''
          Public hostname, served on the app's tunnel: the web UI, JMAP, autoconfig, and the
          relay's inbound URL (`/inbound/<key>`). Also the server's own hostname.
        '';
      };
      domains = mkOption {
        type = types.nonEmptyListOf types.str;
        example = [ "example.com" ];
        description = ''
          The mail domains this server holds mailboxes for, the first being the default. Each
          needs Email Routing to the relay and Email Sending onboarding in Cloudflare, and is
          the only domain the receiver takes pushes for.
        '';
      };
      plan = mkOption {
        type = types.listOf types.attrs;
        default = [ ];
        example = lib.literalExpression ''
          [
            {
              "@type" = "upsert";
              object = "Account";
              matchOn = [ "name" "domainId" ];
              value.alice = {
                "@type" = "User";
                name = "alice";
                domainId = "#domain0";
                credentials."0" = { "@type" = "Password"; secret = "$6$..."; };
              };
            }
          ]
        '';
        description = ''
          More `stalwart-cli apply` operations, applied after the kind's own before every start
          (modules/kinds/stalwart-guest.nix). The kind's domains are `#domain0`, `#domain1`, …
          in the order of `domains`. Use `upsert`, with `matchOn` for an object with no label
          (an Account), so that applying again changes nothing. A password here is in the Nix
          store: give a crypt hash (`$6$…`, `$argon2id$…`), never the password. Secrets the
          server reads at run time are `{ "@type" = "File"; filePath = …; }`.
        '';
      };
      package = mkOption {
        type = types.package;
        default = pkgs.stalwart_1;
        defaultText = lib.literalExpression "pkgs.stalwart_1";
        description = "Stalwart 1.x. nixpkgs' services.stalwart runs 0.15 only, and is not used.";
      };
      cliPackage = mkOption {
        type = types.package;
        default = pkgs.stalwart-cli;
        defaultText = lib.literalExpression "pkgs.stalwart-cli";
        description = "stalwart-cli, which applies the plan; on the container's PATH for operators too.";
      };
    };
  };

  # Not the preview slots (which the kind refuses anyway).
  apps = lib.filterAttrs (_: a: a.stalwart != null && a.preview.of == null) config.clusterApps;
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        let
          o = config.stalwart;
          pv = config.preview;
          socket = "/run/stalwart-web/http.sock";
        in
        {
          options.stalwart = mkOption {
            type = types.nullOr stalwartType;
            default = null;
            description = "A Stalwart mail server (modules/kinds/stalwart.nix).";
          };

          config = lib.mkIf (config.stalwart != null) {
            tier = lib.mkDefault "monolith";

            module = {
              imports = [
                ./stalwart-guest.nix
                inputs.cloudflare-email.nixosModules.lmtp
              ];
              services.cluster-stalwart = {
                enable = true;
                inherit (o)
                  hostname
                  domains
                  plan
                  package
                  cliPackage
                  ;
                adminPasswordFile = "/run/secrets/admin-password";
                cloudflareTokenFile = "/run/secrets/cloudflare-token";
                relayKeyFile = "/run/secrets/relay-key";
                relaySecretFile = "/run/secrets/relay-secret";
              };
            };

            # Mail, accounts and settings: one RocksDB, local disk, the app's own dataset.
            # The receiver's record of what it delivered goes with it, so a relay retry after a
            # move is still recognised.
            localState = {
              "/var/lib/stalwart" = "${pv.stateRoot}/clients/${pv.base}/stalwart";
              "/var/lib/cloudflare-email-lmtp" = "${pv.stateRoot}/clients/${pv.base}/cloudflare-email-lmtp";
            };

            secrets = {
              admin-password = {
                generator = pv.base;
                file = "admin-password";
              };
              relay-key = {
                generator = pv.base;
                file = "relay-key";
              };
              relay-secret = {
                generator = pv.base;
                file = "relay-secret";
              };
              cloudflare-token = {
                generator = "${pv.base}-email";
                file = "cloudflare-token";
              };
            };

            # The mailboxes are the dataset; a snapshot of it is the backup. RocksDB's files in
            # a ZFS snapshot are crash-consistent, which is what RocksDB recovers from.
            backup.localSnapshot = lib.mkDefault true;

            resources = {
              cpu = lib.mkDefault 1000;
              memoryMB = lib.mkDefault 2048;
            };

            # Conditions on the leaves, not on `tunnel` (see kinds/odoo.nix).
            tunnel = {
              ingress = lib.mkIf (config.tunnel.id != "") { ${o.hostname} = "unix:${socket}"; };
              # The socket directory is 0750 nginx:nginx.
              socketGroups = lib.mkIf (config.tunnel.id != "") [ "nginx" ];
              # Stalwart's own health endpoint, through nginx: answers without signing in.
              probePath = lib.mkDefault "/healthz/live";
            };

            service = {
              inherit name;
              port = 8080;
            };
          };
        }
      )
    );
  };

  config = {
    cluster.secrets.generators =
      # share = true: one value for the fleet, so the app finds its secrets on any node.
      lib.mapAttrs (_: _: {
        share = true;
        files = {
          admin-password = { };
          relay-key = { };
          relay-secret = { };
        };
        runtimeInputs = [
          pkgs.coreutils
          pkgs.openssl
        ];
        # Hex: URL-safe, which the key in the inbound URL has to be.
        script = ''
          openssl rand -hex 24 > "$out/admin-password"
          openssl rand -hex 32 > "$out/relay-key"
          openssl rand -hex 32 > "$out/relay-secret"
        '';
      }) apps
      // lib.mapAttrs' (
        name: _:
        lib.nameValuePair "${name}-email" {
          share = true;
          prompts.cloudflare-token = {
            description = "${name}: Cloudflare API token with Email Sending: Edit, for outbound mail through smtp.mx.cloudflare.net";
            type = "hidden";
            persist = true;
          };
        }
      ) apps;

    assertions = lib.mapAttrsToList (n: a: {
      assertion = a.preview.slots == 0;
      message = "clusterApps.${n}: the stalwart kind has no previews (preview.slots must be 0). A copy would be a second mail server with the same accounts and outbound queue, and would send what is queued.";
    }) apps;
  };
}
