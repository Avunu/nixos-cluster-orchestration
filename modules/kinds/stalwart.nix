# modules/kinds/stalwart.nix — clusterApps.<name>.stalwart: a Stalwart mail server.
#
#   stalwart = { hostname; domains; delivery; direct; plan; package; cliPackage; };
#
# A Tier-0 monolith: Stalwart 1.x in one container on whichever node Nomad picks. `delivery`
# says how mail comes and goes.
#
# "relay", the default: through Cloudflare, so like every app it opens no inbound port:
#
#   inbound   MX is Cloudflare Email Routing. The Cloudflare email relay (Avunu/cloudflare-email)
#             stores each message and pushes it, signed, to https://<hostname>/inbound/<key> on
#             the app's tunnel; cloudflare-email-lmtp in the container verifies it and delivers it
#             to Stalwart over LMTP on loopback.
#   outbound  Every message for a domain that is not local leaves through Cloudflare's SMTP
#             endpoint, smtp.mx.cloudflare.net:465, with an Email Sending token. Cloudflare signs
#             it (DKIM), so Stalwart does not.
#   clients   The web UI, JMAP and CalDAV/CardDAV are on the tunnel, at `hostname`. IMAP and SMTP
#             submission are not: a tunnel carries HTTPS only.
#
# "direct": a mail server of its own, on the app's public addresses (network.publicIPv4 and
# publicIPv6), with no tunnel, relay or token:
#
#   inbound   MX is `hostname`, which is those addresses: other servers connect to port 25.
#   outbound  To each domain's own MX, from the same addresses, signed with a DKIM key per
#             domain. Where no node holds the addresses the mail waits in the queue: it never
#             leaves from a node's own address (modules/overlay-network.nix, port 25).
#   clients   IMAPS (993) and submission over TLS (465), and the web UI, JMAP and
#             CalDAV/CardDAV on 443, with a certificate from Let's Encrypt.
#   DNS       Where the domain is in a zone of topology.cloud.cloudflare.zones, `avc cloud`
#             makes all of it: the addresses and their reverse name, MX, SPF, DKIM, DMARC,
#             MTA-STS, TLS reports, the clients' SRV records, and a CAA for `hostname`. A domain
#             whose mail is elsewhere is left as it is until the topology adopts its records
#             (lib/dns.nix), so a server can be set up beside the one it will replace.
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
#   <name>-dkim-<domain>   direct only: key.pem (generated) and public, its public half, which is
#                   committed in the clear and is what the DKIM record says.
#
# In direct mode there are no relay-key, relay-secret or cloudflare-token.
#
# What the relay needs for the tenant: platform "lmtp", the app's domains, inboundUrl
# https://<hostname>/inbound/<relay-key>, and secret <relay-secret>.
{
  inputs,
  lib,
  pkgs,
  config,
  clusterLib,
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
      delivery = mkOption {
        type = types.enum [
          "relay"
          "direct"
        ];
        default = "relay";
        description = ''
          How mail comes and goes. `relay`: through Cloudflare (Email Routing in, Email Sending
          out), with no port open. `direct`: other mail servers connect to this one, and it to
          them, on the app's own public addresses. Needs `network.publicIPv4` and
          `network.hostOctet`, and takes `network.publicIPv6` too.
        '';
      };
      direct = {
        spfInclude = mkOption {
          type = types.listOf types.str;
          default = [ ];
          example = [ "_spf.example-newsletters.com" ];
          description = "Other senders allowed to use the domains, by their SPF record's name: a newsletter service, an ERP that sends by itself.";
        };
        dmarcPolicy = mkOption {
          type = types.enum [
            "none"
            "quarantine"
            "reject"
          ];
          default = "quarantine";
          description = ''
            What a receiver is asked to do with mail in the domains' name that passes neither
            SPF nor DKIM. Reports go to `postmaster` at each domain.
          '';
        };
        mtaSts = mkOption {
          type = types.enum [
            "none"
            "testing"
            "enforce"
          ];
          default = "testing";
          description = ''
            The MTA-STS policy: `enforce` tells other servers to deliver over verified TLS or
            not at all. Start with `testing`, which only has them report, and change it once
            the reports are clean.
          '';
        };
        acmeEmail = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Let's Encrypt's contact. `postmaster` at the first domain unless set.";
        };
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

  dkimSelector = "cluster";
  dkimGen = app: domain: "${app}-dkim-${lib.replaceStrings [ "." ] [ "-" ] domain}";
  dkimPublic = app: domain: config.cluster.secrets.generators.${dkimGen app domain}.files.public;
  inherit (clusterLib) dns;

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
          direct = o.delivery == "direct";
          mtaSts = direct && o.direct.mtaSts != "none";
          net = config.network;
          ips =
            lib.optional (net.publicIPv4 != null) "ip4:${net.publicIPv4}"
            ++ lib.optional (net.publicIPv6 != null) "ip6:${net.publicIPv6}";
          spf = lib.concatStringsSep " " (
            [ "v=spf1" ] ++ ips ++ map (i: "include:${i}") o.direct.spfInclude ++ [ "-all" ]
          );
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
              }
              // lib.optionalAttrs (!direct) {
                cloudflareTokenFile = "/run/secrets/cloudflare-token";
                relayKeyFile = "/run/secrets/relay-key";
                relaySecretFile = "/run/secrets/relay-secret";
              }
              // lib.optionalAttrs direct {
                direct = {
                  enable = true;
                  inherit (o.direct) mtaSts;
                  ipv6 = net.publicIPv6 != null;
                  acmeEmail =
                    if o.direct.acmeEmail != null then o.direct.acmeEmail else "postmaster@${lib.head o.domains}";
                  inherit dkimSelector;
                  dkimKeyFiles = lib.genAttrs o.domains (d: "/run/secrets/dkim-${d}");
                };
              };
            };

            network = lib.mkIf direct {
              # The first is the addresses' reverse name, which other mail servers check.
              publicHostnames = [ o.hostname ] ++ lib.optionals mtaSts (map (d: "mta-sts.${d}") o.domains);
              ingressPorts = [
                25
                465
                993
                # Let's Encrypt's challenge, and a redirect to 443.
                80
                443
              ];
            };

            dns = lib.mkIf direct (
              lib.concatMap (
                domain:
                let
                  public = dkimPublic pv.base domain;
                in
                dns.mailRecords {
                  inherit domain spf;
                  inherit (o) hostname;
                  # Not made yet: an assertion below says how.
                  dkim = lib.optional public.exists {
                    selector = dkimSelector;
                    publicKey = lib.trim public.value;
                  };
                  dmarc = "v=DMARC1; p=${o.direct.dmarcPolicy}; rua=mailto:postmaster@${domain}";
                  # Changes with the policy, which is what tells a sender to read it again.
                  mtaStsId = if mtaSts then dns.hash "${o.hostname} ${o.direct.mtaSts}" else null;
                  services = [
                    {
                      service = "imaps";
                      port = 993;
                    }
                    {
                      service = "submissions";
                      port = 465;
                    }
                    {
                      service = "jmap";
                      port = 443;
                    }
                  ];
                }
              ) o.domains
              ++ [
                {
                  name = o.hostname;
                  type = "CAA";
                  data = {
                    flags = 0;
                    tag = "issue";
                    value = "letsencrypt.org";
                  };
                }
              ]
              # What a bounce, with no sender's domain to check, is checked against.
              ++ lib.optional (!(lib.elem o.hostname o.domains)) {
                name = o.hostname;
                type = "TXT";
                content = lib.concatStringsSep " " ([ "v=spf1" ] ++ ips ++ [ "-all" ]);
              }
            );

            # Mail, accounts and settings: one RocksDB, local disk, the app's own dataset.
            # The receiver's record of what it delivered goes with it, so a relay retry after a
            # move is still recognised.
            localState = {
              "/var/lib/stalwart" = "${pv.stateRoot}/clients/${pv.base}/stalwart";
            }
            // lib.optionalAttrs (!direct) {
              "/var/lib/cloudflare-email-lmtp" = "${pv.stateRoot}/clients/${pv.base}/cloudflare-email-lmtp";
            }
            # The certificates move with the app, rather than being asked for again on each node.
            // lib.optionalAttrs direct {
              "/var/lib/acme" = "${pv.stateRoot}/clients/${pv.base}/acme";
            };

            secrets = {
              admin-password = {
                generator = pv.base;
                file = "admin-password";
              };
            }
            // lib.optionalAttrs direct (
              lib.listToAttrs (
                map (
                  d:
                  lib.nameValuePair "dkim-${d}" {
                    generator = dkimGen pv.base d;
                    file = "key.pem";
                  }
                ) o.domains
              )
            )
            // lib.optionalAttrs (!direct) {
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
              ingress = lib.mkIf (config.tunnel.id != "" && !direct) { ${o.hostname} = "unix:${socket}"; };
              # The socket directory is 0750 nginx:nginx.
              socketGroups = lib.mkIf (config.tunnel.id != "" && !direct) [ "nginx" ];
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
      lib.mapAttrs (_: a: {
        share = true;
        files = {
          admin-password = { };
        }
        // lib.optionalAttrs (a.stalwart.delivery == "relay") {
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
        ''
        + lib.optionalString (a.stalwart.delivery == "relay") ''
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
      ) (lib.filterAttrs (_: a: a.stalwart.delivery == "relay") apps)
      // lib.listToAttrs (
        lib.concatLists (
          lib.mapAttrsToList (
            name: a:
            map (
              domain:
              lib.nameValuePair (dkimGen name domain) {
                share = true;
                files."key.pem" = { };
                files.public.secret = false;
                runtimeInputs = [
                  pkgs.coreutils
                  pkgs.openssl
                ];
                # 2048 bits: what every receiver verifies, in a record of a usual size.
                script = ''
                  openssl genrsa -out "$out/key.pem" 2048
                  openssl rsa -in "$out/key.pem" -pubout -outform DER | base64 -w0 > "$out/public"
                '';
              }
            ) a.stalwart.domains
          ) (lib.filterAttrs (_: a: a.stalwart.delivery == "direct") apps)
        )
      );

    assertions =
      lib.concatLists (
        lib.mapAttrsToList (
          n: a:
          [
            {
              assertion = a.network.publicIPv4 != null;
              message = "clusterApps.${n}: stalwart.delivery = \"direct\" needs network.publicIPv4 (and network.hostOctet): other mail servers connect to it, and most of them only over IPv4.";
            }
            {
              assertion = a.tunnel.id == "";
              message = "clusterApps.${n}: stalwart.delivery = \"direct\" serves its hostname on its public addresses, so it takes no tunnel. Remove tunnel.id.";
            }
          ]
          ++ map (d: {
            assertion = (dkimPublic n d).exists;
            message = "clusterApps.${n}: ${d} has no DKIM key yet (${(dkimPublic n d).storedAs}): `avc secrets provision`.";
          }) a.stalwart.domains
        ) (lib.filterAttrs (_: a: a.stalwart.delivery == "direct") apps)
      )
      ++ lib.mapAttrsToList (n: a: {
        assertion = a.preview.slots == 0;
        message = "clusterApps.${n}: the stalwart kind has no previews (preview.slots must be 0). A copy would be a second mail server with the same accounts and outbound queue, and would send what is queued.";
      }) apps;
  };
}
