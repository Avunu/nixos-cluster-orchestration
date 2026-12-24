# Eval-level checks for modules/kinds/stalwart.nix against the fixture node1 configuration (the
# demo-mail instance). What the server does with the plan is tests/stalwart-vm.nix's to prove;
# what can regress here unnoticed is the wiring: the tunnel's origin, the state on local disk,
# the secrets and where they land, and the plan the guest applies.
#
# Run: nix build .#checks.<system>.stalwart
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  c = nodeSystem.config;
  app = c.clusterApps.demo-mail;
  container = c.containers.demo-mail;
  guest = container.config;
  sw = guest.services.cluster-stalwart;
  rx = guest.services.cloudflare-email-lmtp;
  gens = c.cluster.secrets.generators;

  extended = modules: (nodeSystem.extendModules { inherit modules; }).config;
  withSlots = extended [ { clusterApps.demo-mail.preview.slots = 1; } ];

  # The same app on public addresses of its own (stalwart.delivery = "direct").
  directCfg = extended [
    (
      { lib, ... }:
      {
        clusterApps.demo-mail = {
          stalwart.delivery = "direct";
          tunnel.id = lib.mkForce "";
          network = {
            publicIPv4 = "203.0.113.1";
            publicIPv6 = "2001:db8:e::5";
            hostOctet = 5;
          };
        };
      }
    )
  ];
  direct = directCfg.clusterApps.demo-mail;
  directGuest = directCfg.containers.demo-mail.config;
  directPlan = map builtins.fromJSON (
    lib.filter (l: l != "") (
      lib.splitString "\n" (
        builtins.unsafeDiscardStringContext (
          builtins.readFile directGuest.services.cluster-stalwart.planFile
        )
      )
    )
  );
  directOps = object: lib.filter (op: op.object == object) directPlan;
  record =
    name: type: map (r: r.content) (lib.filter (r: r.name == name && r.type == type) direct.dns);
  withoutAddress = extended [ { clusterApps.demo-mail.stalwart.delivery = "direct"; } ];

  messages = cfg: map (a: a.message) (lib.filter (a: !a.assertion) cfg.assertions);
  refuses = cfg: needle: lib.any (lib.hasInfix needle) (messages cfg);

  plan = map builtins.fromJSON (
    lib.filter (l: l != "") (
      lib.splitString "\n" (builtins.unsafeDiscardStringContext (builtins.readFile sw.planFile))
    )
  );
  ops = object: lib.filter (op: op.object == object) plan;
  route = (lib.head (ops "MtaRoute")).value.cloudflare;

  checks = [
    {
      name = "the guest runs Stalwart 1.x from a plan, and nixpkgs' 0.15 module is off";
      ok =
        sw.enable
        && lib.versionAtLeast sw.package.version "1"
        && !(guest.services.stalwart.enable or false)
        && guest.systemd.services.stalwart.serviceConfig.User == "stalwart"
        && guest.boot.isContainer
        && app.tier == "monolith";
    }
    {
      name = "the tunnel's origin is the nginx socket, probed on Stalwart's live endpoint";
      ok =
        app.tunnel.ingress == {
          "mail.example.com" = "unix:/run/stalwart-web/http.sock";
        }
        && sw.socket == "/run/stalwart-web/http.sock"
        && lib.elem "nginx" app.tunnel.socketGroups
        && app.tunnel.probePath == "/healthz/live";
    }
    {
      name = "nginx sends /inbound/ to the receiver and the rest to Stalwart's loopback HTTP listener";
      ok =
        let
          vh = guest.services.nginx.virtualHosts."mail.example.com";
        in
        vh.locations."/inbound/".proxyPass == "http://unix:${rx.listen}:"
        && vh.locations."/".proxyPass == "http://127.0.0.1:8080"
        && lib.elem rx.group guest.users.users.nginx.extraGroups;
    }
    {
      name = "the receiver takes the app's domains and delivers to the LMTP listener on loopback";
      ok =
        rx.enable
        &&
          rx.domains == [
            "example.com"
            "example.net"
          ]
        && rx.lmtp == "127.0.0.1:24"
        && rx.keyFile == "/run/secrets/relay-key"
        && rx.secretFile == "/run/secrets/relay-secret";
    }
    {
      name = "the database and the receiver's record are one dataset, so one allocation; nothing is on JuiceFS";
      ok =
        app.localState == {
          "/var/lib/stalwart" = "/state/clients/demo-mail/stalwart";
          "/var/lib/cloudflare-email-lmtp" = "/state/clients/demo-mail/cloudflare-email-lmtp";
        }
        && app.juicefsPaths == { }
        && app.backup.localSnapshot;
    }
    {
      name = "three generated secrets and one asked for, shared, each mounted read-only";
      ok =
        gens.demo-mail.share
        &&
          lib.attrNames gens.demo-mail.files == [
            "admin-password"
            "relay-key"
            "relay-secret"
          ]
        && gens.demo-mail-email.share
        && gens.demo-mail-email.prompts.cloudflare-token.type == "hidden"
        &&
          app.secrets.cloudflare-token == {
            generator = "demo-mail-email";
            file = "cloudflare-token";
          }
        && lib.all (s: container.bindMounts."/run/secrets/${s}".isReadOnly) [
          "admin-password"
          "relay-key"
          "relay-secret"
          "cloudflare-token"
        ];
    }
    {
      name = "the plan: the domains without DKIM, the loopback listeners, and the app's account last";
      ok =
        map (d: d.name) (lib.attrValues (lib.head (ops "Domain")).value) == [
          "example.com"
          "example.net"
        ]
        && lib.all (d: d.dkimManagement."@type" == "Manual") (
          lib.attrValues (lib.head (ops "Domain")).value
        )
        && (lib.head (ops "MtaStageData")).value.dkimSignDomain."else" == "false"
        &&
          (lib.head (ops "NetworkListener")).value.lmtp.bind == {
            "127.0.0.1:24" = true;
          }
        &&
          (lib.head (ops "NetworkListener")).value.http.bind == {
            "127.0.0.1:8080" = true;
          }
        && (lib.last plan).object == "Account"
        &&
          (lib.last plan).matchOn == [
            "name"
            "domainId"
          ];
    }
    {
      name = "outbound for other domains leaves through Cloudflare's SMTP endpoint, the token read from its credential";
      ok =
        route."@type" == "Relay"
        && route.host == "smtp.mx.cloudflare.net"
        && route.port == 465
        && route.implicitTls
        # 1.2.2 moved the credentials into `auth`; the plan follows the package.
        && (
          let
            secret = {
              "@type" = "File";
              filePath = "/run/credentials/stalwart.service/cloudflare-token";
            };
          in
          if lib.versionAtLeast sw.package.version "1.2.2" then
            route.auth == {
              "@type" = "Basic";
              username = "api_token";
              inherit secret;
            }
          else
            route.authUsername == "api_token" && route.authSecret == secret
        )
        && (lib.head (ops "MtaOutboundStrategy")).value.route."else" == "'cloudflare'"
        && lib.elem "cloudflare-token:/run/secrets/cloudflare-token" guest.systemd.services.stalwart.serviceConfig.LoadCredential;
    }
    {
      name = "no secret is in the plan";
      ok = !(lib.hasInfix "fixture placeholder" (builtins.readFile sw.planFile));
    }
    {
      name = "direct: the mail and web ports on the app's own addresses, and no tunnel";
      ok =
        lib.sort lib.lessThan direct.network.ingressPorts == [
          25
          80
          443
          465
          993
        ]
        && direct.tunnel.ingress == { }
        && lib.head direct.network.publicHostnames == "mail.example.com"
        && lib.elem 25 directGuest.networking.firewall.interfaces.eth0.allowedTCPPorts;
    }
    {
      name = "direct: no relay, no token, and a DKIM key for each domain, its public half committed";
      ok =
        lib.attrNames direct.secrets == [
          "admin-password"
          "dkim-example.com"
          "dkim-example.net"
        ]
        && !(directGuest.services.cloudflare-email-lmtp.enable)
        && !(directCfg.cluster.secrets.generators ? demo-mail-email)
        && !directCfg.cluster.secrets.generators.demo-mail-dkim-example-com.files.public.secret
        && lib.elem "dkim-example.com:/run/secrets/dkim-example.com" directGuest.systemd.services.stalwart.serviceConfig.LoadCredential
        && refuses directCfg "example.com has no DKIM key yet";
    }
    {
      name = "direct: mail goes to each domain's MX, signed, and comes in on 25, 465 and 993 with TLS";
      ok =
        (lib.head (directOps "MtaOutboundStrategy")).value.route."else" == "'mx'"
        && (lib.head (directOps "MtaRoute")).value.mx.ipLookupStrategy == "v4ThenV6"
        &&
          lib.attrNames (lib.head (directOps "NetworkListener")).value == [
            "http"
            "imaps"
            "smtp"
            "submissions"
          ]
        && lib.length (lib.attrValues (lib.head (directOps "DkimSignature")).value) == 2;
    }
    {
      name = "direct: the DNS a mail domain needs";
      ok =
        record "example.net" "MX" == [ "mail.example.com" ]
        && record "example.net" "TXT" == [ "v=spf1 ip4:203.0.113.1 ip6:2001:db8:e::5 -all" ]
        &&
          record "_dmarc.example.net" "TXT" == [
            "v=DMARC1; p=quarantine; rua=mailto:postmaster@example.net"
          ]
        && lib.length (record "_mta-sts.example.net" "TXT") == 1
        && lib.length (record "_smtp._tls.example.net" "TXT") == 1
        && lib.elem "mta-sts.example.net" direct.network.publicHostnames
        && lib.length (record "mail.example.com" "CAA") == 1;
    }
    {
      name = "direct without a public address, or with a tunnel, is refused";
      ok =
        refuses withoutAddress "needs network.publicIPv4"
        && refuses withoutAddress "so it takes no tunnel"
        && !(refuses directCfg "needs network.publicIPv4");
    }
    {
      name = "no preview: no slot, and a slot is refused";
      ok =
        app.preview.slots == 0
        && refuses withSlots "the stalwart kind has no previews"
        && !(refuses c "the stalwart kind has no previews");
    }
  ];

  failed = lib.filter (x: !x.ok) checks;
  gen = gens.demo-mail.finalScript;
in
pkgs.runCommand "stalwart-checks" { } (
  if failed == [ ] then
    ''
      ${lib.concatMapStringsSep "\n" (x: ''echo "ok: ${x.name}"'') checks}

      mkdir gen && out=$PWD/gen ${gen}
      grep -qx '[0-9a-f]\{48\}' gen/admin-password
      grep -qx '[0-9a-f]\{64\}' gen/relay-key
      grep -qx '[0-9a-f]\{64\}' gen/relay-secret
      test "$(cat gen/relay-key)" != "$(cat gen/relay-secret)"
      echo "ok: the generator makes hex values, long enough for the receiver, each different"
      touch $out
    ''
  else
    ''
      echo "FAILED:" >&2
      ${lib.concatMapStringsSep "\n" (x: ''echo "  - ${x.name}" >&2'') failed}
      exit 1
    ''
)
