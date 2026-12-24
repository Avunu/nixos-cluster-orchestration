# modules/kinds/stalwart-guest.nix — inside a stalwart app's container (modules/kinds/stalwart.nix).
#
# Stalwart 1.x keeps every setting in its own database, as JMAP objects; the one file on disk
# (config.json) names the database. nixpkgs' services.stalwart still writes the 0.15 TOML and
# cannot run it, so this module runs the server itself:
#
#   stalwart.service   ExecStartPre applies the plan: it starts the server in recovery mode
#                      (one HTTP listener, on loopback, no mail services), runs
#                      `stalwart-cli apply` against it, and stops it. ExecStart then starts the
#                      server normally. The server is never running while its settings change,
#                      and a changed plan changes the unit, so a deploy restarts it.
#
# The plan is NDJSON, one `stalwart-cli apply` operation per line: the settings the kind owns
# (domains, the loopback listeners, the outbound route through Cloudflare, no DKIM signing of
# its own, no SMTP AUTH on the LMTP listener, the web UI from the store), then whatever the app
# adds (`plan`: accounts, more listeners, ACME). `upsert` matches on each object's label (a
# domain's or a listener's `name`), so re-applying changes nothing and deletes nothing;
# removing an object is a `destroy` in the plan, by hand.
#
# Secrets reach the server as systemd credentials, readable by its own user, and the plan names
# them by path ({"@type":"File"}); the server reads a secret each time it uses it, so nothing
# secret is in the database or the store. STALWART_RECOVERY_ADMIN, from the generated admin
# password, is the account the plan is applied with, and stays set on the running server as its
# break-glass administrator (Stalwart logs a warning for that at each start).
#
# With `direct.enable` the server is on the internet itself: it listens on 25, 465 and 993,
# delivers to each domain's own MX and signs with the domains' DKIM keys, and nginx serves the
# rest on 443. NixOS's security.acme gets the certificate, through nginx on port 80; the
# server reads it as a credential, so a renewal restarts it. Until the first one is issued
# (the DNS has to lead here), both serve the self-signed one security.acme makes.
#
# Otherwise inbound mail comes from the Cloudflare email relay through cloudflare-email-lmtp
# (Avunu/cloudflare-email), which delivers to the LMTP listener on 127.0.0.1:24. An nginx on a
# unix socket, the tunnel's origin, sends /inbound/ to the receiver and everything else to
# Stalwart's HTTP listener (JMAP, the web UI, autoconfig).
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  cfg = config.services.cluster-stalwart;
  d = cfg.direct;
  acmeDir = config.security.acme.certs.${cfg.hostname}.directory;

  credDir = "/run/credentials/stalwart.service";
  httpPort = 8080;
  recoveryPort = 8079;
  lmtpPort = 24;
  socketDir = "/run/stalwart-web";
  socket = "${socketDir}/http.sock";

  configJson = pkgs.writeText "stalwart-config.json" (
    builtins.toJSON {
      "@type" = "RocksDb";
      path = "${cfg.dataDir}/db";
    }
  );

  # JMAP maps and lists are objects, never arrays: { "<key>": true } and { "0": ... }.
  set = xs: lib.genAttrs xs (_: true);
  domainRef = i: "domain${toString i}";

  # Cloudflare's SMTP takes the API token as the password of the user `api_token`. 1.2.2 moved
  # a relay's credentials into `auth` and drops the old fields, so the shape follows the package.
  tokenSecret = {
    "@type" = "File";
    filePath = "${credDir}/cloudflare-token";
  };
  relayAuth =
    if lib.versionAtLeast cfg.package.version "1.2.2" then
      {
        auth = {
          "@type" = "Basic";
          username = "api_token";
          secret = tokenSecret;
        };
      }
    else
      {
        authUsername = "api_token";
        authSecret = tokenSecret;
      };

  # 2048-bit RSA keys, one per domain, named by a selector of the cluster's own.
  dkimRef = i: "dkim${toString i}";
  directPlan = [
    {
      "@type" = "upsert";
      object = "NetworkListener";
      value =
        lib.mapAttrs
          (name: l: {
            inherit name;
            bind = set [ "[::]:${toString l.port}" ];
            inherit (l) protocol;
            useTls = true;
            implicitTls = l.port != 25;
          })
          {
            smtp = {
              port = 25;
              protocol = "smtp";
            };
            submissions = {
              port = 465;
              protocol = "smtp";
            };
            imaps = {
              port = 993;
              protocol = "imap";
            };
          }
        // {
          http = {
            name = "http";
            protocol = "http";
            bind = set [ "127.0.0.1:${toString httpPort}" ];
            useTls = false;
          };
        };
    }
    {
      # Every client of the web listener comes through nginx; its address, which the
      # server's own limits and blocks go by, is in the header nginx adds to.
      "@type" = "update";
      object = "Http";
      value.clientIpSource = "xForwardedFor";
    }
    {
      "@type" = "upsert";
      object = "MtaRoute";
      value = {
        local = {
          "@type" = "Local";
          name = "local";
        };
        mx = {
          "@type" = "Mx";
          name = "mx";
          # Only the families it has a public address of: over the other, mail would leave
          # from an address its SPF record and reverse name don't cover.
          ipLookupStrategy = if cfg.direct.ipv6 then "v4ThenV6" else "v4Only";
        };
      };
    }
    {
      "@type" = "update";
      object = "MtaOutboundStrategy";
      value.route = {
        match."0" = {
          "if" = "is_local_domain(rcpt_domain)";
          "then" = "'local'";
        };
        "else" = "'mx'";
      };
    }
    {
      "@type" = "upsert";
      object = "Certificate";
      matchOn = [ "certificate" ];
      value.tls = {
        certificate = {
          "@type" = "File";
          filePath = "${credDir}/tls-cert";
        };
        privateKey = {
          "@type" = "File";
          filePath = "${credDir}/tls-key";
        };
      };
    }
    {
      "@type" = "update";
      object = "SystemSettings";
      value.defaultCertificateId = "#tls";
    }
    {
      "@type" = "upsert";
      object = "DkimSignature";
      matchOn = [
        "domainId"
        "selector"
      ];
      value = lib.listToAttrs (
        lib.imap0 (
          i: domain:
          lib.nameValuePair (dkimRef i) {
            "@type" = "Dkim1RsaSha256";
            domainId = "#${domainRef i}";
            selector = cfg.direct.dkimSelector;
            privateKey = {
              "@type" = "File";
              filePath = "${credDir}/dkim-${domain}";
            };
          }
        ) cfg.domains
      );
    }
    # The server's own defaults, written out: the relay's plan sets both otherwise, and a
    # server that was on the relay has them in its database.
    {
      "@type" = "update";
      object = "MtaStageAuth";
      value.require = {
        match = { };
        "else" = "local_port != 25";
      };
    }
    {
      "@type" = "update";
      object = "MtaStageData";
      value.dkimSignDomain = {
        match."0" = {
          "if" = "is_local_domain(sender_domain) && !is_empty(authenticated_as)";
          "then" = "sender_domain";
        };
        "else" = "false";
      };
    }
  ];

  # Both ways of delivery.
  commonPlan = [
    {
      "@type" = "upsert";
      object = "Domain";
      value = lib.listToAttrs (
        lib.imap0 (
          i: name:
          lib.nameValuePair (domainRef i) {
            inherit name;
            # On the relay Cloudflare signs outbound mail itself, and a second signature from
            # here would be broken by its header changes. Directly, the keys are the plan's.
            dkimManagement."@type" = "Manual";
          }
        ) cfg.domains
      );
    }
    {
      "@type" = "update";
      object = "SystemSettings";
      value = {
        defaultHostname = cfg.hostname;
        defaultDomainId = "#${domainRef 0}";
      };
    }
  ];
  relayPlan = [
    {
      "@type" = "upsert";
      object = "NetworkListener";
      value = {
        lmtp = {
          name = "lmtp";
          protocol = "lmtp";
          bind = set [ "127.0.0.1:${toString lmtpPort}" ];
          useTls = false;
        };
        http = {
          name = "http";
          protocol = "http";
          bind = set [ "127.0.0.1:${toString httpPort}" ];
          useTls = false;
        };
      };
    }
    {
      "@type" = "upsert";
      object = "MtaRoute";
      value = {
        local = {
          "@type" = "Local";
          name = "local";
        };
        cloudflare = {
          "@type" = "Relay";
          name = "cloudflare";
          host = "smtp.mx.cloudflare.net";
          port = 465;
          protocol = "smtp";
          implicitTls = true;
        }
        // relayAuth;
      };
    }
    {
      # Local domains are delivered here; everything else leaves through Cloudflare.
      "@type" = "update";
      object = "MtaOutboundStrategy";
      value.route = {
        match."0" = {
          "if" = "is_local_domain(rcpt_domain)";
          "then" = "'local'";
        };
        "else" = "'cloudflare'";
      };
    }
  ]
  ++ [
    {
      # SMTP AUTH is required on every port but 25 by default, LMTP's 24 included. The LMTP
      # listener is on loopback and its one client, the receiver, has checked the relay's
      # signature; any other listener keeps the default.
      "@type" = "update";
      object = "MtaStageAuth";
      value.require = {
        match."0" = {
          "if" = "listener == 'lmtp'";
          "then" = "false";
        };
        "else" = "local_port != 25";
      };
    }
    {
      "@type" = "update";
      object = "MtaStageData";
      value.dkimSignDomain = {
        match = { };
        "else" = "false";
      };
    }
  ];
  basePlan =
    commonPlan
    ++ (if cfg.direct.enable then directPlan else relayPlan)
    # The server fetches its web UI from GitHub, the latest release, which refuses an older
    # server; serve the bundle nixpkgs pairs with the package instead, from the store.
    ++ lib.optional (cfg.package ? webui) {
      "@type" = "upsert";
      object = "Application";
      matchOn = [ "description" ];
      value.webui = {
        description = "Stalwart Web Interface";
        resourceUrl = "file://${cfg.package.webui}/webui.zip";
        urlPrefix = set [
          "/admin"
          "/account"
        ];
      };
    };

  planFile = pkgs.writeText "stalwart-plan.ndjson" (
    lib.concatMapStrings (op: builtins.toJSON op + "\n") (basePlan ++ cfg.plan)
  );

  # Starts the server in recovery mode on loopback, applies the plan, stops it.
  applyPlan = pkgs.writeShellScript "stalwart-apply-plan" ''
    set -euo pipefail
    export STALWART_RECOVERY_ADMIN="admin:$(< "$CREDENTIALS_DIRECTORY/admin-password")"
    STALWART_RECOVERY_MODE=1 \
      STALWART_RECOVERY_MODE_BIND=127.0.0.1 \
      STALWART_RECOVERY_MODE_PORT=${toString recoveryPort} \
      ${lib.getExe' cfg.package "stalwart"} --config=${configJson} &
    server=$!
    trap 'kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true' EXIT

    for _ in $(seq 120); do
      if ${lib.getExe pkgs.curl} -s -o /dev/null http://127.0.0.1:${toString recoveryPort}/; then
        break
      fi
      kill -0 "$server" || { echo "stalwart exited in recovery mode" >&2; exit 1; }
      sleep 0.5
    done

    STALWART_URL=http://127.0.0.1:${toString recoveryPort} \
      STALWART_USER=admin \
      STALWART_PASSWORD="''${STALWART_RECOVERY_ADMIN#admin:}" \
      ${lib.getExe cfg.cliPackage} --no-color apply --file ${planFile}
  '';

  start = pkgs.writeShellScript "stalwart-start" ''
    set -euo pipefail
    export STALWART_RECOVERY_ADMIN="admin:$(< "$CREDENTIALS_DIRECTORY/admin-password")"
    exec ${lib.getExe' cfg.package "stalwart"} --config=${configJson}
  '';
in
{
  options.services.cluster-stalwart = {
    enable = lib.mkEnableOption "Stalwart, configured by a declarative plan";

    package = mkOption {
      type = types.package;
      default = pkgs.stalwart_1;
      defaultText = lib.literalExpression "pkgs.stalwart_1";
    };

    cliPackage = mkOption {
      type = types.package;
      default = pkgs.stalwart-cli;
      defaultText = lib.literalExpression "pkgs.stalwart-cli";
    };

    hostname = mkOption {
      type = types.str;
      description = "The server's hostname: its default hostname, and the public URL of its web UI and JMAP.";
    };

    domains = mkOption {
      type = types.nonEmptyListOf types.str;
      description = "The mail domains. The first is the default domain.";
    };

    plan = mkOption {
      type = types.listOf types.attrs;
      default = [ ];
      description = "More `stalwart-cli apply` operations, applied after the module's own.";
    };

    dataDir = mkOption {
      type = types.str;
      default = "/var/lib/stalwart";
    };

    adminPasswordFile = mkOption { type = types.path; };
    # The relay's; not read with direct.enable.
    cloudflareTokenFile = mkOption { type = types.path; };
    relayKeyFile = mkOption { type = types.path; };
    relaySecretFile = mkOption { type = types.path; };

    direct = {
      enable = lib.mkEnableOption "sending and receiving on the container's own public addresses";
      ipv6 = mkOption {
        type = types.bool;
        default = false;
        description = "Whether the app has a public IPv6 address to send from.";
      };
      mtaSts = mkOption {
        type = types.enum [
          "none"
          "testing"
          "enforce"
        ];
        default = "testing";
        description = "The mode of the MTA-STS policy served at mta-sts.<domain>.";
      };
      acmeEmail = mkOption {
        type = types.str;
        description = "The certificate authority's contact.";
      };
      dkimSelector = mkOption {
        type = types.str;
        default = "cluster";
      };
      dkimKeyFiles = mkOption {
        type = types.attrsOf types.path;
        default = { };
        description = "Each domain's DKIM private key, in PEM.";
      };
    };

    socket = mkOption {
      type = types.str;
      readOnly = true;
      default = socket;
      description = "The nginx socket: the tunnel's origin.";
    };

    planFile = mkOption {
      type = types.path;
      readOnly = true;
      default = planFile;
      description = "The rendered plan, for tests and for reading.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.users.stalwart = {
      isSystemUser = true;
      group = "stalwart";
      home = cfg.dataDir;
    };
    users.groups.stalwart = { };

    environment.systemPackages = [ cfg.cliPackage ];

    systemd.services.stalwart = {
      description = "Stalwart mail server";
      wantedBy = [ "multi-user.target" ];
      # With direct.enable, after the certificate, self-signed at the first start.
      after = [ "network.target" ] ++ lib.optional d.enable "acme-${cfg.hostname}.service";
      wants = lib.optional d.enable "acme-${cfg.hostname}.service";
      environment = {
        STALWART_HOSTNAME = cfg.hostname;
        STALWART_PUBLIC_URL = "https://${cfg.hostname}";
      };
      serviceConfig = {
        ExecStartPre = applyPlan;
        ExecStart = start;
        User = "stalwart";
        Group = "stalwart";
        LoadCredential = [
          "admin-password:${cfg.adminPasswordFile}"
        ]
        ++ lib.optional (!d.enable) "cloudflare-token:${cfg.cloudflareTokenFile}"
        ++ lib.optionals d.enable (
          [
            "tls-cert:${acmeDir}/fullchain.pem"
            "tls-key:${acmeDir}/key.pem"
          ]
          ++ lib.mapAttrsToList (domain: f: "dkim-${domain}:${f}") d.dkimKeyFiles
        );
        StateDirectory = "stalwart";
        StateDirectoryMode = "0700";
        WorkingDirectory = cfg.dataDir;
        # LMTP on port 24, and any listener under 1024 the plan adds (IMAPS, submissions).
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        LimitNOFILE = 65536;
        Restart = "on-failure";
        TimeoutStartSec = 300;
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ cfg.dataDir ];
      };
    };

    services.cloudflare-email-lmtp = lib.mkIf (!d.enable) {
      enable = true;
      lmtp = "127.0.0.1:${toString lmtpPort}";
      inherit (cfg) domains;
      keyFile = cfg.relayKeyFile;
      secretFile = cfg.relaySecretFile;
    };

    # The tunnel's origin: /inbound/ to the receiver, the rest to Stalwart.
    systemd.tmpfiles.rules = lib.optional (!d.enable) "d ${socketDir} 0750 nginx nginx -";
    users.users.nginx.extraGroups = lib.optional (
      !d.enable
    ) config.services.cloudflare-email-lmtp.group;

    security.acme = lib.mkIf d.enable {
      acceptTerms = true;
      defaults.email = d.acmeEmail;
      certs.${cfg.hostname}.reloadServices = [ "stalwart.service" ];
    };
    services.nginx = {
      enable = true;
      recommendedProxySettings = true;
      recommendedTlsSettings = lib.mkIf d.enable true;
      virtualHosts = {
        ${cfg.hostname} = lib.mkMerge [
          {
            extraConfig = "client_max_body_size 30m;";
            locations."/" = {
              proxyPass = "http://127.0.0.1:${toString httpPort}";
              proxyWebsockets = true;
            };
          }
          (lib.mkIf (!d.enable) {
            listen = [ { addr = "unix:${socket}"; } ];
            locations."/inbound/".proxyPass = "http://unix:${config.services.cloudflare-email-lmtp.listen}:";
          })
          (lib.mkIf d.enable {
            default = true;
            enableACME = true;
            forceSSL = true;
          })
        ];
      }
      # Each domain's MTA-STS policy, at the name the standard gives it. A certificate of its
      # own: one domain whose DNS is not here yet does not hold up the others'.
      // lib.optionalAttrs (d.enable && d.mtaSts != "none") (
        lib.listToAttrs (
          map (
            domain:
            lib.nameValuePair "mta-sts.${domain}" {
              enableACME = true;
              forceSSL = true;
              locations."= /.well-known/mta-sts.txt" = {
                alias = pkgs.writeText "mta-sts.txt" (
                  lib.concatMapStrings (l: l + "\r\n") [
                    "version: STSv1"
                    "mode: ${d.mtaSts}"
                    "mx: ${cfg.hostname}"
                    "max_age: 604800"
                  ]
                );
                extraConfig = "default_type text/plain;";
              };
              locations."/".return = "404";
            }
          ) cfg.domains
        )
      );
    };
    systemd.services.nginx.serviceConfig.ReadWritePaths = lib.mkIf (!d.enable) [ socketDir ];
  };
}
