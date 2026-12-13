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
# Inbound mail comes from the Cloudflare email relay through cloudflare-email-lmtp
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

  basePlan = [
    {
      "@type" = "upsert";
      object = "Domain";
      value = lib.listToAttrs (
        lib.imap0 (
          i: name:
          lib.nameValuePair (domainRef i) {
            inherit name;
            # Cloudflare signs outbound mail itself; a second signature from here would be
            # broken by its header changes anyway.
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
  }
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
    cloudflareTokenFile = mkOption { type = types.path; };
    relayKeyFile = mkOption { type = types.path; };
    relaySecretFile = mkOption { type = types.path; };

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
      after = [ "network.target" ];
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
          "cloudflare-token:${cfg.cloudflareTokenFile}"
        ];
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

    services.cloudflare-email-lmtp = {
      enable = true;
      lmtp = "127.0.0.1:${toString lmtpPort}";
      inherit (cfg) domains;
      keyFile = cfg.relayKeyFile;
      secretFile = cfg.relaySecretFile;
    };

    # The tunnel's origin: /inbound/ to the receiver, the rest to Stalwart.
    systemd.tmpfiles.rules = [ "d ${socketDir} 0750 nginx nginx -" ];
    users.users.nginx.extraGroups = [ config.services.cloudflare-email-lmtp.group ];
    services.nginx = {
      enable = true;
      recommendedProxySettings = true;
      virtualHosts.${cfg.hostname} = {
        listen = [ { addr = "unix:${socket}"; } ];
        extraConfig = "client_max_body_size 30m;";
        locations."/inbound/".proxyPass = "http://unix:${config.services.cloudflare-email-lmtp.listen}:";
        locations."/" = {
          proxyPass = "http://127.0.0.1:${toString httpPort}";
          proxyWebsockets = true;
        };
      };
    };
    systemd.services.nginx.serviceConfig.ReadWritePaths = [ socketDir ];
  };
}
