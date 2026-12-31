# modules/kinds/dev-data-server.nix — clusterApps.<name>.devDataServer: hands developers the
# sanitized database copies that modules/dev-data.nix makes.
#
#   devDataServer.hostname = "dev-data.example.com";
#   oidc.idp = "<the sambaDc app whose authentik signs people in>";
#
# nix-devops's dev-data-server (its docs/library.md, "Development data"), in one container
# behind the app's tunnel. A developer's command signs them in through authentik, and they get
# the copies of the apps whose `devData.groups` name a group they are in.
#
# ── who decides ─────────────────────────────────────────────────────────────
# This service does, by the ID token's `groups`, and authentik lets everyone through:
# `oidc.allowGroups` can name only the directory's groups, and an outside developer is in one
# made in authentik itself. Set it, and they are locked out.
#
# It keeps nothing: sessions are in memory and last 15 minutes. It holds the one key that
# opens the copies.
{
  config,
  inputs,
  lib,
  pkgs,
  topology,
  clusterLib,
  ...
}:
let
  inherit (lib) mkOption types;
  dd = clusterLib.devData;
  os = topology.objectStorage;
  hostApps = config.clusterApps;
  port = 8480;
  unit = "dev-data-server";
  server = inputs.nix-devops.lib.devData.server { inherit pkgs; };

  credentials = [
    "oidc-client-secret"
    "bucket-access-key"
    "bucket-secret-key"
    "identity"
  ];
  credential = c: "/run/credentials/${unit}.service/${c}";

  settings =
    name: o: authHost:
    builtins.toJSON {
      listen_port = port;
      url = "https://${o.hostname}";
      issuer = "https://${authHost}/application/o/${name}/";
      authorize_url = "https://${authHost}/application/o/authorize/";
      token_url = "https://${authHost}/application/o/token/";
      client_id = name;
      client_secret_file = credential "oidc-client-secret";
      identity_file = credential "identity";
      source = "devdata:${dd.bucket os}";
      s3 = {
        inherit (os) endpoint region;
        access_key_file = credential "bucket-access-key";
        secret_key_file = credential "bucket-secret-key";
      };
      rclone = lib.getExe pkgs.rclone;
      age = lib.getExe pkgs.age;
      projects = lib.mapAttrs (_: a: { inherit (a.devData) groups; }) (dd.sources hostApps);
    };

  guestModule = name: o: authHost: rec {
    environment.etc."${unit}.json".text = settings name o authHost;
    systemd.services.${unit} = {
      description = "Sanitized database copies for developers";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      restartTriggers = [ environment.etc."${unit}.json".text ];
      serviceConfig = {
        ExecStart = "${lib.getExe server} /etc/${unit}.json";
        LoadCredential = map (c: "${c}:/run/secrets/${c}") credentials;
        Restart = "on-failure";
        RestartSec = 5;
        DynamicUser = true;
        CapabilityBoundingSet = "";
        LockPersonality = true;
        PrivateDevices = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = "@system-service";
      };
    };
  };

  apps = lib.filterAttrs (_: a: a.devDataServer != null) hostApps;
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        let
          o = config.devDataServer;
        in
        {
          options.devDataServer = mkOption {
            type = types.nullOr (
              types.submodule {
                options.hostname = mkOption {
                  type = types.str;
                  example = "dev-data.example.com";
                  description = "Where developers' commands find it, on the app's tunnel.";
                };
              }
            );
            default = null;
            description = "The service that hands out sanitized database copies (modules/kinds/dev-data-server.nix).";
          };

          config = lib.mkIf (config.devDataServer != null) {
            tier = lib.mkDefault "monolith";
            resources = {
              cpu = lib.mkDefault 200;
              memoryMB = lib.mkDefault 512;
            };
            oidc = {
              name = lib.mkDefault "Development data";
              redirectUris = [ "https://${o.hostname}/callback" ];
            };
            secrets = {
              oidc-client-secret = {
                generator = "${config.oidc.idp}-oidc-${name}";
                file = "secret";
              };
              bucket-access-key = {
                generator = dd.bucketGenerator;
                file = "access-key";
              };
              bucket-secret-key = {
                generator = dd.bucketGenerator;
                file = "secret-key";
              };
              identity = {
                generator = dd.keyGenerator;
                file = "identity";
              };
            };
            # Conditions on the leaves, not on `tunnel` (see kinds/odoo.nix).
            tunnel = {
              ingress = lib.mkIf (config.tunnel.id != "") {
                ${o.hostname} = "http://127.0.0.1:${toString port}";
              };
              probePath = lib.mkDefault "/healthz";
            };
            # The copies are made again each night.
            backup.enable = lib.mkDefault false;
            module = guestModule name o hostApps.${config.oidc.idp}.sambaDc.authentik.hostname;
          };
        }
      )
    );
  };

  config.assertions = lib.concatLists (
    lib.mapAttrsToList (n: a: [
      {
        assertion =
          a.oidc != null
          && hostApps ? ${a.oidc.idp}
          && hostApps.${a.oidc.idp}.sambaDc != null
          && hostApps.${a.oidc.idp}.sambaDc.authentik.enable;
        message = "clusterApps.${n}: the devDataServer kind signs people in through oidc.idp, which must name a sambaDc app with authentik.enable.";
      }
      {
        assertion = a.preview.slots == 0;
        message = "clusterApps.${n}: the devDataServer kind has no previews (preview.slots must be 0).";
      }
      {
        assertion = a.nomad.count == 1;
        message = "clusterApps.${n}: one devDataServer runs (nomad.count must be 1): a sign-in is in its memory.";
      }
    ]) apps
  );
}
