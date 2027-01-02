# modules/kinds/dev-data-server.nix — clusterApps.<name>.devDataServer: hands developers the
# sanitized database copies that modules/dev-data.nix makes, and asks for one of now.
#
#   devDataServer.hostname = "dev-data.example.com";
#
#   devDataServer.oidc.issuer = "https://id.example.com/";   # any OpenID Connect provider, or
#   oidc.idp = "<a sambaDc app of this site>";               # one the site runs
#
# nix-devops's dev-data-server (its docs/library.md, "Development data"), in one container
# behind the app's tunnel. A developer's command signs them in through the provider, and they get
# the copies of the apps whose `devData.groups` name a group they are in.
#
# ── who decides ─────────────────────────────────────────────────────────────
# This service does, by the groups in the ID token. The provider lets everyone through to it.
# With `oidc.idp`, that means no `oidc.allowGroups`: it can name only the directory's groups,
# and would lock out a developer who is not in the directory.
#
# It keeps nothing: sessions are in memory and last 15 minutes, or for as long as they wait
# for a copy. It holds the one key that opens the copies.
#
# ── what it can ask of the node ─────────────────────────────────────────────
# For a copy of one of those apps, by name, at the socket of modules/dev-data.nix, which is
# mounted here. Nothing else: the node makes the copy, and the service never sees the data
# before it is sanitized.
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
    name: o: siteIssuer:
    builtins.toJSON {
      listen_port = port;
      url = "https://${o.hostname}";
      inherit (o.oidc) scopes;
      issuer = if siteIssuer != null then siteIssuer else o.oidc.issuer;
      client_id = if siteIssuer != null then name else o.oidc.clientId;
      groups_claim = o.oidc.groupsClaim;
      client_secret_file = credential "oidc-client-secret";
      identity_file = credential "identity";
      source = "devdata:${dd.bucket os}";
      make = if dd.sources hostApps == { } then null else "${dd.guestAskDir}/${dd.askSocket}";
      s3 = {
        inherit (os) endpoint region;
        access_key_file = credential "bucket-access-key";
        secret_key_file = credential "bucket-secret-key";
      };
      rclone = lib.getExe pkgs.rclone;
      age = lib.getExe pkgs.age;
      projects = lib.mapAttrs (_: a: { inherit (a.devData) groups; }) (dd.sources hostApps);
    };

  guestModule = name: o: siteIssuer: rec {
    environment.etc."${unit}.json".text = settings name o siteIssuer;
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
          # Whether the provider is one the site runs (`oidc.idp`).
          siteIdp = o.oidc.issuer == null;
        in
        {
          options.devDataServer = mkOption {
            type = types.nullOr (
              types.submodule {
                options = {
                  hostname = mkOption {
                    type = types.str;
                    example = "dev-data.example.com";
                    description = "Where developers' commands find it, on the app's tunnel.";
                  };
                  oidc = {
                    issuer = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      example = "https://id.example.com/realms/staff";
                      description = ''
                        The OpenID Connect provider that signs developers in: its issuer,
                        exactly as its discovery document gives it. null = the app's
                        `oidc.idp`, a sambaDc app of this site, which is then given the
                        client and its secret.
                      '';
                    };
                    clientId = mkOption {
                      type = types.str;
                      default = name;
                      defaultText = lib.literalExpression "the app's name";
                      description = "The client's id at the provider: confidential, with the redirect URI https://<hostname>/callback. With `oidc.idp`, always the app's name.";
                    };
                    groupsClaim = mkOption {
                      type = types.str;
                      default = "groups";
                      description = "The ID token's claim that lists the user's groups, as strings.";
                    };
                    scopes = mkOption {
                      type = types.listOf types.str;
                      default = [
                        "openid"
                        "profile"
                      ];
                      description = "The scopes asked for. Some providers give the groups only for one more.";
                    };
                  };
                };
              }
            );
            default = null;
            description = "The service that hands out sanitized database copies (modules/kinds/dev-data-server.nix).";
          };

          config = lib.mkIf (config.devDataServer != null) {
            tier = lib.mkDefault "monolith";
            # The directory, not the socket: a deploy that changes the unit makes a new one.
            extraBindMounts.${dd.guestAskDir} = {
              hostPath = dd.askDir;
              isReadOnly = true;
            };
            resources = {
              cpu = lib.mkDefault 200;
              memoryMB = lib.mkDefault 512;
            };
            oidc = lib.mkIf siteIdp {
              name = lib.mkDefault "Development data";
              redirectUris = [ "https://${o.hostname}/callback" ];
            };
            secrets = {
              oidc-client-secret = {
                generator = if siteIdp then "${config.oidc.idp}-oidc-${name}" else "${name}-oidc";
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
            module = guestModule name o (
              if siteIdp then
                "https://${hostApps.${config.oidc.idp}.sambaDc.authentik.hostname}/application/o/${name}/"
              else
                null
            );
          };
        }
      )
    );
  };

  # With the site's own provider the secret is the provider's (modules/kinds/samba-dc.nix).
  config.cluster.secrets.generators = lib.mapAttrs' (
    n: _:
    lib.nameValuePair "${n}-oidc" {
      share = true;
      prompts.secret = {
        description = "${n}: its OpenID Connect client's secret, from the provider";
        type = "hidden";
        persist = true;
      };
    }
  ) (lib.filterAttrs (_: a: a.devDataServer.oidc.issuer != null) apps);

  config.assertions = lib.concatLists (
    lib.mapAttrsToList (n: a: [
      {
        assertion =
          let
            inherit (a.devDataServer.oidc) issuer;
          in
          if issuer == null then
            hostApps ? ${a.oidc.idp}
            && hostApps.${a.oidc.idp}.sambaDc != null
            && hostApps.${a.oidc.idp}.sambaDc.authentik.enable
          else
            lib.hasPrefix "https://" issuer && a.oidc == null;
        message = "clusterApps.${n}: the devDataServer kind needs one OpenID Connect provider: devDataServer.oidc.issuer, an https:// address, or oidc.idp, a sambaDc app of this site.";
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
