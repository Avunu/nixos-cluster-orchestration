# modules/kinds/vaultwarden.nix — clusterApps.<name>.vaultwarden: a password manager for
# the directory's users, on Vaultwarden (the Bitwarden clients' server).
#
#   vaultwarden = { hostname; config; };
#   oidc.idp = "<the sambaDc app whose authentik signs users in>";
#
# nixpkgs' services.vaultwarden, in one container on whichever node Nomad picks, behind the
# app's tunnel. This kind is its settings and its secret.
#
# ── who has an account ──────────────────────────────────────────────────────
# Whoever authentik lets in (`oidc.allowGroups` narrows that), and nobody else: single
# sign-on is the only way in, an account is made at a user's first sign-in, by the email
# address the directory gives them, and no one can register by themselves. A user disabled in
# the directory gets no new session, and an open one ends when its token is next refreshed.
#
# ── what single sign-on does not do ─────────────────────────────────────────
# A vault is encrypted with a key made from the user's master password, which the server never
# has. So each user still chooses one at the first sign-in and types it (or a client's PIN or
# biometrics) to open the vault. Nobody can reset it: put what the organisation must not lose
# in a collection that more than one person can open. The user's data stays when they leave.
#
# There is no /admin page: its settings would be kept in the database and override these.
{ config, lib, ... }:
let
  inherit (lib) mkOption types;
  hostApps = config.clusterApps;
  port = 8222;
  dataDir = "/var/lib/vaultwarden";
  secretCredential = "oidc-client-secret";

  vaultwardenType = types.submodule {
    options = {
      hostname = mkOption {
        type = types.str;
        example = "vault.example.com";
        description = "Where the vault is served, on the app's tunnel: what the Bitwarden clients take as the server's URL.";
      };
      config = mkOption {
        type = types.attrsOf (
          types.nullOr (
            types.oneOf [
              types.bool
              types.int
              types.str
            ]
          )
        );
        default = { };
        example = {
          SMTP_HOST = "mail.example.com";
          SMTP_FROM = "vault@example.com";
        };
        description = ''
          More of `services.vaultwarden.config`, as environment variables, over this kind's. It
          is in the Nix store: a secret goes in a file named by `<VARIABLE>_FILE`, mounted with
          the app's `secrets`.
        '';
      };
    };
  };

  guestModule = name: o: authHost: {
    services.vaultwarden = {
      enable = true;
      config = {
        DOMAIN = "https://${o.hostname}";
        ROCKET_ADDRESS = "127.0.0.1";
        ROCKET_PORT = port;
        # What Cloudflare's edge says the client's address is; the tunnel is the only way here.
        IP_HEADER = "CF-Connecting-IP";
        SIGNUPS_ALLOWED = false;
        SSO_ENABLED = true;
        SSO_ONLY = true;
        SSO_AUTHORITY = "https://${authHost}/application/o/${name}/";
        SSO_CLIENT_ID = name;
        SSO_CLIENT_SECRET_FILE = "/run/credentials/vaultwarden.service/${secretCredential}";
        SSO_PKCE = true;
        # offline_access: a refresh token, by which a session ends with the user's access.
        SSO_SCOPES = "email profile offline_access";
      }
      // o.config;
    };
    systemd.services.vaultwarden.serviceConfig.LoadCredential = [
      "${secretCredential}:/run/secrets/${secretCredential}"
    ];
    # The state directory is a mount the host made as root.
    systemd.tmpfiles.rules = [ "d ${dataDir} 0700 vaultwarden vaultwarden -" ];
  };

  apps = lib.filterAttrs (_: a: a.vaultwarden != null) hostApps;
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        let
          o = config.vaultwarden;
          pv = config.preview;
        in
        {
          options.vaultwarden = mkOption {
            type = types.nullOr vaultwardenType;
            default = null;
            description = "A password manager for the directory's users (modules/kinds/vaultwarden.nix).";
          };

          config = lib.mkIf (config.vaultwarden != null) {
            tier = lib.mkDefault "monolith";
            resources = {
              cpu = lib.mkDefault 500;
              memoryMB = lib.mkDefault 512;
            };
            oidc = {
              name = lib.mkDefault "Vaultwarden";
              redirectUris = [ "https://${o.hostname}/identity/connect/oidc-signin" ];
            };
            # SQLite, attachments, and the key the sessions are signed with.
            localState.${dataDir} = "${pv.stateRoot}/clients/${pv.base}/vaultwarden";
            secrets.${secretCredential} = {
              generator = "${config.oidc.idp}-oidc-${name}";
              file = "secret";
            };
            # Conditions on the leaves, not on `tunnel` (see kinds/odoo.nix).
            tunnel = {
              ingress = lib.mkIf (config.tunnel.id != "") {
                ${o.hostname} = "http://127.0.0.1:${toString port}";
              };
              probePath = lib.mkDefault "/alive";
            };
            backup = {
              engine = "none";
              localSnapshot = true;
              appUnits = [ "vaultwarden.service" ];
              verifyCommand = ''test -s "$ROOT${dataDir}/db.sqlite3"'';
            };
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
        message = "clusterApps.${n}: Vaultwarden signs in through oidc.idp, which must name a sambaDc app with authentik.enable.";
      }
      {
        assertion = a.preview.slots == 0;
        message = "clusterApps.${n}: the vaultwarden kind has no previews (preview.slots must be 0): a slot would hold a copy of everyone's vault.";
      }
    ]) apps
  );
}
