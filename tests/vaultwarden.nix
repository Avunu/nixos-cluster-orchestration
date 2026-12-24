# The vaultwarden kind (modules/kinds/vaultwarden.nix) on the fixture node1, as an app added
# to the fixture's; and the server itself, started with the settings the kind gives it: they
# are ones this Vaultwarden knows, nobody can register, and its sign-in goes to the IdP. What
# authentik answers (a verified email address, a refresh token) is samba-nix's to prove.
#
# Run: nix build .#checks.<system>.vaultwarden
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  extended = modules: (nodeSystem.extendModules { inherit modules; }).config;
  base = {
    clusterApps.demo-vault = {
      vaultwarden.hostname = "vault.example.com";
      oidc.idp = "demo-idm";
      tunnel.id = "00000000-0000-4000-8000-000000000009";
    };
  };
  c = extended [ base ];
  app = c.clusterApps.demo-vault;
  guest = c.containers.demo-vault.config;
  settings = guest.services.vaultwarden.config;
  withSlots = extended [
    base
    { clusterApps.demo-vault.preview.slots = 1; }
  ];
  # The fixture has no secrets for an app that only this test adds.
  refusals =
    cfg:
    lib.filter (
      m: lib.hasPrefix "clusterApps.demo-vault: " m && !(lib.hasInfix "no generated value" m)
    ) (map (a: a.message) (lib.filter (a: !a.assertion) cfg.assertions));
  refuses = cfg: needle: lib.any (lib.hasInfix needle) (refusals cfg);

  checks = [
    {
      name = "single sign-on is the only way in, at the IdP the app names";
      ok =
        settings.SSO_ONLY
        && !settings.SIGNUPS_ALLOWED
        && settings.SSO_AUTHORITY == "https://auth.example.com/application/o/demo-vault/"
        && settings.SSO_CLIENT_ID == "demo-vault";
    }
    {
      name = "authentik has the client, and both read one secret, which is in no setting";
      ok =
        c.containers.demo-idm.config.services.samba-dc.authentik.oidcApplications.demo-vault.redirectUris
        == [ "https://vault.example.com/identity/connect/oidc-signin" ]
        && app.secrets.oidc-client-secret == c.clusterApps.demo-idm.secrets.authentik-oidc-demo-vault
        && !(settings ? SSO_CLIENT_SECRET);
    }
    {
      name = "loopback only, behind the tunnel, with its state in the app's";
      ok =
        settings.ROCKET_ADDRESS == "127.0.0.1"
        && app.tunnel.ingress."vault.example.com" == "http://127.0.0.1:8222"
        && app.localState ? "/var/lib/vaultwarden"
        && guest.systemd.services.vaultwarden.serviceConfig.StateDirectory == "vaultwarden";
    }
    {
      name = "a preview is refused";
      ok = refuses withSlots "has no previews";
    }
    {
      name = "nothing about the app itself is refused";
      ok = refusals c == [ ];
    }
  ];
  failed = map (x: x.name) (lib.filter (x: !x.ok) checks);
  environment = lib.concatStringsSep "\n" (
    lib.mapAttrsToList (
      n: v: "export ${n}=${lib.escapeShellArg (if lib.isBool v then lib.boolToString v else toString v)}"
    ) (lib.filterAttrs (_: v: v != null) settings)
  );
in
if failed != [ ] then
  throw "vaultwarden: ${lib.concatStringsSep "; " failed}"
else
  pkgs.runCommand "vaultwarden-kind"
    {
      nativeBuildInputs = [
        pkgs.curl
        pkgs.jq
      ];
    }
    ''
      ${environment}
      mkdir data
      printf secret > client-secret
      export DATA_FOLDER=$PWD/data SSO_CLIENT_SECRET_FILE=$PWD/client-secret WEB_VAULT_ENABLED=false
      ${lib.getExe pkgs.vaultwarden} > log 2>&1 &
      for _ in $(seq 60); do curl -sf http://127.0.0.1:8222/alive > /dev/null && break; sleep 1; done
      curl -sf http://127.0.0.1:8222/alive > /dev/null || { cat log; exit 1; }
      config=$(curl -sf http://127.0.0.1:8222/api/config)
      echo "$config"
      [ "$(jq -r .environment.vault <<< "$config")" = https://vault.example.com ]
      # Registration by the clients' own form, and a password sign-in.
      code=$(curl -s -o answer -w '%{http_code}' http://127.0.0.1:8222/identity/accounts/register/send-verification-email \
        -H 'content-type: application/json' -d '{"email":"mallory@example.org","name":"m","receiveMarketingEmails":false}')
      cat answer; echo; [ "$code" = 400 ]
      code=$(curl -s -o answer -w '%{http_code}' http://127.0.0.1:8222/identity/connect/token \
        -d 'grant_type=password&username=a@example.com&password=x&scope=api+offline_access&client_id=web&device_identifier=00000000-0000-4000-8000-000000000001&device_name=x&device_type=9')
      cat answer; echo; [ "$code" = 400 ]; grep -qi sso answer
      ! grep -i 'unknown\|deprecated' log
      touch $out
    ''
