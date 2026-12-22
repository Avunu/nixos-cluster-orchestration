# Eval-level checks for modules/kinds/samba-dc.nix, against the fixture node1
# configuration (the demo-idm instance, with authentik, and demo-grafana signing in
# through it). The DC and authentik running in the container are
# tests/samba-dc-container.nix; what can regress unnoticed is the wiring these check.
#
# Run: nix build .#checks.<system>.samba-dc
{
  pkgs,
  lib,
  clusterLib,
  topology,
  nodeSystem,
}:
let
  c = nodeSystem.config;
  app = c.clusterApps.demo-idm;
  guest = c.containers.demo-idm.config;
  dc = guest.services.samba-dc.server;
  fw = guest.networking.firewall;
  gens = c.cluster.secrets.generators;
  grafana = c.clusterApps.demo-grafana;
  grafanaOauth = c.containers.demo-grafana.config.services.grafana.settings."auth.generic_oauth";

  checks = [
    {
      # The public IPv6 side is bridged past the host's firewall
      # (lib/mk-app-container.nix), so a global allow would publish 88/636
      # to the internet. WARP traffic arrives over lo and needs nothing.
      name = "the container's firewall is on and opens no ports";
      ok =
        fw.enable
        && fw.allowedTCPPorts == [ ]
        && fw.allowedUDPPorts == [ ]
        && fw.allowedTCPPortRanges == [ ]
        && fw.allowedUDPPortRanges == [ ]
        && lib.all (i: i.allowedTCPPorts or [ ] == [ ] && i.allowedUDPPorts or [ ] == [ ]) (
          lib.attrValues fw.interfaces
        )
        && !dc.firewall.enable;
    }
    {
      # What FreeIPA's podman needed ("all") is gone: Samba runs on the guest's systemd.
      name = "the container asks for no capability beyond nspawn's own";
      ok = app.additionalCapabilities == [ ];
    }
    {
      name = "the DC is on a dummy link, inside the pool, and binds there alone";
      ok =
        guest.systemd.network.netdevs."30-dc0".netdevConfig.Kind == "dummy"
        && clusterLib.net.cidrContains topology.privateServices "10.21.0.10"
        && dc.hostIp == "10.21.0.10"
        && guest.networking.hosts."10.21.0.10" == [ "dc1.ad.example.com" ];
    }
    {
      name = "the declared directory reaches the DC";
      ok =
        dc.domain.realm == "AD.EXAMPLE.COM"
        && dc.users ? alice
        && dc.groups.grafana-admins.members == [ "alice" ];
    }
    {
      name = "secrets come from the app's mounts, never the store";
      ok =
        dc.adminPasswordFile == "/run/secrets/samba-dc-admin-password"
        && dc.authentik.bindPasswordFile == "/run/secrets/samba-dc-authentik-bind-password"
        && app.secrets.samba-dc-tls-key.generator == "demo-idm-tls"
        && gens.demo-idm-tls.files ? "ca-key.pem"
        && !(app.secrets ? samba-dc-tls-ca-key);
    }
    {
      # Samba refuses to start without them (its own samba-dc-tls-check).
      name = "the certificate is installed before the DC starts";
      ok =
        lib.elem "samba-dc.service" guest.systemd.services.samba-dc-tls-install.requiredBy
        && lib.elem "samba-dc.service" guest.systemd.services.samba-dc-tls-install.before;
    }
    {
      name = "the certificate is made again when the DC's name or address changes";
      ok =
        gens.demo-idm-tls.validation == {
          fqdn = "dc1.ad.example.com";
          privateIp4 = "10.21.0.10";
          realm = "AD.EXAMPLE.COM";
        };
    }
    {
      name = "backed up: samba-tool's own backup and the state, from a ZFS snapshot, and authentik's database";
      ok =
        app.backup.localSnapshot
        && app.backup.engine == "postgresql"
        && lib.hasInfix "samba-tool domain backup offline" app.backup.preCommand
        && app.backup.verifyCommand != null
        && lib.elem "samba-dc.service" app.backup.appUnits
        && lib.elem "authentik.service" app.backup.appUnits
        && app.localState ? "/var/lib/samba"
        && app.localState ? "/var/lib/postgresql"
        && c.systemd.services ? cluster-backup-demo-idm;
    }
    # ── smart cards ─────────────────────────────────────────────────────────
    {
      name = "users sign in as <login>@<upnSuffix>, and the realm stays the realm";
      ok = dc.domain.upnSuffix == "example.com" && dc.domain.realm == "AD.EXAMPLE.COM";
    }
    {
      # samba-nix refuses PKINIT files in the store, and a key that is not 0600.
      name = "PKINIT reads its files outside the store, installed before the DC starts";
      ok =
        dc.pkinit.enable
        && dc.pkinit.caFile == "/run/samba-dc-pkinit/ca.pem"
        && dc.pkinit.kdcCertificate == "/run/samba-dc-pkinit/kdc-cert.pem"
        && dc.pkinit.kdcKey == "/run/samba-dc-pkinit/kdc-key.pem"
        && dc.users.alice.certificateFile == "/run/samba-dc-pkinit/users/alice.pem"
        && lib.elem "samba-dc.service" guest.systemd.services.samba-dc-pkinit-install.requiredBy
        && lib.elem "samba-dc.service" guest.systemd.services.samba-dc-pkinit-install.before;
    }
    {
      # The CA's key signs cards on the operator's machine, and is on no node.
      name = "the card CA's key is the operators' alone; the KDC's key is the app's";
      ok =
        !gens.demo-idm-pkinit-ca.files."ca-key.pem".deploy
        && !gens.demo-idm-pkinit-ca.files."ca.pem".secret
        && !(lib.any (s: s.generator == "demo-idm-pkinit-ca") (lib.attrValues app.secrets))
        &&
          app.secrets.samba-dc-pkinit-kdc-key == {
            generator = "demo-idm-pkinit-kdc";
            file = "kdc-key.pem";
          };
    }
    {
      name = "the certificates are public, mounted from the repository and not from a secret";
      ok =
        lib.all
          (n: app.extraBindMounts ? "/run/secrets/${n}" && app.extraBindMounts."/run/secrets/${n}".isReadOnly)
          [
            "samba-dc-pkinit-ca"
            "samba-dc-pkinit-kdc-cert"
            "samba-dc-card-alice"
          ]
        && !gens.demo-idm-card-alice.files."cert.pem".secret
        && !gens.demo-idm-pkinit-kdc.files."kdc-cert.pem".secret;
    }
    {
      # A new card, a new name or a new lifetime is a new certificate; nothing else is.
      name = "a card's certificate is made again for another card, name or lifetime";
      ok =
        gens.demo-idm-card-alice.validation == {
          serial = 12345678;
          upn = "alice@example.com";
          days = 1825;
        }
        && gens.demo-idm-card-alice.dependencies == [ "demo-idm-pkinit-ca" ]
        && gens.demo-idm-pkinit-kdc.dependencies == [ "demo-idm-pkinit-ca" ];
    }
    {
      # pki.py refuses a key the card did not attest; these are what it is checked against.
      name = "a card is signed only against Yubico's attestation roots";
      ok =
        let
          script = gens.demo-idm-card-alice.script;
        in
        lib.hasInfix "--serial 12345678" script
        && lib.hasInfix "yubico-piv-roots.pem" script
        && lib.hasInfix "yubico-piv-intermediates.pem" script
        && gens.demo-idm-card-alice.prompts ? request
        && gens.demo-idm-card-alice.prompts ? attestation;
    }
    {
      name = "health is reported, by every node, since any may run the DC";
      ok = c.systemd.timers ? cluster-samba-dc-health;
    }

    # ── authentik ───────────────────────────────────────────────────────────
    {
      name = "authentik is on the app's tunnel and listens on loopback only";
      ok =
        app.tunnel.ingress."auth.example.com" == "http://127.0.0.1:9000"
        &&
          guest.services.authentik.settings.listen == {
            http = [ "127.0.0.1:9000" ];
            https = [ "127.0.0.1:9443" ];
            metrics = [ "127.0.0.1:9300" ];
          };
    }
    {
      # Checked against the app's CA, by the name the certificate carries.
      name = "authentik reads the DC over LDAPS by name, against the app's CA";
      ok =
        guest.services.samba-dc.authentik.ldap.uri == "ldaps://dc1.ad.example.com"
        && guest.services.samba-dc.authentik.ldap.caFile == "/run/secrets/samba-dc-tls-ca";
    }
    {
      name = "an app with oidc.idp is an application in authentik, sharing one secret";
      ok =
        let
          oidc = guest.services.samba-dc.authentik.oidcApplications.demo-grafana;
        in
        oidc.secretFile == "/run/secrets/authentik-oidc-demo-grafana"
        && oidc.redirectUris == [ "https://grafana.example.com/login/generic_oauth" ]
        &&
          app.secrets.authentik-oidc-demo-grafana == {
            generator = "demo-idm-oidc-demo-grafana";
            file = "secret";
          }
        && grafana.secrets.oidc-client-secret == app.secrets.authentik-oidc-demo-grafana;
    }
    {
      name = "Grafana signs in at authentik's endpoints";
      ok =
        grafanaOauth.auth_url == "https://auth.example.com/application/o/authorize/"
        && grafanaOauth.token_url == "https://auth.example.com/application/o/token/"
        && grafanaOauth.api_url == "https://auth.example.com/application/o/userinfo/"
        && grafanaOauth.client_id == "demo-grafana";
    }
  ];

  failed = lib.filter (x: !x.ok) checks;

  # The last link of "stops nest": the stop Nomad waits on, within killTimeoutSeconds,
  # is the runner's, and it has to wait for the container. Since WS7 the runner runs as
  # nomad-apps and stops through polkit, with `systemctl stop`, which blocks until the
  # unit has stopped (its TimeoutStopSec, which is inside Nomad's). A `--no-block`
  # stop, or one as an account polkit refuses, would let Nomad think it was done while
  # the DC was still stopping. Read from the job JSON and the runner at build time:
  # reading them at evaluation would be import-from-derivation.
  stopsNestJob = ''
    job=${c.system.build.nomadJobs.demo-idm}
    runner=${c.system.build.appRunner}/bin/cluster-app-run
    task() { ${pkgs.jq}/bin/jq -r ".Job.TaskGroups[0].Tasks[0].$1" "$job"; }
    user=$(task User)
    [ "$user" = nomad-apps ] || { echo "FAILED: stops nest: the task runs as '$user', not nomad-apps" >&2; exit 1; }
    [ "$(task Config.command)" = ${clusterLib.nomad.appRunner} ] && [ "$(task 'Config.args | join(" ")')" = demo-idm ] \
      || { echo "FAILED: stops nest: the task is not cluster-app-run demo-idm" >&2; exit 1; }
    stops=$(grep -E 'systemctl stop "\$unit"' "$runner") \
      || { echo "FAILED: stops nest: the runner does not stop its container@ unit" >&2; exit 1; }
    ! grep -q -- '--no-block' <<<"$stops" \
      || { echo "FAILED: stops nest: the runner's stop does not wait" >&2; exit 1; }
    echo "stops nest: the task runs as $user, and its stop is a blocking systemctl stop"
  '';
in
pkgs.runCommand "samba-dc-checks" { } (
  if failed == [ ] then
    stopsNestJob
    + ''
      echo "${toString (builtins.length checks)} Samba DC checks passed"
      touch $out
    ''
  else
    ''
      echo "FAILED:" >&2
      ${lib.concatMapStringsSep "\n" (x: ''echo "  - ${x.name}" >&2'') failed}
      exit 1
    ''
)
