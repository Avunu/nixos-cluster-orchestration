# VM test: the fixture's demo-idm (modules/kinds/samba-dc.nix) in a NixOS container, as
# a node runs it but without the cluster around it. The guest is the app's own module,
# under nspawn with the capabilities a node gives it (none beyond nspawn's), its secrets
# made by the kind's own generators and bind-mounted at /run/secrets, as a node mounts
# them. What it checks:
#
#   - the DC provisions inside the container and its KDC and LDAP server run;
#   - the Administrator gets a Kerberos ticket from the DC's private address, and LDAPS
#     there presents the generated certificate, valid for the DC's name under the app's CA;
#   - the declared user exists, with its POSIX ids;
#   - authentik comes up, its LDAP source syncs the declared user and group over LDAPS
#     (checked against the app's CA), and demo-grafana is an application with the
#     secret Grafana reads;
#   - from the host: the health check reports the DC and authentik up, and the backup's
#     preCommand writes samba-tool's backup, which the rehearsal's verifyCommand accepts;
#   - after the container restarts, the DC comes back on its provisioned state.
#
# Run: nix build .#checks.x86_64-linux.samba-dc-container -L   (needs KVM)
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  c = nodeSystem.config;
  name = "demo-idm";
  app = c.clusterApps.${name};
  gens = c.cluster.secrets.generators;
  secretsDir = "/run/samba-dc-test-secrets";

  # The app's secrets, as a node makes them: each generator the app reads, run by its
  # own script into a directory, then each mounted file under its guest name.
  generators = lib.unique (lib.mapAttrsToList (_: s: s.generator) app.secrets);
  makeSecrets = pkgs.writeShellScript "samba-dc-test-secrets" ''
    set -eu
    work=$(mktemp -d)
    ${lib.concatMapStrings (g: ''
      mkdir -p "$work/${g}"
      out="$work/${g}" ${gens.${g}.finalScript}
    '') generators}
    install -d -m 0700 ${secretsDir}
    ${lib.concatStrings (
      lib.mapAttrsToList (guestName: s: ''
        install -m 0400 "$work/${s.generator}/${s.file}" ${secretsDir}/${guestName}
      '') app.secrets
    )}
    rm -rf "$work"
  '';

  krb5Conf = pkgs.writeText "krb5.conf" ''
    [libdefaults]
      default_realm = AD.EXAMPLE.COM
      dns_lookup_kdc = false
      dns_lookup_realm = false
      rdns = false
    [realms]
      AD.EXAMPLE.COM = {
        kdc = 10.21.0.10
      }
  '';

  health = c.systemd.services.cluster-samba-dc-health.serviceConfig.ExecStart;
in
pkgs.testers.runNixOSTest {
  name = "samba-dc-container";

  nodes.machine = {
    containers.${name} = {
      autoStart = true;
      privateNetwork = true;
      # As a node gives it: authentik migrates its database on the first start.
      timeoutStartSec = app.startTimeout;
      inherit (app) additionalCapabilities;
      bindMounts."/run/secrets" = {
        hostPath = secretsDir;
        isReadOnly = true;
      };
      config = {
        imports = [
          app.module
          # As a node's: no filesystem tools in the guest.
          (import ../lib/filesystems.nix { inherit lib; }).container
        ];
        networking = {
          firewall.enable = true;
          useHostResolvConf = false;
          useNetworkd = true;
        };
        system.stateVersion = c.containers.${name}.config.system.stateVersion;
      };
    };
    # The secrets exist before the container starts, as agenix has them on a node.
    systemd.services.samba-dc-test-secrets = {
      before = [ "container@${name}.service" ];
      requiredBy = [ "container@${name}.service" ];
      serviceConfig = {
        ExecStart = makeSecrets;
        RemainAfterExit = true;
        Type = "oneshot";
      };
    };
    environment.systemPackages = [ pkgs.jq ];
    # Samba, PostgreSQL, and authentik's server and worker.
    virtualisation = {
      cores = 4;
      diskSize = 8192;
      memorySize = 6144;
    };
  };

  testScript = ''
    import json
    import shlex

    NAME = "${name}"
    SECRETS = "${secretsDir}"
    ROOT = f"/var/lib/nixos-containers/{NAME}"

    def run(cmd):
        return machine.succeed(f"nixos-container run {NAME} -- sh -c {shlex.quote(cmd)}")

    def guest_journal():
        script = (
            "ip -4 addr; systemctl --failed --no-pager; "
            "journalctl -b --no-pager -u samba-dc -u samba-dc-configure -u samba-dc-tls-install "
            "-u authentik -u authentik-migrate | grep -v -e 'Task ' -e 'scheduled tasks' | tail -n 150; "
            "systemctl status authentik --no-pager -l | tail -n 40"
        )
        print(machine.execute(f"nixos-container run {NAME} -- sh -c {shlex.quote(script)}")[1])

    try:
        machine.wait_for_unit(f"container@{NAME}.service", timeout=1800)
        machine.wait_until_succeeds(
            f"nixos-container run {NAME} -- systemctl is-active samba-dc-configure.service", timeout=600
        )
    except Exception:
        guest_journal()
        raise

    with subtest("the DC provisions under nspawn and runs its KDC and LDAP server"):
        machine.wait_until_succeeds(
            f"nixos-container run {NAME} -- samba-tool processes | grep -q kdc_server", timeout=300
        )
        procs = run("samba-tool processes")
        assert "ldap_server" in procs, procs
        assert run("cat /var/lib/samba/samba-dc-identity.json").strip() == '{"netbiosName": "EXAMPLE", "realm": "AD.EXAMPLE.COM"}'

    with subtest("Kerberos and LDAPS answer on the private address"):
        machine.succeed(
            f"cat {SECRETS}/samba-dc-admin-password | nixos-container run {NAME} -- "
            "env KRB5_CONFIG=${krb5Conf} KRB5CCNAME=/tmp/admin-cc ${pkgs.krb5}/bin/kinit Administrator@AD.EXAMPLE.COM"
        )
        tickets = run("KRB5CCNAME=/tmp/admin-cc ${pkgs.krb5}/bin/klist")
        assert "krbtgt/AD.EXAMPLE.COM@AD.EXAMPLE.COM" in tickets, tickets
        tls = run(
            "${pkgs.openssl}/bin/openssl s_client -connect 10.21.0.10:636 -CAfile /run/secrets/samba-dc-tls-ca "
            "-verify_hostname dc1.ad.example.com -verify_return_error </dev/null 2>&1"
        )
        assert "Verify return code: 0 (ok)" in tls, tls
        # Samba binds to the DC's address alone.
        listening = run("${pkgs.iproute2}/bin/ss -Htln")
        assert "0.0.0.0:636" not in listening and "*:636" not in listening, listening

    with subtest("the declared user is in the directory"):
        machine.wait_until_succeeds(
            f"nixos-container run {NAME} -- samba-tool user show alice --attributes=uidNumber | grep -q 'uidNumber: 10001'",
            timeout=300,
        )
        members = run("samba-tool group listmembers grafana-admins")
        assert "alice" in members.split(), members

    with subtest("authentik syncs the directory and has Grafana's application"):
        try:
            # Ready, or failed: either ends the wait.
            machine.wait_until_succeeds(
                f"nixos-container run {NAME} -- sh -c "
                + shlex.quote(
                    "curl -sf -o /dev/null http://127.0.0.1:9000/-/health/ready/ "
                    "|| systemctl is-failed -q authentik.service"
                ),
                timeout=900,
            )
            machine.succeed(f"nixos-container run {NAME} -- curl -sf -o /dev/null http://127.0.0.1:9000/-/health/ready/")
        except Exception:
            guest_journal()
            raise
        token = machine.succeed(f"sed -n 's/^AUTHENTIK_BOOTSTRAP_TOKEN=//p' {SECRETS}/authentik-env").strip()

        def api(path):
            return run(f"curl -sf -H 'Authorization: Bearer {token}' 'http://127.0.0.1:9000/api/v3{path}'")

        def api_ready(path, test):
            machine.wait_until_succeeds(
                f"nixos-container run {NAME} -- sh -c "
                + shlex.quote(f"curl -sf -H 'Authorization: Bearer {token}' 'http://127.0.0.1:9000/api/v3{path}' | ${pkgs.jq}/bin/jq -e '{test}'"),
                timeout=900,
            )

        api_ready("/sources/ldap/samba-dc-ldap/", ".slug == \"samba-dc-ldap\"")
        api_ready("/core/users/?username=alice", ".results | length == 1")
        alice = json.loads(api("/core/users/?username=alice"))["results"][0]
        assert alice["email"] == "alice@example.com", alice
        api_ready(
            "/core/groups/?name=grafana-admins&include_users=true",
            '[.results[0].users_obj[]?.username] == ["alice"]',
        )
        api_ready("/providers/oauth2/?client_id=demo-grafana", ".results | length == 1")
        grafana = json.loads(api("/providers/oauth2/?client_id=demo-grafana"))["results"][0]
        secret = machine.succeed(f"cat {SECRETS}/authentik-oidc-demo-grafana").strip()
        assert grafana["client_secret"] == secret, "Grafana's client secret is not the one it mounts"
        assert [u["url"] for u in grafana["redirect_uris"]] == ["https://grafana.example.com/login/generic_oauth"], grafana

    with subtest("the host's health check reports the DC and authentik up"):
        machine.succeed("${health}")
        metrics = machine.succeed(f"cat /var/lib/prometheus-node-exporter-text/cluster_samba_dc_{NAME}.prom")
        assert f'cluster_samba_dc_up{{app="{NAME}"}} 1' in metrics, metrics
        assert f'cluster_samba_dc_authentik_up{{app="{NAME}"}} 1' in metrics, metrics

    with subtest("the backup's export and the rehearsal's check"):
        run(${builtins.toJSON app.backup.preCommand})
        run(${builtins.toJSON app.backup.preCommand})
        backups = run("ls /var/lib/samba-dc-backup").split()
        assert len(backups) == 1 and backups[0].endswith(".tar.bz2"), backups
        machine.succeed(f"ROOT={ROOT} bash -euo pipefail -c {shlex.quote(${builtins.toJSON app.backup.verifyCommand})}")

    with subtest("after a restart the DC comes back on its provisioned state"):
        machine.succeed(f"systemctl restart container@{NAME}.service")
        machine.wait_until_succeeds(
            f"nixos-container run {NAME} -- samba-tool processes | grep -q kdc_server", timeout=600
        )
        log = run("journalctl -b -u samba-dc-provision --no-pager")
        assert "already provisioned" in log, log
  '';
}
