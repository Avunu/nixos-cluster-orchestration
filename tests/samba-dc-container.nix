# VM test: the fixture's demo-idm (modules/kinds/samba-dc.nix) in a NixOS container, as
# a node runs it but without the cluster around it. The guest is the app's own module,
# under nspawn with the capabilities a node gives it (none beyond nspawn's), its secrets
# made by the kind's own generators and bind-mounted at /run/secrets, as a node mounts
# them. What it checks:
#
#   - the DC provisions inside the container and its KDC and LDAP server run;
#   - the Administrator gets a Kerberos ticket from the DC's private address, and LDAPS
#     there presents the generated certificate, valid for the DC's name under the app's CA;
#   - the declared user exists, with its POSIX ids and the UPN <login>@<upnSuffix>;
#   - the card PKI, made by the kind's own generators (the CA and the KDC), and alice's
#     card certificate signed by pki.py from a stand-in card's attested key
#     (tests/lib/fake-yubikey.py, its own attestation root in place of Yubico's): the
#     DC maps the certificate to alice, and alice gets a ticket with the card's key,
#     by her login and by her email address;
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
  rakazoIssuer = c.containers.demo-rakazo.config.services.rakazo.server.settings.OIDC_ISSUER;
  secretsDir = "/run/samba-dc-test-secrets";

  # The app's secrets, as a node makes them: each generator the app reads, run by its
  # own script into a directory, then each mounted file under its guest name. The card
  # CA first: the KDC's generator reads it, at $in/<generator>/<file>, as the runner
  # gives it.
  generators = [
    "demo-idm-pkinit-ca"
  ]
  ++ lib.unique (lib.mapAttrsToList (_: s: s.generator) app.secrets);
  pkiPython = pkgs.python3.withPackages (ps: [ ps.cryptography ]);
  makeSecrets = pkgs.writeShellScript "samba-dc-test-secrets" ''
    set -eu
    export PATH=${
      lib.makeBinPath [
        pkiPython
        pkgs.coreutils
        pkgs.gnugrep
        pkgs.openssl
      ]
    }
    work=$(mktemp -d)
    ${lib.concatMapStrings (g: ''
      mkdir -p "$work/${g}"
      # With nothing of this environment, as avc runs a generator (in bubblewrap, --clearenv).
      env -i out="$work/${g}" in="$work" HOME=/var/empty ${gens.${g}.finalScript}
    '') generators}
    # alice's card: a stand-in that attests its key under a root of its own, and the
    # card generator's own signing step, checked against that root in place of Yubico's.
    python3 -I ${./lib/fake-yubikey.py} "$work/card" --serial 12345678
    mkdir -p "$work/demo-idm-card-alice"
    python3 -I ${../modules/kinds/samba-dc/pki.py} card --out "$work/demo-idm-card-alice" \
      --ca-cert "$work/demo-idm-pkinit-ca/ca.pem" --ca-key "$work/demo-idm-pkinit-ca/ca-key.pem" \
      --request "$work/card/request.pem" --attestation "$work/card/attestation.pem" \
      --serial 12345678 --login alice --upn alice@example.com --days 30 \
      --roots "$work/card/roots.pem" --intermediates "$work/card/intermediates.pem"
    # The card generator itself, as avc runs it (no environment), on the stand-in's
    # attestation: refused, as Yubico's roots are the only ones it trusts, and by the
    # chain check, which starts openssl from the PATH the script sets.
    mkdir -p "$work/prompts" "$work/card-generator"
    cp "$work/card/request.pem" "$work/prompts/request"
    cp "$work/card/attestation.pem" "$work/prompts/attestation"
    if env -i out="$work/card-generator" in="$work" prompts="$work/prompts" HOME=/var/empty \
        ${gens."demo-idm-card-alice".finalScript} 2> "$work/card-generator.err"; then
      echo "the card generator signed a stand-in card's attestation" >&2
      exit 1
    fi
    if ! grep -q "does not chain to Yubico's PIV roots" "$work/card-generator.err"; then
      cat "$work/card-generator.err" >&2
      exit 1
    fi
    install -d -m 0700 ${secretsDir}
    ${lib.concatStrings (
      lib.mapAttrsToList (guestName: s: ''
        install -m 0400 "$work/${s.generator}/${s.file}" ${secretsDir}/${guestName}
      '') app.secrets
    )}
    # The public files, which a node mounts from the repository (extraBindMounts).
    install -m 0444 "$work/demo-idm-pkinit-ca/ca.pem" ${secretsDir}/samba-dc-pkinit-ca
    install -m 0444 "$work/demo-idm-pkinit-kdc/kdc-cert.pem" ${secretsDir}/samba-dc-pkinit-kdc-cert
    install -m 0444 "$work/demo-idm-card-alice/cert.pem" ${secretsDir}/samba-dc-card-alice
    # What the card would keep to itself, for the test's kinit.
    install -m 0400 "$work/card/card.key" ${secretsDir}/test-card-key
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
        pkinit_anchors = FILE:/run/secrets/samba-dc-pkinit-ca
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
      bindMounts = {
        "/run/secrets" = {
          hostPath = secretsDir;
          isReadOnly = true;
        };
      }
      # The state is mounts of host directories, as on a node: a unit that wants to move or
      # replace its state directory cannot.
      // lib.mapAttrs (_: hostPath: {
        inherit hostPath;
        isReadOnly = false;
      }) app.localState;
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
    # Made root's and empty, as a node makes them (lib/mk-app-container.nix, bindSources).
    systemd.tmpfiles.rules = map (d: "d ${d} 0755 root root -") (lib.attrValues app.localState);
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

    def run(cmd):
        return machine.succeed(f"nixos-container run {NAME} -- sh -c {shlex.quote(cmd)}")

    def guest_journal():
        script = (
            "ip -4 addr; systemctl --failed --no-pager; "
            "journalctl -b --no-pager -u samba-dc -u samba-dc-configure -u samba-dc-tls-install -u samba-dc-pkinit-install -u samba-dc-reconcile "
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
        upn = run("samba-tool user show alice --attributes=userPrincipalName")
        assert "userPrincipalName: alice@example.com" in upn, upn

    with subtest("alice's card certificate maps to her, and her card's key gets her a ticket"):
        # The reconciler pins the certificate by issuer and serial.
        machine.wait_until_succeeds(
            f"nixos-container run {NAME} -- samba-tool user show alice --attributes=altSecurityIdentities "
            "| grep -q 'altSecurityIdentities: X509:<I>'",
            timeout=300,
        )
        pk = "--pk-user=FILE:/run/secrets/samba-dc-card-alice,/run/secrets/test-card-key"
        heimdal = "env KRB5_CONFIG=${krb5Conf} KRB5CCNAME=/tmp/alice-cc ${pkgs.heimdal}/bin"
        run(f"{heimdal}/kinit {pk} alice@AD.EXAMPLE.COM </dev/null")
        tickets = run(f"{heimdal}/klist")
        assert "alice@AD.EXAMPLE.COM" in tickets, tickets
        run(f"{heimdal}/kdestroy")
        # Heimdal keeps the name it asked by, the enterprise one, as the cache's principal.
        run(f"{heimdal}/kinit --enterprise {pk} alice@example.com </dev/null")
        tickets = run(f"{heimdal}/klist")
        assert "alice\\@example.com@AD.EXAMPLE.COM" in tickets, tickets
        assert "krbtgt/AD.EXAMPLE.COM@AD.EXAMPLE.COM" in tickets, tickets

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
        # Her UPN, which is her email address (upnSuffix).
        api_ready("/core/users/?username=alice@example.com", ".results | length == 1")
        alice = json.loads(api("/core/users/?username=alice@example.com"))["results"][0]
        assert alice["email"] == "alice@example.com", alice
        api_ready(
            "/core/groups/?name=grafana-admins&include_users=true",
            '[.results[0].users_obj[]?.username] == ["alice@example.com"]',
        )
        api_ready("/providers/oauth2/?client_id=demo-grafana", ".results | length == 1")
        grafana = json.loads(api("/providers/oauth2/?client_id=demo-grafana"))["results"][0]
        secret = machine.succeed(f"cat {SECRETS}/authentik-oidc-demo-grafana").strip()
        assert grafana["client_secret"] == secret, "Grafana's client secret is not the one it mounts"
        assert [u["url"] for u in grafana["redirect_uris"]] == ["https://grafana.example.com/login/generic_oauth"], grafana

    with subtest("authentik has Rakazo's application, at the issuer Rakazo is told, for its groups only"):
        api_ready("/providers/oauth2/?client_id=demo-rakazo", ".results | length == 1")
        # As the tunnel sends it: Rakazo compares this issuer with its own setting, exactly.
        discovery = json.loads(run(
            "curl -sf -H 'Host: auth.example.com' -H 'X-Forwarded-Proto: https' "
            "http://127.0.0.1:9000/application/o/demo-rakazo/.well-known/openid-configuration"
        ))
        assert discovery["issuer"] == "${rakazoIssuer}", discovery
        assert "S256" in discovery["code_challenge_methods_supported"], discovery
        # The application's own answer for a user in the group. For one in none, samba-nix's
        # server-authentik test covers the refusal.
        alice = json.loads(api("/core/users/?username=alice@example.com"))["results"][0]["pk"]
        access = json.loads(api(f"/core/applications/demo-rakazo/check_access/?for_user={alice}"))
        assert access["passing"] is True, access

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
        # The rehearsal reads the restored state under one root.
        for guest, host in ${builtins.toJSON app.localState}.items():
            machine.succeed(f"mkdir -p $(dirname /root/rehearsal{guest}) && ln -s {host} /root/rehearsal{guest}")
        machine.succeed(f"ROOT=/root/rehearsal bash -euo pipefail -c {shlex.quote(${builtins.toJSON app.backup.verifyCommand})}")

    with subtest("after a restart the DC comes back on its provisioned state, and so does authentik"):
        machine.succeed(f"systemctl restart container@{NAME}.service")
        machine.wait_until_succeeds(
            f"nixos-container run {NAME} -- samba-tool processes | grep -q kdc_server", timeout=600
        )
        log = run("journalctl -b -u samba-dc-provision --no-pager")
        assert "already provisioned" in log, log
        # The configure step and the reconciler ran again on it, against this start's LDAP
        # server: the state directory still has the last one's sockets.
        machine.execute(f"nixos-container run {NAME} -- systemctl is-system-running --wait", timeout=900)
        for unit in ["samba-dc-configure", "samba-dc-reconcile"]:
            state = run(f"systemctl show {unit} -p Result -p ExecMainStatus -p ExecMainExitTimestampMonotonic")
            log = run(f"journalctl -b -u {unit} --no-pager | tail -n 40")
            assert "Result=success" in state and "ExitTimestampMonotonic=0" not in state, state + log
        machine.wait_until_succeeds(
            f"nixos-container run {NAME} -- curl -sf -o /dev/null http://127.0.0.1:9000/-/health/ready/", timeout=900
        )
        machine.succeed("${health}")
  '';
}
