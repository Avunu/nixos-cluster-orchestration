# The stalwart kind's guest (modules/kinds/stalwart-guest.nix) on a real Stalwart 1.x, without
# a cluster around it: the plan is applied in recovery mode and accepted, the server comes up on
# its loopback listeners, re-applying the plan changes nothing, the outbound route is
# Cloudflare's, and a message pushed as the relay pushes it, through the tunnel's nginx socket and
# cloudflare-email-lmtp, lands in a mailbox, read back over JMAP.
#
# Run: nix build .#checks.<system>.stalwart-vm
{
  pkgs,
  cloudflareEmail,
}:
let
  key = "k0123456789abcdef0123456789abcdef";
  secret = "s0123456789abcdef0123456789abcdef";
  adminPassword = "admin-password-for-the-vm-test";
  alicePassword = "alice-password-for-the-vm-test";
in
pkgs.testers.runNixOSTest {
  name = "stalwart-kind-guest";

  nodes.machine = {
    imports = [
      ../modules/kinds/stalwart-guest.nix
      cloudflareEmail.nixosModules.lmtp
    ];
    virtualisation.memorySize = 2048;

    services.cluster-stalwart = {
      enable = true;
      hostname = "mail.example.com";
      domains = [ "example.com" ];
      adminPasswordFile = pkgs.writeText "admin" adminPassword;
      cloudflareTokenFile = pkgs.writeText "cf" "not-a-real-token";
      relayKeyFile = pkgs.writeText "key" key;
      relaySecretFile = pkgs.writeText "secret" secret;
      plan = [
        {
          "@type" = "upsert";
          object = "Account";
          matchOn = [
            "name"
            "domainId"
          ];
          value.alice = {
            "@type" = "User";
            name = "alice";
            domainId = "#domain0";
            credentials."0" = {
              "@type" = "Password";
              secret = alicePassword;
            };
          };
        }
      ];
    };

    environment.systemPackages = [
      pkgs.curl
      pkgs.jq
    ];
  };

  testScript =
    { nodes, ... }:
    ''
      import base64, hashlib, hmac, json, time

      machine.wait_for_unit("stalwart.service")
      machine.wait_for_open_port(24)
      machine.wait_for_open_port(8080)
      machine.wait_for_unit("cloudflare-email-lmtp.service")
      machine.wait_for_unit("nginx.service")

      cli = "STALWART_URL=http://127.0.0.1:8080 STALWART_USER=admin STALWART_PASSWORD=${adminPassword} stalwart-cli --no-color"

      with subtest("the outbound route is Cloudflare's SMTP endpoint, over implicit TLS"):
          listed = [json.loads(l) for l in machine.succeed(f"{cli} query MtaRoute --json").splitlines() if l.strip()]
          assert sorted(r["name"] for r in listed) == ["cloudflare", "local"], listed
          relay = next(r for r in listed if r["name"] == "cloudflare")
          routes = machine.succeed(f"{cli} get MtaRoute {relay['id']} --json")
          print(routes)
          assert "smtp.mx.cloudflare.net" in routes, routes
          assert '"implicitTls":true' in routes.replace(" ", ""), routes
          assert "/run/credentials/stalwart.service/cloudflare-token" in routes, routes

      with subtest("the web UI is served from the bundle in the store, through the tunnel's socket"):
          machine.succeed("curl -sf -o /dev/null -H 'Host: mail.example.com' --unix-socket /run/stalwart-web/http.sock http://localhost/admin")
          machine.succeed("curl -sf -H 'Host: mail.example.com' --unix-socket /run/stalwart-web/http.sock http://localhost/healthz/live")

      with subtest("re-applying the plan against the running server creates nothing"):
          before = machine.succeed(f"{cli} query Account --json")
          out = machine.succeed(f"{cli} apply --file ${nodes.machine.services.cluster-stalwart.planFile}")
          print(out)
          assert "created" not in out, out
          assert machine.succeed(f"{cli} query Account --json") == before

      with subtest("a restart applies the plan again in recovery mode and comes back"):
          machine.succeed("systemctl restart stalwart.service")
          machine.wait_for_unit("stalwart.service")
          machine.wait_for_open_port(8080)
          assert machine.succeed(f"{cli} query Account --json").count("alice") == before.count("alice")

      body = (
          "Delivered-To: alice@example.com\r\nReturn-Path: <bob@example.org>\r\n"
          "From: bob@example.org\r\nTo: alice@example.com\r\nSubject: through the relay\r\n"
          "Message-ID: <vm-test-1@example.org>\r\n\r\nHello, Alice.\r\n"
      )

      with subtest("a relay push through the tunnel's nginx socket is delivered over LMTP"):
          ts = str(int(time.time()))
          sig = "v1=" + hmac.new(b"${secret}", f"{ts}.".encode() + body.encode(), hashlib.sha256).hexdigest()
          machine.succeed(f"echo {base64.b64encode(body.encode()).decode()} | base64 -d > /tmp/body")
          status = machine.succeed(
              "curl -s -o /tmp/answer -w '%{http_code}' --unix-socket /run/stalwart-web/http.sock "
              "-H 'Host: mail.example.com' -H 'Content-Type: message/rfc822' "
              f"-H 'X-Email-Relay-Id: 01JVMTEST' -H 'X-Email-Relay-Timestamp: {ts}' "
              f"-H 'X-Email-Relay-Signature: {sig}' "
              "-H 'X-Email-Relay-Envelope-From: bob@example.org' -H 'X-Email-Relay-Envelope-To: alice@example.com' "
              "--data-binary @/tmp/body http://localhost/inbound/${key}"
          ).strip()
          assert status == "200", machine.succeed("cat /tmp/answer; journalctl -u cloudflare-email-lmtp -u stalwart --no-pager | tail -50")

      with subtest("the message is in Alice's mailbox, read over JMAP"):
          auth = "alice@example.com:${alicePassword}"
          session = json.loads(machine.succeed(f"curl -sf -u {auth} http://127.0.0.1:8080/jmap/session"))
          account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"]
          query = json.dumps({
              "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
              "methodCalls": [
                  ["Email/query", {"accountId": account, "filter": {"subject": "through the relay"}}, "q"],
                  ["Email/get", {"accountId": account, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}, "properties": ["subject", "from"]}, "g"],
              ],
          })
          def found(_):
              out = json.loads(machine.succeed(f"curl -sf -u {auth} -H 'Content-Type: application/json' -d '{query}' http://127.0.0.1:8080/jmap/"))
              return out["methodResponses"][1][1]["list"]
          retry(lambda last: len(found(last)) == 1)
    '';
}
