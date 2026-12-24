# The stalwart kind's guest (modules/kinds/stalwart-guest.nix) with `direct.enable`, as a mail
# server on the internet: `world` is the rest of it (another mail server on port 25, DNS for
# both, and a client), and `acme` a certificate authority. The plan is accepted by a real
# Stalwart; the certificate is issued over nginx and served on 465 and 993; a message from
# another server arrives; one for a domain that isn't local is refused without a sign-in; and
# what a user submits reaches the other server with a DKIM signature that verifies against the
# record in DNS.
#
# Run: nix build .#checks.<system>.stalwart-direct
{ pkgs }:
let
  inherit (pkgs) lib;
  alicePassword = "alice-password-for-the-vm-test";
  # As the kind's generator makes it (modules/kinds/stalwart.nix).
  dkim = pkgs.runCommand "test-dkim" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out && cd $out
    openssl genrsa -out key.pem 2048
    p=$(openssl rsa -in key.pem -pubout -outform DER | base64 -w0)
    printf 'txt-record=cluster._domainkey.example.com,"%s","%s"\n' \
      "v=DKIM1; k=rsa; h=sha256; p=''${p:0:200}" "''${p:200}" > dnsmasq.conf
  '';
  acmeServer = "${pkgs.path}/nixos/tests/common/acme/server";
  python = pkgs.python3.withPackages (ps: [
    ps.aiosmtpd
    ps.dkimpy
    ps.dnspython
  ]);
  # The other mail server: keeps what it is sent, and says whose signature verifies.
  sink = pkgs.writeText "sink.py" ''
    import asyncio, json, dkim
    from aiosmtpd.controller import Controller

    class Handler:
        async def handle_DATA(self, server, session, envelope):
            try:
                verified = dkim.verify(envelope.content)
            except Exception as e:
                verified = repr(e)
            with open("/var/lib/sink/mail.jsonl", "a") as f:
                f.write(json.dumps({
                    "peer": session.peer[0], "helo": session.host_name, "from": envelope.mail_from,
                    "to": envelope.rcpt_tos, "verified": verified, "text": envelope.content.decode(errors="replace"),
                }) + "\n")
            return "250 OK"

    Controller(Handler(), hostname="0.0.0.0", port=25, ready_timeout=30).start()
    asyncio.new_event_loop().run_forever()
  '';
  resolver =
    { nodes, ... }:
    {
      networking.nameservers = lib.mkForce [ nodes.world.networking.primaryIPAddress ];
    };
in
pkgs.testers.runNixOSTest {
  name = "stalwart-direct";

  nodes = {
    acme = {
      imports = [ acmeServer ];
    };

    world =
      { nodes, ... }:
      {
        networking.firewall.enable = false;
        environment.systemPackages = [
          pkgs.swaks
          pkgs.curl
          pkgs.openssl
          python
        ];
        security.pki.certificateFiles = [ nodes.acme.test-support.acme.caCert ];
        services.dnsmasq = {
          enable = true;
          resolveLocalQueries = true;
          settings = {
            no-resolv = true;
            no-hosts = true;
            local = "/#/";
            address = [
              "/mail.example.com/${nodes.mail.networking.primaryIPAddress}"
              "/mta-sts.example.com/${nodes.mail.networking.primaryIPAddress}"
              "/mx.example.org/${nodes.world.networking.primaryIPAddress}"
              "/acme.test/${nodes.acme.networking.primaryIPAddress}"
            ];
            mx-host = [
              "example.com,mail.example.com,10"
              "example.org,mx.example.org,10"
            ];
            txt-record = [
              "example.org,v=spf1 ip4:${nodes.world.networking.primaryIPAddress} -all"
            ];
            conf-file = "${dkim}/dnsmasq.conf";
          };
        };
        systemd.services.sink = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig = {
            StateDirectory = "sink";
            ExecStart = "${lib.getExe python} ${sink}";
          };
        };
      };

    mail =
      { nodes, ... }:
      {
        imports = [
          ../modules/kinds/stalwart-guest.nix
          resolver
        ];
        # What the relay's module declares; the direct mode leaves it off (tests/stalwart.nix).
        options.services.cloudflare-email-lmtp = lib.mkOption { type = lib.types.raw; };
        config = {
          virtualisation.memorySize = 2048;
          networking.firewall.allowedTCPPorts = [
            25
            80
            443
            465
            993
          ];
          security.acme.defaults.server = "https://${nodes.acme.test-support.acme.caDomain}/dir";
          security.pki.certificateFiles = [ nodes.acme.test-support.acme.caCert ];
          services.cluster-stalwart = {
            enable = true;
            hostname = "mail.example.com";
            domains = [ "example.com" ];
            adminPasswordFile = pkgs.writeText "admin" "admin-password-for-the-vm-test";
            direct = {
              enable = true;
              mtaSts = "enforce";
              acmeEmail = "postmaster@example.com";
              dkimKeyFiles."example.com" = "${dkim}/key.pem";
            };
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
          environment.systemPackages = [ pkgs.curl ];
        };
      };
  };

  testScript =
    { nodes, ... }:
    ''
      import json

      MAIL_IP = "${nodes.mail.networking.primaryIPAddress}"
      MAILBOX = "curl -sf --max-time 20 -u alice@example.com:${alicePassword} imaps://mail.example.com/INBOX"

      # The world and the authority first: the first order is made as the server boots.
      world.start()
      acme.start()
      world.wait_for_unit("dnsmasq.service")
      world.wait_for_open_port(25)
      acme.wait_for_unit("pebble.service")
      mail.start()
      mail.wait_for_unit("stalwart.service")
      mail.wait_for_open_port(25)

      with subtest("the certificate is issued through nginx, and the mail ports serve it"):
          for port in (443, 465, 993):
              world.wait_until_succeeds(
                  f"openssl s_client -connect mail.example.com:{port} -servername mail.example.com -verify_hostname mail.example.com"
                  " -verify_return_error -CAfile <(curl -sk https://acme.test:15000/roots/0) </dev/null",
                  timeout=120,
              )

      with subtest("the MTA-STS policy is at the name the standard gives it, over a valid certificate"):
          world.succeed("curl -sk https://acme.test:15000/roots/0 > /tmp/root.pem")
          policy = world.wait_until_succeeds("curl -sf --cacert /tmp/root.pem https://mta-sts.example.com/.well-known/mta-sts.txt", timeout=90)
          assert "mode: enforce\r\nmx: mail.example.com\r\n" in policy, repr(policy)

      with subtest("the web UI is on the hostname, and plain HTTP is sent there"):
          world.succeed("curl -sf --cacert /tmp/root.pem -o /dev/null https://mail.example.com/admin")
          assert "https://mail.example.com/" in world.succeed("curl -si http://mail.example.com/")

      with subtest("another server delivers to a mailbox here, over STARTTLS on port 25"):
          world.succeed("swaks --server mail.example.com --tls --helo mx.example.org --from bob@example.org --to alice@example.com"
                        " --header 'Subject: from another server' --body hello >&2")
          world.wait_until_succeeds(f"{MAILBOX}';UID=1' --cacert /tmp/root.pem | grep -q 'Subject: from another server'", timeout=60)

      with subtest("it is no open relay"):
          rc, out = world.execute("swaks --server mail.example.com --tls --helo mx.example.org --from bob@example.org --to carol@example.org 2>&1")
          assert rc != 0 and "RCPT TO:<carol@example.org>" in out and "\n<~* 5" in out, out
          rc, out = world.execute("swaks --server mail.example.com --port 465 --tlsc --helo client.example.org --from alice@example.com --to carol@example.org 2>&1")
          assert rc != 0, out

      with subtest("what a user submits goes to the other domain's MX, signed with the domain's key"):
          world.succeed("swaks --server mail.example.com --port 465 --tlsc --helo client.example.org --auth PLAIN --auth-user alice@example.com --auth-password ${alicePassword}"
                        " --from alice@example.com --to bob@example.org --header 'Subject: signed' --body hello >&2")
          try:
              world.wait_until_succeeds("grep -q 'Subject: signed' /var/lib/sink/mail.jsonl", timeout=60)
          except Exception:
              print(mail.succeed("journalctl -u stalwart --no-pager | tail -60"))
              raise
          got = [json.loads(l) for l in world.succeed("cat /var/lib/sink/mail.jsonl").splitlines()]
          sent = next(m for m in got if "Subject: signed" in m["text"])
          print(sent)
          assert sent["verified"] is True and "d=example.com" in sent["text"] and "s=cluster" in sent["text"], sent
          assert sent["peer"] == MAIL_IP and sent["helo"] == "mail.example.com", sent

      with subtest("a restart applies the plan again, and the mail is still there"):
          mail.succeed("systemctl restart stalwart.service")
          mail.wait_for_open_port(993)
          world.wait_until_succeeds(f"{MAILBOX}';UID=1' --cacert /tmp/root.pem | grep -q 'Subject: from another server'", timeout=60)
    '';
}
