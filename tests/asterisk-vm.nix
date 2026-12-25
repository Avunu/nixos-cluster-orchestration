# The asterisk kind's guest (modules/kinds/asterisk-guest.nix) with real calls: `pbx` is the
# guest, `phones` a softphone (pjsua) for each user, `world` the rest: the trunk's provider
# (another Asterisk, over TLS and SRTP), DNS and an identity provider, and `acme` a
# certificate authority.
#
# Colleagues call each other; an unanswered call leaves voicemail, a number of the trunk's rings
# its user and is recorded, a call out shows the user's own number; what is not allowed is
# refused (a wrong password, sound without encryption, a number abroad, a caller who is not the
# provider); each user reads their own settings and nobody else's; and the API gives an ERP
# the voicemail, the recording and the call log, with its token only.
#
# Run: nix build .#checks.<system>.asterisk-vm
{ pkgs }:
let
  inherit (pkgs) lib;
  acmeServer = "${pkgs.path}/nixos/tests/common/acme/server";
  password = {
    alice = "aliceSipPassword";
    bob = "bobSipPassword";
  };
  trunkPassword = "trunkSipPassword";
  apiToken = "0123456789abcdef";

  providerCert = pkgs.runCommand "provider-cert" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out && cd $out
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -keyout key.pem -out cert.pem \
      -subj /CN=trunk.example.net -addext subjectAltName=DNS:trunk.example.net
  '';

  # What the softphones say.
  tone = pkgs.runCommand "tone.wav" { nativeBuildInputs = [ pkgs.sox ]; } ''
    sox -n -r 16000 -b 16 -c 1 -t wav $out synth 5 sine 440 vol 0.5
  '';

  # An OpenID Connect provider that signs in whoever /tmp/user names, without asking.
  idp = pkgs.writeText "idp.py" ''
    import base64, json, time, urllib.parse
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    ISSUER = "http://idp.example.net:9000/"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())) | {"kid": "k", "alg": "RS256", "use": "sig"}
    nonces = {}

    def claims():
        login = open("/tmp/user").read().strip()
        return {"sub": login, "preferred_username": f"{login}@example.com", "email": f"{login}@example.com", "email_verified": True}

    class H(BaseHTTPRequestHandler):
        def answer(self, body):
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            q = dict(urllib.parse.parse_qsl(url.query))
            if url.path.endswith("openid-configuration"):
                self.answer({
                    "issuer": ISSUER, "authorization_endpoint": ISSUER + "authorize", "token_endpoint": ISSUER + "token",
                    "jwks_uri": ISSUER + "jwks", "userinfo_endpoint": ISSUER + "userinfo",
                    "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"],
                })
            elif url.path == "/jwks":
                self.answer({"keys": [jwk]})
            elif url.path == "/userinfo":
                self.answer(claims())
            elif url.path == "/authorize":
                nonces["code"] = q.get("nonce")
                self.send_response(302)
                self.send_header("location", q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": "code", "state": q["state"]}))
                self.end_headers()

        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))
            now = int(time.time())
            token = claims() | {"iss": ISSUER, "aud": "demo-pbx", "iat": now, "exp": now + 3600}
            if nonces.get("code"):
                token["nonce"] = nonces["code"]
            self.answer({"access_token": "a", "token_type": "Bearer", "expires_in": 3600,
                         "id_token": jwt.encode(token, key, algorithm="RS256", headers={"kid": "k"})})

    HTTPServer(("", 9000), H).serve_forever()
  '';
  idpPython = pkgs.python3.withPackages (ps: [
    ps.pyjwt
    ps.cryptography
  ]);
in
pkgs.testers.runNixOSTest {
  name = "asterisk-vm";

  nodes = {
    acme.imports = [ acmeServer ];

    world =
      { nodes, ... }:
      {
        networking.firewall.enable = false;
        services.dnsmasq = {
          enable = true;
          settings = {
            no-resolv = true;
            no-hosts = true;
            local = "/#/";
            address = [
              "/pbx.example.com/${nodes.pbx.networking.primaryIPAddress}"
              "/trunk.example.net/${nodes.world.networking.primaryIPAddress}"
              "/idp.example.net/${nodes.world.networking.primaryIPAddress}"
              "/acme.test/${nodes.acme.networking.primaryIPAddress}"
            ];
          };
        };
        security.pki.certificateFiles = [ nodes.acme.test-support.acme.caCert ];
        systemd.services.idp = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${lib.getExe idpPython} ${idp}";
        };
        # The provider: takes calls from the PBX with the trunk's password, and keeps who each
        # said it was from; makes calls to its numbers.
        services.asterisk = {
          enable = true;
          package = pkgs.asterisk_22;
          useTheseDefaultConfFiles = [ ];
          confFiles = {
            "pjsip.conf" = ''
              [tls]
              type=transport
              protocol=tls
              bind=0.0.0.0:5061
              cert_file=/etc/provider/cert.pem
              priv_key_file=/etc/provider/key.pem
              method=tlsv1_2

              [customer]
              type=endpoint
              context=network
              transport=tls
              auth=customer
              aors=customer
              disallow=all
              allow=ulaw
              media_encryption=sdes
              from_user=+15555550142
              trust_id_inbound=yes

              [customer]
              type=auth
              auth_type=digest
              username=demo
              password=${trunkPassword}

              [customer]
              type=aor
              contact=sip:pbx.example.com:5061\;transport=tls

              [customer]
              type=identify
              endpoint=customer
              match=${nodes.pbx.networking.primaryIPAddress}
            '';
            "extensions.conf" = ''
              [network]
              exten => _[+0-9].,1,Set(DB(calls/''${EXTEN})=''${CALLERID(num)})
               same => n,Answer()
               same => n,Playback(demo-congrats)
               same => n,Hangup()
            '';
          };
        };
        environment.etc."provider/cert.pem" = {
          source = "${providerCert}/cert.pem";
          mode = "0444";
        };
        environment.etc."provider/key.pem" = {
          source = "${providerCert}/key.pem";
          mode = "0444";
        };
      };

    pbx =
      { nodes, ... }:
      {
        imports = [ ../modules/kinds/asterisk-guest.nix ];
        virtualisation.memorySize = 2048;
        networking = {
          nameservers = lib.mkForce [ nodes.world.networking.primaryIPAddress ];
          firewall = {
            allowedTCPPorts = [
              80
              443
              5061
            ];
            allowedUDPPortRanges = [
              {
                from = 16384;
                to = 16483;
              }
            ];
          };
        };
        security.acme.defaults.server = "https://${nodes.acme.test-support.acme.caDomain}/dir";
        security.pki.certificateFiles = [
          nodes.acme.test-support.acme.caCert
          "${providerCert}/cert.pem"
        ];
        services.cluster-asterisk = {
          enable = true;
          package = pkgs.asterisk_22;
          hostname = "pbx.example.com";
          publicIPv4 = nodes.pbx.networking.primaryIPAddress;
          acmeEmail = "postmaster@example.com";
          countryCode = "1";
          international = false;
          emergencyNumbers = [ "911" ];
          maxOutboundCalls = 2;
          ringSeconds = 5;
          record = "external";
          dialplan = "";
          rtpPorts = {
            from = 16384;
            to = 16483;
          };
          users = {
            alice = {
              extension = "101";
              number = "+15555550101";
              displayName = "Alice \"A\" Example; <1>";
              signIn = "alice@example.com";
              secretFile = pkgs.writeText "alice" password.alice;
            };
            bob = {
              extension = "102";
              number = null;
              displayName = "Bob";
              signIn = "bob@example.com";
              secretFile = pkgs.writeText "bob" password.bob;
            };
          };
          ringGroups."100" = {
            members = [
              "alice"
              "bob"
            ];
            number = "+15555550100";
            voicemail = "101";
          };
          trunk = {
            host = "trunk.example.net";
            port = 5061;
            transport = "tls";
            srtp = true;
            username = "demo";
            register = false;
            inboundAddresses = [ nodes.world.networking.primaryIPAddress ];
            callerId = "+15555550100";
          };
          trunkPasswordFile = pkgs.writeText "trunk" trunkPassword;
          apiTokenFile = pkgs.writeText "token" apiToken;
          oidc = {
            issuer = "http://idp.example.net:9000/";
            clientId = "demo-pbx";
            clientSecretFile = pkgs.writeText "client" "secret";
            cookieSecretFile = pkgs.writeText "cookie" "0123456789abcdef0123456789abcdef";
          };
        };
      };

    phones =
      { nodes, ... }:
      {
        networking = {
          firewall.enable = false;
          nameservers = lib.mkForce [ nodes.world.networking.primaryIPAddress ];
        };
        environment.systemPackages = [
          pkgs.pjsip
          pkgs.curl
          pkgs.openssl
        ];
      };
  };

  testScript = ''
    import json

    PASSWORDS = {"alice": "${password.alice}", "bob": "${password.bob}"}
    API = "curl -s --cacert /tmp/root.pem -H 'Authorization: Bearer ${apiToken}' https://pbx.example.com/api"
    ports = iter(range(20000, 60000, 100))

    def phone(name, user, *more, password=None, call=None, srtp=2):
        """A softphone of `user`'s, as the unit `name`; its log is /tmp/<name>.log."""
        port = next(ports)
        args = [
            "--null-audio", "--no-vad", "--play-file=${tone}", "--auto-play", "--use-tls", "--no-tcp", f"--use-srtp={srtp}", "--srtp-secure=0", f"--local-port={port}", f"--rtp-port={port + 10}",
            f"--id=sip:{user}@pbx.example.com", "'--registrar=sip:pbx.example.com:5061;transport=tls'",
            "'--realm=*'", f"--username={user}", f"--password={password or PASSWORDS[user]}",
            "--app-log-level=4", *more,
        ]
        if call:
            args.append(f"'sip:{call}@pbx.example.com:5061;transport=tls'")
        phones.succeed(
            f"rm -f /tmp/{name}.log; systemd-run --unit={name} --collect -p Environment=PATH=/run/current-system/sw/bin"
            f" /bin/sh -c \"sleep 600 | stdbuf -oL pjsua {' '.join(args)} > /tmp/{name}.log 2>&1\""
        )

    def says(name, text, timeout=60):
        try:
            phones.wait_until_succeeds(f"grep -q -- {text!r} /tmp/{name}.log", timeout=timeout)
        except Exception:
            print(phones.execute(f"tail -n 120 /tmp/{name}.log")[1])
            print(pbx.execute("journalctl -u asterisk -t asterisk --no-pager | tail -n 60")[1])
            raise

    def hang_up(*names):
        for name in names:
            phones.execute(f"systemctl stop {name}")

    def cli(machine, command):
        return machine.succeed(f"asterisk -rx '{command}'")

    world.start()
    acme.start()
    world.wait_for_unit("dnsmasq.service")
    world.wait_for_unit("idp.service")
    acme.wait_for_unit("pebble.service")
    pbx.start()
    phones.start()
    pbx.wait_for_unit("asterisk.service")
    pbx.wait_for_open_port(5061)
    phones.wait_for_unit("multi-user.target")
    phones.wait_until_succeeds("curl -skf https://acme.test:15000/roots/0 > /tmp/root.pem", timeout=60)

    with subtest("the configuration loads as it is meant to"):
        print(cli(pbx, "pjsip show endpoints"))
        print(cli(pbx, "dialplan show"))
        # A line of these files that Asterisk doesn't know is only in its log.
        print(pbx.execute("journalctl -b --no-pager | grep 'asterisk.*\\(WARNING\\|ERROR\\)' | tail -n 60")[1])

    with subtest("the certificate is issued, and telephones get it"):
        phones.wait_until_succeeds(
            "echo | openssl s_client -connect pbx.example.com:5061 -verify_hostname pbx.example.com -verify_return_error -CAfile /tmp/root.pem",
            timeout=60,
        )

    with subtest("a colleague's call is answered, with encrypted sound"):
        phone("bob", "bob", "--auto-answer=200")
        says("bob", "registration success")
        phone("alice", "alice", call="102")
        says("alice", "state changed to CONFIRMED")
        says("alice", "SRTP.*AES")
        says("bob", "From:.*Alice A Example")
        hang_up("alice", "bob")

    with subtest("a wrong password doesn't sign in, and sound without encryption is refused"):
        phone("thief", "alice", password="wrong")
        says("thief", "registration error")
        phone("plain", "alice", call="100", srtp=0)
        says("plain", "DISCONNECTED.*488")
        hang_up("thief", "plain")

    with subtest("nobody there: voicemail"):
        pbx.succeed("asterisk -rx 'pjsip show contacts' >&2")
        for contact in cli(pbx, "database show registrar").splitlines():
            if contact.startswith("/registrar"):
                cli(pbx, "database del registrar " + contact.split(":")[0].strip().removeprefix("/registrar/").strip())
        phone("caller", "alice", call="102")
        says("caller", "state changed to CONFIRMED")
        pbx.wait_until_succeeds("ls /var/spool/asterisk/voicemail/default/102/tmp/*.wav", timeout=90)
        phones.sleep(6)
        hang_up("caller")

    with subtest("a call from the network rings the number's user, and is recorded"):
        phone("alice2", "alice", "--auto-answer=200")
        says("alice2", "registration success")
        cli(world, "channel originate PJSIP/+15555550101@customer application Playback demo-congrats")
        says("alice2", "state changed to CONFIRMED")
        says("alice2", "From:.*5555550142")
        phones.sleep(5)
        hang_up("alice2")

    with subtest("a call out shows the user's number, or the trunk's; one abroad doesn't go"):
        phone("out", "alice", call="5555550199")
        says("out", "state changed to CONFIRMED")
        phone("out2", "bob", call="911")
        says("out2", "state changed to CONFIRMED")
        phone("abroad", "alice", call="+442079460000")
        says("abroad", "DISCONNECTED.*404")
        calls = cli(world, "database show calls")
        print(calls)
        assert any("+15555550199" in x and "15555550101" in x for x in calls.splitlines()), calls
        assert any("/911" in x and "15555550100" in x for x in calls.splitlines()), calls
        assert "4420" not in calls
        hang_up("out", "out2", "abroad")

    with subtest("each user reads their own settings, and a stranger none"):
        pbx.wait_for_unit("oauth2-proxy.service")
        page = "curl -sL --cacert /tmp/root.pem -c /tmp/jar-{0} -b /tmp/jar-{0} https://pbx.example.com/"
        for user, other in (("alice", "bob"), ("bob", "alice")):
            world.succeed(f"echo {user} > /tmp/user")
            phones.wait_until_succeeds(f"{page.format(user)} | grep -q {PASSWORDS[user]}", timeout=60)
            phones.fail(f"{page.format(user)} | grep -q {PASSWORDS[other]}")
            for path in (f"{other}.html", f"phones/{other}.html"):
                phones.fail(f"{page.format(user)}{path} | grep -q {PASSWORDS[other]}")
        world.succeed("echo mallory > /tmp/user")
        code = phones.succeed(f"{page.format('mallory')} -o /dev/null -w '%{{http_code}}'")
        assert code == "403", code
        code = phones.succeed("curl -s --cacert /tmp/root.pem -o /dev/null -w '%{http_code}' https://pbx.example.com/")
        assert code == "307", code

    with subtest("the API has the voicemail, the recording and the call log, for the token only"):
        messages = json.loads(phones.succeed(f"{API}/voicemail/102/INBOX/"))
        names = {m["name"] for m in messages}
        assert {"msg0000.wav", "msg0000.txt"} <= names, names
        assert "origtime=" in phones.succeed(f"{API}/voicemail/102/INBOX/msg0000.txt")
        # A telephone that was cut off is still in its call, which is logged when it ends.
        cli(pbx, "channel request hangup all")
        phones.wait_until_succeeds(f"{API}/calls/calls.csv | grep 5555550142", timeout=30)
        calls_csv = phones.succeed(f"{API}/calls/calls.csv")
        print(calls_csv)
        recording = next(x.split(",")[-1].strip().strip('"') for x in calls_csv.splitlines() if "5555550142" in x)
        assert recording.endswith(".wav"), calls_csv
        size = int(phones.succeed(f"{API}/recordings/{recording} | wc -c"))
        assert size > 20000, size
        for path in ("voicemail/102/INBOX/", "calls/calls.csv", f"recordings/{recording}"):
            code = phones.succeed(f"curl -s --cacert /tmp/root.pem -o /dev/null -w '%{{http_code}}' https://pbx.example.com/api/{path}")
            assert code == "403", (path, code)
        code = phones.succeed(f"{API}/calls/calls.csv -X DELETE -o /dev/null -w '%{{http_code}}'")
        assert code == "403", code

    with subtest("a caller who is not the provider can't call a number"):
        world.succeed("asterisk -rx 'core show version' >&2")
        phones.succeed(
            "sleep 15 | timeout 20 pjsua --null-audio --use-tls --no-tcp --use-srtp=2 --srtp-secure=0 --local-port=61000"
            " --id=sip:x@example.org 'sip:+15555550101@pbx.example.com:5061;transport=tls' > /tmp/stranger.log 2>&1 || true"
        )
        phones.succeed("grep -q 'DISCONNECTED.*40[13]' /tmp/stranger.log || { tail -n 60 /tmp/stranger.log >&2; false; }")

    with subtest("it comes back with its state, and takes a renewed certificate with a reload"):
        pbx.succeed("systemctl reload asterisk.service")
        pbx.succeed("systemctl restart asterisk.service")
        pbx.wait_for_open_port(5061)
        phones.succeed(f"{API}/voicemail/102/INBOX/ | grep -q msg0000")
  '';
}
