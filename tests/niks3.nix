# The site's binary caches (modules/kinds/niks3.nix), on the fixture node1: its real
# machine module, with the app catalogue replaced by one `niks3` app with three caches
# (the nodes' own, `cluster`, and two projects', `alpha` and `beta`) that Nomad places.
#
#   - each cache is a niks3 server of its own in the one container, with its own
#     database, bucket and key
#   - the gateway (nginx on the tunnel's socket) serves a cache under its path and
#     nothing else: not `/`, not a wrong path, not the bare path, not a write to a
#     read path. A public one (`beta`) is served under its name as well
#   - a push through the gateway, with an OIDC token: taken when the token is for
#     the cache's audience, from a repository (or owner) its rule names, from main, on
#     a push; refused for another repository, another ref, a pull request, another
#     cache's audience, and another cache's rule. Two caches hold what was pushed to
#     each and not what was pushed to the other
#   - what was pushed comes back by substitution through the path, signed by the
#     cache's key, and its NAR through a redirect to the bucket
#   - the nodes' cache: at the node's loopback through HAProxy and the mesh port, a
#     pushed path back by substitution, encrypted secrets left out of a push with
#     whatever refers to them; with the cache away, a refused port, a build without
#     it and a push that fails nothing
#   - GC runs with the cache's admin token
#   - the evaluation refuses a rule that matches too much
#
# The object storage is RustFS on the stand-in internet, plain HTTP (OVH is HTTPS:
# `niks3.s3` is the topology's endpoint unless a test says otherwise). The OIDC
# issuer is a stand-in for GitHub's, on the same machine, signing what it is asked
# to. The tunnel is not here: the gateway's socket is reached from the node.
#
# Run: nix build .#checks.x86_64-linux.niks3 -L   (needs KVM)
{
  pkgs,
  lib,
  mkSite,
  topology,
}:
let
  site = mkSite topology;
  machine = site.nixosConfigurations.node1;
  net = import ../lib/net.nix { inherit lib; };
  node = topology.nodes.node1;

  wanIp = "198.51.100.10";
  s3Port = 9000;
  issuerPort = 8080;
  issuer = "http://${wanIp}:${toString issuerPort}";
  s3Access = "ci-niks3-s3";
  s3Secret = "ci-fixture-niks3-s3-secret";
  hostname = "cache.example.net";
  buckets = {
    cluster = "fixture-cache-cluster";
    alpha = "fixture-cache-alpha";
    beta = "fixture-cache-beta";
  };

  # Fixtures, not secrets: each cache's signing key, its path and its admin token.
  keys = {
    cluster = {
      secret = "fixture-cache-1:Z2RJOdDKiMLsgJnypZl7XoQ5QHhyN9qPFXxwU3g4yz8kBpcI0O7buUS+ThRA7k5v43z5Iaia0jTdfV23WWMzGg==";
      public = "fixture-cache-1:JAaXCNDu27lEvk4UQO5Ob+N8+SGomtI03X1dt1ljMxo=";
    };
    alpha = {
      secret = "fixture-alpha-1:TlITvjY5oVbkhp1yq8xOZECpV1x6+MqRuVerTB9luwBACEuJx0ruwgMyO05YX6u2kGJxQDItgxUI17e8ye2evQ==";
      public = "fixture-alpha-1:QAhLicdK7sIDMjtOWF+rtpBicUAyLYMVCNe3vMntnr0=";
    };
    beta = {
      secret = "fixture-beta-1:Gifonqh/4xw4EUu7FTMRJnNP4tsq1qmhRjK7tB3J2tBG91KIm4P7xcNUQXQqabHR9AbD6TyXHIdToAfNcMn21Q==";
      public = "fixture-beta-1:RvdSiJuD+8XDVEF0Kmmx0fQGw+k8lxyHU6AHzXDJ9tU=";
    };
  };
  paths = {
    cluster = "164cf1ca8391532e4f239c556c0c1958";
    alpha = "8ed3f6ad685b959ead7022518e1af76c";
    beta = "f44e64e75f3948e9f73f8dfa94721c4c";
  };
  adminToken = c: "ci-fixture-niks3-admin-token-${c}-0123456789abcdef";

  harness = import ./lib/cluster-harness.nix {
    inherit pkgs lib topology;
    extraFixtureSources = lib.concatMapAttrs (c: _: {
      "cache-${c}-signing/secret" = pkgs.writeText "fixture-${c}-signing" keys.${c}.secret;
      "cache-${c}-path/path" = pkgs.writeText "fixture-${c}-path" paths.${c};
      "cache-${c}-admin/token" = pkgs.writeText "fixture-${c}-admin" (adminToken c);
      "cache-${c}-s3/access-key" = pkgs.writeText "fixture-${c}-s3-access" s3Access;
      "cache-${c}-s3/secret-key" = pkgs.writeText "fixture-${c}-s3-secret" s3Secret;
    }) keys;
  };

  cachesApp = {
    niks3 = {
      inherit hostname;
      s3 = {
        endpoint = "${wanIp}:${toString s3Port}";
        useSSL = false;
        publicUrl = "http://${wanIp}:${toString s3Port}";
        region = "us-east-1";
      };
      oidcIssuer = {
        inherit issuer;
        allowInsecure = true;
      };
      caches = {
        cluster.bucket = buckets.cluster;
        alpha = {
          bucket = buckets.alpha;
          push.repositories = [ "acme/shop" ];
        };
        beta = {
          bucket = buckets.beta;
          public = true;
          push.ownerId = 4242;
        };
      };
    };
    module =
      { pkgs, ... }:
      {
        environment.systemPackages = [ pkgs.curl ];
      };
  };

  cacheApp =
    { lib, ... }:
    {
      clusterApps = lib.mkForce { cache = cachesApp; };
      cluster.cache.publicKey = keys.cluster.public;
    };

  # What the evaluation refuses: the failed assertions of node1 with these caches.
  withCaches =
    caches:
    (machine.extendModules {
      modules = [
        (
          { lib, ... }:
          {
            clusterApps = lib.mkForce {
              cache = lib.recursiveUpdate cachesApp { niks3.caches = caches; };
            };
          }
        )
      ];
    }).config;
  refused = caches: map (a: a.message) (lib.filter (a: !a.assertion) (withCaches caches).assertions);
  refuses = caches: needle: lib.any (m: lib.hasInfix needle m) (refused caches);
  # A site that still declares the removed Attic kind is told what replaced it.
  atticRefused =
    let
      cfg =
        (machine.extendModules {
          modules = [
            (
              { lib, ... }:
              {
                clusterApps = lib.mkForce { old.attic.bucket = "old-cache"; };
              }
            )
          ];
        }).config;
    in
    lib.any (a: !a.assertion && lib.hasInfix "the `attic` kind was removed" a.message) cfg.assertions;
  longUsers =
    let
      guest =
        (withCaches {
          a-repository-with-a-long-name-one.bucket = "fixture-cache-long-one";
          a-repository-with-a-long-name-two.bucket = "fixture-cache-long-two";
        }).containers.cache.config;
    in
    builtins.seq guest.system.build.toplevel.drvPath (
      lib.filter (lib.hasPrefix "niks3-a-repo") (lib.attrNames guest.users.users)
    );
  evalChecks =
    assert refused { } == [ ];
    assert atticRefused;
    assert refuses {
      gamma.push = {
        repositories = [ "acme/x" ];
        refs = [ "*" ];
      };
    } "matches anything";
    assert refuses {
      gamma.push = {
        repositories = [ "acme/x" ];
        ownerId = 7;
      };
    } "both";
    assert refuses {
      gamma.push = {
        ownerId = 7;
        extraClaims.repository = [ "acme/x" ];
      };
    } "already binds";
    assert refuses { gamma.bucket = buckets.alpha; } "same bucket";
    assert refuses { cluster.public = true; } "cannot be `public`";
    assert refuses {
      Gamma_1 = {
        bucket = "fixture-cache-gamma";
        public = true;
      };
    } "is its URL";
    # Names over Linux's 31 characters for a user: the guest builds, each has its own.
    assert lib.length longUsers == 2;
    assert lib.all (u: lib.stringLength u <= 31) longUsers;
    true;

  # The stand-in for GitHub's OIDC issuer: discovery, its key, and a token for whatever
  # claims it is asked for.
  issuerPy = pkgs.writeText "oidc-issuer.py" ''
    import base64, json, sys, time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse, parse_qsl
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    ISS = sys.argv[1]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()

    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    def num(n):
        return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))

    JWKS = {"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "fixture", "n": num(pub.n), "e": num(pub.e)}]}
    DISCOVERY = {
        "issuer": ISS,
        "jwks_uri": ISS + "/jwks",
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }

    def token(claims):
        now = int(time.time())
        body = {"iss": ISS, "iat": now, "nbf": now - 5, "exp": now + 600}
        body.update(claims)
        head = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "fixture"}).encode())
        payload = b64(json.dumps(body).encode())
        sig = key.sign(f"{head}.{payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{head}.{payload}.{b64(sig)}"

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/.well-known/openid-configuration":
                out = json.dumps(DISCOVERY)
            elif u.path == "/jwks":
                out = json.dumps(JWKS)
            elif u.path == "/issue":
                out = token(dict(parse_qsl(u.query)))
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(out.encode())

        def log_message(self, *a):
            pass

    ThreadingHTTPServer(("0.0.0.0", ${toString issuerPort}), H).serve_forever()
  '';

  wanExtra = {
    networking.firewall.allowedTCPPorts = [
      s3Port
      issuerPort
    ];
    systemd.services.rustfs = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        ExecStart = "${pkgs.rustfs}/bin/rustfs --address 0.0.0.0:${toString s3Port} --access-key ${s3Access} --secret-key ${s3Secret} /var/lib/rustfs";
        StateDirectory = "rustfs";
        Restart = "on-failure";
      };
    };
    systemd.services.rustfs-buckets = {
      wantedBy = [ "multi-user.target" ];
      after = [ "rustfs.service" ];
      requires = [ "rustfs.service" ];
      environment = {
        AWS_ACCESS_KEY_ID = s3Access;
        AWS_SECRET_ACCESS_KEY = s3Secret;
        AWS_REGION = "us-east-1";
      };
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        Restart = "on-failure";
        RestartSec = 2;
      };
      script = ''
        for b in ${lib.concatStringsSep " " (lib.attrValues buckets)}; do
          ${pkgs.s5cmd}/bin/s5cmd --endpoint-url http://127.0.0.1:${toString s3Port} mb "s3://$b" || \
            ${pkgs.s5cmd}/bin/s5cmd --endpoint-url http://127.0.0.1:${toString s3Port} ls "s3://$b"
        done
      '';
    };
    systemd.services.oidc-issuer = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStart = "${
          pkgs.python3.withPackages (p: [ p.cryptography ])
        }/bin/python3 ${issuerPy} ${issuer}";
        Restart = "on-failure";
      };
    };
  };

  local = "http://127.0.0.1:${toString net.cachePort}";
  gatewayPort = 8090;
in
assert evalChecks;
pkgs.testers.runNixOSTest {
  name = "niks3";

  node.pkgs = lib.mkForce null;
  node.specialArgs = removeAttrs machine._module.specialArgs [ "modulesPath" ];

  nodes = {
    wan = {
      imports = [
        harness.wanNode
        wanExtra
      ];
    };
    node1 = {
      imports = [
        site.machineModules.node1
        (harness.nodeModule { memoryMB = 4096; })
        cacheApp
      ];
      environment.systemPackages = [
        pkgs.socat
        pkgs.niks3
      ];
    };
  };

  testScript = ''
    ${harness.pythonHelpers}

    import time

    LOCAL = "${local}"
    M1 = MESH["node1"]
    METRICS = "/var/lib/prometheus-node-exporter-text"
    GW = "http://127.0.0.1:${toString gatewayPort}"
    PATHS = ${builtins.toJSON paths}
    PUB = ${builtins.toJSON (lib.mapAttrs (_: k: k.public) keys)}
    ISSUER = "${issuer}"

    def guest(cmd):
        return node1.succeed(f"nixos-container run cache -- {cmd}")

    def status(url, *flags):
        f = " ".join(flags)
        return node1.succeed(f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 20 {f} '{url}'").strip()

    def token(**claims):
        q = "&".join(f"{k}={v}" for k, v in claims.items())
        return node1.succeed(f"curl -fsS '{ISSUER}/issue?{q}'").strip()

    def github(cache, repository="acme/shop", owner_id="1111", ref="refs/heads/main", event="push", aud=None):
        return token(
            aud=aud or f"https://${hostname}/{cache}",
            sub=f"repo:{repository}:ref:{ref}",
            repository=repository,
            repository_owner=repository.split("/")[0],
            repository_owner_id=owner_id,
            ref=ref,
            event_name=event,
        )

    # Built, not added: an added path is content-addressed, which Nix takes from any
    # substituter without a signature, and this test is about signatures.
    def new_path(tag):
        text = f"niks3-{tag}-{time.time_ns()}"
        node1.succeed(f"echo {text} > /tmp/{tag}")
        expr = ('derivation { name = "%s"; system = builtins.currentSystem; builder = "/bin/sh";'
                ' args = [ "-c" "echo %s > $out" ]; }' % (tag, text))
        node1.succeed(f"cat > /tmp/{tag}.nix <<'EOF'\n{expr}\nEOF")
        return node1.succeed(f"nix-build --no-out-link /tmp/{tag}.nix").strip()

    def digest(path):
        return path.split("/")[-1].split("-")[0]

    def push(cache, tok, path, at=None):
        return node1.execute(
            f"niks3 push --server-url {GW}/{at or PATHS[cache]} --auth-token '{tok}' {path} 2>&1"
        )

    wan.start()
    wan.wait_for_unit("rustfs-buckets.service")
    wan.wait_for_unit("oidc-issuer.service")
    node1.start()
    node1.wait_for_unit("multi-user.target")

    with subtest("Nomad places the caches: a niks3 server, a database and a bucket each"):
        node1.wait_for_unit("nomad-bootstrap.service")
        node1.wait_until_succeeds("systemctl is-active --quiet container@cache.service", timeout=900)
        for c in ("cluster", "alpha", "beta"):
            node1.wait_until_succeeds(f"nixos-container run cache -- systemctl is-active niks3-{c}.service", timeout=300)
        node1.wait_until_succeeds("nixos-container run cache -- systemctl is-active nginx.service", timeout=120)
        dbs = guest("runuser -u postgres -- psql -tAc 'select datname from pg_database order by 1'")
        for c in ("cluster", "alpha", "beta"):
            assert f"niks3-{c}" in dbs, dbs
        # Every one's own user, and its secrets nobody else's.
        procs = guest("ps -eo user:20,args | grep '[n]iks3-server'")
        for c, b in ${builtins.toJSON buckets}.items():
            assert any(l.startswith(f"niks3-{c} ") and b in l for l in procs.splitlines()), procs
        # Not in the store, not in the arguments: the paths.
        for p in PATHS.values():
            assert p not in procs, procs
            guest(f"sh -c '! grep -rqsF {p} /etc/nginx /etc/systemd'")

    # The tunnel's end of the gateway, from the node: its socket, by the container's /run.
    leader = node1.succeed("machinectl show cache -p Leader --value").strip()
    node1.succeed(
        f"systemd-run --unit gw-forward socat TCP-LISTEN:${toString gatewayPort},bind=127.0.0.1,fork,reuseaddr "
        f"UNIX-CONNECT:/proc/{leader}/root/run/nginx/niks3.sock")
    node1.wait_for_open_port(${toString gatewayPort})

    with subtest("the gateway serves a cache under its path and nothing else"):
        for c in PATHS:
            info = node1.succeed(f"curl -fsS {GW}/{PATHS[c]}/nix-cache-info")
            assert "StoreDir: /nix/store" in info and "Priority: 41" in info, info
        assert status(f"{GW}/") == "404"
        assert status(f"{GW}/nix-cache-info") == "404"
        assert status(f"{GW}/api/cache-config") == "404"
        assert status(f"{GW}/0123456789abcdef0123456789abcdef/nix-cache-info") == "404"
        assert status(f"{GW}/{PATHS['alpha']}/") == "404"
        assert status(f"{GW}/healthz") == "200"
        assert status(f"{GW}/{PATHS['alpha']}/x.narinfo", "-X PUT", "--data x") == "403"
        assert status(f"{GW}/{PATHS['alpha']}/nix-cache-info", "-X POST", "--data x") == "403"
        # The API wants a token, the path is not one.
        assert status(f"{GW}/{PATHS['alpha']}/api/pins") in ("401", "403")

    with subtest("a public cache is served under its name too, and a private one is not"):
        assert "StoreDir: /nix/store" in node1.succeed(f"curl -fsS {GW}/beta/nix-cache-info")
        assert status(f"{GW}/beta/") == "404"
        assert status(f"{GW}/beta/x.narinfo", "-X PUT", "--data x") == "403"
        assert status(f"{GW}/beta/api/pins") in ("401", "403")
        for c in ("alpha", "cluster"):
            assert status(f"{GW}/{c}/nix-cache-info") == "404"
            assert status(f"{GW}/{c}/api/pins") == "404"

    with subtest("a push with a token its rule names, through the path, and nothing else"):
        a = new_path("alpha")
        # Refused: another repository, another ref, a pull request, beta's audience, no token.
        for bad in (
            github("alpha", repository="evil/shop"),
            github("alpha", ref="refs/heads/feature"),
            github("alpha", event="pull_request"),
            github("alpha", aud="https://${hostname}/beta"),
            "not-a-token",
        ):
            rc, out = push("alpha", bad, a)
            assert rc != 0, out
        assert status(f"{GW}/{PATHS['alpha']}/{digest(a)}.narinfo") == "404"
        rc, out = push("alpha", github("alpha"), a)
        assert rc == 0, out
        info = node1.succeed(f"curl -fsS {GW}/{PATHS['alpha']}/{digest(a)}.narinfo")
        assert "Sig: fixture-alpha-1:" in info, info
        # Beta's rule is its owner's id: alpha's repository is not it, beta's owner is.
        b = new_path("beta")
        rc, out = push("beta", github("beta"), b)
        assert rc != 0, out
        rc, out = push("beta", github("beta", repository="beta-org/site", owner_id="4242"), b)
        assert rc == 0, out
        # The same rule under the public name: a token it does not name is refused there too.
        b2 = new_path("beta-public")
        rc, out = push("beta", github("beta"), b2, at="beta")
        assert rc != 0, out
        rc, out = push("beta", github("beta", repository="beta-org/site", owner_id="4242"), b2, at="beta")
        assert rc == 0, out
        node1.succeed(f"nix-store --delete {b2} && test ! -e {b2}")
        node1.succeed(
            f"nix-store --realise {b2} --option substituters {GW}/beta "
            f"--option trusted-public-keys {PUB['beta']}")
        # Each holds its own.
        assert status(f"{GW}/{PATHS['beta']}/{digest(a)}.narinfo") == "404"
        assert status(f"{GW}/{PATHS['alpha']}/{digest(b)}.narinfo") == "404"
        assert "Sig: fixture-beta-1:" in node1.succeed(f"curl -fsS {GW}/{PATHS['beta']}/{digest(b)}.narinfo")

    with subtest("what was pushed comes back through the path, its NAR from the bucket"):
        nar = next(l.split(": ", 1)[1] for l in info.splitlines() if l.startswith("URL: "))
        hdrs = node1.succeed(f"curl -sS -o /dev/null -D - {GW}/{PATHS['alpha']}/{nar}")
        assert " 307" in hdrs.splitlines()[0], hdrs
        loc = next(l.split(": ", 1)[1].strip() for l in hdrs.splitlines() if l.lower().startswith("location: "))
        assert loc.startswith("http://${wanIp}:${toString s3Port}/${buckets.alpha}/"), loc
        assert PATHS["alpha"] not in loc, loc
        node1.succeed(f"nix-store --delete {a} && test ! -e {a}")
        node1.succeed(
            f"nix-store --realise {a} --option substituters {GW}/{PATHS['alpha']} "
            f"--option trusted-public-keys {PUB['alpha']}")
        node1.succeed(f"cmp {a} /tmp/alpha")
        # Signed by a key nobody trusts: not taken.
        node1.succeed(f"nix-store --delete {a}")
        node1.fail(
            f"nix-store --realise {a} --option substituters {GW}/{PATHS['alpha']} "
            f"--option trusted-public-keys {PUB['beta']}")

    with subtest("the nodes' cache, at the node's loopback through the mesh port"):
        node1.wait_until_succeeds(f"curl -fsS --max-time 5 {LOCAL}/nix-cache-info | grep -q 'StoreDir: /nix/store'", timeout=120)
        node1.succeed(f"curl -fsS --max-time 5 http://{M1}:${toString net.cacheMeshPort}/nix-cache-info")
        conf = node1.succeed("nix config show 2>/dev/null || nix show-config")
        assert LOCAL in conf and PUB["cluster"] in conf, conf
        # Writes on the mesh are the API's, with the admin token; nothing else.
        assert status(f"{LOCAL}/x.narinfo", "-X PUT", "--data x") == "403"
        assert status(f"{LOCAL}/api/pins") in ("401", "403")

    with subtest("a node's push comes back by substitution, signed by the key it trusts"):
        p = new_path("node")
        node1.succeed(f"cluster-cache-push {p}")
        assert "Sig: fixture-cache-1:" in node1.succeed(f"curl -fsS {LOCAL}/{digest(p)}.narinfo")
        stamp = int(node1.succeed(f"awk '/^cluster_cache_push_last_success/ {{print $2}}' {METRICS}/cache_push.prom"))
        assert stamp > 0, stamp
        node1.succeed(f"nix-store --delete {p} && test ! -e {p}")
        # Building it asked the cache first and got a 404, which Nix remembers for an hour.
        node1.succeed(f"nix-store --realise {p} --option narinfo-cache-negative-ttl 0")
        node1.succeed(f"cmp {p} /tmp/node")

    with subtest("encrypted secrets stay out of a push, and so does what refers to them"):
        node1.succeed("mkdir -p /tmp/sec/inner && printf 'age-encryption.org/v1\\n-> X25519 x\\n' > /tmp/sec/inner/k.age")
        node1.succeed("echo plain-$(date +%s%N) > /tmp/plain")
        node1.succeed("""cat > /tmp/holder.nix <<'EOF'
    let
      sec = builtins.path { path = /tmp/sec; name = "sec"; };
      plain = builtins.path { path = /tmp/plain; name = "plain"; };
    in derivation {
      name = "holder"; system = builtins.currentSystem; builder = "/bin/sh";
      args = [ "-c" "echo ''${sec} ''${plain} > $out" ];
    }
    EOF""")
        holder = node1.succeed("nix-build --no-out-link /tmp/holder.nix").strip()
        refs = node1.succeed(f"nix-store -q --references {holder}").split()
        sec = next(r for r in refs if r.endswith("-sec"))
        plain = next(r for r in refs if r.endswith("-plain"))
        said = node1.succeed(f"cluster-cache-push {holder} 2>&1")
        assert f"not pushing {sec}" in said, said
        assert status(f"{LOCAL}/{digest(sec)}.narinfo") == "404"
        assert status(f"{LOCAL}/{digest(holder)}.narinfo") == "404"
        assert status(f"{LOCAL}/{digest(plain)}.narinfo") == "200"

    with subtest("GC runs, with each cache's admin token"):
        for c in ("cluster", "alpha", "beta"):
            guest(f"systemctl start niks3-{c}-gc.service")

    with subtest("the probe says the cache is up"):
        node1.succeed("systemctl start cluster-cache-probe.service")
        node1.succeed(f"grep -qx 'cluster_cache_up 1' {METRICS}/cache_up.prom")

    with subtest("with the cache away, the node builds without it and a push fails nothing"):
        node1.succeed(f"NOMAD_TOKEN={NOMAD_TOKEN} nomad job stop -address=https://${node.controlIp}:4646 -namespace={NS} app-cache")
        node1.wait_until_fails("systemctl is-active --quiet container@cache.service", timeout=180)
        node1.wait_until_succeeds(
            f"test \"$(curl -s -o /dev/null -w '%{{http_code}}' --max-time 5 {LOCAL}/)\" = 000", timeout=60)
        expr = ("derivation { name = \"niks3-away\"; system = builtins.currentSystem; builder = \"/bin/sh\";"
                " args = [ \"-c\" \"echo built-$stamp > $out\" ]; stamp = \"%d\"; }" % time.time_ns())
        node1.succeed(f"cat > /tmp/away.nix <<'EOF'\n{expr}\nEOF")
        began = time.monotonic()
        built = node1.succeed("nix-build --no-out-link /tmp/away.nix 2>/tmp/away.log").strip()
        took = time.monotonic() - began
        node1.succeed(f"grep -q built- {built}")
        assert took < 120, f"a build with the cache away took {took:.0f}s"
        before = node1.succeed(f"cat {METRICS}/cache_push.prom")
        said = node1.succeed(f"cluster-cache-push {built} 2>&1")
        assert "the push failed" in said, said
        assert node1.succeed(f"cat {METRICS}/cache_push.prom") == before
        node1.succeed("systemctl start cluster-cache-probe.service")
        node1.succeed(f"grep -qx 'cluster_cache_up 0' {METRICS}/cache_up.prom")
  '';
}
