# lib/nomad-pki.nix — Nomad's certificates and gossip key, as shell text.
#
# One copy of the commands, used by the vars generators (modules/vars.nix) and by the
# test fixtures (tests/lib/fixture-pki.nix), so a test runs against certificates made
# exactly as production makes them. `checks.nomad-pki` runs the generators themselves.
#
# Certificate facts (Nomad's rules, not ours):
#   - A server's certificate names `server.<region>.nomad`. With
#     `verify_server_hostname` that name is what lets a peer into raft, and a client
#     certificate (`client.<region>.nomad`) is refused there. So the server cert is
#     the one secret a worker must never hold: with the gossip key it makes a voter.
#   - Every agent certificate also carries `IP:<controlIp>`, because HTTP clients
#     (curl, Prometheus, the CLI) reach the API at that address and verify it.
#   - EKU is serverAuth and clientAuth on every certificate: an agent is both.
#   - The CA and every certificate are P-384 ECDSA, signed with SHA-384. Not Ed25519:
#     Nomad's own TLS setup refuses any key that is not RSA or ECDSA
#     (helper/tlsutil getSignatureAlgorithm), so an Ed25519 agent never starts. P-384
#     over P-256 for margin: the CA is the one long-lived signing key here (ten years).
#     Every consumer takes it: Nomad, its CLI and Prometheus (Go crypto/tls), curl and
#     Python's ssl (OpenSSL). It is not post-quantum: no TLS stack these use signs with
#     ML-DSA yet. Key exchange is the stack's own (Go's default, X25519MLKEM768 under
#     TLS 1.3, which Nomad does not override).
#   - A cluster made before the move has a P-256 CA. Nothing regenerates a CA by
#     itself; `security.nomadCaRollover` (below) moves it to a new one without a
#     hard cut.
#   - The region is fixed as `global` (modules/cluster-common.nix). Changing it
#     invalidates every certificate.
#
# And the JWTs that buy each node its scoped tokens (below, and modules/nomad-acl.nix).
{ lib }:
rec {
  region = "global";
  serverName = "server.${region}.nomad";
  clientName = "client.${region}.nomad";
  cliName = "cli.${region}.nomad";

  # A CA outlives every certificate it signs, so a rotation is always a reissue of
  # agents first. Nothing renews on age: `security.nomadTlsRotation` forces it.
  caDays = 3650;
  certDays = 825;

  # ── Moving to a new CA without a hard cut ─────────────────────────────────────
  # `topology.security.nomadCaRollover`, in this order, each deployed to every node
  # before the next:
  #   "trust"  a second CA (`nomad-ca-next`) is made, and every peer trusts both:
  #            its `trust.crt` is the old CA and the new one. Certificates are still
  #            the old CA's.
  #   "issue"  every certificate is reissued by the new CA. Still both trusted, so a
  #            node that has not switched yet and one that has verify each other.
  #   null     the new CA's files are copied over `nomad-ca`'s, and only it is
  #            trusted. Certificates are reissued once more, by the same key.
  # README, "Upgrading a running cluster", has the operator's steps.
  rolloverStages = [
    "trust"
    "issue"
  ];
  caRollover = topology: topology.security.nomadCaRollover or null;
  # The generator whose key signs agent certificates.
  issuerOf = topology: if caRollover topology == "issue" then "nomad-ca-next" else "nomad-ca";
  # The file every peer verifies against: the bundle while a rollover is on, the CA
  # otherwise. Decided by what is declared, so a consumer needs only the generators.
  trustOf =
    generators:
    if generators ? nomad-ca-next then
      {
        gen = "nomad-ca-next";
        file = "trust.crt";
      }
    else
      {
        gen = "nomad-ca";
        file = "ca.crt";
      };

  agentName = isServer: if isServer then serverName else clientName;
  agentSans =
    { isServer, controlIp }:
    lib.concatStringsSep "," (
      (
        if isServer then
          [
            "DNS:${serverName}"
            "DNS:${clientName}"
          ]
        else
          [ "DNS:${clientName}" ]
      )
      ++ [
        "DNS:localhost"
        "IP:127.0.0.1"
        "IP:${controlIp}"
      ]
    );
  cliSans = "DNS:${cliName},DNS:localhost";

  # The CLI identity every local consumer of the HTTP API presents, from a node's
  # vars. `verify_https_client` makes a certificate mandatory for every HTTP call,
  # including the anonymous-looking ones (/v1/status/leader, /v1/metrics).
  cliTlsFor =
    generators:
    let
      trust = trustOf generators;
      caCert = generators.${trust.gen}.files.${trust.file}.path;
      clientCert = generators.nomad-tls.files."cli.crt".path;
      clientKey = generators.nomad-tls.files."cli.key".path;
    in
    {
      inherit caCert clientCert clientKey;
      curlArgs = "--cacert ${caCert} --cert ${clientCert} --key ${clientKey}";
      env = {
        NOMAD_CACERT = caCert;
        NOMAD_CLIENT_CERT = clientCert;
        NOMAD_CLIENT_KEY = clientKey;
      };
    };

  # ── Scoped tokens: JWT login (modules/nomad-acl.nix) ──────────────────────────
  # Nomad discards a SecretID supplied for anything but the bootstrap token, so a
  # scoped token cannot be minted offline. A JWT can: the `nomad-jwt` key signs one
  # per machine per role (the `nomad-login` generator), and the node exchanges it at
  # the `clan` auth method for a short-lived token bound to that role's policy.
  jwtIssuer = "clan-vars";
  jwtAudience = "nomad";
  authMethod = "clan";
  # A JWT is the long-lived half: a stolen one logs in until it expires, and only a
  # new signing key revokes them all. Same lifetime as a certificate, and reissued
  # with them (`security.nomadTlsRotation`).
  jwtDays = certDays;
  # The token a login returns, and how often a node fetches a fresh one. A refresh
  # well inside the TTL rides out hours of failed logins.
  tokenTtl = "24h";
  tokenRefresh = "6h";
  # Where a node keeps its tokens: tmpfs, root only, gone on reboot.
  tokenDir = "/run/nomad-tokens";

  # The roles a node logs in as, from its tags. What a node holds is what a thief
  # gets from it, so a role is minted only where its consumer runs: `registrar`
  # where jobs are registered (every Nomad server). Every node fences, sets its own node meta, and serves avc.
  loginRoles =
    node:
    let
      has = tag: builtins.elem tag (node.tags or [ ]);
    in
    [
      "fence"
      "node-meta"
      "avc"
    ]
    ++ lib.optional (has "nomad-server") "registrar";

  # Bash. Needs openssl and coreutils on PATH. Each function works in a directory of
  # its own, so it can run in a generator's sandbox, a build, or a VM.
  #
  #   make_ca <ca.key> <ca.crt> <days>         a P-384 CA
  #   issue <out-basename> <CN> <SANs>      writes $pki_out/<out-basename>.{key,crt},
  #                                         signed by $pki_ca_crt/$pki_ca_key, valid
  #                                         $pki_days days
  #   gossip_hcl <file>                     a fresh serf key, as the HCL Nomad loads
  #   make_jwt_key <signing.key> <signing.pub>       an RSA key pair for the JWTs
  #   mint_jwt <role> <node> <aud> <keyfile> <days>   an RS256 JWT, on stdout
  functions = ''
    make_ca() {
      openssl ecparam -genkey -name secp384r1 -noout -out "$1"
      openssl req -x509 -new -key "$1" -sha384 -days "$3" -subj "/CN=cluster Nomad CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "$2"
    }

    issue() {
      local work
      work=$(mktemp -d)
      openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
        -keyout "$pki_out/$1.key" -subj "/CN=$2" -out "$work/req.csr"
      printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\n' "$3" > "$work/ext"
      # A random serial per certificate: -CAcreateserial with a fresh serial file.
      openssl x509 -req -in "$work/req.csr" -CA "$pki_ca_crt" -CAkey "$pki_ca_key" \
        -CAcreateserial -CAserial "$work/serial" -days "$pki_days" -sha384 \
        -extfile "$work/ext" -out "$pki_out/$1.crt"
      rm -rf "$work"
    }

    # `server { encrypt }`, not a bare key: Nomad reads the file with -config, so the
    # key never enters the world-readable store as part of the agent's settings.
    gossip_hcl() {
      printf 'server { encrypt = "%s" }\n' "$(openssl rand -base64 32 | tr -d '\n')" > "$1"
    }

    # The login JWTs' signing key. RSA, because Nomad's JWT auth method refuses EdDSA.
    # 3072 bits, not 2048: it is long-lived (until someone rotates `nomad-jwt`), and
    # RS256 verifies any size. A key made before stays 2048 until that rotation.
    make_jwt_key() {
      openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:3072 -out "$1"
      openssl pkey -in "$1" -pubout -out "$2"
    }

    mint_jwt() {
      local work h p s now exp
      work=$(mktemp -d)
      b64() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
      h=$(printf '{"alg":"RS256","typ":"JWT"}' | b64)
      now=$(date +%s)
      exp=$((now + $5 * 86400))
      p=$(printf '{"iss":"${jwtIssuer}","aud":"%s","sub":"%s","role":"%s","node":"%s","iat":%s,"exp":%s}' \
        "$3" "$2" "$1" "$2" "$now" "$exp" | b64)
      printf '%s.%s' "$h" "$p" > "$work/jwt.in"
      s=$(openssl dgst -sha256 -sign "$4" "$work/jwt.in" | b64)
      rm -rf "$work"
      printf '%s.%s.%s' "$h" "$p" "$s"
    }
  '';
}
