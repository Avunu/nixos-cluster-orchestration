# Nomad's PKI, built and checked without booting anything.
#
# The certificates the VM tests use come from tests/lib/fixture-pki.nix, so this check
# runs the GENERATORS themselves: the fixture cluster's real `nomad-ca`, `nomad-tls` and
# `nomad-gossip` scripts (each generator's finalScript, with $in and $out set), for
# a server (node1) and a worker (node2). What is checked is what Nomad relies on:
#   - every certificate verifies against the CA, and one from another CA does not
#   - names: server.global.nomad only on servers, client.global.nomad, cli.global.nomad,
#     the control IP on agents (HTTP clients verify the address)
#   - EKU serverAuth and clientAuth, P-384 keys signed with SHA-384, a CA that is a CA
#   - validity: still valid the day before it lapses, expired the day after
#   - the gossip file is the HCL Nomad loads, with a 32-byte key, and only servers
#     declare it
#   - a JWT from mint_jwt verifies with the public key, carries the claims the auth
#     method binds, and a tampered one does not verify
#   - the real `nomad-jwt` and `nomad-login` generators: the signing key stays off
#     nodes, each machine gets a JWT for its own roles only (no registrar
#     on a worker), each verifies and names its node and role; and the
#     management token (`nomad-acl`) is declared on Nomad servers only
#   - a CA rollover (`security.nomadCaRollover`), from a P-256 CA like a cluster made
#     before the move has: "trust" declares `nomad-ca-next`, whose trust file holds
#     both CAs, and leaves the certificates (and their validation hash) alone; "issue"
#     reissues them from the new CA; a node at either stage and a node at the next
#     complete a mutual TLS handshake both ways; and once the new CA is copied over
#     `nomad-ca`, what the plain generator issues is trusted by an "issue" node too
#
# Run: nix build .#checks.x86_64-linux.nomad-pki
{
  pkgs,
  lib,
  fixtureCluster,
  fixtureTopology,
  # The fixture cluster with topology.security.nomadCaRollover set to the stage.
  rolloverCluster,
}:
let
  pki = import ../lib/nomad-pki.nix { inherit lib; };
  generatorsOf = name: fixtureCluster.nixosConfigurations.${name}.config.cluster.secrets.generators;
  server = generatorsOf "node1";
  stage =
    s:
    let
      c = (rolloverCluster s).nixosConfigurations.node1.config;
    in
    {
      gens = c.cluster.secrets.generators;
      caFile = c.services.nomad.settings.tls.ca_file;
    };
  trustStage = stage "trust";
  issueStage = stage "issue";
  baseCaFile = fixtureCluster.nixosConfigurations.node1.config.services.nomad.settings.tls.ca_file;
  worker = generatorsOf "node2";
  fixturePki = import ./lib/fixture-pki.nix {
    inherit pkgs lib;
    topology = fixtureTopology;
  };

  # Facts only evaluation can see, handed to the build and checked there, so a
  # failure is a message in the log rather than an evaluation error.
  facts = {
    workerHasGossip = worker ? nomad-gossip;
    serverHasGossip = server ? nomad-gossip;
    tlsShared = server.nomad-tls.share;
    caShared = server.nomad-ca.share;
    caKeyDeployed = server.nomad-ca.files."ca.key".deploy;
    tlsDependencies = server.nomad-tls.dependencies;
    serverHasAcl = server ? nomad-acl;
    workerHasAcl = worker ? nomad-acl;
    jwtKeyDeployed = server.nomad-jwt.files."signing.key".deploy;
    jwtShared = server.nomad-jwt.share;
    loginShared = server.nomad-login.share;
    loginDependencies = server.nomad-login.dependencies;
    serverLogins = lib.attrNames server.nomad-login.files;
    workerLogins = lib.attrNames worker.nomad-login.files;

    baseHasNext = server ? nomad-ca-next;
    baseCaIsCa = baseCaFile == server.nomad-ca.files."ca.crt".path;
    nextShared = trustStage.gens.nomad-ca-next.share;
    nextDependencies = trustStage.gens.nomad-ca-next.dependencies;
    nextKeyDeployed = trustStage.gens.nomad-ca-next.files."ca.key".deploy;
    nextCrtDeployed = trustStage.gens.nomad-ca-next.files."ca.crt".deploy;
    nextTrustDeployed = trustStage.gens.nomad-ca-next.files."trust.crt".deploy;
    trustTlsDependencies = trustStage.gens.nomad-tls.dependencies;
    trustKeepsHash = trustStage.gens.nomad-tls.validationHash == server.nomad-tls.validationHash;
    trustCaIsBundle = trustStage.caFile == trustStage.gens.nomad-ca-next.files."trust.crt".path;
    trustCliIsBundle =
      (pki.cliTlsFor trustStage.gens).caCert == trustStage.gens.nomad-ca-next.files."trust.crt".path;
    issueTlsDependencies = issueStage.gens.nomad-tls.dependencies;
    issueChangesHash = issueStage.gens.nomad-tls.validationHash != server.nomad-tls.validationHash;
    issueCaIsBundle = issueStage.caFile == issueStage.gens.nomad-ca-next.files."trust.crt".path;
  };
in
pkgs.runCommand "nomad-pki-check"
  {
    nativeBuildInputs = [
      pkgs.openssl
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.jq
      pkgs.bash
    ];
    passAsFile = [ "facts" ];
    facts = builtins.toJSON facts;
  }
  ''
    set -euo pipefail
    ${pki.functions}
    fail() { echo "FAIL: $*" >&2; exit 1; }
    pass() { echo "ok: $*"; }

    # ── declarations ────────────────────────────────────────────────────────
    f=$factsPath
    [ "$(jq .serverHasGossip $f)" = true ] || fail "the server does not declare nomad-gossip"
    [ "$(jq .workerHasGossip $f)" = false ] || fail "a worker declares nomad-gossip: a stolen worker would carry the key"
    [ "$(jq .tlsShared $f)" = false ] || fail "nomad-tls is shared: every node would hold the server certificate"
    [ "$(jq .caShared $f)" = true ] || fail "nomad-ca is not shared"
    [ "$(jq .caKeyDeployed $f)" = false ] || fail "the CA key is deployed to nodes"
    [ "$(jq -c .tlsDependencies $f)" = '["nomad-ca"]' ] || fail "nomad-tls does not depend on nomad-ca alone"
    pass "declarations: gossip on servers only, nomad-tls per machine, the CA key stays off nodes"
    [ "$(jq .serverHasAcl $f)" = true ] || fail "a Nomad server does not declare nomad-acl"
    [ "$(jq .workerHasAcl $f)" = false ] || fail "a worker declares nomad-acl: it would hold the management token"
    [ "$(jq .jwtKeyDeployed $f)" = false ] || fail "the JWT signing key is deployed to nodes"
    [ "$(jq .jwtShared $f)" = true ] || fail "nomad-jwt is not shared"
    [ "$(jq .loginShared $f)" = false ] || fail "nomad-login is shared: every node would hold every role"
    [ "$(jq -c .loginDependencies $f)" = '["nomad-jwt"]' ] || fail "nomad-login does not depend on nomad-jwt alone"
    [ "$(jq -c .serverLogins $f)" = '["jwt-avc","jwt-fence","jwt-node-meta","jwt-registrar"]' ] \
      || fail "node1 (server) logins: $(jq -c .serverLogins $f)"
    [ "$(jq -c .workerLogins $f)" = '["jwt-avc","jwt-fence","jwt-node-meta"]' ] \
      || fail "a worker's logins: $(jq -c .workerLogins $f)"
    pass "declarations: nomad-acl on servers only, the JWT key stays off nodes, logins per machine and per role"

    # ── run the generators as they are run ──────────────────────────────────
    gen() { # name script indir outdir
      mkdir -p "$4"
      in=$3 out=$4 prompts=$(mktemp -d) bash "$2" >/dev/null 2>"$4.log" \
        || { cat "$4.log" >&2; fail "generator $1 failed"; }
    }
    gen nomad-ca ${server.nomad-ca.finalScript} /var/empty ca
    mkdir -p in/nomad-ca && cp ca/ca.crt ca/ca.key in/nomad-ca/
    gen nomad-tls ${server.nomad-tls.finalScript} "$PWD/in" server
    gen nomad-tls ${worker.nomad-tls.finalScript} "$PWD/in" worker
    gen nomad-gossip ${server.nomad-gossip.finalScript} /var/empty gossip
    for x in ca/ca.crt ca/ca.key server/agent.{crt,key} server/cli.{crt,key} worker/agent.{crt,key} worker/cli.{crt,key} gossip/gossip.hcl; do
      [ -s "$x" ] || fail "generator output $x missing or empty"
    done
    pass "the generators wrote every declared file"

    # ── the CA ──────────────────────────────────────────────────────────────
    openssl x509 -in ca/ca.crt -noout -text > ca.txt
    grep -q 'CA:TRUE' ca.txt || fail "the CA is not a CA"
    grep -A1 'X509v3 Basic Constraints: critical' ca.txt | grep -q CA:TRUE || fail "CA basicConstraints not critical"
    grep -A1 'X509v3 Key Usage: critical' ca.txt | grep -q 'Certificate Sign' || fail "CA keyUsage lacks keyCertSign"
    grep -q 'ASN1 OID: secp384r1' ca.txt || fail "the CA key is not P-384"
    grep -q 'Signature Algorithm: ecdsa-with-SHA384' ca.txt || fail "the CA is not signed with SHA-384"
    pass "CA: P-384, SHA-384, CA:TRUE, keyCertSign"

    # ── names, EKU, keys, chain ─────────────────────────────────────────────
    check() { # crt cn sans
      openssl verify -CAfile ca/ca.crt "$1" >/dev/null || fail "$1 does not verify against the CA"
      local subj sans eku
      subj=$(openssl x509 -in "$1" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p')
      [ "$subj" = "$2" ] || fail "$1: CN '$subj', want '$2'"
      sans=$(openssl x509 -in "$1" -noout -ext subjectAltName | tail -n +2 | tr -d ' ')
      [ "$sans" = "$3" ] || fail "$1: SANs '$sans', want '$3'"
      eku=$(openssl x509 -in "$1" -noout -ext extendedKeyUsage | tail -n +2 | sed 's/^ *//')
      [ "$eku" = "TLS Web Server Authentication, TLS Web Client Authentication" ] || fail "$1: EKU '$eku'"
      openssl x509 -in "$1" -noout -text | grep -q 'ASN1 OID: secp384r1' || fail "$1: key is not P-384"
      openssl x509 -in "$1" -noout -text | grep -q 'Signature Algorithm: ecdsa-with-SHA384' || fail "$1: not signed with SHA-384"
      pass "$1: CN $2, SANs $3, EKU both, P-384, chains to the CA"
    }
    s1=${fixtureTopology.nodes.node1.controlIp}
    s2=${fixtureTopology.nodes.node2.controlIp}
    check server/agent.crt ${pki.serverName} "DNS:${pki.serverName},DNS:${pki.clientName},DNS:localhost,IPAddress:127.0.0.1,IPAddress:$s1"
    check worker/agent.crt ${pki.clientName} "DNS:${pki.clientName},DNS:localhost,IPAddress:127.0.0.1,IPAddress:$s2"
    check server/cli.crt ${pki.cliName} "DNS:${pki.cliName},DNS:localhost"
    check worker/cli.crt ${pki.cliName} "DNS:${pki.cliName},DNS:localhost"
    # Each key belongs to its certificate.
    for c in server/agent server/cli worker/agent worker/cli; do
      [ "$(openssl x509 -in $c.crt -noout -pubkey)" = "$(openssl pkey -in $c.key -pubout)" ] \
        || fail "$c.key is not the key of $c.crt"
    done
    pass "every key matches its certificate"
    # The worker holds nothing that names a server.
    ! grep -rq "${pki.serverName}" <(openssl x509 -in worker/agent.crt -noout -text) \
      || fail "the worker's certificate names ${pki.serverName}"
    pass "the worker's certificate does not name a server"

    # ── a certificate from another CA ───────────────────────────────────────
    mkdir -p rogue
    (
      make_ca rogue/ca.key rogue/ca.crt 30
      pki_out=rogue pki_ca_crt=rogue/ca.crt pki_ca_key=rogue/ca.key pki_days=30
      issue agent ${pki.serverName} DNS:${pki.serverName}
    ) 2>/dev/null
    ! openssl verify -CAfile ca/ca.crt rogue/agent.crt >/dev/null 2>&1 \
      || fail "a certificate from another CA verified"
    pass "a certificate from another CA, claiming ${pki.serverName}, does not verify"

    # ── validity ────────────────────────────────────────────────────────────
    now=$(date +%s)
    openssl verify -attime $((now + (${toString pki.certDays} - 1) * 86400)) -CAfile ca/ca.crt server/agent.crt >/dev/null \
      || fail "the agent certificate lapses before ${toString pki.certDays} days"
    res=$(openssl verify -attime $((now + (${toString pki.certDays} + 1) * 86400)) -CAfile ca/ca.crt server/agent.crt 2>&1) \
      && fail "the agent certificate is still valid after ${toString pki.certDays} days"
    grep -q 'certificate has expired' <<<"$res" || fail "expired for another reason: $res"
    openssl verify -attime $((now + (${toString pki.caDays} - 1) * 86400)) -CAfile ca/ca.crt ca/ca.crt >/dev/null \
      || fail "the CA lapses before ${toString pki.caDays} days"
    pass "expiry: valid at ${toString pki.certDays} - 1 days, 'certificate has expired' at ${toString pki.certDays} + 1"

    # ── a CA rollover, from a P-256 CA ──────────────────────────────────────
    [ "$(jq .baseHasNext $f)" = false ] || fail "nomad-ca-next is declared with no rollover"
    [ "$(jq .baseCaIsCa $f)" = true ] || fail "with no rollover, Nomad's ca_file is not nomad-ca/ca.crt"
    [ "$(jq .nextShared $f)" = true ] || fail "nomad-ca-next is not shared"
    [ "$(jq -c .nextDependencies $f)" = '["nomad-ca"]' ] || fail "nomad-ca-next does not read nomad-ca"
    [ "$(jq .nextKeyDeployed $f)" = false ] || fail "the new CA's key is deployed to nodes"
    [ "$(jq .nextCrtDeployed $f)" = false ] || fail "the new CA's certificate is deployed alone"
    [ "$(jq .nextTrustDeployed $f)" = true ] || fail "the trust file is not deployed"
    [ "$(jq -c .trustTlsDependencies $f)" = '["nomad-ca"]' ] || fail "trust: nomad-tls is not issued by nomad-ca"
    [ "$(jq .trustKeepsHash $f)" = true ] || fail "trust: nomad-tls's validation changed, which would reissue every certificate with the new CA not yet trusted"
    [ "$(jq .trustCaIsBundle $f)" = true ] || fail "trust: Nomad's ca_file is not the trust file"
    [ "$(jq .trustCliIsBundle $f)" = true ] || fail "trust: the CLI's CA is not the trust file"
    [ "$(jq -c .issueTlsDependencies $f)" = '["nomad-ca-next"]' ] || fail "issue: nomad-tls is not issued by nomad-ca-next"
    [ "$(jq .issueChangesHash $f)" = true ] || fail "issue: nomad-tls's validation is unchanged, so nothing is reissued"
    [ "$(jq .issueCaIsBundle $f)" = true ] || fail "issue: Nomad's ca_file is not the trust file"
    pass "rollover declarations: trust keeps the certificates, issue reissues them, both trust the bundle"

    # What a cluster made before the move holds: a P-256 CA and its certificates.
    mkdir -p old rin/nomad-ca
    openssl ecparam -genkey -name prime256v1 -noout -out old/ca.key
    openssl req -x509 -new -key old/ca.key -sha256 -days 30 -subj "/CN=cluster Nomad CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out old/ca.crt 2>/dev/null
    cp old/ca.crt old/ca.key rin/nomad-ca/
    gen nomad-tls ${trustStage.gens.nomad-tls.finalScript} "$PWD/rin" t-server
    openssl verify -CAfile old/ca.crt t-server/agent.crt >/dev/null || fail "trust: nomad-tls is not issued by the old CA"

    gen nomad-ca-next ${trustStage.gens.nomad-ca-next.finalScript} "$PWD/rin" next
    openssl x509 -in next/ca.crt -noout -text | grep -q 'ASN1 OID: secp384r1' || fail "nomad-ca-next is not P-384"
    [ "$(grep -c 'BEGIN CERTIFICATE' next/trust.crt)" = 2 ] || fail "trust.crt does not hold two certificates"
    [ "$(cat old/ca.crt next/ca.crt | sha256sum)" = "$(sha256sum < next/trust.crt)" ] \
      || fail "trust.crt is not the old CA then the new one"
    pass "nomad-ca-next: a P-384 CA, and a trust file of the old CA and it"

    mkdir -p rin/nomad-ca-next && cp next/ca.crt next/ca.key next/trust.crt rin/nomad-ca-next/
    gen nomad-tls ${issueStage.gens.nomad-tls.finalScript} "$PWD/rin" i-server
    openssl verify -CAfile next/ca.crt i-server/agent.crt >/dev/null || fail "issue: not issued by the new CA"
    ! openssl verify -CAfile old/ca.crt i-server/agent.crt >/dev/null 2>&1 || fail "issue: verifies against the old CA"
    openssl x509 -in i-server/agent.crt -noout -text | grep -q 'ASN1 OID: secp384r1' || fail "issue: not P-384"
    for c in t-server/agent.crt t-server/cli.crt i-server/agent.crt i-server/cli.crt; do
      openssl verify -CAfile next/trust.crt "$c" >/dev/null || fail "$c does not verify against the trust file"
    done
    pass "issue: P-384 certificates from the new CA; old and new both verify against the trust file"

    # After the promotion: the new CA's files in nomad-ca, and the plain generator.
    mkdir -p pin/nomad-ca && cp next/ca.crt next/ca.key pin/nomad-ca/
    gen nomad-tls ${server.nomad-tls.finalScript} "$PWD/pin" p-server
    openssl verify -CAfile next/ca.crt p-server/agent.crt >/dev/null || fail "promoted: not issued by the new CA"
    openssl verify -CAfile next/trust.crt p-server/agent.crt >/dev/null || fail "promoted: an issue-stage node would refuse it"

    # Mutual TLS, as Nomad's RPC does it: each side presents its agent certificate,
    # verifies the other's against its own CA file, and the client checks the name.
    # A node at one stage against a node at the next, both ways round.
    # The server answers an HTTP request (s_server -www) only over a session whose
    # handshake it accepted, so "200 ok" on the client is both sides' verdict, not just
    # the client's.
    port=20000
    connect() { # port client-args...; what the client saw is left in $reply ($out is the build's)
      local p=$1 i; shift
      for i in $(seq 50); do
        reply=$(printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect 127.0.0.1:$p -ign_eof -verify_return_error "$@" 2>&1) && return 0
        grep -q 'Connection refused' <<<"$reply" || return 1
        sleep 0.1
      done
      return 1
    }
    handshake() { # what server-dir server-ca client-dir client-ca
      port=$((port + 1))
      openssl s_server -www -naccept 1 -accept 127.0.0.1:$port -Verify 1 -verify_return_error \
        -cert "$2/agent.crt" -key "$2/agent.key" -CAfile "$3" >"srv-$port.log" 2>&1 &
      local srv=$!
      connect $port -verify_hostname ${pki.serverName} -cert "$4/agent.crt" -key "$4/agent.key" -CAfile "$5" || true
      wait $srv || true
      grep -q 'Verify return code: 0 (ok)' <<<"$reply" && grep -q 'HTTP/1.0 200 ok' <<<"$reply" \
        || { echo "$reply" >&2; cat "srv-$port.log" >&2; fail "$1: the handshake failed"; }
      pass "mTLS: $1"
    }
    handshake "before (old CA only) serving, trust client" t-server old/ca.crt t-server next/trust.crt
    handshake "trust serving, before client" t-server next/trust.crt t-server old/ca.crt
    handshake "trust serving, issue client" t-server next/trust.crt i-server next/trust.crt
    handshake "issue serving, trust client" i-server next/trust.crt t-server next/trust.crt
    handshake "issue serving, promoted client" i-server next/trust.crt p-server next/ca.crt
    handshake "promoted serving, issue client" p-server next/ca.crt i-server next/trust.crt
    # And what the stages exist to avoid, each way: a node that trusts the old CA alone
    # refuses a certificate from the new one.
    port=$((port + 1))
    openssl s_server -www -naccept 1 -accept 127.0.0.1:$port -cert i-server/agent.crt -key i-server/agent.key >/dev/null 2>&1 &
    srv=$!
    connect $port -CAfile old/ca.crt && fail "a client trusting only the old CA accepted the new CA's certificate"
    kill $srv 2>/dev/null || true; wait $srv 2>/dev/null || true
    port=$((port + 1))
    openssl s_server -www -naccept 1 -accept 127.0.0.1:$port -Verify 1 -verify_return_error \
      -cert t-server/agent.crt -key t-server/agent.key -CAfile old/ca.crt >/dev/null 2>&1 &
    srv=$!
    connect $port -cert i-server/agent.crt -key i-server/agent.key -CAfile next/trust.crt || true
    kill $srv 2>/dev/null || true; wait $srv 2>/dev/null || true
    ! grep -q 'HTTP/1.0 200 ok' <<<"$reply" || fail "a server trusting only the old CA accepted a client certificate from the new one"
    pass "a node trusting only the old CA refuses the new CA's certificate, as client and as server (why the stages are separate deploys)"

    # ── gossip ──────────────────────────────────────────────────────────────
    grep -qxE 'server \{ encrypt = "[A-Za-z0-9+/]{43}=" \}' gossip/gossip.hcl \
      || fail "gossip.hcl is not 'server { encrypt = \"<base64>\" }': $(cat gossip/gossip.hcl)"
    key=$(sed -E 's/.*"(.*)".*/\1/' gossip/gossip.hcl)
    [ "$(printf %s "$key" | base64 -d | wc -c)" = 32 ] || fail "the gossip key is not 32 bytes"
    pass "gossip.hcl: server { encrypt }, 32 bytes"

    # ── JWT ─────────────────────────────────────────────────────────────────
    make_jwt_key signing.key signing.pub 2>/dev/null
    openssl pkey -in signing.key -noout -text | grep -q 'Private-Key: (3072 bit' || fail "the JWT key is not RSA 3072"
    jwt=$(mint_jwt fence node1 nomad signing.key 365)
    unb64() { local s; s=$(printf %s "$1" | tr -- '-_' '+/'); while [ $(( ''${#s} % 4 )) != 0 ]; do s="$s="; done; printf %s "$s" | base64 -d; }
    IFS=. read -r h p s <<<"$jwt"
    verify() { # header payload sig
      printf '%s.%s' "$1" "$2" > signed
      unb64 "$3" > sig
      openssl dgst -sha256 -verify signing.pub -signature sig signed >/dev/null 2>&1
    }
    verify "$h" "$p" "$s" || fail "the JWT does not verify with the public key"
    [ "$(unb64 "$h" | jq -r .alg)" = RS256 ] || fail "JWT alg"
    claims=$(unb64 "$p")
    [ "$(jq -r .iss <<<"$claims")" = clan-vars ] || fail "iss: $claims"
    [ "$(jq -r .aud <<<"$claims")" = nomad ] || fail "aud: $claims"
    [ "$(jq -r .role <<<"$claims")" = fence ] || fail "role: $claims"
    [ "$(jq -r .node <<<"$claims")" = node1 ] || fail "node: $claims"
    [ "$(jq -r '.exp - .iat' <<<"$claims")" = $((365 * 86400)) ] || fail "lifetime: $claims"
    forged=$(jq -c '.role = "registrar"' <<<"$claims" | base64 -w0 | tr '+/' '-_' | tr -d '=')
    ! verify "$h" "$forged" "$s" || fail "a JWT with its role changed still verifies"
    pass "JWT: RS256, verifies, claims iss/aud/role/node/exp; a tampered role does not verify"

    # ── the login generators, the same way ──────────────────────────────────
    gen nomad-jwt ${server.nomad-jwt.finalScript} /var/empty jwtkey
    mkdir -p in/nomad-jwt && cp jwtkey/signing.key jwtkey/signing.pub in/nomad-jwt/
    gen nomad-login ${server.nomad-login.finalScript} "$PWD/in" login-server
    gen nomad-login ${worker.nomad-login.finalScript} "$PWD/in" login-worker
    cp jwtkey/signing.pub signing.pub
    for x in login-server/jwt-{fence,node-meta,avc,registrar} login-worker/jwt-{fence,node-meta,avc}; do
      [ -s "$x" ] || fail "nomad-login did not write $x"
      IFS=. read -r h p s < "$x" || true  # no trailing newline: read returns 1 at EOF
      verify "$h" "$p" "$s" || fail "$x does not verify with nomad-jwt's signing.pub"
      claims=$(unb64 "$p")
      role=''${x##*/jwt-}
      want_node=$([ "''${x%%/*}" = login-server ] && echo node1 || echo node2)
      [ "$(jq -r .role <<<"$claims")" = "$role" ] || fail "$x: role: $claims"
      [ "$(jq -r .node <<<"$claims")" = "$want_node" ] || fail "$x: node: $claims"
      [ "$(jq -r .iss <<<"$claims")" = ${pki.jwtIssuer} ] || fail "$x: iss: $claims"
      [ "$(jq -r .aud <<<"$claims")" = ${pki.jwtAudience} ] || fail "$x: aud: $claims"
      [ "$(jq -r '.exp - .iat' <<<"$claims")" = $((${toString pki.jwtDays} * 86400)) ] || fail "$x: lifetime: $claims"
    done
    [ ! -e login-worker/jwt-registrar ] \
      || fail "the worker's generator wrote a registrar JWT"
    pass "nomad-login: one verified JWT per role, naming its node; the worker gets fence, node-meta, avc only"

    # ── the fixtures the VM tests use ───────────────────────────────────────
    ${lib.concatStrings (
      lib.mapAttrsToList (
        name: node:
        let
          isServer = lib.elem "nomad-server" (node.tags or [ ]);
        in
        ''
          openssl verify -CAfile ${fixturePki}/ca.crt ${fixturePki}/${name}/agent.crt ${fixturePki}/${name}/cli.crt >/dev/null \
            || fail "fixture ${name} does not verify"
          openssl x509 -in ${fixturePki}/${name}/agent.crt -noout -subject | grep -q 'CN *= *${pki.agentName isServer}$' \
            || fail "fixture ${name}: not ${pki.agentName isServer}"
        ''
      ) fixtureTopology.nodes
    )}
    grep -qxE 'server \{ encrypt = "[A-Za-z0-9+/]{43}=" \}' ${fixturePki}/gossip.hcl || fail "fixture gossip.hcl"
    cp ${fixturePki}/signing.pub signing.pub
    ${lib.concatStrings (
      lib.mapAttrsToList (
        name: node:
        lib.concatMapStrings (r: ''
          IFS=. read -r h p s < ${fixturePki}/${name}/jwt-${r} || true
          verify "$h" "$p" "$s" || fail "fixture ${name}/jwt-${r} does not verify"
          [ "$(unb64 "$p" | jq -r .role)" = ${r} ] || fail "fixture ${name}/jwt-${r}: wrong role"
        '') (pki.loginRoles node)
      ) fixtureTopology.nodes
    )}
    pass "fixture PKI: every node verifies, names follow the nomad-server tag, JWTs follow the roles"

    echo "nomad-pki: all checks passed"
    touch $out
  ''
