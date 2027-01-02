# The email relay and the sign-in service as avc deploys them: avc's own configuration for
# each, its list and wrangler, against a local Cloudflare (workerd). See tests/workers.py.
{
  pkgs,
  clusterWorkers,
  avc,
  workers,
}:
pkgs.runCommand "workers-check"
  {
    nativeBuildInputs = [
      (pkgs.python3.withPackages (_: [ (pkgs.python3.pkgs.toPythonModule avc) ]))
      pkgs.openssl
    ];
    workers = builtins.toJSON workers;
    passAsFile = [ "workers" ];
    SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
  }
  ''
    export HOME=$PWD
    python3 ${./workers.py} ${clusterWorkers} "$workersPath"
    touch $out
  ''
