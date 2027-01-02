# lib/workers-package.nix — the email relay and the sign-in service as wrangler bundles them
# (workers/<name>: an entry and its npm packages, from package-lock.json), and wrangler.
{
  lib,
  stdenvNoCC,
  importNpmLock,
  nodejs,
  wrangler,
  linkFarm,
}:
let
  worker =
    name:
    stdenvNoCC.mkDerivation {
      inherit name;
      src = ../workers + "/${name}";
      npmDeps = importNpmLock.buildNodeModules {
        npmRoot = ../workers + "/${name}";
        inherit nodejs;
      };
      dontBuild = true;
      installPhase = ''
        mkdir $out
        cp index.js package.json $out/
        ln -s $npmDeps/node_modules $out/node_modules
      '';
    };
in
linkFarm "cluster-workers" {
  email-relay = worker "email-relay";
  jwt-auth = worker "jwt-auth";
  "bin/wrangler" = lib.getExe wrangler;
}
