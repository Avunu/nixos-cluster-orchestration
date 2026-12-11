# Stands in for rakazo-nix's built server (its packages.server: a pnpm build of several
# GiB). The module reads only paths under it (apps/api, apps/worker, apps/web, packages/db,
# the supervisor), which no test runs: the wiring under test is indifferent to what is
# inside, and a toplevel that built the real one would take an hour.
{ pkgs }:
pkgs.runCommand "demo-rakazo-stub" { } ''
  mkdir -p $out/apps/api/dist/cli $out/apps/worker/dist $out/apps/web/dist-server $out/packages/db
''
