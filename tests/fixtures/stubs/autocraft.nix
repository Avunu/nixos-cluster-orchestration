# Stands in for autocraft-nix's built server (its packages.autocraft: a pnpm build whose
# closure is about 875 MiB). The module reads only bin/autocraft-server and
# lib/autocraft/deploy/backup.sh under it, and no test here runs either: the wiring under
# test is indifferent to what is inside. autocraft-nix's own VM test runs the real one.
{ pkgs }:
pkgs.runCommand "demo-autocraft-stub" { meta.mainProgram = "autocraft-server"; } ''
  mkdir -p $out/bin $out/lib/autocraft/deploy
  printf '#!/bin/sh\nexit 0\n' > $out/bin/autocraft-server
  chmod +x $out/bin/autocraft-server
  : > $out/lib/autocraft/deploy/backup.sh
''
