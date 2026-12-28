#!/usr/bin/env bash
# tools/ci/cache-paths.sh SET... — build what this repository's binary cache holds, and print
# the store paths, one a line (.github/workflows/cache-populate.yml pushes them).
#
#   every attribute of each SET (packages.x86_64-linux, devShells.x86_64-linux, ...)
#   the machines of every VM test in checks.x86_64-linux: its driver, which holds their
#   systems. Never the test's result: a cached one would stand in for a run of the test.
#
# One nix process per evaluation, as in build.sh.
set -euo pipefail

flake=${CI_FLAKE:-.}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
drvs=()
names() { "$here/list.sh" "$1" | tr -d '[]"' | tr ',' '\n'; }

for set in "$@"; do
  list=$(names "$set")
  for n in $list; do
    drvs+=("$(nix --option eval-cores 1 eval --raw "$flake#$set.$n.drvPath")")
  done
done
list=$(names checks.x86_64-linux)
for n in $list; do
  drv=$(nix --option eval-cores 1 eval --raw "$flake#checks.x86_64-linux.$n" \
    --apply 'c: if builtins.substring 0 12 c.name == "vm-test-run-" then c.driver.drvPath else ""')
  [ -z "$drv" ] || drvs+=("$drv")
done
echo "cache-paths.sh: ${#drvs[@]} derivations" >&2
nix build --no-link --print-out-paths --print-build-logs "${drvs[@]/%/^*}" | sort -u
