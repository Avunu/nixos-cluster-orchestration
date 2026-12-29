#!/usr/bin/env bash
# tools/ci/cache-paths.sh SET... — build what this repository's binary cache holds, and print
# the store paths, one a line (.github/workflows/cache-populate.yml pushes them).
#
#   every attribute of each SET (packages.x86_64-linux, devShells.x86_64-linux, ...)
#   the machines of every VM test in checks.x86_64-linux: its driver, which holds their
#   systems. Never the test's result: a cached one would stand in for a run of the test.
#   checks.x86_64-linux.kind-packages: the kinds' own servers (autocraft, rakazo), which the
#   nodes run and the VM tests replace with stand-ins. The layers' own caches hold them
#   built with another nixpkgs, so with other hashes.
#
# A build that fails, or CACHE_BUILD_LIMIT (150m) running out, does not cost the rest: what was
# built is printed all the same, and the exit status is then not 0.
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
    --apply 'c: if builtins.substring 0 12 c.name == "vm-test-run-" then c.driver.drvPath else if c.name == "kind-packages" then c.drvPath else ""')
  [ -z "$drv" ] || drvs+=("$drv")
done
echo "cache-paths.sh: ${#drvs[@]} derivations" >&2
rc=0
timeout "${CACHE_BUILD_LIMIT:-150m}" nix build --keep-going --no-link --print-build-logs "${drvs[@]/%/^*}" >&2 || rc=$?
outs=$(nix-store --query --outputs "${drvs[@]}" | sort -u)
for p in $outs; do
  if nix-store --check-validity "$p" 2>/dev/null; then echo "$p"; else echo "cache-paths.sh: not built: $p" >&2; fi
done
exit "$rc"
