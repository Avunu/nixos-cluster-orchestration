# cluster-app-run <app>: an app's Nomad task (lib/mk-app-container.nix). Task alive ==
# container running; SIGTERM stops it cleanly within kill_timeout. The node-local
# fencing reconciler (modules/nomad-bootstrap.nix) handles SIGKILL and crash orphans.
#
# It runs as nomad-apps, not root, so it asks systemd over D-Bus, and polkit allows
# that account exactly `start` and `stop` of the declared container@ units
# (modules/app-container.nix). That rule is the limit on what this can touch, not the
# argument: any other unit is refused. Not `nixos-container start`: as anyone but root
# it fails on `mkdir /var/lib/nixos-containers` [RAN, the design's spike], and it is
# only `systemctl start` underneath. `systemctl stop` waits for the stop, so the stops
# still nest (tests/freeipa.nix).

if [ $# -ne 1 ] || [[ ! $1 =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
  echo "usage: cluster-app-run <app>" >&2
  exit 2
fi
unit="container@$1.service"

# shellcheck disable=SC2329 # the trap runs it
cleanup() { systemctl stop "$unit" || true; }
trap cleanup TERM INT
systemctl start "$unit"
# Block while the unit is active; exit non-zero if it fails => reschedule.
while systemctl is-active --quiet "$unit"; do sleep 2; done
exit 1
