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
#
# Exit status, which is all `nomad alloc status` shows of why a task ended:
#   0  Nomad asked it to stop (SIGTERM), and the container stopped
#   1  the container failed, or never started (what it needs failed: its state's
#      acquire, its JuiceFS client), or systemd refused to start it
#   2  called wrongly
#   3  the container stopped cleanly, or its start was cancelled, but not because Nomad
#      asked: an operator's `systemctl stop`, another node's acquire asking this one to
#      release it (modules/app-state.nix), the fence, or the guest powering off
# Before it exits it says what systemd knows of the unit, and where the rest is: in the
# host's journal as cluster-app-run@<app>, since Nomad keeps no log of the task (its log
# collection is off, lib/mk-app-container.nix), and on its stdout.

if [ $# -ne 1 ] || [[ ! $1 =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
  echo "usage: cluster-app-run <app>" >&2
  exit 2
fi
unit="container@$1.service"

# Where what it says goes: the host's journal, and its stdout. Under Nomad its stdout is
# a pipe the executor drains into nothing (the task's log collection is off), so the
# journal is where it is read; run by hand, stdout is. Not a pipe into systemd-cat for
# the whole run: Nomad's SIGTERM is for the runner, and a logger beside it that went
# first would take the report of the stop with it.
journal_id="cluster-app-run@$1"
say() {
  printf '%s\n' "$*"
  printf '%s\n' "$*" | systemd-cat -t "$journal_id" || true
}
# The invocation of the unit this runner last saw running, if any.
seen=""

show() { systemctl show -p "$1" --value "$unit" 2>/dev/null || true; }
# props UNIT PROPERTY...: one line, PROPERTY=value ...
props() {
  local u=$1
  shift
  systemctl show "${@/#/--property=}" "$u" 2>/dev/null | tr '\n' ' ' || true
}

# What systemd knows: the unit's state and result, and those of any unit it needs that
# failed (its state's acquire, its JuiceFS client), which is why a start that never ran
# ends. Not the journal's lines: nomad-apps cannot read the journal (it is not in
# systemd-journal, and giving it that would give every task the host's logs), so the
# last line says where they are.
# Sets dep_failed when a unit it needs has failed.
dep_failed=""
report() {
  local dep inv
  say "cluster-app-run: $unit: $(props "$unit" ActiveState SubState Result ExecMainCode ExecMainStatus)"
  for dep in $(systemctl show -p Requires -p BindsTo --value "$unit" 2>/dev/null); do
    if systemctl is-failed --quiet "$dep" 2>/dev/null; then
      dep_failed=$dep
      say "cluster-app-run: it needs $dep, which failed: $(props "$dep" Result ExecMainCode ExecMainStatus)"
    fi
  done
  # A unit that stopped cleanly may have been unloaded, and forgotten its invocation:
  # then the last one this runner saw.
  inv=$(show InvocationID)
  inv=${inv:-$seen}
  say "cluster-app-run: the journal, on $(</proc/sys/kernel/hostname):" \
    "journalctl -u $unit${inv:+ _SYSTEMD_INVOCATION_ID=$inv}"
}

# shellcheck disable=SC2329 # the trap runs it
on_stop() {
  trap '' TERM INT
  say "cluster-app-run: asked to stop ($1): stopping $unit"
  systemctl stop "$unit" || true
  report
  exit 0
}
trap 'on_stop TERM' TERM
trap 'on_stop INT' INT

# Queued, not waited for. bash runs a trap only once the command in the foreground has
# returned, and a start can take startTimeout (30 min by default): its state's acquire,
# a cold start that migrates a database. A stop that came meanwhile waited for it, Nomad
# SIGKILLed the runner after kill_timeout, and the start went on in PID 1 with no
# allocation. `wait` below is a builtin a signal interrupts, so the trap runs within
# moments, and its stop job replaces the start job, queued or running: systemd cancels
# the start and stops whatever of it had begun.
#
# Refused, it says so like any other end, not with systemctl's own status and only its
# stderr: polkit refuses a unit this node does not declare, which is a node still on an
# older generation that Nomad placed a new app on.
if ! systemctl start --no-block "$unit"; then
  report
  say "cluster-app-run: systemd would not start $unit"
  exit 1
fi

# Alive while systemd is doing anything with it: active, reloading (a deploy), activating
# (systemd restarting it by itself included: a guest reboot, exit 133),
# deactivating (to see how it ends), or inactive with its start job still queued behind
# what it is ordered after (its state's acquire, its JuiceFS client). Ended once it is
# inactive or failed with no job left.
while :; do
  state=$(show ActiveState)
  case "$state" in
    inactive | failed)
      [ -n "$(show Job)" ] || break
      ;;
    # Nothing: systemd did not answer (a daemon-reexec), so ask again.
    "") ;;
    *)
      inv=$(show InvocationID)
      seen=${inv:-$seen}
      ;;
  esac
  sleep 2 &
  wait $! || true
done

# Failed is a failure, and so is inactive because a unit it needs failed (its start
# never ran). Any other inactive is a clean stop: one that ran, or a start someone else
# cancelled, or one that came and went between two polls. Not Result or ExecMainStatus:
# systemd may unload a unit that stopped cleanly within moments, and then they read as
# new [RAN].
report
if [ "$state" = failed ]; then
  say "cluster-app-run: $unit failed"
  exit 1
fi
if [ -n "$dep_failed" ]; then
  say "cluster-app-run: $unit never started: $dep_failed failed"
  exit 1
fi
if [ -n "$seen" ]; then
  say "cluster-app-run: $unit stopped, and not because Nomad asked"
else
  say "cluster-app-run: $unit stopped before it was seen running, and not because Nomad asked"
fi
exit 3
