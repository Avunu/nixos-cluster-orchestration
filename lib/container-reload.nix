# What a deploy does to an app's running container (container@<name>'s ExecReload,
# lib/mk-app-container.nix): the new closure's switch, inside it.
#
# It reports a guest's failure and never inherits it: one app's failure is not the
# node's (lib/mk-app-container.nix says why, and what the report is for).
#
# And where the failure is a database migration that put its snapshot back
# (`revertOnFailed`), the version that was running is put back too. The database is then
# the one that version was serving a minute ago, and nothing else stands between the app
# and its users: the app is stopped only because the unit it waits for failed. Still
# reported as degraded, since what was deployed is not what runs. Not for any other
# failure: once a migration has succeeded, the old version would meet a database it does
# not know.
#
# A new start of the container runs what was deployed, and so tries the migration again.
{
  lib,
  pkgs,
  name,
  systemd,
  # Unit names inside the container whose failure left the database as it was before.
  revertOnFailed ? [ ],
  marker,
  metric,
}:
pkgs.writeShellScript "container-reload-${name}" ''
  set -uo pipefail
  systemctl=${systemd}/bin/systemctl
  # The package's defaults (/etc/nixos-containers, /var/lib/nixos-containers)
  # are the names the module itself uses for stateVersion >= 22.05, which is
  # what this cluster is on — the reload triggers above read the same conf.
  nixosContainer=${pkgs.nixos-container}/bin/nixos-container
  PATH=${
    lib.makeBinPath [
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.gnused
    ]
  }:$PATH

  # switch-to-configuration only reloads ACTIVE units, but a container is
  # owned by Nomad and can stop between the decision and this script.
  if ! "$systemctl" is-active --quiet container@${name}.service; then
    exit 0
  fi

  guest() { "$nixosContainer" run ${name} -- "$@"; }
  switch() { guest bash --login -c "$1/bin/switch-to-configuration test"; }
  # The services a state has, by name; `|| true`, for a guest that does not answer.
  services() { guest systemctl list-units --type=service --state="$1" --plain --no-legend --no-pager 2>/dev/null | sed 's/ .*//' || true; }
  # Keeps the closure that was put back from the node's garbage collection: nothing
  # else names it once the node's own older generations are gone.
  root=/nix/var/nix/gcroots/cluster-app-reverted-${name}

  new="''${SYSTEM_PATH:-/nix/var/nix/profiles/system}"
  old=$(guest readlink -f /run/current-system 2>/dev/null | tr -d '\r') || old=""
  serving=$(services running)

  rc=0
  switch "$new" || rc=$?

  if [ "$rc" -eq 0 ]; then
    rm -f ${marker} "$root"
    ${metric} 0
    exit 0
  fi

  failed=$(services failed)
  {
    echo "app ${name}: the new closure did NOT fully apply inside the container (guest switch-to-configuration exited $rc)."
    echo "app ${name}: failed units inside the container:"
    sed 's/^/  /' <<<"$failed"
    echo "app ${name}: the host deploy is NOT failed by this; the app is marked degraded (cluster_app_deploy_degraded)."
  } >&2

  mkdir -p ${builtins.dirOf marker}
  {
    echo "app ${name}: deploy of $(date -Is) did not apply inside the container"
    echo "  guest switch-to-configuration exited $rc"
  } > ${marker}
  # A metric, not a unit that fails: switch-to-configuration fails the
  # host's switch (status 4) for ANY unit that is failed once systemd has
  # settled after it, including one this reload started -- which is how a
  # failing app-deploy-<name>.service used to fail every deploy after all.
  ${metric} 1

  # A closure that was running, that is not the one that just failed, and that is there.
  if grep -qxF ${
    lib.concatMapStringsSep " " (u: "-e ${lib.escapeShellArg u}") (
      # A pattern for no unit, so that an empty list is no match and not a usage error.
      if revertOnFailed == [ ] then [ "none" ] else revertOnFailed
    )
  } <<<"$failed" && [ -n "$old" ] && [ "$old" != "$(readlink -f "$new")" ] && [ -x "$old/bin/switch-to-configuration" ]; then
    echo "app ${name}: its migration failed and restored the database: putting back the version that was running, $old" >&2
    ln -sfn "$old" "$root"
    guest systemctl reset-failed || true
    switch "$old" || true
    now=$(services running)
    down=$(grep -vxF -f <(printf '%s\n' "$now") <<<"$serving" || true)
    if [ -z "$down" ]; then
      echo "app ${name}: the previous version is running again" >&2
      echo "  the previous version was put back, and runs: $old" >> ${marker}
    else
      echo "app ${name}: put back, but not running as before:" $down >&2
      echo "  the previous version was put back, and is not all running" >> ${marker}
    fi
  fi
  exit 0
''
