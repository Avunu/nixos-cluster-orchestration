# What a container that has stopped takes with it: the mark of a deploy that did not apply
# inside it (lib/container-reload.nix). A start clears that mark too, but only on the node
# it happens on. An app that moved left it behind, and AppDeployDegraded fired for days
# about an app that was well, on another node (2026-12-14).
#
# The ExecStop of a unit ordered before the container, and so run once it is down. That
# unit can also be restarted on its own, under a container that runs: then the mark stands.
{
  pkgs,
  name,
  systemd,
  marker,
  metric,
}:
pkgs.writeShellScript "container-gone-${name}" ''
  if ${systemd}/bin/systemctl is-active --quiet container@${name}.service; then
    exit 0
  fi
  ${pkgs.coreutils}/bin/rm -f ${marker}
  ${metric} 0
''
