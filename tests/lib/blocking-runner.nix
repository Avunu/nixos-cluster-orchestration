# The app runner as it was before it queued its start (modules/app-runner.sh): a
# blocking `systemctl start`, then alive only while the unit is `active`. In place of
# the real one, for the mutants that prove `stop-during-start` and
# `guest-reboot-restarts-in-place` (flake.nix).
{ config, pkgs, ... }:
let
  runner = pkgs.writeShellApplication {
    name = "cluster-app-run";
    runtimeInputs = [
      config.systemd.package
      pkgs.coreutils
    ];
    text = ''
      unit="container@$1.service"
      # shellcheck disable=SC2329 # the trap runs it
      cleanup() { systemctl stop "$unit" || true; }
      trap cleanup TERM INT
      systemctl start "$unit"
      while systemctl is-active --quiet "$unit"; do sleep 2; done
      exit 1
    '';
  };
in
{
  environment.extraSetup = "ln -sfn ${runner}/bin/cluster-app-run $out/bin/cluster-app-run";
}
