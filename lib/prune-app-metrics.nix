# The activation snippet that drops textfile metrics nothing will write again
# (modules/monitoring.nix). They outlive what they are about:
#
#   - An app that left apps/: nothing rewrites its files, so its BackupStale and
#     AppDeployDegraded alerts would fire forever (demo-erp did, for a week after its
#     removal). Only metrics are removed; the app's state under /var/lib/nixos-containers
#     is left for a human.
#   - A deploy that did not apply inside a container that no longer runs here. The
#     container's stop clears it (lib/container-gone.nix); this is for the stops that run
#     nothing: a node that lost power, a container that died and was started elsewhere. At
#     boot no container runs yet, and systemctl answers for none, so all are dropped; the
#     apps that start here write theirs again.
{
  lib,
  systemd,
  textDir,
  known,
}:
''
  known=" ${lib.concatStringsSep " " known} "
  for f in ${textDir}/cluster_app_deploy_*.prom ${textDir}/cluster_backup_*.prom ${textDir}/cluster_e2e_*.prom; do
    [ -e "$f" ] || continue
    b=''${f##*/}
    deploy=
    case "$b" in
      cluster_app_deploy_*) app=''${b#cluster_app_deploy_}; app=''${app%.prom}; deploy=1 ;;
      cluster_e2e_*) app=''${b#cluster_e2e_}; app=''${app%.prom} ;;
      *) app=''${b#cluster_backup_}; app=''${app%_*.prom} ;;
    esac
    case "$known" in
      *" $app "*)
        if [ -n "$deploy" ] && ! ${systemd}/bin/systemctl is-active --quiet "container@$app.service" 2>/dev/null; then
          rm -f "$f" "/run/cluster-app-deploy-failed/$app"
        fi
        ;;
      *) echo "prune-app-metrics: removing $b ($app is no longer declared)"; rm -f "$f" ;;
    esac
  done
''
