# modules/monitoring.nix — per-node metrics exporter (Phase 9).
#
# EVERY node: prometheus-node-exporter with the systemd + cgroups collectors —
# each nspawn container is a `container@<name>.service` unit, so per-container
# CPU/memory surfaces without any in-container agent (see docs/operations/monitoring.md;
# the alerts and what reads them).
#
# The scraping half (Prometheus, and with it Alertmanager and Loki) is
# modules/monitoring-server.nix, on every node as well.
#
# Both exporters listen on the node's mesh address (modules/mesh-control-core.nix)
# only: before the mesh, an attacker on the control VLAN read all of node_exporter.
{
  config,
  lib,
  topology,
  node,
  clusterLib,
  ...
}:
let
  textDir = "/var/lib/prometheus-node-exporter-text";
  known = lib.attrNames config.clusterApps;
  net = clusterLib.net;
  meshIp = net.meshIp topology node;
in
{
  services.prometheus.exporters.node = {
    enable = true;
    listenAddress = meshIp;
    port = clusterLib.net.nodeExporterPort;
    enabledCollectors = [
      "systemd"
      "cgroups"
      # Metrics written by jobs rather than scraped from daemons: backup
      # freshness, restore rehearsals (modules/backup-core.nix).
      "textfile"
    ];
    extraFlags = [
      "--collector.textfile.directory=/var/lib/prometheus-node-exporter-text"
      # node_systemd_service_restart_total, for UnitRestartLoop (lib/alert-rules.nix): a
      # unit that restarts for ever is never "failed".
      "--collector.systemd.enable-restarts-metrics"
    ];
  };
  systemd.tmpfiles.rules = [ "d ${textDir} 0755 root root -" ];

  # On every switch and at boot: the metrics of apps and containers that are gone.
  system.activationScripts.prune-app-metrics = ''
    ${import ../lib/prune-app-metrics.nix {
      inherit lib textDir known;
      systemd = config.systemd.package;
    }}
    # The database archive is gone (it wrote these); so are its metrics.
    rm -f ${textDir}/cluster_db_archive_*.prom
  '';

  # SMART health and wear of every disk (the ZFS mirror's NVMes).
  services.prometheus.exporters.smartctl = {
    enable = true;
    listenAddress = meshIp;
    port = clusterLib.net.smartctlExporterPort;
  };

  systemd.services.prometheus-node-exporter = net.meshBoundUnit;
  systemd.services.prometheus-smartctl-exporter = net.meshBoundUnit;
}
