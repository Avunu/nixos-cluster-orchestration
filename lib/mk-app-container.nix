# lib/mk-app-container.nix — the per-client stack generator.
#
# Given one `clusterApps.<name>` entry plus module context, produce a NixOS
# config fragment with BOTH halves of the design:
#   (a) a DORMANT systemd-nspawn container (autoStart=false) deployed to every
#       node, pre-compiled but off until Nomad starts it; and
#   (b) a rendered Nomad jobspec (a raw_exec task, cluster-app-run <name> as
#       nomad-apps, that starts and stops container@<name>) collected into
#       system.build.nomadJobs.<name>.
#
# Nomad chooses the node. An app with `localState` runs as one allocation, and its
# state follows it there (modules/app-state.nix); one without spreads as `nomad` says.
# The one constraint an app carries by itself is derived, not named: a ready JuiceFS mount.
{ lib }:
let
  inherit (lib)
    mapAttrs'
    nameValuePair
    listToAttrs
    optionalAttrs
    optional
    optionals
    ;
  net = import ./net.nix { inherit lib; };
  jfs = import ./juicefs.nix { inherit lib; };
  inherit (import ./nomad.nix)
    maxKillTimeoutSeconds
    stopOnClientAfterSeconds
    appsNamespace
    appsUser
    appRunner
    ;
in
{
  app, # one clusterApps.<name> submodule value
  config, # host config (for the secrets' paths)
  pkgs,
  topology,
  node, # THIS host's topology node — the container's IPv6 GUA comes from the
  # node it actually runs on.
  # Whether this app is in a peerAccess flow (modules/app-container.nix): then its
  # br-app veth is vp-<iid>, which the host firewall names, not nspawn's vb-<name>.
  peerPort ? false,
}:
let
  n = app.name;

  usesJfs = app.juicefsPaths != { };
  # One writer: a database's directory, wherever Nomad puts the app.
  stateful = app.localState != { };

  # A preview slot (modules/apps.nix, modules/ci-agent.nix): declared like any app, so
  # everything the host decides about a container is decided here, at evaluation, and
  # reviewed with the site. Three things differ. What runs in it is not this
  # evaluation's closure but the one the agent built from a pull request, behind a
  # profile. Its tunnel is made per branch, so its credentials and its one hostname
  # arrive at run time. And Nomad knows nothing of it.
  isPreview = app.preview.of != null;
  previewRunDir = "/run/cluster-preview/${n}";
  previewModule =
    { pkgs, ... }:
    {
      systemd.services.preview-tunnel = {
        description = "This preview's Cloudflare tunnel";
        wantedBy = [ "multi-user.target" ];
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        serviceConfig = {
          # Both files are root's, on the host's /run; the unit is handed copies and
          # runs as nobody in particular, like every app's connector.
          LoadCredential = [
            "config.yml:/run/preview/config.yml"
            "credentials.json:/run/preview/credentials.json"
          ];
          ExecStart = "${pkgs.cloudflared}/bin/cloudflared tunnel --no-autoupdate --config %d/config.yml run";
          DynamicUser = true;
          SupplementaryGroups = app.preview.socketGroups;
          Restart = "always";
          RestartSec = 5;
          LogExtraFields = [ "APP_SERVICE=tunnel" ];
        };
        # As an app's own connector (tunnelModule): the edge over the container's GUA
        # unless the app says otherwise. cloudflared reads this as --edge-ip-version.
        environment = {
          TUNNEL_EDGE_IP_VERSION = app.tunnel.edgeIPVersion;
        }
        // postQuantumEnv pkgs.cloudflared;
      };
    };

  # Per-site tunnel, run inside the container against a unix socket. Because the
  # route is a socket PATH rather than an address, it stays correct wherever the
  # container is scheduled — which is what lets static container IPs go away.
  tun = app.tunnel;
  hasTunnel = tun.id != "";

  # The credentials secret rides the existing secrets bind-mount mechanism, so
  # the connector needs no special handling — it is just another guest secret.
  #
  # Every node builds an identical container for every app — that is the core of
  # the design (dormant everywhere, Nomad decides when and where, not whether it
  # exists). So every node has every app's secrets, and app secrets are
  # `share = true` for the same reason.
  credsGuestName = "cloudflared";

  # Written when a guest switch fails, removed when one succeeds or the container
  # stops, and mirrored as cluster_app_deploy_degraded{app} for Prometheus. See the
  # container@ overrides below.
  degradedMarker = "/run/cluster-app-deploy-failed/${n}";

  # node_exporter textfile collector: write-then-rename so a scrape never
  # reads half a file.
  deployMetric = pkgs.writeShellScript "app-deploy-metric-${n}" ''
    d=/var/lib/prometheus-node-exporter-text
    ${pkgs.coreutils}/bin/mkdir -p "$d"
    echo "cluster_app_deploy_degraded{app=\"${n}\"} $1" > "$d/cluster_app_deploy_${n}.prom.tmp"
    ${pkgs.coreutils}/bin/mv "$d/cluster_app_deploy_${n}.prom.tmp" "$d/cluster_app_deploy_${n}.prom"
  '';

  # Replaces nixos-containers' ExecReload. Same work — run the new closure's
  # switch-to-configuration inside the container, reading SYSTEM_PATH from the
  # unit's EnvironmentFile exactly as upstream does, so the reload applies the
  # closure this deploy just wrote — but a guest failure becomes a report
  # rather than a failed host unit, and a migration that failed and restored its
  # database puts the previous version back.
  reloadScript = import ./container-reload.nix {
    inherit lib pkgs;
    systemd = config.systemd.package;
    name = n;
    inherit (app) revertOnFailed;
    marker = degradedMarker;
    metric = deployMetric;
  };
  appSecrets =
    app.secrets
    // optionalAttrs (hasTunnel && tun.credentials != null) {
      ${credsGuestName} = tun.credentials;
    };

  tunnelModule = guest: {
    services.cloudflared = {
      enable = true;
      tunnels.${tun.id} = {
        credentialsFile = "${secretsGuestDir}/${credsGuestName}";
        ingress = tun.ingress;
        default = tun.default;
        # "6" by default: the connector dials Cloudflare's edge from the container's
        # own GUA, which needs no NAT on the host. cloudflared's own default is IPv4,
        # which goes through the host's masquerade instead (see the option).
        edgeIPVersion = tun.edgeIPVersion;
      };
    };
    # cloudflared runs under DynamicUser, so reaching the app's socket needs the
    # group that owns its directory.
    systemd.services."cloudflared-tunnel-${tun.id}" = {
      serviceConfig = {
        SupplementaryGroups = tun.socketGroups;
        # The journal field contract (modules/logging.nix): `service="tunnel"`
        # rather than one label value per tunnel UUID.
        LogExtraFields = [ "APP_SERVICE=tunnel" ];
      };
      environment = postQuantumEnv guest.config.services.cloudflared.package;
    };
  };

  # tunnel.postQuantum: no classical key exchange with the edge. Only with a
  # cloudflared that does it over HTTP/2 as well as QUIC (2026.5.0, TUN-10413); an
  # older one would give up its HTTP/2 fallback for it.
  postQuantumEnv =
    cloudflared:
    lib.optionalAttrs (tun.postQuantum && lib.versionAtLeast cloudflared.version "2026.5.0") {
      TUNNEL_POST_QUANTUM = "true";
    };

  # Where a secret appears INSIDE the container. The host-side path is wherever
  # agenix decrypted it to (/run/secrets/...); the guest path is
  # stable and short so the payload flakes' *File options stay readable.
  secretsGuestDir = "/run/secrets";

  # Resolve guest name -> host path through the generators.
  secretFile = s: config.cluster.secrets.generators.${s.generator}.files.${s.file};
  secretHostPath = s: (secretFile s).path;

  # Whether a declared secret has actually been generated. Its `.path` is the same
  # /run/secrets/... string either way, and a secret with no ciphertext in the
  # repository is simply not on the node (modules/secrets.nix), so an ungenerated one
  # would otherwise be cheerfully bind-mounted from a path that isn't there at
  # runtime. Asserted below rather than discovered then.
  ungenerated = lib.filterAttrs (_g: s: !(secretFile s).exists) appSecrets;

  secretMounts = mapAttrs' (
    guest: s:
    nameValuePair "${secretsGuestDir}/${guest}" {
      hostPath = secretHostPath s;
      isReadOnly = true;
    }
  ) appSecrets;

  # What the container mounted of its secrets, and whether that is still what the node
  # has. A bind mount of one file pins the file the path named when nspawn started: agenix
  # decrypts each activation into a new directory and points /run/secrets at it, so after a
  # deploy that changed a secret the host's path has the new value and the guest's mount
  # the old one, for as long as the container runs. A reload cannot change a mount, and a
  # deploy reaches a running container by reload alone (below). So the node keeps a record
  # of what each container started with, and restarts the one whose record no longer
  # matches once the switch is over (modules/app-container.nix, cluster-app-secrets-follow).
  #
  # The digest is of the plaintext the node has, read as root, so it changes exactly when
  # the value does: a re-encryption to new master recipients (`avc secrets fix`) changes
  # every ciphertext and no value, and restarts nothing. Each line names the guest path
  # and the host path as well, so a secret mounted anew or moved is a change too, and an
  # app with no secret has a digest (of nothing) like any other, so that its first secret
  # restarts it. A file the node does not have is recorded as missing, and the script
  # exits 1 for it: the follower does not restart a container into a mount whose source
  # is not there. Only root reads the digest (the record directory is 0700), since a hash
  # of a short secret is as good as the secret to anyone who can guess it.
  secretsRecordDir = "/run/cluster-app-secrets";
  secretsDigest = pkgs.writeShellScript "app-secrets-digest-${n}" ''
    set -u
    lines=""
    missing=0
    add() {
      local h
      if h=$(${pkgs.coreutils}/bin/sha256sum 2>/dev/null < "$2"); then
        lines+="$1 $2 ''${h%% *}"$'\n'
      else
        lines+="$1 $2 missing"$'\n'
        missing=1
      fi
    }
    ${lib.concatStrings (
      lib.mapAttrsToList (guest: s: ''
        add ${lib.escapeShellArg "${secretsGuestDir}/${guest}"} ${lib.escapeShellArg (secretHostPath s)}
      '') appSecrets
    )}
    printf '%s' "$lines" | ${pkgs.coreutils}/bin/sha256sum | ${pkgs.coreutils}/bin/cut -d' ' -f1
    exit "$missing"
  '';
  # Written as the container starts, from the paths its mounts are about to resolve. A
  # missing file is recorded as one; the start fails on the mount by itself.
  secretsRecord = pkgs.writeShellScript "app-secrets-record-${n}" ''
    set -u
    ${pkgs.coreutils}/bin/install -d -m 0700 ${secretsRecordDir}
    ${secretsDigest} > ${secretsRecordDir}/${n}.tmp || true
    ${pkgs.coreutils}/bin/mv ${secretsRecordDir}/${n}.tmp ${secretsRecordDir}/${n}
  '';

  # The app's own JuiceFS volume, mounted on this node for as long as the container
  # runs here (modules/storage-juicefs.nix). A preview slot's files are in the
  # volume of the app it previews, and two apps can name one volume.
  jfsVolume = jfs.appVolume topology.objectStorage app.juicefsVolume;
  jfsUnit = "juicefs-mount${jfsVolume.suffix}.service";

  # JuiceFS paths: guestPath -> <the volume's mount>/<sub>  (read-write)
  jfsMounts = mapAttrs' (
    guest: sub:
    nameValuePair guest {
      hostPath = "${jfsVolume.mountPoint}/${sub}";
      isReadOnly = false;
    }
  ) app.juicefsPaths;

  # Local state: guestPath -> host path (DB data etc., never JuiceFS)
  localMounts = mapAttrs' (
    guest: host:
    nameValuePair guest {
      hostPath = host;
      isReadOnly = false;
    }
  ) app.localState;

  previewMounts = optionalAttrs isPreview {
    "/run/preview" = {
      hostPath = previewRunDir;
      isReadOnly = true;
    };
  };

  # userNamespace.enable: root in the container is `idBase` on the node. nspawn maps the
  # container's root file system, and every bind mount below says `:idmap`, so that a file
  # owned by root on disk is root's in the container, and the other way round: the files are
  # as they would be without the namespace.
  isolated = app.userNamespace.enable;
  idBase = net.userNsIdBase app.userNamespace.slot;
  # `mountPoint` is the rest of nspawn's --bind argument, options and all. Not a device
  # node: any user may open these two, and /dev is not a file system that can be mapped.
  idmapped = lib.mapAttrs (
    guest: m:
    m
    // optionalAttrs (isolated && !(lib.hasPrefix "/dev/" (m.hostPath or guest))) {
      mountPoint = "${m.mountPoint or guest}:idmap";
    }
  );

  # scratchDataset: this node's own, outside <state>/apps, which is what is replicated
  # (modules/app-state.nix). `zfs` in the container reads which properties there are from
  # /sys/module/zfs, which nspawn's sysfs for a user namespace leaves out.
  scratch = app.scratchDataset.enable;
  scratchDataset = config.cluster.state.scratchDatasetOf n;
  zfsMounts = optionalAttrs scratch {
    "/dev/zfs" = {
      hostPath = "/dev/zfs";
      isReadOnly = false;
    };
  };

  # What the node does for a container in a user namespace while it runs
  # (modules/container-delegate.py): nested instances' proc, sysfs and cgroup, and the
  # delegation of the dataset.
  delegates = isolated && (app.incus.enable || scratch);
  delegateUnit = "container-delegate@${n}.service";

  # nixos-containers' start script makes and chmods these in the container's root file
  # system, as the node's root and by plain paths. The container's root owns that file
  # system: `/root` as a link to `/` had the node's own / made 0700 at the next start, and a
  # dangling /etc/machine-id has a file made wherever it points. So a link where the script
  # wants a directory or a file goes first. The container is down, so nothing puts it back.
  # Not without a user namespace: that root is the node's already.
  plainRoot = pkgs.writeShellScript "container-plain-root-${n}" ''
    set -eu
    root=/var/lib/nixos-containers/${n}
    for path in "" usr usr/bin etc etc/machine-id var var/lib var/lib/private root; do
      if [ -L "$root/$path" ]; then
        echo "${n}: /$path in the container is a symbolic link to $(${pkgs.coreutils}/bin/readlink "$root/$path"); removing it"
        ${pkgs.coreutils}/bin/rm -f "$root/$path"
      fi
    done
  '';

  # incus.enable: lxcfs needs /dev/fuse, in the container and allowed by its device
  # cgroup (nspawn's DeviceAllow). The kernel modules and sysctls are the node's
  # (modules/app-container.nix).
  incusMounts = optionalAttrs app.incus.enable {
    "/dev/fuse" = {
      hostPath = "/dev/fuse";
      isReadOnly = false;
    };
  };

  # tun.enable: the device, bound in and allowed as /dev/fuse is above.
  tunMounts = optionalAttrs app.tun.enable {
    "/dev/net/tun" = {
      hostPath = "/dev/net/tun";
      isReadOnly = false;
    };
  };

  bindMounts = idmapped (
    secretMounts
    // jfsMounts
    // localMounts
    // previewMounts
    // incusMounts
    // tunMounts
    // zfsMounts
    // app.extraBindMounts
  );

  # Bind-mount sources must exist before nspawn starts. tmpfiles can't order
  # after the JuiceFS service mount, so create them in ExecStartPre instead.
  bindSources =
    (map (sub: "${jfsVolume.mountPoint}/${sub}") (builtins.attrValues app.juicefsPaths))
    ++ optionals (!isPreview) (builtins.attrValues app.localState)
    # A slot's local state is a ZFS clone the agent mounts. Made here instead, it
    # would be an empty directory on the root dataset that the database then
    # initialises, and the clone would mount over a running database.
    ++ optional isPreview previewRunDir;

  constraints =
    app.nomad.constraints
    ++ optional usesJfs {
      LTarget = "\${meta.jfs_ready}";
      Operand = "=";
      RTarget = "true";
    }
    ++ optional app.nomad.distinctHosts {
      Operand = "distinct_hosts";
      RTarget = "true";
    };

  count = if stateful then 1 else app.nomad.count;

  # Nomad's JSON job API takes durations in NANOSECONDS.
  seconds = x: x * 1000000000;
  minutes = x: seconds (x * 60);

  # One supervisor: Nomad. container@ restarts by itself only for a guest's reboot (the
  # unit's Restart, below), and every other end is the runner's exit, which Nomad
  # restarts or reschedules by these policies, written down rather than left to Nomad's
  # defaults, which a Nomad upgrade may change.
  #
  # Both modes are "fail": after two restarts in 30 minutes the allocation fails, and
  # the reschedule policy places it again, on another node if one will take it. For a
  # stateful app too, whose state then moves with it (modules/app-state.nix). A start
  # refused because of where it is has nowhere else to go but another node: the
  # acquire of an app whose state is a legacy directory on another node, or one with no
  # copy here and a peer that cannot be asked. Mode = "delay" would keep such an
  # allocation restarting, for good, on the node that refuses it.
  #
  # A stateful app's restarts wait longer than stopOnClientAfter. A node cut off from
  # the servers, whose copy another node's acquire has just stopped, would otherwise
  # start it again, stop the new copy in turn, and hand the app back and forth until its
  # own allocation is stopped; with the delay its allocation is stopped first. The cost
  # is that every failure of a stateful app, a crash or an OOM kill too, is down for
  # that long before its restart: Nomad applies one delay to every exit.
  #
  # A stateless app is cheap to move: Nomad's defaults, two restarts 15 s apart.
  restartPolicy = {
    Attempts = 2;
    Interval = minutes 30;
    Delay = if stateful then seconds (stopOnClientAfterSeconds + 30) else seconds 15;
    Mode = "fail";
  };
  # Nomad's own for a service, written down: again and again, 30 s apart and doubling
  # to an hour.
  reschedulePolicy = {
    Attempts = 0;
    Interval = 0;
    Delay = seconds 30;
    DelayFunction = "exponential";
    MaxDelay = minutes 60;
    Unlimited = true;
  };
  # A changed job replaces one allocation at a time, by Nomad's defaults written down.
  # What this cannot promise: an app has no health checks, so "healthy" is only the
  # runner having run for MinHealthyTime, and the runner runs from the moment it queues
  # the start. A replacement counts as healthy while its container may still be starting
  # (up to startTimeout), and the next one is replaced then: an app with several
  # allocations can have more than one starting at once. No deadline tied to startTimeout
  # would change that, so there is none.
  update = {
    MaxParallel = 1;
    HealthCheck = "task_states";
    MinHealthyTime = seconds 10;
    HealthyDeadline = minutes 5;
    ProgressDeadline = minutes 10;
    AutoRevert = false;
    Stagger = seconds 30;
  };

  # Nomad jobspec (JSON) — submitted by nomad-bootstrap.service (Phase 7).
  job = {
    Job = {
      ID = "app-${n}";
      # The only namespace that may run raw_exec, and the only one any scoped token
      # can see (modules/nomad-acl.nix). The fence queries it by name: a job outside
      # it would be invisible to the fence, and its container fenced as an orphan.
      Namespace = appsNamespace;
      Datacenters = [ topology.datacenter ];
      Type = "service";
      TaskGroups = [
        (
          {
            Name = n;
            Count = count;
            Constraints = constraints;
            RestartPolicy = restartPolicy;
            ReschedulePolicy = reschedulePolicy;
            Update = update;
            Tasks = [
              {
                Name = "activate";
                Driver = "raw_exec";
                # The one account raw_exec does not refuse (modules/cluster-common.nix).
                # Without it the task would run as the agent, root, and be refused.
                User = appsUser;
                # The one runner every node has (modules/app-runner.sh), at a path that
                # no nixpkgs bump changes, so a jobspec changes only when what the app
                # asks of Nomad does (lib/nomad.nix). Which unit it starts is its
                # argument; polkit is what limits it to the declared ones.
                Config = {
                  command = appRunner;
                  args = [ n ];
                };
                # Nomad keeps no copy of the task's output: no `nomad logmon` process
                # beside every task (about 19 MiB each), and `nomad alloc logs` has
                # nothing to show. The app's own output is its container's journal,
                # which is shipped to Loki (modules/logging.nix) and read with
                # `avc app logs`. The runner writes the little it says to the host's
                # journal as well (modules/app-runner.sh), since Nomad now drains its
                # stdout into nothing.
                LogConfig.Disabled = true;
                KillSignal = "SIGTERM";
                KillTimeout = seconds app.nomad.killTimeoutSeconds;
                Resources = {
                  CPU = app.resources.cpu;
                  MemoryMB =
                    if app.resources.reserveMB != null then app.resources.reserveMB else app.resources.memoryMB;
                };
              }
            ];
          }
          // optionalAttrs (app.service != null) {
            # Lifecycle/observability only. Nothing routes through Nomad's
            # registry any more, so no Address is registered — each container
            # carries its own connector and is reached over a unix socket.
            Services = [
              {
                Name = app.service.name;
                Provider = "nomad";
                PortLabel = toString app.service.port;
                Tags = app.service.tags;
              }
            ];
          }
          // optionalAttrs stateful {
            # Cut off from the servers, this node stops the app by itself, because
            # they will have started it elsewhere (lib/nomad.nix).
            Disconnect.StopOnClientAfter = seconds stopOnClientAfterSeconds;
          }
          // optionalAttrs (app.nomad.max > app.nomad.min && !stateful) {
            Scaling = {
              Min = app.nomad.min;
              Max = app.nomad.max;
              Enabled = true;
            };
          }
        )
      ];
    };
  };

  # Inner networking. Uniformly dual-stack now that nothing reaches a container
  # inbound: DHCPv4 on br-app for IPv4-only destinations, plus a derived IPv6
  # GUA on the WAN segment so the bulk of egress skips the NAT hook. There is no
  # static-IPv4 variant any more — the tunnel routes to a socket path, so no
  # address has to be stable or recorded anywhere.
  #
  # The WAN side is an ipvlan slave of br-wan in L2 mode (`--network-ipvlan` below),
  # iv-br-wan in here. It has br-wan's MAC, which is the WAN NIC's, so the provider's
  # gateway sees the container as the server itself. A bridged veth with a MAC of its
  # own, which this was, got no answer from OVH's gateway: fe80::1 answers neighbour
  # solicitations from the server's MAC only, so every container's IPv6 egress
  # stalled until it fell back to IPv4. The ipvlan driver hands inbound frames to the
  # slave that holds the destination address, so each container still receives only
  # its own traffic.
  wanIf = net.appWanIf;
  # The br-app veth of an app in a peerAccess flow (design 1.12, D23). nspawn names
  # its own veth vb-<name> and shortens a long name unpredictably (`probe-longer-name`
  # became `vb-probe-lo_Dxt` [RAN]), and the host firewall must name the port a
  # declared flow arrives on. So such an app gets no nspawn bridge veth at all: an
  # extra veth instead, vp-<iid> on the host (7 characters, whatever the name) and
  # eth0 in the container, which is where the rest of this file and the kinds expect
  # the container's br-app link. In place of vb-<name>, not beside it: two links on
  # one segment, and the kernel would route the peer's traffic out of eth0 anyway.
  # modules/overlay-network.nix's 52-veth-peer, and ExecStartPost below, bridge it.
  peerIf = net.appPeerPort n;

  wanLinkLocal = net.appWanLinkLocal n;
  # The provider's gateway MAC, when the topology says it (nodes.<n>.publicGw6Mac).
  gwMac = node.publicGw6Mac or null;

  innerNetworking = {
    networking = {
      useNetworkd = true;
      useDHCP = false;
      useHostResolvConf = false;

      # The host's inet tables govern br-app, but nothing on the host filters what
      # reaches the container on its WAN interface: the ipvlan driver delivers a
      # frame for the container's GUA straight to its slave, before the host's IP
      # stack sees it. So the container must filter its inbound for itself. Nothing
      # inbound is wanted — cloudflared dials out — and in socket mode the app binds
      # no port at all, so this is defence in depth over a bare surface.
      # The exception: an app's ingressPorts, which its holder node forwards to its
      # fixed address or its ULA on br-app (modules/overlay-network.nix), and
      # nowhere else.
      firewall = {
        enable = true;
        interfaces.${wanIf} = {
          allowedTCPPorts = [ ];
          allowedUDPPorts = [ ];
        };
        interfaces.eth0 = {
          allowedTCPPorts = app.network.ingressPorts;
          allowedUDPPorts = app.network.ingressUDPPorts;
          allowedUDPPortRanges = app.network.ingressUDPPortRanges;
        };
      };
    };

    systemd.network.enable = true;
    systemd.network.networks = {
      "10-eth0" = lib.mkMerge [
        {
          matchConfig.Name = "eth0"; # container init renames host0 -> eth0
        }
        # network.publicIPv6: the app's ULA on br-app, and its IPv6 default route through
        # the host, which sends it from the reserved address while it holds that, and
        # from the node's own otherwise (modules/overlay-network.nix). Ahead of the WAN
        # link's default route (its metric, below).
        (lib.mkIf (app.network.publicIPv6 != null) {
          address = [ "${net.appUla6 node n}/64" ];
          routes = [ { Gateway = net.appUla6Gw node; } ];
          networkConfig.IPv6AcceptRA = false;
        })
        (
          if app.network.hostOctet == null then
            {
              networkConfig.DHCP = "ipv4";
              dhcpV4Config = {
                UseDNS = true;
                UseRoutes = true;
              };
            }
          else
            # network.hostOctet: a fixed address in this node's app subnet in place of
            # the lease (what ingressPorts are forwarded to), and DNS from the bridge
            # gateway since no lease supplies it. As the binary cache's own.
            {
              networkConfig = {
                DHCP = "no";
                DNS = [ node.appBridgeIp ];
              };
              address = [ "${net.appHostIp node app.network.hostOctet}/24" ];
              routes = [ { Gateway = node.appBridgeIp; } ];
            }
        )
      ];
      # WAN side: static GUA, and the provider's gateway reached on-link because it
      # sits outside the node's prefix (OVH's is fe80::1).
      "20-${wanIf}" = {
        matchConfig.Name = wanIf;
        # The link-local address is static too (lib/net.nix appWanLinkLocal), and the
        # kernel makes none of its own: one made from the slave's MAC would be the
        # host's own link-local address, which the host holds back from every
        # container anyway (wan-reserve in modules/overlay-network.nix).
        address = [
          "${net.gua6 node n}/${toString node.publicPrefix6}"
          "${wanLinkLocal}/64"
        ];
        routes = [
          (
            {
              Gateway = node.publicGw6;
              GatewayOnLink = true;
            }
            # Behind eth0's default route (networkd's 1024) for an app with a reserved
            # IPv6 address, whose IPv6 the host routes.
            // lib.optionalAttrs (app.network.publicIPv6 != null) { Metric = 2048; }
          )
        ];
        # The gateway's MAC, pinned: a permanent neighbour entry, which no neighbour
        # advert changes. Every container on the node shares this link, and a
        # container's root can send any advert it likes; the ipvlan driver delivers
        # multicast between slaves whatever its flags say. Without the pin, one
        # unsolicited advert for the gateway sends another container's egress to
        # whatever MAC it named. Only when the topology gives the MAC: otherwise
        # the container resolves the gateway as any host does.
        neighbors = lib.optional (gwMac != null) {
          Address = node.publicGw6;
          LinkLayerAddress = lib.toLower gwMac;
        };
        networkConfig = {
          DHCP = "no";
          IPv6AcceptRA = false;
          LinkLocalAddressing = "no";
        };
      };
    };
    services.resolved.enable = true;
  };

  # The guest's journal is what modules/logging.nix ships (read from the host's
  # side of the container root), so it only has to hold the last stretch: Loki
  # is the long-term store. Bounded because it lives on the host's disk, and
  # nothing else would bound it -- demo-odoo's had reached 1.4G. The burst limit
  # is raised because journald's default (10000 per 30s) drops a busy app's
  # access log exactly when it is most interesting.
  guestLogging = {
    services.journald.settings.Journal = {
      SystemMaxUse = lib.mkDefault "512M";
      RateLimitBurst = lib.mkDefault 50000;
    };
  };
in
assert lib.assertMsg (app.nomad.killTimeoutSeconds >= app.stopTimeoutSeconds)
  "clusterApps.${n}: nomad.killTimeoutSeconds (${toString app.nomad.killTimeoutSeconds}) is shorter than stopTimeoutSeconds (${toString app.stopTimeoutSeconds}) — Nomad would SIGKILL the runner while the container is still stopping cleanly.";
assert lib.assertMsg (app.nomad.killTimeoutSeconds <= maxKillTimeoutSeconds)
  "clusterApps.${n}: nomad.killTimeoutSeconds (${toString app.nomad.killTimeoutSeconds}) exceeds the Nomad client's max_kill_timeout (${toString maxKillTimeoutSeconds}s), which would silently cap it.";
assert lib.assertMsg (app.tunnel.ingress != { } -> hasTunnel)
  "clusterApps.${n}: tunnel.ingress requires tunnel.id — a hostname declared without a tunnel would be silently unroutable (the failure mode the old host-level module shipped with).";
assert lib.assertMsg (hasTunnel -> app.tunnel.credentials != null)
  "clusterApps.${n}: tunnel.id is set but tunnel.credentials is null — the connector cannot authenticate, so the tunnel would come up dead.";
{
  # A NixOS assertion rather than a bare `assert`, deliberately: a bare assert
  # here fires whenever ANY attribute of this fragment is forced, including
  # during the evaluation that discovers which
  # generators exist — which would deadlock (cannot generate without evaluating,
  # cannot evaluate until generated). As an assertion it blocks building the
  # system, which is the thing that actually must not happen, and leaves
  # evaluation free.
  assertions = [
    {
      assertion = ungenerated == { };
      message =
        "clusterApps.${n}: secret(s) ${lib.concatStringsSep ", " (lib.attrNames ungenerated)}"
        + " have no generated value (no ciphertext under secrets/), so they would be"
        + " bind-mounted from a path that does not exist and the app would start with an empty"
        + " credential."
        + " Generate ${node.hostName}'s secrets and commit them.";
    }
    {
      # The container's fixed link-local address (lib/net.nix appWanLinkLocal) is on
      # the same link as the gateway's.
      assertion = lib.toLower node.publicGw6 != wanLinkLocal;
      message =
        "clusterApps.${n}: its WAN link-local address ${wanLinkLocal} is the node's IPv6"
        + " gateway (${node.publicGw6}). Rename the app.";
    }
  ];

  # (a) dormant container on every node
  containers.${n} = {
    autoStart = false;
    # Bounds a deploy's reload as well as a start: see the option.
    timeoutStartSec = app.startTimeout;
    privateNetwork = true;
    # Private IPv4 side (DHCP from this node's br-app, masqueraded): nspawn's own
    # veth, vb-<name>, or for an app in a peerAccess flow, vp-<iid> (peerIf above).
    hostBridge = if peerPort then null else "br-app";
    # Incus applies each instance's device limits with a cgroup BPF program, which
    # nspawn's seccomp filter blocks without CAP_BPF.
    # In a user namespace it cannot (the capability would be good for nothing there), and
    # Incus does without.
    additionalCapabilities =
      app.additionalCapabilities ++ optional (app.incus.enable && !isolated) "CAP_BPF";
    allowedDevices =
      optional app.incus.enable {
        node = "/dev/fuse";
        modifier = "rwm";
      }
      ++ optional app.tun.enable {
        node = "/dev/net/tun";
        modifier = "rw";
      }
      ++ optional scratch {
        node = "/dev/zfs";
        modifier = "rw";
      };
    # The start script maps the store and the profiles for this one too.
    privateUsers = lib.mkIf isolated idBase;
    inherit bindMounts;
    # As the guest sees it: its own profile, /nix/var/nix/profiles/per-container/<name>
    # on the host, which the agent points at the closure it built. So a deploy of the
    # host neither builds a slot's guest nor reloads it.
    path = lib.mkIf isPreview (lib.mkForce "/nix/var/nix/profiles/system");
    extraFlags = [
      "--resolv-conf=off"
      # Public IPv6 side: an ipvlan slave of br-wan, iv-br-wan in the container
      # (innerNetworking above says why not a bridged veth). nspawn makes it in L2
      # mode and sends no flags, so it keeps the port's `private` flag, which
      # wan-reserve sets (modules/overlay-network.nix): no unicast between two
      # containers on this link.
      "--network-ipvlan=br-wan"
    ]
    # host end vp-<iid>, container end eth0. Not `extraVeths`, which names both ends
    # the same.
    ++ optional peerPort "--network-veth-extra=${peerIf}:eth0"
    ++ optionals isolated [
      # After nixos-containers' own --private-users, which has no size and means 65536 ids:
      # too few for instances with namespaces of their own.
      "--private-users=${toString idBase}:${toString net.userNsIdCount}"
      "--private-users-ownership=map"
      # Whoever the daemon takes the container's root for, it could fill the node's store.
      "--inaccessible=/nix/var/nix/daemon-socket/socket"
    ]
    ++ optional scratch "--bind-ro=/sys/module/zfs";
    config =
      { ... }:
      {
        imports = [
          app.module
          innerNetworking
          guestLogging
          # No filesystem tools: the guest mounts nothing (lib/filesystems.nix).
          (import ./filesystems.nix { inherit lib; }).container
        ]
        ++ optional hasTunnel tunnelModule
        ++ optional isPreview previewModule;
        system.stateVersion = topology.stateVersion;
      };
  };

  # container@<name> overrides: never bounce on rebuild; gate on JuiceFS when
  # used (the jfs mount is an ExecStart service, NOT a .mount unit, so
  # RequiresMountsFor cannot gate it — explicit ordering required, R3);
  # create bind sources; enforce real resource limits on the host (R8).
  #
  # A deploy still has to REACH a running container. The containers are not
  # autoStart, so nixos-containers registers no triggers for them at all, and
  # a pull-deploy that changed an app's closure only rewrote the declared
  # SYSTEM_PATH in /etc/nixos-containers/<name>.conf: the container Nomad had
  # started kept running the closure it was started with, forever (demo-odoo's
  # tunnel unit "did not exist" after the deploy that added it). The closure
  # and the conf are reload triggers: when either changes, switch-to-
  # configuration RELOADS an active container@ — nixos-containers' ExecReload
  # runs the new closure's switch-to-configuration inside it, so only the
  # units that changed restart and the container, its network and its tunnel
  # stay up — and leaves a dormant one alone (it only compares active units).
  #
  # Not reloadIfChanged: that keys on the unit FILE, which a closure change
  # never touches (hence upstream's explicit restartTriggers for autoStart),
  # and combined with reloadTriggers it degrades them to restart triggers.
  #
  # What a reload cannot apply: bind mounts, network interfaces, capabilities
  # and host-side resource limits are fixed at nspawn start. Those need
  #   nomad job restart app-<name>
  # which is the clean stop/start through the owner of the lifecycle. So does a
  # change to the app's JuiceFS mount unit (a JuiceFS update), which a switch leaves
  # running as it was (below). The one bind-mount change that restarts the app by
  # itself is a change to its secrets, a value or a mount (cluster-app-secrets@ below).
  # ...and a guest that fails to converge must not fail the NODE. Upstream's
  # ExecReload propagates the guest switch-to-configuration's exit status, so
  # one app whose guest unit fails to start fails the host's
  # switch-to-configuration too (status 4), and with it the whole pull-deploy —
  # for every other app on the node, on every ten-minute tick, behind a
  # host-level message that names nothing but the container:
  #
  #     Failed to reload container@demo-erp.service
  #     switching to system configuration … failed (status 4)
  #
  # (That was a Frappe site whose database had not been restored after a
  # reinstall: `bench migrate` cannot run against an empty database, so its
  # activation failed, forever.) A multi-tenant node cannot have one tenant's
  # application state gating every other tenant's config.
  #
  # So the reload REPORTS the guest's failure instead of inheriting it: the
  # host journal gets the guest's own failed units by name — the detail the
  # host-level message lacks — and the app is marked degraded: the marker in
  # /run, and cluster_app_deploy_degraded{app} = 1 through node_exporter's
  # textfile collector, which AppDeployDegraded alerts on. Deliberately not a
  # failing unit: switch-to-configuration counts every unit that is failed
  # when systemd settles after the switch, so one the reload started failed
  # the host after all (demo-idm, 2026-09-29). The host switch stays green,
  # because the host is fine.
  #
  # A (re)start runs the current closure, so it clears both; that is also
  # what a reboot does, through Nomad. So does a stop (cluster-app-secrets@ below):
  # an app that Nomad moved is no longer this node's to report.
  #
  # Still synchronous: the reload waits for the guest switch, so a deploy
  # converges the node's apps in order and never overlaps itself.
  systemd.services."container@${n}" = {
    restartIfChanged = false;
    reloadTriggers = [
      config.containers.${n}.path
      config.environment.etc."nixos-containers/${n}.conf".source
    ];
    # BindsTo, not Requires: a client that ends leaves a dead mount under the
    # container's binds, and the container has to go with it (Nomad starts the app
    # again, and with it the mount). So a switch must not stop or restart the mount
    # either, or the deploy bounces the app: the mount is restartIfChanged = false,
    # and a change to it takes effect at the app's next start
    # (modules/storage-juicefs.nix). The same holds for every service whose stop
    # reaches this unit (one it requires or is bound to, or is part of), and
    # checks.security-policy holds every one of them to it. The file systems it
    # requires (RequiresMountsFor) are not services and not covered there: a switch
    # leaves them mounted unless their device or type changes.
    # After the host has held its own addresses back from the ipvlan port
    # (modules/overlay-network.nix, wan-reserve): a container that came first could
    # take the host's public address on its slave, and with it the host's inbound
    # traffic. Wants, not Requires: a restart of wan-reserve (a deploy that changes
    # it) must not restart every app. ExecStartPre below refuses to start without it.
    wants = [ "wan-reserve.service" ] ++ optional delegates delegateUnit;
    after = [
      "wan-reserve.service"
    ]
    ++ optionals usesJfs [ jfsUnit ]
    ++ optional delegates delegateUnit;
    bindsTo = optionals usesJfs [ jfsUnit ];
    serviceConfig = {
      ExecStartPre = [
        "${pkgs.coreutils}/bin/rm -f ${degradedMarker}"
        "${deployMetric} 0"
        # No container on br-wan's ipvlan port before the host's addresses are held:
        # wan-reserve finished, not merely wan-rsv made. Wants above starts it, but
        # does not stop this unit from starting when it failed half-way.
        "${config.systemd.package}/bin/systemctl is-active --quiet wan-reserve.service"
      ]
      ++ optional isolated plainRoot
      ++ optional (
        bindSources != [ ]
      ) "${pkgs.coreutils}/bin/mkdir -p ${lib.escapeShellArgs bindSources}";
      # nixos-containers bridges only the veths it declares. networkd's 52-veth-peer
      # bridges this one as soon as nspawn creates it; this is the backstop, should
      # networkd have missed it.
      ExecStartPost = optional peerPort "${pkgs.iproute2}/bin/ip link set dev ${peerIf} master br-app up";
      ExecReload = lib.mkForce reloadScript;
      TimeoutStopSec = app.stopTimeoutSeconds;
      # One supervisor, Nomad, through the runner (restartPolicy above). nixos-containers
      # restarts a container that fails by itself (Restart=on-failure), and that restart
      # ran whether or not Nomad still wanted the app here: an allocation Nomad had given
      # up on and placed elsewhere came back on this node, through acquire again, outside
      # any allocation, and unfenced while it started. Now a failure ends the unit, the
      # runner exits 1, and Nomad decides.
      #
      # Except a guest's reboot (nspawn exits 133), which upstream's
      # RestartForceExitStatus=133 still restarts, whatever Restart says: nothing for
      # Nomad to decide, and the runner stays through it (modules/app-runner.sh). Not
      # left to the runner to see and start again: systemd may unload a unit that
      # stopped cleanly within moments, and with it the exit status that says it was a
      # reboot [RAN].
      Restart = lib.mkForce "no";
      # And through that restart the unit goes straight back to activating, rather than
      # through a stop: a unit that is PartOf the container, as one holding an app's
      # state has to be, then stays up, where otherwise it was stopped and started
      # again, a release and an acquire for a reboot. (A unit bound to it with BindsTo
      # takes the restart down with it either way, and the guest's reboot became a
      # runner's exit and a Nomad restart [RAN, systemd 262].)
      RestartMode = "direct";
      MemoryMax = "${toString app.resources.memoryMB}M";
      CPUWeight = 100; # relative fairness; hard CPU quotas revisited in Phase 10
    };
  };

  # The record of the secrets the container started with (secretsDigest above). A unit
  # of its own rather than an ExecStartPre: any change to container@'s unit file other
  # than its reload triggers makes a switch skip the unit altogether, reload included,
  # because it is restartIfChanged = false. Wanted by the container (a link, not a line in
  # its unit) and ordered before it, so every start writes it first, after the app's
  # state is acquired, which can take hours; part of it, so every stop or restart of the
  # container stops or writes it again. Never restarted by a switch: written then, it
  # would describe the new secrets and not what is mounted.
  #
  # Its stop takes the degraded mark along (lib/container-gone.nix), here for the same
  # reason: container@'s unit file cannot change without costing a reload, and a unit that
  # is already up on every node has its new ExecStop from the next switch on.
  systemd.services."cluster-app-secrets@${n}" = {
    description = "Record the secrets container@${n} mounts";
    wantedBy = [ "container@${n}.service" ];
    before = [ "container@${n}.service" ];
    after = optional stateful "cluster-state-hold@${n}.service";
    partOf = [ "container@${n}.service" ];
    restartIfChanged = false;
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = secretsRecord;
      ExecStop = import ./container-gone.nix {
        inherit pkgs;
        name = n;
        systemd = config.systemd.package;
        marker = degradedMarker;
        metric = deployMetric;
      };
    };
  };

  # Before the container, which waits for what this gives it while it boots, and so after
  # it on the way down: the container unmounts what is on the dataset itself. A unit of its
  # own because container@'s own processes may not open /dev/zfs as the host's root
  # (modules/app-state.nix), and because it outlives a guest's reboot.
  systemd.services."container-delegate@${n}" = lib.mkIf delegates {
    description = "What container@${n} is given beyond its user namespace";
    partOf = [ "container@${n}.service" ];
    after = optional stateful "cluster-state-hold@${n}.service";
    restartIfChanged = false;
    path = [
      config.boot.zfs.package
      config.systemd.package
      pkgs.coreutils
    ];
    serviceConfig = {
      Type = "exec";
      ExecStartPre = optional scratch (
        pkgs.writeShellScript "scratch-dataset-${n}" ''
          set -eu
          d=${lib.escapeShellArg scratchDataset}
          group=''${d%/*}
          have() { zfs list -H -o name "$1" >/dev/null 2>&1; }
          have "$group" || zfs create -o mountpoint=none -o canmount=off -o com.sun:auto-snapshot=false "$group"
          # zoned: the node never mounts it, or anything the app makes in it, whatever
          # mountpoint the app gives that.
          have "$d" || zfs create -o mountpoint=none -o zoned=on "$d"
          # The app may not change these three on this dataset (ZFS refuses a namespace the
          # properties of the dataset it was handed). The counts bound the pool's metadata.
          zfs set quota=${lib.escapeShellArg app.scratchDataset.quota} filesystem_limit=10000 snapshot_limit=10000 "$d"
        ''
      );
      ExecStart = lib.escapeShellArgs (
        [
          "${pkgs.python3}/bin/python3"
          "-I"
          "${../modules/container-delegate.py}"
          n
          (toString idBase)
        ]
        ++ optional app.incus.enable "--nesting"
        ++ optionals scratch [
          "--dataset"
          scratchDataset
        ]
      );
      Restart = "on-failure";
      RestartSec = 1;
      # The stop signal to the script alone: sent to the whole unit it would also kill a
      # `zfs unzone` that the container's end had just started, and leave the dataset zoned.
      KillMode = "mixed";
      # `zfs unzone` at the end is quick; the container's own stop is waited for before.
      TimeoutStopSec = 60;
    };
  };

  # (b) rendered Nomad job for the bootstrap oneshot to register.
  # Not for a slot: the agent starts and stops it, on the node the Worker gave it.
  system.build.nomadJobs = optionalAttrs (!isPreview) {
    ${n} = pkgs.writeText "nomad-${n}.json" (builtins.toJSON job);
  };
  # The same job as a value, for whatever asks where an app may run without building.
  system.build.nomadJobSpecs = optionalAttrs (!isPreview) { ${n} = job; };

  # For the node's follower (modules/app-container.nix), which compares it with the record.
  # Not a NixOS option: modules/app-container.nix takes it from this fragment by name.
  appSecretsDigests.${n} = secretsDigest;
}
