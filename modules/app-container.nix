# modules/app-container.nix — declares the `clusterApps.<name>` option schema
# and fans each entry out into a dormant container + Nomad job via the
# lib/mk-app-container.nix generator. Populated from apps/ (modules/apps.nix),
# with the per-kind namespaces of modules/kinds/.
{
  config,
  lib,
  pkgs,
  topology,
  clusterLib,
  node,
  nodeName,
  ...
}:
let
  inherit (lib)
    mkOption
    types
    mkMerge
    mapAttrsToList
    ;

  serviceType = types.submodule (
    { name, ... }:
    {
      options = {
        port = mkOption {
          type = types.port;
          description = "Port the app listens on inside the container.";
        };
        name = mkOption {
          type = types.str;
          default = name;
          description = "Nomad service name (lifecycle/observability only).";
        };
        check = mkOption {
          type = types.nullOr types.attrs;
          default = null;
          description = "Nomad service health check block.";
        };
        tags = mkOption {
          type = types.listOf types.str;
          default = [ ];
        };
      };
    }
  );

  nomadType = types.submodule {
    options = {
      count = mkOption {
        type = types.int;
        default = 1;
      };
      min = mkOption {
        type = types.int;
        default = 1;
      };
      max = mkOption {
        type = types.int;
        default = 1;
      };
      distinctHosts = mkOption {
        type = types.bool;
        default = false;
      };
      spread = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      constraints = mkOption {
        type = types.listOf types.attrs;
        default = [ ];
      };
      killTimeoutSeconds = mkOption {
        type = types.int;
        default = 90;
        description = ''
          Grace period for the SIGTERM->clean container stop path. At least
          stopTimeoutSeconds, and at most the Nomad client's max_kill_timeout
          (modules/cluster-common.nix), which silently caps it.
        '';
      };
      scalingChecks = mkOption {
        type = types.listOf types.attrs;
        default = [ ];
      };
    };
  };

  resourcesType = types.submodule {
    options = {
      cpu = mkOption {
        type = types.int;
        default = 500;
        description = "Nomad CPU shares (MHz) — mirror the container's real reservation (R8).";
      };
      memoryMB = mkOption {
        type = types.int;
        default = 512;
        description = "Memory ceiling (MiB) — also enforced as container@X MemoryMax (R8).";
      };
      reserveMB = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        description = ''
          What Nomad sets aside for the app on its node (MiB), where that is less than its
          ceiling: for one that needs much for minutes and little between (the githubRunner
          kind). What it uses beyond this is memory the node's apps are not using, which
          nothing guarantees, so its processes should be the first the kernel kills.
          Null: `memoryMB`.
        '';
      };
    };
  };

  # A reference to one file of one generator (cluster.secrets.generators). Secrets are
  # named by (generator, file) rather than by a flat name because that is how the
  # repository keeps them, and it keeps a client's whole secret set in one generator
  # that can be regenerated or deleted as a unit.
  secretRefType = types.submodule {
    options = {
      generator = mkOption {
        type = types.str;
        description = "cluster.secrets.generators.<name>";
      };
      file = mkOption {
        type = types.str;
        description = "…files.<name> within that generator.";
      };
    };
  };

  # Per-app Cloudflare Tunnel, run INSIDE the container next to the app and
  # reaching it over a unix socket. The unit of tunnel identity is the site, not
  # the container: Cloudflare requires every connector on a tunnel to serve
  # identical routes and steers to the closest one, so two different sites
  # sharing a tunnel would silently serve each other's traffic. Two containers
  # of the SAME app may share one — that is the replica model working correctly.
  tunnelType = types.submodule {
    options = {
      id = mkOption {
        type = types.str;
        default = "";
        example = "00000000-0000-4000-8000-000000000010";
        description = ''
          Tunnel UUID (`cloudflared tunnel create <site>`). Empty = no tunnel
          for this app. Each hostname needs its own CNAME to
          `<id>.cfargotunnel.com`; a wildcard cannot work with per-site tunnels.
        '';
      };
      accountId = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "0123456789abcdef0123456789abcdef";
        description = ''
          The Cloudflare account the tunnel is in. null = the cluster's own,
          topology.cloud.cloudflare.accountId, where `avc cloud` makes the tunnel
          and its DNS records (lib/cloud.nix).

          Another account's tunnel is made and kept outside OpenTofu: a client
          zone in its own account, whose CNAME to `<id>.cfargotunnel.com` resolves
          only to a tunnel in that same account. `avc cloud` then makes no
          tunnel, no import and no DNS record for this app, and none of its
          hostnames may be in a zone of topology.cloud.cloudflare.zones, so every
          record has one owner. `id` and the `<name>-cf/cloudflared` credentials
          come from whatever made the tunnel (`wordpress-nix edge provision`).
        '';
      };
      credentials = mkOption {
        type = types.nullOr secretRefType;
        default = null;
        example = {
          generator = "wp-acme";
          file = "cloudflared";
        };
        description = ''
          The secret file holding the tunnel credentials JSON; defaults to
          <name>-cf/cloudflared once `id` is set. Added to the
          app's `secrets` automatically as `cloudflared`, so it is
          bind-mounted read-only at /run/secrets/cloudflared inside the
          container. systemd reads it via LoadCredential as root before
          dropping to the unit's DynamicUser, so the default root:root 0400
          is correct.

          Required whenever `ingress` is non-empty — a connector cannot
          authenticate without it.
        '';
      };
      ingress = mkOption {
        type = types.attrsOf types.str;
        default = { };
        example = {
          "acme.example.com" = "unix:/run/wordpress/wp.sock";
        };
        description = ''
          hostname -> cloudflared service. Prefer `unix:<path>` so the app
          needs no listening port and therefore no inbound reachability; a
          path is correct on every node under any scheduling decision.
        '';
      };
      accessProtected = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "acme-admin.example.com" ];
        description = ''
          Hostnames of `ingress` that sit behind Cloudflare Access. The edge
          answers for them with a redirect to the Access login, so an
          anonymous probe from outside proves only that Cloudflare is up;
          alerting (modules/alerting.nix) leaves them out of its app probes.
        '';
      };
      default = mkOption {
        type = types.str;
        default = "http_status:404";
        description = "Catch-all for hostnames not matched above.";
      };
      probePath = mkOption {
        type = types.str;
        default = "/";
        example = "/wp-json/";
        description = ''
          What alerting's probe asks of each hostname in `ingress`
          (modules/alerting.nix): a path the app itself answers, past any
          page cache, so a probe that passes means the app is up.
        '';
      };
      edgeIPVersion = mkOption {
        type = types.enum [
          "4"
          "6"
          "auto"
        ];
        default = "6";
        description = ''
          The address family the connector dials Cloudflare's edge on
          (cloudflared's `--edge-ip-version`). "6" sends the tunnel's traffic
          from the container's own GUA, through no NAT. "4" sends it through
          the node's IPv4 masquerade, and "auto" takes whichever family the
          edge's DNS answers first, falling back to the other. Set "4" or
          "auto" where a site's nodes have no working IPv6.
        '';
      };
      postQuantum = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Whether the connector refuses a key exchange with Cloudflare's edge
          that is not post-quantum (cloudflared's `--post-quantum`, here
          TUNNEL_POST_QUANTUM). cloudflared already prefers X25519MLKEM768,
          which covers traffic recorded now and decrypted later; this removes
          the classical fallback, so an active attacker can't force one.
          cloudflared 2026.5.0 and later does it over QUIC and HTTP/2 alike;
          an older one would be held to QUIC, losing its HTTP/2 fallback, so
          with one of those it is not set at all. Off by default until a live
          tunnel has been checked with it over QUIC and over HTTP/2 (`--protocol
          http2`): turned on, a path that speaks no post-quantum group (a
          TLS-inspecting proxy) loses the tunnel. Turn it on per app, a canary
          first.
        '';
      };
      socketGroups = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "wordpress" ];
        description = ''
          Supplementary groups for the connector unit. cloudflared runs under
          DynamicUser, so it needs the group owning the app's socket directory
          (the directory is the access gate — the socket file itself is
          permissive by design in every server we front).
        '';
      };
    };
  };

  appType = types.submodule (
    { name, config, ... }:
    {
      # A tunnel's credentials are <name>-cf/cloudflared unless the app names
      # its own; modules/apps.nix declares that prompted generator.
      config.tunnel.credentials = lib.mkIf (config.tunnel.id != "") (
        lib.mkDefault {
          generator = "${name}-cf";
          file = "cloudflared";
        }
      );

      options = {
        name = mkOption {
          type = types.str;
          default = name;
        };
        tunnel = mkOption {
          type = tunnelType;
          default = { };
          description = "Per-site Cloudflare Tunnel run inside this container.";
        };
        module = mkOption {
          type = types.deferredModule;
          description = "Inner NixOS module (from the user's wordpress-nix/frappe-nix/odoo-nix/rakazo-nix flake).";
        };
        secrets = mkOption {
          type = types.attrsOf secretRefType;
          default = { };
          example = {
            db-password = {
              generator = "demo-erp";
              file = "db-password";
            };
          };
          description = ''
            Secrets this container needs: guest name -> generator file. Each is
            bind-mounted read-only at /run/secrets/<guest name> inside the
            container, decrypted on the HOST by agenix at activation.

            The container itself never holds a key.
          '';
        };
        juicefsPaths = mkOption {
          type = types.attrsOf types.str;
          default = { };
          description = "guestPath -> subpath in the app's own JuiceFS volume. Any entry gives the app a volume: a bucket, a key and a metadata database of its own.";
        };
        juicefsVolume = mkOption {
          type = types.str;
          default = config.preview.base;
          defaultText = lib.literalExpression "the app's name";
          description = ''
            The JuiceFS volume `juicefsPaths` are in: the app's own, by default. Two
            apps that name the same one share its files; the volume, its bucket and
            its keys carry this name.
          '';
        };
        localState = mkOption {
          type = types.attrsOf types.str;
          default = { };
          description = ''
            guestPath -> host path on LOCAL disk (DB data, never JuiceFS), under
            /state/clients/<app>/. That directory is a ZFS dataset of the app's own,
            mounted on the node Nomad runs the app on and replicated to the others
            (modules/app-state.nix), so the app runs as one allocation and its
            state follows it. Dirs are created before start.
          '';
        };
        # Gone: Nomad chooses the node. Kept as a name so that a site which still
        # sets it is told what to do, by the assertion below.
        homeNode = mkOption {
          type = types.nullOr types.str;
          default = null;
          visible = false;
        };
        # `address` is gone: with the connector inside the container reaching the
        # app over a unix socket, nothing needs to reach a container inbound, so
        # no address has to be stable or recorded. IPv4 comes from br-app's DHCP
        # server and IPv6 is derived from the node's routed prefix (lib/net.nix gua6).
        extraBindMounts = mkOption {
          type = types.attrsOf types.anything;
          default = { };
        };
        additionalCapabilities = mkOption {
          type = types.listOf types.str;
          default = [ ];
        };
        incus = {
          enable = mkOption {
            type = types.bool;
            default = false;
            description = ''
              Let the app run Incus inside its container, for instances of its own
              (the rakazo kind's bot computers). Opt-in, because each part widens what
              the container's root can reach:

              - `/dev/fuse`, allowed (`rwm`) and bound in: Incus's lxcfs needs it.
              - `CAP_BPF` in the container's bounding set: Incus applies each instance's
                device limits with a cgroup BPF program, which nspawn's seccomp filter
                blocks without it. Not with `userNamespace.enable`, where Incus uses none.
              - On EVERY node, since Nomad places the app on any of them: the kernel
                modules Incus's bridge, NAT and lxcfs need (a container cannot load
                them), Incus's own sysctls, and `br_netfilter` kept out, which would
                send an instance's DHCP request through the container's firewall as
                connection-tracking-invalid.

              It adds no user namespace and no access to /dev/zfs. Without
              `userNamespace.enable`, root in an app container is effectively root on its
              node whether or not this is on (docs/security/residual-risks.md): an app that
              runs code of its users' wants that on, or a node of its own
              (`nomad.constraints`).
            '';
          };
        };
        tun.enable = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Give the app's container `/dev/net/tun`, for networks it makes itself (the
            autocraft kind's build pods). Every node loads the module, since Nomad places
            the app on any. The container's own network, and the node's firewall on it, stay
            as they are.
          '';
        };
        userNamespace = {
          enable = mkOption {
            type = types.bool;
            default = false;
            description = ''
              Run the app's container in a user namespace of its own, so that root in it is
              an unprivileged user of the node. Without one, it is in effect the node's
              root (docs/security/residual-risks.md). For an app that runs code its operator
              does not trust, such as a client's.

              Every bind mount is id-mapped, so files on disk keep the owners they have
              without it: it can be turned on and off for an app that has data. The node's
              Nix daemon is not reachable from the container. With `incus.enable` it needs no
              `CAP_BPF`, and the node mounts what nested instances need.

              Refused with files on JuiceFS, which cannot be id-mapped, and with previews.
              Takes effect when the container starts: `nomad job restart app-<name>`.
            '';
          };
          slot = mkOption {
            type = types.ints.between 0 1023;
            default = clusterLib.net.userNsSlot name;
            defaultText = lib.literalMD "from the app's name";
            description = ''
              Which range of the node's user ids the container has. No two apps may have the
              same. Set it only when an assertion says two names collide.
            '';
          };
        };
        scratchDataset = {
          enable = mkOption {
            type = types.bool;
            default = false;
            description = ''
              A ZFS dataset the app manages itself, with `zfs` inside its container: it may
              make, snapshot, clone and destroy what is in it, and see and touch no other
              dataset. Needs `userNamespace.enable`, which is what confines it.

              Each node has its own, named by `cluster.state.scratchDatasetOf`. It is not
              replicated, not backed up, and not moved with the app: for what can be made
              again, such as an Incus storage pool. What must follow the app is `localState`.
            '';
          };
          quota = mkOption {
            type = types.str;
            default = "100G";
            description = "The most it may hold, snapshots included. The app cannot raise it.";
          };
        };
        stateQuota = mkOption {
          type = types.nullOr types.str;
          default = null;
          example = "200G";
          description = ''
            The most the app's `localState` may hold on the node it runs on, the snapshots
            of the last days included (`cluster.state.keep`), so that one app cannot fill the
            pool every app is on. An app at its quota cannot write, and deleting files frees
            space only as the snapshots that hold them expire: leave room. `null` is no limit.
          '';
        };
        startTimeout = mkOption {
          type = types.str;
          default = "30min";
          example = "1h";
          description = ''
            How long container@<name> may take to converge: both a cold start
            (nspawn waits for the guest's systemd to report ready, which is after
            the guest's services started) and a deploy's reload (the guest's
            switch-to-configuration). systemd times ExecReload with
            TimeoutStartSec too.

            nixos-containers' default is 1min, which an application that migrates
            its database on start cannot meet: demo-odoo's first migration after
            onboarding updates ~200 Odoo modules in about a minute and a half,
            and a killed reload is a failed deploy.
          '';
        };
        revertOnFailed = mkOption {
          type = types.listOf types.str;
          default = [ ];
          internal = true;
          description = ''
            Services inside the container that migrate the app's database and, when they
            fail, leave it as it was before. When a deploy fails on one of them, the
            version that was running is put back (lib/container-reload.nix). Set by the
            kind, for a migration that restores its own snapshot and nothing less.
          '';
        };
        stopTimeoutSeconds = mkOption {
          type = types.ints.positive;
          default = 90;
          example = 300;
          description = ''
            How long container@<name> may take to stop cleanly before systemd
            kills what is left (TimeoutStopSec). Raise it for an app whose
            database needs longer than 90 s to shut down: a directory server
            killed mid-shutdown replays its logs on the next start, at best.

            nomad.killTimeoutSeconds must be at least this long -- Nomad's
            SIGTERM starts the stop, and its SIGKILL must not overtake it.
          '';
        };
        service = mkOption {
          type = types.nullOr serviceType;
          default = null;
        };
        nomad = mkOption {
          type = nomadType;
          default = { };
        };
        resources = mkOption {
          type = resourcesType;
          default = { };
        };
        tier = mkOption {
          type = types.enum [
            "monolith"
            "split"
            "replica"
            "scale"
          ];
          default = "replica";
          description = "Per-client escalation tier (see plan). Default = replica (Tier 2). Nothing reads it for placement: that is Nomad's.";
        };
        ha = mkOption {
          type = types.bool;
          default = true;
          description = "Provision a streaming replica + auto-failover for this client's DB.";
        };
        logging = {
          journalDirs = mkOption {
            type = types.listOf types.str;
            default = [ ];
            example = [ "/state/clients/myapp/image/var/log/journal" ];
            description = ''
              HOST paths of journals this app writes besides its container's
              own, shipped to Loki as this app's (modules/logging.nix). For a
              process with its own journald -- systemd inside a podman image.
              The container's journal is always shipped; do not list it.
            '';
          };
          journalGroups = mkOption {
            type = types.listOf types.str;
            default = [ ];
            example = [ "190" ];
            description = ''
              Groups (names or numeric GIDs) that own those journals, added
              to the log shipper's. A foreign journald writes its files 0640 to
              ITS systemd-journal group, which need not be ours.
            '';
          };
        };
        dns = mkOption {
          type = types.listOf clusterLib.dns.recordType;
          default = [ ];
          example = lib.literalExpression ''
            [
              {
                name = "shop.example.com";
                type = "TXT";
                content = "google-site-verification=…";
              }
            ]
          '';
          description = ''
            DNS records the app needs besides its hostnames', which are made already (a
            CNAME for each on the tunnel, A and AAAA for `network.publicHostnames`).
            `avc cloud` makes them in the zones of `topology.cloud.cloudflare.zones`, and
            leaves a name that is in use alone (lib/dns.nix). A kind adds its own.
          '';
        };
        backup = mkOption {
          type = import ../lib/app-backup-type.nix { inherit lib; };
          default = { };
          description = "How modules/backup.nix backs this app up. Detected; override when detection is wrong.";
        };
        preview = {
          slots = mkOption {
            type = types.ints.unsigned;
            default = 0;
            example = 2;
            description = ''
              How many branches of this app's project can have a preview at once
              (modules/ci-agent.nix). Each slot is a container of its own,
              `<name>-pv<k>`, declared like any other and dormant until a pull
              request takes it: the same kind, mounts, limits and firewall, on a copy
              of this app's database and files. 0 = no previews.
            '';
          };
          input = mkOption {
            type = types.nullOr types.str;
            default = null;
            example = "my-odoo-project";
            description = "The site flake's input this app's package comes from: what a preview builds at the pull request's commit.";
          };
          repo = mkOption {
            type = types.nullOr types.str;
            default = null;
            example = "OWNER/my-odoo-project";
            description = "That input's GitHub repository, whose pull requests get previews.";
          };
          inputUrl = mkOption {
            type = types.nullOr types.str;
            default = null;
            example = "git+https://github.com/OWNER/my-odoo-project.git?ref={ref}&rev={rev}&submodules=1";
            description = ''
              The flake reference a preview overrides `input` with, where `{rev}` is the
              commit and `{ref}` the branch. null = `github:<repo>/{rev}`. Set it when
              the input is not a plain `github:` one (submodules, say), in the same
              form as in flake.nix.
            '';
          };
          healthPath = mkOption {
            type = types.str;
            default = "/";
            description = "What is asked of a preview through its hostname before it is called live. Anything but a 5xx passes.";
          };
          of = mkOption {
            type = types.nullOr types.str;
            default = null;
            internal = true;
            description = "On a slot: the app it previews. Set by modules/apps.nix, never by hand.";
          };
          origin = mkOption {
            type = types.nullOr types.str;
            default = null;
            internal = true;
            description = "Where the app answers inside its container, as a cloudflared service. Set by the kind; a kind that sets none cannot be previewed.";
          };
          socketGroups = mkOption {
            type = types.listOf types.str;
            default = [ ];
            internal = true;
            description = "Groups a slot's connector needs to reach `origin`. Set by the kind.";
          };
          # What a kind names its data by. A slot's is the app's own name, because the
          # copy holds the app's database, under its own directory on its own volume.
          base = mkOption {
            type = types.str;
            readOnly = true;
            internal = true;
            default = if config.preview.of != null then config.preview.of else name;
          };
          stateRoot = mkOption {
            type = types.str;
            readOnly = true;
            internal = true;
            default = if config.preview.of != null then "/state-preview/${name}" else "/state";
          };
          jfsRoot = mkOption {
            type = types.str;
            readOnly = true;
            internal = true;
            # Under the node's name: every node offers the same slot names, and the
            # volume is every node's. Two nodes' odoo-ab-pv1 are two previews.
            default = if config.preview.of != null then "previews/${nodeName}/${name}" else "data";
          };
        };
        network = mkOption {
          type = import ../lib/app-network-type.nix { inherit lib; };
          default = { };
          description = ''
            What this container may reach besides the internet and its node's DHCP
            and DNS. Container to host and container to container are default-deny
            (modules/overlay-network.nix); see lib/app-network-type.nix.
          '';
        };
      };
    }
  );

  net = clusterLib.net;

  # Every app's Nomad task (lib/nomad.nix appRunner). On every node, a worker that
  # registers no jobs included: Nomad may place an app on any of them.
  appRunner = pkgs.writeShellApplication {
    name = "cluster-app-run";
    runtimeInputs = [
      config.systemd.package
      pkgs.coreutils
    ];
    text = builtins.readFile ./app-runner.sh;
  };

  # When the running switch began, for secretsFollow: the start of the process that holds
  # switch-to-configuration's lock, in microseconds since boot, as systemd's monotonic
  # timestamps. An activation script, because it runs inside every switch; the follower may
  # start when the lock is already released. switch-to-configuration lists the units to
  # reload after it starts and before it activates. A time still there is of a switch that
  # nothing has followed yet, and stays. None at boot, where nothing holds the lock.
  switchBegan = pkgs.writeShellScript "cluster-app-switch-began" ''
    export PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.gawk
        pkgs.gnused
      ]
    }
    began=/run/cluster-app-switch-began
    [ ! -s "$began" ] || exit 0
    ino=$(stat -c %i /run/nixos/switch-to-configuration.lock 2>/dev/null) || exit 0
    pid=$(awk -v ino="$ino" '$2 == "FLOCK" && $4 == "WRITE" && $6 ~ ":" ino "$" { print $5; exit }' /proc/locks)
    [ -n "$pid" ] || exit 0
    # Field 22, in ticks of 1/100 s; the name before it, in parentheses, may have spaces.
    ticks=$(sed 's/.*) //' "/proc/$pid/stat" 2>/dev/null | cut -d ' ' -f 20)
    [ -n "$ticks" ] || exit 0
    echo "$((ticks * 10000))" > "$began.new" && mv -f "$began.new" "$began"
  '';

  # A deploy that changes a secret an app mounts restarts that app, on whichever node runs
  # it, and no other. The container's mount still has the value it started with
  # (lib/mk-app-container.nix, secretsDigest): each start records what it mounted, and
  # after each switch this compares the record of every running container with what the
  # node now has, and restarts the containers whose secrets changed.
  #
  # Here, on each node, and not in the jobspec. A digest in the jobspec would have Nomad
  # replace the allocations when the first server registers the new generation, which is
  # before the other nodes have switched to it: an allocation started on one of them
  # mounts the old value, and nothing restarts it once its node does switch. The node is
  # the one that knows when its secrets changed, at its own switch, so it restarts its
  # own containers then, and a node that is held back restarts nothing until it has the
  # new values.
  #
  # When: once the switch is over. The unit is wanted by multi-user.target, which every
  # switch starts again, and with it every unit it wants that is not running (the secrets
  # gate relies on the same, modules/secrets.nix); Type = exec, so that start is done as
  # soon as the script runs. The script then waits for switch-to-configuration's lock to
  # be released: a container restarted during the switch would hold it up, and one that
  # failed to start again in the moments after it would fail the host's switch (status 4)
  # for every app on the node, which lib/mk-app-container.nix goes to some length to
  # prevent. It reads the lock from /proc/locks and never takes it, because
  # switch-to-configuration does not wait for it: a deploy that began while the follower
  # held it, even for a moment, would fail.
  #
  # How: `systemctl restart container@<app>`, as root, the restart `nomad job restart`
  # makes through the runner, in place. The runner stays through it, as through a guest's
  # reboot (modules/app-runner.sh: inactive with a start job queued is still alive), so
  # Nomad sees no exit and counts no restart; a start that fails ends the runner, and
  # Nomad's restart policy decides as for any failure. An app with local state releases
  # and acquires it again on the same node, as a job restart does. Not a container whose
  # secret is missing here, which would not start.
  #
  # A container still starting, stopping or reloading is looked at again once it is not,
  # and the follower runs until then. It may have mounted the old value and still be
  # booting when its node switches: Nomad replaces an allocation when the first server
  # registers a changed job, on nodes that have not switched yet, and a cold start can
  # take minutes. Passed over, it would keep the old value until some later deploy. One
  # still queued behind its state's acquire has recorded nothing yet, and will mount and
  # record the new value; looked at once it runs, it matches. One that stops is gone. A preview slot
  # mounts its app's secrets, and is restarted the same way. An app that is stopped
  # restarts nothing: its next start mounts what the node has then.
  #
  # The same race leaves a container on an old closure. A changed job (more memory, say)
  # can move an app to a node that is still switching: the container boots what
  # /etc/nixos-containers/<app>.conf names then, the switch replaces that file seconds
  # later, and it reloads only the containers that ran when it began. Every later deploy
  # finds that nothing changed. (autocraft-avunu, 2026-12-28: 13 seconds too early, and ten
  # hours on the old version with nothing said.) So a container whose guest runs another
  # closure than the file names, and that came up after the switch began (switchBegan), is
  # restarted too, and not reloaded: its bind mounts and devices are the old ones as well.
  #
  # One that ran before the switch began is only reported. The switch passed it over on
  # purpose: a change to container@<app>'s own unit file makes it skip the reload
  # (lib/mk-app-container.nix), and a nixpkgs bump is such a change for every app, which
  # must not take them all down at once. Nothing is said of one that is marked degraded:
  # there the reload was tried and failed, or put the old version back, and
  # AppDeployDegraded says so. Nor of a preview slot, whose file names a profile that the
  # pipeline's agent moves.
  #
  # A container with no record started before its node had this: it is taken to mount
  # what the node has now, and recorded so. `avc app restart <app>` if that is not so.
  secretsFollow = digests: {
    description = "Restart the app containers that the last switch left on old secrets or an old closure";
    wantedBy = [ "multi-user.target" ];
    path = [
      config.systemd.package
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.gnused
    ];
    serviceConfig.Type = "exec";
    script = ''
      set -u
      lock=/run/nixos/switch-to-configuration.lock
      records=/run/cluster-app-secrets
      began=/run/cluster-app-switch-began

      # switch-to-configuration holds an exclusive flock on its lock file while it runs.
      switching() {
        local ino
        ino=$(stat -c %i "$lock" 2>/dev/null) || return 1
        grep -qE "FLOCK +ADVISORY +WRITE +[0-9]+ +[0-9a-f]+:[0-9a-f]+:$ino " /proc/locks
      }

      # Whether APP's guest runs another closure than its next start would.
      stale() {
        local want leader runs
        [ ! -e "/run/cluster-app-deploy-failed/$1" ] || return 1
        want=$(sed -n 's/^SYSTEM_PATH=//p' "/etc/nixos-containers/$1.conf" 2>/dev/null)
        [[ $want == /nix/store/* ]] || return 1
        leader=$(machinectl show -p Leader --value "$1" 2>/dev/null) || return 1
        runs=$(readlink "/proc/$leader/root/run/current-system" 2>/dev/null) || return 1
        [ "$runs" != "$want" ]
      }

      # Whether APP's container came up after the switch began, which then did not list it
      # among those to reload. No, if no switch is known: the follower was started by hand.
      # A reload does not move ActiveEnterTimestamp.
      missed() {
        local since up
        since=$(cat "$began" 2>/dev/null) || return 1
        up=$(systemctl show -p ActiveEnterTimestampMonotonic --value "container@$1.service")
        [ "''${up:-0}" -gt "''${since:-0}" ] && [ "''${since:-0}" -gt 0 ]
      }

      # follow [APP...]: every app, or only those named. Sets `unsettled` to the apps
      # whose containers were starting, stopping or reloading, to look at again.
      unsettled=()
      follow() {
        local app digest unit state cur
        local -A only=()
        for app in "$@"; do only[$app]=1; done
        unsettled=()
        while read -r app digest; do
          [ $# -eq 0 ] || [ -n "''${only[$app]:-}" ] || continue
          unit="container@$app.service"
          state=$(systemctl show -p ActiveState --value "$unit")
          if [ -n "$(systemctl show -p Job --value "$unit")" ] \
            || [ "$state" = activating ] || [ "$state" = deactivating ] || [ "$state" = reloading ]; then
            unsettled+=("$app")
            continue
          fi
          [ "$state" = active ] || continue
          if ! cur=$("$digest"); then
            echo "$app: a secret it mounts is not on this node; leaving its container as it is"
            continue
          fi
          if stale "$app"; then
            if missed "$app"; then
              echo "$app: its container started during the switch, on the version before it; restarting it"
              systemctl restart --no-block "$unit" || echo "$app: systemd refused the restart"
              continue
            fi
            echo "$app: its container still runs an older version than this node has, which its next start applies (avc app restart $app)"
          fi
          if [ ! -s "$records/$app" ]; then
            echo "$app: no record of what its container mounted (it started before this node kept one); taking it to be the node's secrets as they are"
            systemctl restart "cluster-app-secrets@$app.service" || true
            continue
          fi
          [ "$(cat "$records/$app")" = "$cur" ] && continue
          echo "$app: its secrets changed since its container started; restarting it"
          systemctl restart --no-block "$unit" || echo "$app: systemd refused the restart"
        done < ${
          pkgs.writeText "app-secrets-digests" (
            lib.concatStrings (lib.mapAttrsToList (app: d: "${app} ${d}\n") digests)
          )
        }
      }

      # Every app on the first pass and after any switch, whose secrets are then the ones
      # to follow; in between, only the containers that were not settled.
      seen=""
      check=()
      said=""
      while :; do
        while switching; do sleep 2; done
        generation=$(readlink /run/current-system)
        if [ "$generation" != "$seen" ] || [ ''${#check[@]} -eq 0 ]; then
          follow
        else
          follow "''${check[@]}"
        fi
        seen=$generation
        if [ "$(readlink /run/current-system)" = "$generation" ] && ! switching; then
          if [ ''${#unsettled[@]} -eq 0 ]; then
            rm -f "$began"
            break
          fi
          # Once for each change in what it waits for, not every five seconds of an
          # acquire that can take hours.
          waiting="''${unsettled[*]}"
          [ "$waiting" = "$said" ] || echo "waiting for the containers of $waiting to settle"
          said=$waiting
        fi
        check=("''${unsettled[@]}")
        sleep 5
      done
    '';
  };

  # Apps whose tunnel is in another Cloudflare account than the cluster's (tunnel.accountId),
  # and the zones whose records `avc cloud` makes (lib/cloud.nix).
  cf = (topology.cloud or { }).cloudflare or null;
  cfZones = if cf == null then [ ] else lib.attrNames (cf.zones or { });
  inZone = host: lib.any (z: host == z || lib.hasSuffix ".${z}" host) cfZones;
  externalTunnelApps = lib.filterAttrs (
    _: a: cf != null && a.tunnel.accountId != null && a.tunnel.accountId != cf.accountId
  ) config.clusterApps;

  # Each app's `network`, which is all the host firewall reads.
  appNetworks = lib.mapAttrs (_: a: a.network) config.clusterApps;
  peerApps = net.peerAppNames appNetworks;
  hostAccessApps = lib.filterAttrs (_: a: a.network.hostAccess != [ ]) config.clusterApps;
in
{
  imports = [ ./app-network-option.nix ];

  options.clusterApps = mkOption {
    type = types.attrsOf appType;
    default = { };
    description = "Per-client application stacks; each generates a dormant container + Nomad job.";
  };

  # The apps Nomad runs: every one but the preview slots, which the pipeline's agent
  # starts and stops (modules/ci-agent.nix). A slot is a job nowhere, so whatever
  # registers jobs, fences containers without an allocation, backs up or probes reads
  # this and not clusterApps.
  options.cluster.nomadApps = mkOption {
    type = types.attrsOf types.raw;
    readOnly = true;
    internal = true;
    default = lib.filterAttrs (_: a: a.preview.of == null) config.clusterApps;
  };

  # Keep `config`'s TOP-LEVEL keys static (containers / systemd / system /
  # environment) so the module system can resolve "does this module define
  # clusterApps?" WITHOUT forcing config.clusterApps — otherwise the
  # unmatched-definitions / freeform check recurses (attr-names depending on the
  # very option being merged).
  config =
    let
      anyIncus = lib.any (a: a.incus.enable) (lib.attrValues config.clusterApps);
      anyTun = lib.any (a: a.tun.enable) (lib.attrValues config.clusterApps);
      frags = mapAttrsToList (
        _n: app:
        clusterLib.mkAppContainer {
          inherit
            app
            config
            pkgs
            topology
            node
            ;
          # Its br-app veth is vp-<iid>, named here, rather than nspawn's vb-<name>.
          peerPort = builtins.elem app.name peerApps;
        }
      ) config.clusterApps;
    in
    {
      # Derived container GUAs must not collide or land on a reserved identifier;
      # checked at eval time rather than trusted to a 16-bit hash. Plus each
      # app's own assertions (currently: every referenced secret is generated).
      assertions =
        clusterLib.net.guaAssertions (lib.attrNames config.clusterApps)
        ++ lib.optional anyIncus {
          assertion = !(lib.elem "br_netfilter" config.boot.kernelModules);
          message =
            "br_netfilter is loaded on a node that can run an app with incus.enable. Incus's"
            + " bridge then sends an instance's DHCP request through the app container's firewall,"
            + " which drops it as invalid, and the instance gets no address. Take it out of"
            + " boot.kernelModules.";
        }
        ++ lib.concatMap (f: f.assertions or [ ]) frags
        ++ (
          let
            isolated = lib.filterAttrs (_: a: a.userNamespace.enable) config.clusterApps;
            clash = clusterLib.net.duplicates (lib.mapAttrsToList (_: a: a.userNamespace.slot) isolated);
          in
          lib.optional (clash != [ ]) {
            assertion = false;
            message =
              "clusterApps: "
              + lib.concatStringsSep ", " (
                lib.attrNames (lib.filterAttrs (_: a: lib.elem a.userNamespace.slot clash) isolated)
              )
              + " would have the same user ids on the node (userNamespace.slot), so one's root could"
              + " reach the other's processes. Give one of them another slot.";
          }
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (n: a: [
            {
              assertion = a.userNamespace.enable -> a.juicefsPaths == { };
              message =
                "clusterApps.${n}: userNamespace.enable with juicefsPaths. JuiceFS is a FUSE mount,"
                + " which cannot be id-mapped into the container. Keep the files in localState.";
            }
            {
              assertion = a.userNamespace.enable -> a.preview.slots == 0 && a.preview.of == null;
              message = "clusterApps.${n}: userNamespace.enable has no previews (preview.slots must be 0).";
            }
            {
              assertion = a.scratchDataset.enable -> a.userNamespace.enable;
              message =
                "clusterApps.${n}: scratchDataset.enable needs userNamespace.enable. Without a user"
                + " namespace, the /dev/zfs it gives the container controls every pool of the node.";
            }
            {
              assertion = a.scratchDataset.enable -> config.cluster.state.enable;
              message = "clusterApps.${n}: scratchDataset.enable needs /state on ZFS (cluster.state.enable).";
            }
          ]) config.clusterApps
        )
        ++ lib.mapAttrsToList (n: a: {
          assertion = a.homeNode == null;
          message =
            "clusterApps.${n}: homeNode is gone. Nomad chooses the node an app runs on, and"
            + " an app's local state follows it (modules/app-state.nix). Remove the line; the"
            + " app's data on ${toString a.homeNode} is taken into a dataset the next time it"
            + " starts there (docs, \"Upgrading a running cluster\").";
        }) config.clusterApps
        # hostAccess (design 1.12): the identity is nspawn's vb-<name>, exact only up
        # to 12 characters. A container reaches the mesh address of the node it is on,
        # where every node has the same services, so the app runs on any.
        ++ lib.mapAttrsToList (n: _: {
          assertion = lib.stringLength n <= 12;
          message =
            "clusterApps.${n}: network.hostAccess needs a name of at most 12 characters"
            + " (this one has ${toString (lib.stringLength n)}). The host firewall names the"
            + " container by its veth, vb-<name>, and nspawn shortens a longer one"
            + " unpredictably, so the rule would never match. Rename the app.";
        }) hostAccessApps
        # tunnel.accountId: a tunnel in another account has its DNS made where it was
        # made. A hostname in one of the cluster's zones would get a second owner, and
        # the two would fight over the record.
        ++ lib.mapAttrsToList (
          n: a:
          let
            clash = lib.filter inZone (lib.attrNames a.tunnel.ingress);
          in
          {
            assertion = clash == [ ];
            message =
              "clusterApps.${n}: tunnel.accountId names another Cloudflare account than"
              + " topology.cloud.cloudflare.accountId, so this app's DNS is made outside `avc cloud`,"
              + " yet ${lib.concatStringsSep ", " clash} is in a zone of topology.cloud.cloudflare.zones,"
              + " whose records `avc cloud` makes. One owner per record: take the zone out of"
              + " cloudflare.zones, or the tunnel into the cluster's account (tunnel.accountId = null).";
          }
        ) externalTunnelApps;

      # The host firewall (modules/overlay-network.nix) reads this, and nothing else
      # of the apps.
      cluster.appFirewall.apps = appNetworks;

      # What an app that runs Incus (incus.enable) needs of the node it lands on, which a
      # container cannot load or write itself. Every node, since Nomad places the app on
      # any. The list is the one in the rakazo-nix docs (production/computers.md), over
      # NixOS's own Incus module's: it loads br_netfilter, which is kept out here, since
      # with it the container's firewall drops an instance's DHCP request as invalid.
      boot = lib.mkIf (anyIncus || anyTun) {
        kernelModules =
          lib.optional anyTun "tun"
          ++ lib.optionals anyIncus [
            "fuse"
            "veth"
            "bridge"
            "nf_conntrack"
            "nf_nat"
            "nft_chain_nat"
            "nft_ct"
            "nft_masq"
            "nft_nat"
            "nft_reject"
            "nft_reject_inet"
            "nft_reject_bridge"
            "nft_meta_bridge"
            "nf_conntrack_bridge"
            "xt_comment"
            "xt_CHECKSUM"
            "xt_MASQUERADE"
          ];
        blacklistedKernelModules = lib.mkIf anyIncus [ "br_netfilter" ];
        kernel.sysctl = lib.mkIf anyIncus {
          # NixOS's Incus module's values (nixos/modules/virtualisation/incus.nix).
          "fs.aio-max-nr" = lib.mkDefault 524288;
          "fs.inotify.max_queued_events" = lib.mkDefault 1048576;
          "fs.inotify.max_user_instances" = lib.mkOverride 1050 1048576;
          "fs.inotify.max_user_watches" = lib.mkOverride 1050 1048576;
          "kernel.dmesg_restrict" = lib.mkDefault 1;
          "kernel.keys.maxbytes" = lib.mkDefault 2000000;
          "kernel.keys.maxkeys" = lib.mkDefault 2000;
          "net.core.bpf_jit_limit" = lib.mkDefault 1000000000;
          "net.ipv4.neigh.default.gc_thresh3" = lib.mkDefault 8192;
          "net.ipv6.neigh.default.gc_thresh3" = lib.mkDefault 8192;
        };
      };

      containers = mkMerge (map (f: f.containers or { }) frags);
      systemd.services = mkMerge (
        map (f: f.systemd.services or { }) frags
        ++ [
          {
            cluster-app-secrets-follow = lib.mkIf (config.clusterApps != { }) (
              secretsFollow (lib.foldl' (acc: f: acc // (f.appSecretsDigests or { })) { } frags)
            );
          }
        ]
      );
      # Never the switch's failure: without the time, a stale container is only reported.
      system.activationScripts.clusterAppSwitchBegan = lib.mkIf (config.clusterApps != { }) ''
        ${switchBegan} || true
      '';
      # `system.build` is a lazyAttrsOf raw, so `nomadJobs` is an opaque leaf:
      # mkMerge of per-app { <name> = drv; } attrsets would push down as multiple
      # conflicting definitions rather than deep-merge (unlike containers /
      # systemd.services, which are attrsOf). Union them into ONE definition.
      system.build.nomadJobs = lib.foldl' (acc: f: acc // (f.system.build.nomadJobs or { })) { } frags;
      # What tests read the runner's text from (tests/samba-dc.nix).
      system.build.appRunner = appRunner;
      environment.systemPackages = [ appRunner ];
      system.build.nomadJobSpecs = lib.foldl' (
        acc: f: acc // (f.system.build.nomadJobSpecs or { })
      ) { } frags;

      # What a raw_exec task (nomad-apps, lib/mk-app-container.nix) may ask of
      # systemd: start and stop a container@ unit this host declares, and nothing
      # else. Not restart or reload (a restart is a stop and a start, which is what
      # `nomad job restart` does through the runner), not another unit, not an
      # undeclared container@ instance (`container@evil` would load from the
      # template). No other rule names this account, so everything else it asks is
      # polkit's default: refused, since no agent can ever answer for it.
      # `polkit-scope` in tests/control-plane-attack.nix.
      security.polkit = {
        enable = true;
        extraConfig = ''
          // nomad-apps: start and stop of declared containers only (modules/app-container.nix).
          polkit.addRule(function(action, subject) {
            if (action.id == "org.freedesktop.systemd1.manage-units"
                && subject.user == ${builtins.toJSON clusterLib.nomad.appsUser}) {
              var units = ${
                builtins.toJSON (map (n: "container@${n}.service") (lib.attrNames config.cluster.nomadApps))
              };
              var unit = action.lookup("unit");
              var verb = action.lookup("verb");
              if (units.indexOf(unit) >= 0 && (verb == "start" || verb == "stop")) {
                return polkit.Result.YES;
              }
            }
          });
        '';
      };
    };
}
