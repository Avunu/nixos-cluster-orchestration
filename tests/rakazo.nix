# Eval-level checks for modules/kinds/rakazo.nix and the `incus.enable` option it turns
# on (modules/app-container.nix, lib/mk-app-container.nix), against the fixture node1
# configuration (the demo-rakazo instance, over a stand-in server). What the server does
# at run time is rakazo-nix's to prove (its incus-nspawn VM test runs the stack and Incus
# inside a container set up as `incus.enable` sets it up); what can regress here unnoticed
# is the wiring, and that the one container that widens its device and capability set is
# the one that asked.
#
# Run: nix build .#checks.<system>.rakazo
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  c = nodeSystem.config;
  app = c.clusterApps.demo-rakazo;
  container = c.containers.demo-rakazo;
  guest = container.config;
  rk = guest.services.rakazo.server;
  gens = c.cluster.secrets.generators;

  extended = modules: (nodeSystem.extendModules { inherit modules; }).config;

  # The same app without bot computers, and with them but without incus.enable.
  noComputers = extended [
    { clusterApps.demo-rakazo.rakazo.computers.provider = lib.mkForce "none"; }
  ];
  noIncusEnable = extended [ { clusterApps.demo-rakazo.incus.enable = lib.mkForce false; } ];
  noOidc = extended [ { clusterApps.demo-rakazo.oidc = lib.mkForce null; } ];
  rkNoOidc = noOidc.containers.demo-rakazo.config.services.rakazo.server;
  withSlots = extended [ { clusterApps.demo-rakazo.preview.slots = 1; } ];
  # Mail through a relay: the sender is a setting, the relay's URL a credential the api and the
  # worker read from a secret of the app's own.
  withMail = extended [ { clusterApps.demo-rakazo.rakazo.mail.from = "rakazo@example.com"; } ];
  rkMail = withMail.containers.demo-rakazo.config.services.rakazo.server;
  # The dedicated node: Nomad's own attribute for the node's name.
  pinned = extended [
    {
      clusterApps.demo-rakazo.nomad.constraints = [
        {
          LTarget = "\${node.unique.name}";
          Operand = "=";
          RTarget = "node2";
        }
      ];
    }
  ];

  # In a user namespace of its own, where Incus drives a ZFS dataset itself.
  isolated = extended [ { clusterApps.demo-rakazo.userNamespace.enable = true; } ];
  isoContainer = isolated.containers.demo-rakazo;
  isoIncus = isoContainer.config.services.rakazo.server.computers.incus;
  isoUnit = isolated.systemd.services."container-delegate@demo-rakazo";
  idBase = toString isoContainer.privateUsers;
  # A dataset without the namespace that confines it.
  bareScratch = extended [ { clusterApps.demo-rakazo.scratchDataset.enable = lib.mkForce true; } ];
  sameSlot = extended [
    {
      clusterApps = lib.genAttrs [ "demo-rakazo" "demo-idm" ] (_: {
        userNamespace = {
          enable = true;
          slot = 7;
        };
      });
    }
  ];

  messages = cfg: map (a: a.message) (lib.filter (a: !a.assertion) cfg.assertions);
  refuses = cfg: needle: lib.any (lib.hasInfix needle) (messages cfg);
  job = cfg: lib.head cfg.system.build.nomadJobSpecs.demo-rakazo.Job.TaskGroups;

  # Every container but the one that asked has what nspawn gives it.
  others = lib.filterAttrs (n: _: n != "demo-rakazo") c.containers;

  checks = [
    {
      name = "rakazo-nix's server module, enabled, with the env file the app's secret is";
      ok =
        rk.enable
        && rk.secretsFile == "/run/secrets/env"
        && rk.publicUrl == "https://rakazo.example.com"
        && rk.package == app.rakazo.package
        && guest.boot.isContainer
        && !rk.cloudflare.enable;
    }
    {
      # Upstream makes an account at a first sign-in only while signups are on; a signup
      # allowlist would refuse authentik's unverified emails.
      name = "with oidc.idp: single sign-on and nothing else, for whoever authentik lets through";
      ok =
        rk.settings.AUTH_PASSWORD_ENABLED == false
        && !rk.signups.firstAccountSetup
        && rk.signups.enable
        && rk.signups.allowlist == [ ]
        && rk.settings.OIDC_ISSUER == "https://auth.example.com/application/o/demo-rakazo/"
        && rk.settings.OIDC_CLIENT_ID == "demo-rakazo"
        && guest.systemd.services.rakazo-api.environment.OIDC_ISSUER == rk.settings.OIDC_ISSUER;
    }
    {
      name = "authentik has the client, for the allowed groups only, and both read one secret, which is in no setting";
      ok =
        let
          idp = c.containers.demo-idm.config.services.samba-dc.authentik.oidcApplications.demo-rakazo;
        in
        idp.redirectUris == [ "https://rakazo.example.com/api/auth/callback/oidc" ]
        && idp.allowGroups == [ "staff" ]
        && app.secrets.oidc-client-secret == c.clusterApps.demo-idm.secrets.authentik-oidc-demo-rakazo
        && lib.elem "OIDC_CLIENT_SECRET:/run/secrets/oidc-client-secret" guest.systemd.services.rakazo-api.serviceConfig.LoadCredential
        && !(rk.settings ? OIDC_CLIENT_SECRET);
    }
    {
      name = "without oidc.idp: signups off, the first account by a one-time link, and no client anywhere";
      ok =
        !rkNoOidc.signups.enable
        && rkNoOidc.signups.firstAccountSetup
        && !(rkNoOidc.settings ? OIDC_ISSUER)
        && !(noOidc.clusterApps.demo-rakazo.secrets ? oidc-client-secret)
        && !(noOidc.clusterApps.demo-idm.secrets ? authentik-oidc-demo-rakazo);
    }
    {
      name = "the tunnel's origin is the web socket systemd holds, which the connector reaches through the web group, probed on the path that answers without signing in";
      ok =
        rk.webSocketPath == "/run/rakazo-web/web.sock"
        &&
          app.tunnel.ingress == {
            "rakazo.example.com" = "unix:/run/rakazo-web/web.sock";
          }
        && app.tunnel.socketGroups == [ "rakazo-web" ]
        && guest.systemd.sockets.rakazo-web.socketConfig.ListenStream == "/run/rakazo-web/web.sock"
        &&
          lib.elem "rakazo-web"
            guest.systemd.services."cloudflared-tunnel-${app.tunnel.id}".serviceConfig.SupplementaryGroups
        && app.tunnel.probePath == "/api/auth/ok"
        && app.service.port == 5173
        && app.tier == "monolith";
    }
    {
      name = "the database, the state directory and Incus's state are one dataset, so one allocation; nothing is on JuiceFS";
      ok =
        app.localState == {
          "/var/lib/postgresql" = "/state/clients/demo-rakazo/postgresql";
          "/var/lib/rakazo" = "/state/clients/demo-rakazo/rakazo";
          "/var/lib/incus" = "/state/clients/demo-rakazo/incus";
          "/var/lib/rakazo-incus" = "/state/clients/demo-rakazo/rakazo-incus";
        }
        && app.juicefsPaths == { }
        && !(lib.any (m: lib.hasPrefix "/mnt/jfs" (m.hostPath or "")) (lib.attrValues container.bindMounts))
        && (job c).Count == 1
        # DATA_DIR is under the mounted state directory, so the homes Incus mounts into
        # an instance are on that dataset and not on the container's root.
        && lib.hasPrefix "/var/lib/rakazo/" "${rk.stateDir}/appdata"
        && !(lib.hasPrefix "/var/lib/rakazo-incus" "${rk.stateDir}/appdata");
    }
    {
      name = "without bot computers the app carries no Incus state";
      ok =
        noComputers.clusterApps.demo-rakazo.localState == {
          "/var/lib/postgresql" = "/state/clients/demo-rakazo/postgresql";
          "/var/lib/rakazo" = "/state/clients/demo-rakazo/rakazo";
        }
        && !noComputers.clusterApps.demo-rakazo.incus.enable
        && noComputers.containers.demo-rakazo.config.services.rakazo.server.computers.provider == "none";
    }
    {
      name = "the Incus provider, with the concurrency and the per-computer memory the app is sized for";
      ok =
        rk.computers.provider == "incus"
        && rk.computers.incus.settings."limits.containers" == 2
        && rk.computer.memory == "2048m"
        && app.resources.memoryMB == 6144 + 2 * 2048
        && noComputers.clusterApps.demo-rakazo.resources.memoryMB == 6144;
    }
    {
      name = "a worker's 600 s drain is waited for, by the container's stop and by Nomad's kill";
      ok =
        app.stopTimeoutSeconds == 600
        && app.nomad.killTimeoutSeconds == 600
        && c.systemd.services."container@demo-rakazo".serviceConfig.TimeoutStopSec == 600
        && guest.systemd.services.rakazo-worker.serviceConfig.TimeoutStopSec == "600s";
    }
    {
      # Five names, as `rakazo-secrets validate` wants them; it gets the file by its path.
      name = "one secret, an env file the host owns, shared so the server keeps its key wherever it runs";
      ok =
        gens.demo-rakazo.share
        && gens.demo-rakazo.files.env.owner == "root"
        && gens.demo-rakazo.files.env.mode == "0400"
        &&
          app.secrets.env == {
            generator = "demo-rakazo";
            file = "env";
          }
        && container.bindMounts."/run/secrets/env".isReadOnly;
    }
    {
      name = "no preview: no slot, no origin, and a slot is refused";
      ok =
        app.preview.slots == 0
        && app.preview.origin == null
        && refuses withSlots "the rakazo kind has no previews"
        && !(refuses c "the rakazo kind has no previews");
    }
    {
      name = "backup: the database is dumped, the state directory snapshotted, Incus's images and the database's own files left out";
      ok =
        app.backup.localSnapshot
        && lib.elem "*/clients/*/incus" app.backup.exclude
        && !(lib.elem "*/incus" app.backup.exclude)
        && lib.elem "*/clients/*/postgresql" app.backup.exclude
        && c.clusterApps.demo-rakazo.backup.enable;
    }
    {
      name = "incus.enable gives the container /dev/fuse (allowed and bound) and CAP_BPF, and no more";
      ok =
        container.allowedDevices == [
          {
            node = "/dev/fuse";
            modifier = "rwm";
          }
        ]
        && container.bindMounts."/dev/fuse".hostPath == "/dev/fuse"
        && container.bindMounts."/dev/fuse".mountPoint == "/dev/fuse"
        && !container.bindMounts."/dev/fuse".isReadOnly
        && container.additionalCapabilities == [ "CAP_BPF" ]
        && !(container.bindMounts ? "/dev/zfs")
        && !(lib.elem "CAP_SYS_ADMIN" container.additionalCapabilities)
        && !(lib.elem "all" container.additionalCapabilities)
        && container.privateNetwork;
    }
    {
      name = "userNamespace.enable: a range of ids of the app's own, every mount id-mapped, no CAP_BPF, no Nix daemon";
      ok =
        messages isolated == messages c
        && isoContainer.privateUsers >= 536870912
        && isoContainer.privateUsers + 1048576 <= 2147483648
        && lib.elem "--private-users=${idBase}:1048576" isoContainer.extraFlags
        && lib.elem "--private-users-ownership=map" isoContainer.extraFlags
        && lib.elem "--inaccessible=/nix/var/nix/daemon-socket/socket" isoContainer.extraFlags
        && isoContainer.additionalCapabilities == [ ]
        && lib.all (m: (lib.hasPrefix "/dev/" m.hostPath) != (lib.hasSuffix ":idmap" m.mountPoint)) (
          lib.attrValues isoContainer.bindMounts
        )
        && !(lib.isInt container.privateUsers)
        && !(lib.any (lib.hasPrefix "--private-users") container.extraFlags);
    }
    {
      name = "and with it Incus drives ZFS, on this node's dataset for the app, which is not the replicated one";
      ok =
        isoIncus.storage.driver == "zfs"
        && isoIncus.storage.dataset == "rpool/state/scratch/demo-rakazo"
        && isoIncus.storage.computerDiskSize == "20GiB"
        && isoIncus.userNamespace.enable
        && isoIncus.userNamespace.idCount == 1048576
        && !(isolated.clusterApps.demo-rakazo.localState ? "/var/lib/incus")
        && isolated.clusterApps.demo-rakazo.localState ? "/var/lib/rakazo"
        && lib.elem "/dev/zfs" (map (d: d.node) isoContainer.allowedDevices)
        && lib.elem "--bind-ro=/sys/module/zfs" isoContainer.extraFlags
        && lib.hasInfix "--nesting" isoUnit.serviceConfig.ExecStart
        && lib.hasInfix "rpool/state/scratch/demo-rakazo" isoUnit.serviceConfig.ExecStart
        &&
          lib.elem "container-delegate@demo-rakazo.service"
            isolated.systemd.services."container@demo-rakazo".after
        && !isoUnit.restartIfChanged;
    }
    {
      name = "/dev/zfs without a user namespace is refused, and so are two apps with the same ids";
      ok =
        refuses bareScratch "scratchDataset.enable needs userNamespace.enable"
        && refuses sameSlot "would have the same user ids on the node"
        && !(refuses isolated "would have the same user ids on the node");
    }
    {
      name = "an app that did not ask for incus.enable keeps nspawn's defaults, whatever its neighbour has";
      ok =
        others != { }
        && lib.all (
          ct:
          ct.allowedDevices == [ ]
          && !(ct.bindMounts ? "/dev/fuse")
          && !(lib.elem "CAP_BPF" ct.additionalCapabilities)
        ) (lib.attrValues others);
    }
    {
      name = "incus.enable is a choice: without it the same app has none of it, and the kind refuses Incus without it";
      ok =
        let
          ct = noIncusEnable.containers.demo-rakazo;
        in
        ct.allowedDevices == [ ]
        && !(ct.bindMounts ? "/dev/fuse")
        && ct.additionalCapabilities == [ ]
        && refuses noIncusEnable "rakazo.computers.provider = \"incus\" needs incus.enable";
    }
    {
      name = "nodes load what Incus needs and a container cannot, and not br_netfilter";
      ok =
        lib.all (m: lib.elem m c.boot.kernelModules) [
          "fuse"
          "veth"
          "bridge"
          "nft_masq"
          "nft_chain_nat"
          "nf_nat"
          "nf_conntrack"
        ]
        && !(lib.elem "br_netfilter" c.boot.kernelModules)
        && lib.elem "br_netfilter" c.boot.blacklistedKernelModules
        # NixOS's own default (524288) already beats Incus's weaker override.
        && c.boot.kernel.sysctl."fs.inotify.max_user_instances" >= 524288
        && c.boot.kernel.sysctl."kernel.keys.maxkeys" == 2000
        && c.boot.kernel.sysctl."net.ipv4.ip_forward" == 1
        && c.boot.kernel.sysctl."fs.aio-max-nr" == 524288;
    }
    {
      name = "a node where no app has incus.enable gets none of it";
      ok =
        !(lib.elem "nft_masq" noIncusEnable.boot.kernelModules)
        && !(lib.elem "nft_masq" noComputers.boot.kernelModules)
        && !(noIncusEnable.boot.kernel.sysctl ? "fs.aio-max-nr")
        && !(noIncusEnable.boot.kernel.sysctl ? "kernel.keys.maxkeys");
    }
    {
      name = "br_netfilter in boot.kernelModules is refused where an app has incus.enable";
      ok =
        refuses (extended [
          { boot.kernelModules = [ "br_netfilter" ]; }
        ]) "br_netfilter is loaded on a node"
        && !(refuses c "br_netfilter is loaded on a node");
    }
    {
      # The answer to "can the library keep an app to one node": yes, to a named one, and
      # nothing keeps the other apps off it.
      name = "a constraint pins the app to a node by name, and only the app that has it";
      ok =
        (job pinned).Constraints == [
          {
            LTarget = "\${node.unique.name}";
            Operand = "=";
            RTarget = "node2";
          }
        ]
        && (job c).Constraints == [ ]
        && lib.all (
          n:
          (lib.head c.system.build.nomadJobSpecs.${n}.Job.TaskGroups).Constraints != (job pinned).Constraints
        ) (lib.attrNames (lib.removeAttrs c.system.build.nomadJobSpecs [ "demo-rakazo" ]));
    }
    {
      # The URL is a secret of its own: asked for once by its generator, read as a credential by
      # the api and the worker, and in no setting or env file.
      name = "with rakazo.mail: the sender is a setting, the relay's URL a credential of the api and the worker from a prompted secret of its own";
      ok =
        rkMail.settings.EMAIL_PROVIDER == "smtp"
        && rkMail.settings.EMAIL_FROM == "rakazo@example.com"
        && !(rkMail.settings ? SMTP_URL)
        &&
          withMail.clusterApps.demo-rakazo.secrets.smtp-url == {
            generator = "demo-rakazo-smtp";
            file = "smtp-url";
          }
        && withMail.cluster.secrets.generators.demo-rakazo-smtp.share
        && withMail.cluster.secrets.generators.demo-rakazo-smtp.files ? smtp-url
        && lib.elem "SMTP_URL:/run/secrets/smtp-url" withMail.containers.demo-rakazo.config.systemd.services.rakazo-api.serviceConfig.LoadCredential
        && lib.elem "SMTP_URL:/run/secrets/smtp-url" withMail.containers.demo-rakazo.config.systemd.services.rakazo-worker.serviceConfig.LoadCredential;
    }
    {
      # Without mail, nothing of it: no sender, no prompt, no credential. The sign-in codes mail
      # would add stay closed under oidc.idp, which turns password sign-in off.
      name = "without rakazo.mail: no sender, no relay secret, no generator, and password sign-in still off under oidc.idp";
      ok =
        !(rk.settings ? EMAIL_PROVIDER)
        && !(rk.settings ? EMAIL_FROM)
        && !(app.secrets ? smtp-url)
        && !(gens ? demo-rakazo-smtp)
        && !(lib.elem "SMTP_URL:/run/secrets/smtp-url" guest.systemd.services.rakazo-api.serviceConfig.LoadCredential)
        && rk.settings.AUTH_PASSWORD_ENABLED == false;
    }
  ];

  failed = lib.filter (x: !x.ok) checks;

  # The generator as `avc secrets provision` runs it: the five names the server reads,
  # a 64-hex ENCRYPTION_KEY, a URL-safe database password, and values that differ.
  gen = gens.demo-rakazo.finalScript;
in
pkgs.runCommand "rakazo-checks" { } (
  if failed == [ ] then
    ''
      ${lib.concatMapStringsSep "\n" (x: ''echo "ok: ${x.name}"'') checks}

      mkdir gen && out=$PWD/gen ${gen}
      f=gen/env
      test "$(wc -l < $f)" = 5
      for k in POSTGRES_APP_PASSWORD BETTER_AUTH_SECRET ENCRYPTION_KEY SCREEN_PROXY_SECRET SANDBOX_SUPERVISOR_TOKEN; do
        grep -q "^$k=[0-9a-f]\{32,\}$" $f || { echo "FAILED: $k is missing or not hex in the env file" >&2; exit 1; }
      done
      grep -q '^ENCRYPTION_KEY=[0-9a-f]\{64\}$' $f
      test "$(cut -d= -f2 $f | sort -u | wc -l)" = 5
      echo "ok: the generator makes the five names, hex, each different, ENCRYPTION_KEY of 64 characters"
      touch $out
    ''
  else
    ''
      echo "FAILED:" >&2
      ${lib.concatMapStringsSep "\n" (x: ''echo "  - ${x.name}" >&2'') failed}
      exit 1
    ''
)
