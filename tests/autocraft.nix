# Eval-level checks for modules/kinds/autocraft.nix, against the fixture node1
# configuration (the demo-autocraft instance, over a stand-in server). What the server
# does at run time is autocraft-nix's to prove (its VM test runs services.autocraft:
# the secrets file from one file per field, the settings, the three processes, sign-in,
# webhook signatures and the backup). What can regress here unnoticed is the wiring:
# that every field of the secrets file is a mounted secret the generators make, that the
# tunnel reaches the dashboard, that the state and its backup are the app's dataset, and
# that the repo status page is behind Access with its own token, or absent, and
# that Jev has its key, or is off.
#
# Run: nix build .#checks.<system>.autocraft
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  c = nodeSystem.config;
  app = c.clusterApps.demo-autocraft;
  guest = c.containers.demo-autocraft.config;
  ac = guest.services.autocraft;
  gens = c.cluster.secrets.generators;

  extended = modules: (nodeSystem.extendModules { inherit modules; }).config;
  withSlots = extended [ { clusterApps.demo-autocraft.preview.slots = 1; } ];
  noTunnel = extended [ { clusterApps.demo-autocraft.tunnel.id = lib.mkForce ""; } ];
  noStatus = extended [ { clusterApps.demo-autocraft.autocraft.repoStatus = lib.mkForce null; } ];
  withJev = extended [ { clusterApps.demo-autocraft.autocraft.jev = true; } ];
  withPods = extended [
    {
      clusterApps.demo-autocraft.autocraft.pods = {
        enable = true;
        memoryMB = 6144;
      };
    }
  ];
  podsIsolated = extended [
    {
      clusterApps.demo-autocraft.autocraft.pods.enable = true;
      clusterApps.demo-autocraft.userNamespace.enable = true;
    }
  ];
  podsNoTun = extended [
    {
      clusterApps.demo-autocraft.autocraft.pods.enable = true;
      clusterApps.demo-autocraft.tun.enable = false;
    }
  ];
  noStatusApp = noStatus.clusterApps.demo-autocraft;
  rs = guest.services.craft-repo-status;

  messages = cfg: map (a: a.message) (lib.filter (a: !a.assertion) cfg.assertions);
  refuses = cfg: needle: lib.any (lib.hasInfix needle) (messages cfg);

  fields = [
    "session_key"
    "github_app_id"
    "github_app_slug"
    "github_app_private_key"
    "github_app_client_id"
    "github_app_client_secret"
    "github_app_webhook_secret"
  ];
  # Each field's mount, as the generator file it is.
  mounted = f: gens.${app.secrets.${f}.generator}.files ? ${app.secrets.${f}.file};

  checks = [
    {
      name = "autocraft-nix's module, enabled, at https://<hostname>, with GitHub App identity and the app's settings";
      ok =
        ac.enable
        && ac.baseUrl == "https://autocraft.example.com"
        && ac.listen == "127.0.0.1:3005"
        && ac.trustProxy == 1
        && ac.identity == "app"
        && ac.homeOwner == "example-org"
        && ac.operators == [ "alice" ]
        &&
          ac.trackedRepos == [
            "example-org/one"
            "example-org/two"
          ]
        && ac.pipeline == "on"
        && ac.package == app.autocraft.package
        && guest.boot.isContainer;
    }
    {
      name = "review only by default; a repo's own switches replace the default, and unset ones stay null";
      ok =
        ac.defaultSwitches.review == true
        && ac.defaultSwitches.fix == false
        && ac.defaultSwitches.merge == false
        && ac.defaultSwitches.mainfix == false
        && ac.repoSwitches."example-org/two".merge == true
        && ac.repoSwitches."example-org/two".fix == null;
    }
    {
      name = "every field of the secrets file is the app's secret of that name, a file its generators make";
      ok =
        ac.secretFiles == lib.genAttrs fields (f: "/run/secrets/${f}")
        && lib.sort lib.lessThan (lib.attrNames noStatusApp.secrets) == lib.sort lib.lessThan fields
        && lib.all mounted fields
        && ac.secretsFile == null;
    }
    {
      name = "the session key is generated on its own; the App's values are prompted in another generator";
      ok =
        app.secrets.session_key.generator == "demo-autocraft"
        && gens.demo-autocraft.share
        && gens.demo-autocraft.prompts == { }
        && lib.attrNames gens.demo-autocraft.files == [ "session-key" ]
        && gens.demo-autocraft-github-app.share
        && gens.demo-autocraft-github-app.script == ""
        && lib.all (f: app.secrets.${f}.generator == "demo-autocraft-github-app") (
          lib.remove "session_key" fields
        )
        && lib.all (p: p.persist) (lib.attrValues gens.demo-autocraft-github-app.prompts)
        && gens.demo-autocraft-github-app.prompts.private-key.type == "multiline-hidden"
        && gens.demo-autocraft-github-app.prompts.client-secret.type == "hidden"
        && gens.demo-autocraft-github-app.prompts.webhook-secret.type == "hidden"
        && lib.hasInfix "https://autocraft.example.com/webhooks/github" gens.demo-autocraft-github-app.prompts.webhook-secret.description;
    }
    {
      name = "the tunnel reaches the dashboard on the container's loopback, public, probed at / (401 without a session)";
      ok =
        noStatusApp.tunnel.ingress == {
          "autocraft.example.com" = "http://127.0.0.1:3005";
        }
        && noStatusApp.tunnel.accessProtected == [ ]
        && app.tunnel.ingress."autocraft.example.com" == "http://127.0.0.1:3005"
        && app.tunnel.probePath == "/"
        && app.service.port == 3005
        && app.tier == "monolith"
        && c.containers.demo-autocraft.privateNetwork
        && noTunnel.clusterApps.demo-autocraft.tunnel.ingress == { };
    }
    {
      name = "the state is the app's dataset, and its backup a snapshot taken after a consistent copy";
      ok =
        app.localState == {
          "/var/lib/autocraft" = "/state/clients/demo-autocraft/autocraft";
        }
        && app.backup.enable
        && app.backup.engine == "none"
        && app.backup.localSnapshot
        && app.backup.preCommand == "systemctl start autocraft-backup.service"
        && guest.systemd.services ? autocraft-backup
        && lib.all (u: guest.systemd.services ? ${lib.removeSuffix ".service" u}) app.backup.appUnits;
    }
    {
      name = "the processes, the setup and the tracked repos' unit are in the container";
      ok = lib.all (u: guest.systemd.services ? ${u}) [
        "autocraft-secrets"
        "autocraft-setup"
        "autocraft-dashboard"
        "autocraft-runner"
        "autocraft-periodic"
        "autocraft-repos"
      ];
    }
    {
      name = "the repo status page: the tracked repos, the home owner first party, its own asked-for token, on loopback behind Access";
      ok =
        rs.enable
        &&
          rs.repos == [
            "example-org/one"
            "example-org/two"
          ]
        && rs.firstPartyOwners == [ "example-org" ]
        &&
          rs.categories == {
            "example-org/one" = "library";
          }
        && rs.tokenFile == "/run/secrets/github-token"
        && rs.listen.address == "127.0.0.1"
        && rs.listen.port == 3006
        &&
          app.secrets.github-token == {
            generator = "demo-autocraft-repo-status";
            file = "github-token";
          }
        && gens.demo-autocraft-repo-status.share
        && gens.demo-autocraft-repo-status.prompts.github-token.type == "hidden"
        && gens.demo-autocraft-repo-status.prompts.github-token.persist
        && app.tunnel.ingress."status.example.com" == "http://127.0.0.1:3006"
        && app.tunnel.accessProtected == [ "status.example.com" ]
        && guest.systemd.timers ? craft-repo-status-fetch
        && guest.services.nginx.virtualHosts ? craft-repo-status;
    }
    {
      name = "without repoStatus: no page, token, generator or Access hostname";
      ok =
        !noStatus.containers.demo-autocraft.config.services.craft-repo-status.enable
        && !(noStatusApp.secrets ? github-token)
        && !(noStatus.cluster.secrets.generators ? demo-autocraft-repo-status)
        && !(noStatusApp.tunnel.ingress ? "status.example.com");
    }
    {
      name = "Jev is off by default; on, it has its own asked-for TypeSafe key, mounted and in no setting";
      ok =
        let
          jevGen = withJev.cluster.secrets.generators.demo-autocraft-jev;
          jevAc = withJev.containers.demo-autocraft.config.services.autocraft;
        in
        ac.jev.apiKeyFile == null
        && !(app.secrets ? typesafe-api-key)
        && !(gens ? demo-autocraft-jev)
        && jevAc.jev.apiKeyFile == "/run/secrets/typesafe-api-key"
        && jevAc.environment == ac.environment
        &&
          withJev.clusterApps.demo-autocraft.secrets.typesafe-api-key == {
            generator = "demo-autocraft-jev";
            file = "typesafe-api-key";
          }
        && jevGen.share
        && jevGen.prompts.typesafe-api-key.type == "hidden"
        && jevGen.prompts.typesafe-api-key.persist;
    }
    {
      name = "pods are off by default: no service, no /dev/net/tun, the server's memory alone";
      ok =
        !ac.pods.enable
        && !(guest.systemd.services ? autocraft-pods)
        && !app.tun.enable
        && !(c.containers.demo-autocraft.bindMounts ? "/dev/net/tun")
        && c.containers.demo-autocraft.allowedDevices == [ ]
        && app.resources.memoryMB == 4096;
    }
    {
      name = "pods on: the service in the container, /dev/net/tun allowed and bound, the module on the node, their memory added, no volume in the state";
      ok =
        let
          ct = withPods.containers.demo-autocraft;
          podsApp = withPods.clusterApps.demo-autocraft;
        in
        ct.config.services.autocraft.pods.enable
        && ct.config.services.autocraft.pods.memoryMB == 6144
        && ct.config.systemd.services ? autocraft-pods
        && ct.bindMounts."/dev/net/tun".hostPath == "/dev/net/tun"
        && !ct.bindMounts."/dev/net/tun".isReadOnly
        &&
          ct.allowedDevices == [
            {
              node = "/dev/net/tun";
              modifier = "rw";
            }
          ]
        && ct.additionalCapabilities == c.containers.demo-autocraft.additionalCapabilities
        && lib.elem "tun" withPods.boot.kernelModules
        && podsApp.resources.memoryMB == 4096 + 6144
        && withPods.systemd.services."container@demo-autocraft".serviceConfig.MemoryMax == "10240M"
        && podsApp.localState == app.localState
        && messages withPods == messages c;
    }
    {
      name = "pods are refused in a user namespace, and without /dev/net/tun";
      ok =
        refuses podsIsolated "does not go with userNamespace.enable"
        && refuses podsNoTun "needs tun.enable";
    }
    {
      name = "a preview slot is refused";
      ok =
        refuses withSlots "the autocraft kind has no previews"
        && !(refuses c "the autocraft kind has no previews");
    }
  ];

  failed = lib.filter (x: !x.ok) checks;

  # The generator as `avc secrets provision` runs it: a 64-hex session key, different each
  # time it is made.
  gen = gens.demo-autocraft.finalScript;
in
pkgs.runCommand "autocraft-checks" { } (
  if failed == [ ] then
    ''
      ${lib.concatMapStringsSep "\n" (x: ''echo "ok: ${x.name}"'') checks}

      mkdir a b
      out=$PWD/a ${gen}
      out=$PWD/b ${gen}
      grep -qx '[0-9a-f]\{64\}' a/session-key
      ! cmp -s a/session-key b/session-key
      echo "ok: the generator makes a 64-hex session key, a new one each time"
      touch $out
    ''
  else
    ''
      echo "FAILED:" >&2
      ${lib.concatMapStringsSep "\n" (x: ''echo "  - ${x.name}" >&2'') failed}
      exit 1
    ''
)
