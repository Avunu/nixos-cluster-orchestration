# modules/kinds/rakazo.nix — clusterApps.<name>.rakazo: a Rakazo server.
#
#   rakazo = { hostname; loginName; computers = { provider; max; memoryMB; }; mail = { from; }; settings; package; };
#   oidc = { idp = "<the sambaDc app whose authentik signs users in>"; allowGroups; };  # optional
#
# A Tier-0 monolith: rakazo-nix's server (api, worker, web, and a local PostgreSQL 18)
# in one container on whichever node Nomad picks. rakazo-nix builds the server itself
# from its pinned upstream release, so the app takes no package from a project flake;
# `package` is only there to replace it (the tests' stand-in).
#
# Where it differs from the other kinds:
#
#   - The tunnel's origin is a socket that systemd holds, not the server (rakazo-nix's
#     `webSocketPath`), so a request that arrives while the web server restarts waits in
#     it instead of failing. `probePath` is the one path that answers without signing in.
#   - Everything on local disk is one dataset, so the app is one allocation and its state
#     follows it: PostgreSQL, the server's state directory (DATA_DIR/appdata, which holds
#     the bots' homes and files, and the pre-migrate database snapshots) and, with
#     `computers.provider = "incus"`, Incus's own state. No JuiceFS volume: Incus bind
#     mounts a bot's home into its instance, which the files' FUSE mount cannot do.
#   - No preview. A preview's database is a clone of the app's, with the connector
#     tokens and routines it holds, and Rakazo would run them.
#   - Signups are off: the first account is made with `rakazo first-account-link` or
#     `rakazo bootstrap-owner` (rakazo-nix docs, production/server.md). With `oidc.idp`
#     they are the identity provider's instead (Sign-in, below).
#   - Its migrations are one-way (no down-migrations), and the module snapshots the
#     database before each and restores it when one fails. The library's flake input
#     is kept out of Dependabot's group for that reason (.github/dependabot.yml).
#
# Sign-in. With `oidc.idp`, users sign in through that app's authentik (OpenID Connect),
# and only through it: password sign-in is off, which upstream enforces in the API for
# signup and reset too. Upstream makes an account at a user's first sign-in only while
# signups are on, so they are, and authentik is the gate: `oidc.allowGroups` says who
# passes. No signup allowlist, because a non-empty one asks for a verified email, and
# authentik's email scope says `email_verified: false` of everyone. For the same reason
# RAKAZO_ADMIN_EMAILS names nobody here: upstream wants that address verified.
#
# Mail. `mail.from` turns on outbound mail through an SMTP relay (EMAIL_PROVIDER = smtp).
# The relay's URL is a secret, the app's `<app>-smtp/smtp-url`, which an operator is asked
# for once at `avc secrets provision`; the server reads it from a credential file of its
# own, never from settings or the env file. Email-code sign-in (a six-digit code by mail)
# exists only where password sign-in does (upstream's `passwordAuth`), so under `oidc.idp`
# mail adds no sign-in path and no way to create an account.
#
# Bot computers. `computers.provider = "incus"` runs each bot's computer as an
# unprivileged Incus container inside the app's own. That needs what the generic
# `incus.enable` option gives the container and the nodes (modules/app-container.nix),
# and the kind turns it on. By itself it adds no isolation: root in an app container is
# effectively root on its node (docs/security/residual-risks.md). `userNamespace.enable` on
# the app makes that root an unprivileged user, and Incus then drives ZFS itself, on the
# app's scratchDataset: each computer a clone of the image with a disk limit. Computers are
# ephemeral (one that sleeps is deleted, and its home, in the state directory, stays), so
# nothing on that dataset has to follow the app to another node.
#
# What this asks of rakazo-nix: nixosModules.server, with services.rakazo.server's
# secretsFile, publicUrl, webSocketPath, signups, units.{api,worker}.credentials,
# computers.provider, computers.incus.settings."limits.containers", computer.memory, settings
# and package.
{
  inputs,
  lib,
  pkgs,
  config,
  clusterLib,
  ...
}:
let
  inherit (lib) mkOption types;

  # The web UI's socket (services.rakazo.server.webSocketPath), where cloudflared reaches it.
  # systemd creates it rakazo-web:rakazo-web 0660, in a directory of its own that is
  # rakazo-web's, 0750: the connector gets in through the group.
  webSocket = "/run/rakazo-web/web.sock";
  # services.rakazo.server.webPort's default. Nothing listens on it with the socket on; it is
  # the Nomad service's port label only.
  webPort = 5173;

  # What the app itself needs, besides its bots' computers: the api, worker and web
  # server, PostgreSQL, and a Node build's peak while it migrates.
  baseMemoryMB = 6144;

  rakazoType = types.submodule {
    options = {
      hostname = mkOption {
        type = types.str;
        example = "rakazo.example.com";
        description = "Public hostname, served on the app's tunnel. It is the server's `publicUrl`, https.";
      };
      loginName = mkOption {
        type = types.str;
        default = "Single sign-on";
        description = "What Rakazo calls the identity provider on its sign-in button, with `oidc.idp`.";
      };
      computers = {
        provider = mkOption {
          type = types.enum [
            "none"
            "incus"
          ];
          default = "none";
          description = ''
            What runs the bots' computers. `none` runs bots without them. `incus` runs
            each as an unprivileged Incus container inside the app's container, and turns
            `incus.enable` on for it. There is no `docker`: a container cannot run it.
          '';
        };
        max = mkOption {
          type = types.ints.positive;
          default = 2;
          description = ''
            How many bot computers run at once (`computers.incus.settings."limits.containers"`), and so
            how much memory the app is given: `computers.memoryMB` for each, on top of the
            server's own.
          '';
        };
        memoryMB = mkOption {
          type = types.ints.positive;
          default = 2048;
          description = "Memory limit of one bot computer, and what each adds to the app's `resources.memoryMB`.";
        };
        diskGB = mkOption {
          type = types.ints.positive;
          default = 20;
          description = ''
            Disk limit of one bot computer's root disk, with the app's `userNamespace.enable`.
            Its home is not on it (`stateQuota` limits that), and it is gone when the computer
            sleeps.
          '';
        };
      };
      mail = mkOption {
        type = types.nullOr (
          types.submodule {
            options.from = mkOption {
              type = types.strMatching ".+@.+";
              example = "rakazo@example.com";
              description = ''
                The sender's address (EMAIL_FROM). Its domain must be onboarded for Email
                Sending in the account the relay's token belongs to, or the relay refuses
                the mail (Cloudflare answers 550 5.7.1).
              '';
            };
          }
        );
        default = null;
        description = ''
          Outbound mail, through an SMTP relay (EMAIL_PROVIDER = smtp), or null for none.
          The relay's URL is a secret the operator is asked for once, `<app>-smtp/smtp-url`,
          as `smtps://api_token:<token>@smtp.mx.cloudflare.net:465` for Cloudflare's SMTP
          submission (the account's API token, with Email Sending: Edit, as the password).
          Any SMTP relay's URL works the same way.
        '';
      };
      settings = mkOption {
        type = types.attrsOf (
          types.oneOf [
            types.bool
            types.int
            types.str
          ]
        );
        default = { };
        example = {
          SANDBOX_IDLE_MS = "300000";
        };
        description = ''
          Non-secret variables for the server (services.rakazo.server.settings), in
          upstream's names. Secrets go in the app's secrets, never here: this is a Nix
          value and lands in the store.
        '';
      };
      package = mkOption {
        type = types.nullOr types.package;
        default = null;
        description = ''
          Replaces the server rakazo-nix builds (its `packages.server`). null = rakazo-nix's
          own, which is the one its upstream pin and the bot computer image were made for.
        '';
      };
    };
  };

  hostApps = config.clusterApps;
  hostConfig = config;

  # Not the preview slots (which the kind refuses anyway).
  apps = lib.filterAttrs (_: a: a.rakazo != null && a.preview.of == null) config.clusterApps;
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        let
          o = config.rakazo;
          pv = config.preview;
          incus = o.computers.provider == "incus";
          # Incus on a dataset of its own (scratchDataset), which only a user namespace makes
          # safe. Its state goes there with its pool: neither is any use without the other.
          delegated = incus && config.userNamespace.enable;
          sso = config.oidc != null;
          mail = o.mail != null;
          authHost = hostApps.${config.oidc.idp}.sambaDc.authentik.hostname;
        in
        {
          # The client this kind is to an identity provider, for the app that names one
          # (`oidc.idp`, modules/kinds/samba-dc.nix). Set inside the option's own
          # submodule, so an app without `oidc` keeps none.
          options.oidc = mkOption {
            type = types.nullOr (
              types.submodule {
                config = lib.mkIf (config.rakazo != null) {
                  name = lib.mkDefault "Rakazo";
                  redirectUris = [ "https://${o.hostname}/api/auth/callback/oidc" ];
                };
              }
            );
          };
          options.rakazo = mkOption {
            type = types.nullOr rakazoType;
            default = null;
            description = "A Rakazo server (modules/kinds/rakazo.nix).";
          };

          config = lib.mkIf (config.rakazo != null) {
            tier = lib.mkDefault "monolith";

            module = {
              imports = [ inputs.rakazo-nix.nixosModules.server ];
              services.rakazo.server = {
                enable = true;
                # The five names the server reads, as an env file, from the app's secret.
                secretsFile = "/run/secrets/env";
                publicUrl = "https://${o.hostname}";
                webSocketPath = webSocket;
                signups.enable = sso;
                computers = {
                  inherit (o.computers) provider;
                }
                // lib.optionalAttrs incus {
                  incus = {
                    settings."limits.containers" = o.computers.max;
                  }
                  // lib.optionalAttrs delegated {
                    userNamespace = {
                      enable = true;
                      idCount = clusterLib.net.userNsIdCount;
                    };
                    storage = {
                      driver = "zfs";
                      dataset = hostConfig.cluster.state.scratchDatasetOf name;
                      computerDiskSize = "${toString o.computers.diskGB}GiB";
                      zfsPackage = hostConfig.boot.zfs.package;
                    };
                  };
                };
                computer.memory = "${toString o.computers.memoryMB}m";
                settings = lib.mkMerge [
                  o.settings
                  (lib.mkIf sso {
                    AUTH_PASSWORD_ENABLED = false;
                    # Exactly the discovery document's issuer, trailing slash included:
                    # upstream compares them (authentik's issuer_mode per_provider).
                    OIDC_ISSUER = "https://${authHost}/application/o/${name}/";
                    OIDC_CLIENT_ID = name;
                    OIDC_NAME = o.loginName;
                  })
                  (lib.mkIf mail {
                    EMAIL_PROVIDER = "smtp";
                    EMAIL_FROM = o.mail.from;
                  })
                ];
                # Not in the env file: authentik reads the same generated secret, and the
                # relay's URL carries a token a person issued. Both the api and the worker
                # send mail, so both read the URL.
                units = {
                  api.credentials = lib.mkMerge [
                    (lib.mkIf sso {
                      OIDC_CLIENT_SECRET = "/run/secrets/oidc-client-secret";
                    })
                    (lib.mkIf mail {
                      SMTP_URL = "/run/secrets/smtp-url";
                    })
                  ];
                  worker.credentials = lib.mkIf mail {
                    SMTP_URL = "/run/secrets/smtp-url";
                  };
                };
              }
              // lib.optionalAttrs (o.package != null) { inherit (o) package; };
            };

            # Local disk, in the app's own dataset: the database, the state directory
            # (DATA_DIR is its appdata/: homes, files, and the pre-migrate snapshots), and
            # Incus's state and the certificate its worker uses, which must move together.
            localState = {
              "/var/lib/postgresql" = "${pv.stateRoot}/clients/${pv.base}/postgresql";
              "/var/lib/rakazo" = "${pv.stateRoot}/clients/${pv.base}/rakazo";
            }
            // lib.optionalAttrs incus {
              "/var/lib/rakazo-incus" = "${pv.stateRoot}/clients/${pv.base}/rakazo-incus";
            }
            // lib.optionalAttrs (incus && !delegated) {
              "/var/lib/incus" = "${pv.stateRoot}/clients/${pv.base}/incus";
            };

            secrets = {
              env = {
                generator = pv.base;
                file = "env";
              };
              oidc-client-secret = lib.mkIf sso {
                generator = "${config.oidc.idp}-oidc-${name}";
                file = "secret";
              };
              smtp-url = lib.mkIf mail {
                generator = "${name}-smtp";
                file = "smtp-url";
              };
            };

            incus.enable = lib.mkDefault incus;
            scratchDataset.enable = delegated;

            backup = {
              # The database is dumped. What the snapshot adds is the state directory:
              # the bots' homes and files. Incus's images and instances, and the database's
              # own files, are rebuilt or restored from the dump.
              localSnapshot = lib.mkDefault true;
              # Anchored on the state root, or on the snapshot's name where a dataset is the directory: a bare `*/incus` would also leave out any
              # directory of that name inside a bot's home or files, unseen.
              exclude = [
                "*/clients/*/incus"
                "*/clients/*/postgresql"
                "*/cluster-backup-*/incus"
                "*/cluster-backup-*/postgresql"
              ];
            };

            # api, worker, web and PostgreSQL, and a computer's memory for each one that
            # may run.
            resources = {
              cpu = lib.mkDefault 2000;
              memoryMB = lib.mkDefault (
                baseMemoryMB + o.computers.memoryMB * (if incus then o.computers.max else 0)
              );
            };

            # The worker lets running jobs end for up to 600 s when it stops (upstream can
            # drain for 45 minutes, and a longer job is handed back as if it had crashed).
            stopTimeoutSeconds = lib.mkDefault 600;
            nomad.killTimeoutSeconds = lib.mkDefault 600;

            # Conditions on the leaves, not on `tunnel` (see kinds/odoo.nix).
            tunnel = {
              ingress = lib.mkIf (config.tunnel.id != "") {
                ${o.hostname} = "unix:${webSocket}";
              };
              socketGroups = lib.mkIf (config.tunnel.id != "") [ "rakazo-web" ];
              probePath = lib.mkDefault "/api/auth/ok";
            };

            service = {
              inherit name;
              port = webPort;
            };
          };
        }
      )
    );
  };

  config = {
    # share = true: one value for the fleet, so the server keeps its sessions and its
    # encrypted data wherever it runs. ENCRYPTION_KEY must never change: what the server
    # encrypted with it (connector tokens, provider keys) would be unreadable.
    cluster.secrets.generators =
      lib.mapAttrs (_: _: {
        share = true;
        files.env = { };
        runtimeInputs = [
          pkgs.coreutils
          pkgs.openssl
        ];
        # Hex throughout, as `rakazo-secrets generate` makes them: URL-safe, which the
        # database login's password has to be, and ENCRYPTION_KEY is 64 hex characters.
        script = ''
          {
            echo "POSTGRES_APP_PASSWORD=$(openssl rand -hex 16)"
            for k in BETTER_AUTH_SECRET ENCRYPTION_KEY SCREEN_PROXY_SECRET SANDBOX_SUPERVISOR_TOKEN; do
              echo "$k=$(openssl rand -hex 32)"
            done
          } > "$out/env"
        '';
      }) apps
      # A relay's URL carries a token a person issued, so it is asked for once, at
      # `avc secrets provision`, and never generated. Shared like the env file: any node the app
      # may run on reads the same one.
      // lib.mapAttrs' (
        n: _:
        lib.nameValuePair "${n}-smtp" {
          share = true;
          prompts.smtp-url = {
            description = "SMTP relay URL for ${n}'s mail, e.g. smtps://api_token:<token>@smtp.mx.cloudflare.net:465";
            type = "hidden";
            persist = true;
          };
        }
      ) (lib.filterAttrs (_: a: a.rakazo.mail != null) apps);

    assertions =
      lib.mapAttrsToList (n: a: {
        assertion = a.preview.slots == 0;
        message = "clusterApps.${n}: the rakazo kind has no previews (preview.slots must be 0). A preview's database is a clone of the app's, with its connector tokens and routines, and Rakazo would run them.";
      }) apps
      ++ lib.mapAttrsToList (n: a: {
        assertion = a.rakazo.computers.provider == "incus" -> a.incus.enable;
        message = "clusterApps.${n}: rakazo.computers.provider = \"incus\" needs incus.enable: Incus's lxcfs needs /dev/fuse in the container, and its device limits CAP_BPF.";
      }) apps;
  };
}
