# modules/kinds/niks3.nix — clusterApps.<name>.niks3: binary caches, one per project.
#
#   niks3 = { hostname; caches.<cache> = { bucket; push; retentionDays; … }; nodeCache; };
#
# One app serves every cache of the site, each a niks3 server of its own
# (https://github.com/Mic92/niks3), at one hostname on the app's tunnel. A cache is
# reached only under its own random path, which is what a reader needs and all a
# reader needs:
#
#   https://<hostname>/<path of cache>/          a substituter, GET and HEAD
#   https://<hostname>/<path of cache>/api/…     niks3's API, for pushes (OIDC)
#   https://<hostname>/<name of a public cache>/ the same, for a cache with `public`
#   anything else                                404
#
# A project commits that URL in its flake's nixConfig, with the cache's public key.
# The path is a secret of the site's (`cache-<cache>-path`, 128 random bits), put into
# nginx's configuration when the container starts and never into the store. A `public`
# cache, a public repository's, is served under its name as well: its URL is no secret,
# so it is one that can be read and remembered.
#
# ── one container, a server per cache ───────────────────────────────────────
# niks3 has no namespaces: one server has one bucket, one database and one set of
# signing keys, and every key signs every path. So every cache has its own: its own
# niks3 process under its own user, its own PostgreSQL database and role (peer auth),
# its own bucket and S3 key pair (lib/cloud.nix makes them), its own signing key, its
# own admin token and its own OIDC rules. They share the container, its nginx and its
# PostgreSQL server, which is what lets them share one hostname: a hostname points at
# one tunnel, and a tunnel at one app.
#
# ── what is read, and from where ─────────────────────────────────────────────
# Reads go through the path to niks3's read proxy. NARs are not streamed: niks3
# answers with a redirect to a presigned URL of the bucket (`readRedirectTtl`), and
# the reader fetches the bytes from the object storage itself. A presigned URL needs
# no path and no key until it lapses; it names one object and nothing else.
#
# ── who may push ─────────────────────────────────────────────────────────────
# GitHub Actions, with the job's OIDC token: `push` says which repositories (or which
# owner, by its numeric id), from which refs and which events, and nothing else does.
# A rule always binds all three, so no rule can match every workflow on GitHub (niks3
# itself accepts one that binds nothing). Each cache's tokens are for its own
# audience. A pull request, a fork, a Dependabot run and any other ref or event get
# nothing. The admin token (`cache-<cache>-admin`) never leaves the cluster: GC uses
# it, and the nodes use the node cache's.
#
# ── the nodes' own cache ─────────────────────────────────────────────────────
# `nodeCache` names the cache the nodes use (the removed Attic kind's role): every node pushes
# the system it runs after each switch and daily, less the encrypted secrets in it,
# and reads it as a substituter at its own loopback (lib/net.nix cachePort). HAProxy
# there sends the request over the mesh to whichever node has the container, which
# takes the same fixed address on every node (`network.hostOctet`). No path is
# needed on the mesh, where every reader is a node. With the cache on no node, the
# port refuses connections and Nix builds what it would have fetched.
#
# ── retention ────────────────────────────────────────────────────────────────
# niks3's GC, daily: a closure pushed longer than `retentionDays` ago is dropped,
# and what no closure holds any more leaves the bucket. A push renews the closures
# it names, so what is pushed daily stays.
#
# ── first start ──────────────────────────────────────────────────────────────
#   apps/cache.nix with niks3.hostname and the caches
#   avc cloud apply              # the tunnel, a bucket per cache and its key pair
#   avc secrets provision        # cache-<cache>-{signing,admin,path}
#   -> deploy. A project then commits its URL and key (docs/operations/caches.md).
{
  config,
  lib,
  pkgs,
  topology,
  clusterLib,
  clusterSite,
  node,
  ...
}:
let
  inherit (lib) mkOption types;
  net = clusterLib.net;
  gens = config.cluster.secrets.generators;
  hostApps = config.clusterApps;
  apps = lib.filterAttrs (_: a: (a.niks3 or null) != null) hostApps;
  enabled = apps != { };
  appName = lib.head (lib.attrNames apps);
  app = apps.${appName};
  g = app.niks3;
  nodeCacheName = if enabled then g.nodeCache else null;

  guestPort = net.cacheGuestPort;
  socket = "/run/nginx/niks3.sock";
  gatewayDir = "/run/niks3-gateway";
  firstPort = 5751;

  # The secret files of one cache, as the container sees them.
  secretName = c: what: "cache-${c}-${what}";
  inGuest = c: what: "/run/secrets/${secretName c what}";

  # The S3 endpoint as niks3 takes it: a host, and whether it speaks TLS.
  s3Defaults =
    let
      ep = topology.objectStorage.endpoint;
    in
    {
      endpoint = lib.removePrefix "http://" (lib.removePrefix "https://" ep);
      useSSL = lib.hasPrefix "https://" ep;
      publicUrl = ep;
      region = topology.objectStorage.region or "";
    };

  githubIssuer = "https://token.actions.githubusercontent.com";

  pushType =
    { config, ... }:
    {
      options = {
        repositories = mkOption {
          type = types.listOf (types.strMatching "[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+");
          default = [ ];
          example = [
            "acme/shop"
            "acme/shop-theme"
          ];
          description = "The repositories (`owner/name`) whose workflows may push. One of this and `ownerId`.";
        };
        ownerId = mkOption {
          type = types.nullOr types.ints.positive;
          default = null;
          example = 1234567;
          description = ''
            Every repository of the GitHub user or organisation with this numeric id (the
            token's `repository_owner_id`), for a client with an organisation of its own.
            An id, not a name: a name can be given up and taken by someone else. One of
            this and `repositories`.
          '';
        };
        refs = mkOption {
          type = types.nonEmptyListOf types.str;
          default = [ "refs/heads/main" ];
          description = "The refs (`ref` claim, glob patterns) a push may come from.";
        };
        events = mkOption {
          type = types.nonEmptyListOf (
            types.enum [
              "push"
              "schedule"
              "workflow_dispatch"
              "merge_group"
            ]
          );
          default = [ "push" ];
          description = ''
            The events (`event_name` claim) a push may come from. Never a pull request:
            what a pull request builds is not the project's until it is merged.
          '';
        };
        extraClaims = mkOption {
          type = types.attrsOf (types.listOf types.str);
          default = { };
          example = {
            job_workflow_ref = [ "Avunu/nix-devops/.github/workflows/*@refs/heads/main" ];
          };
          description = "More claims a token must carry, each one of the values given (glob patterns), on top of the ones above.";
        };
        pins = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Pin names (glob patterns) only these workflows, and the admin token, may create or move.";
        };
        audience = mkOption {
          type = types.str;
          description = "The audience a workflow asks its OIDC token for, this cache's alone.";
        };
        enable = mkOption {
          type = types.bool;
          readOnly = true;
          default = config.repositories != [ ] || config.ownerId != null;
          description = "Whether any workflow may push: `repositories` or `ownerId` is set.";
        };
      };
    };

  cacheType =
    hostname:
    { name, config, ... }:
    {
      options = {
        bucket = mkOption {
          type = types.strMatching "[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]";
          default = "${clusterSite.name}-cache-${name}";
          defaultText = lib.literalExpression ''"<site>-cache-<cache>"'';
          description = "The S3 bucket this cache's NARs are kept in, on topology.objectStorage's endpoint, its own: `avc cloud apply` makes it. Never two caches' (each one's GC would delete what the other's holds).";
        };
        keyName = mkOption {
          type = types.strMatching "[A-Za-z0-9._-]+";
          default = "${name}-1";
          description = "The signing key's name, as it appears in the signatures and in `trusted-public-keys`.";
        };
        priority = mkOption {
          type = types.ints.unsigned;
          default = 41;
          description = "The priority this cache advertises (lower is asked first). 41: after cache.nixos.org (40), which has most of a closure.";
        };
        retentionDays = mkOption {
          type = types.ints.positive;
          default = 30;
          description = "A closure pushed longer ago than this, and not pushed again since, is dropped, and what nothing else holds leaves the bucket.";
        };
        public = mkOption {
          type = types.bool;
          default = false;
          description = "Serve this cache at `https://<hostname>/<cache>` too, a fixed URL anyone can guess: for a public repository's. Its random path keeps working. Pushes still need a token its `push` rule takes.";
        };
        push = mkOption {
          type = types.submodule pushType;
          default = { };
          description = "Which GitHub Actions workflows may push to this cache. Unset, none may.";
        };
      };
      config.push.audience = lib.mkDefault (
        if hostname != null then "https://${hostname}/${name}" else "niks3-${name}"
      );
    };

  niks3Type = types.submodule (
    { config, ... }:
    {
      options = {
        hostname = mkOption {
          type = types.nullOr types.str;
          default = null;
          example = "cache.example.com";
          description = "The one hostname every cache is served at, on the app's tunnel, each under its own path. Null: the nodes' cache alone, on the mesh.";
        };
        caches = mkOption {
          type = types.attrsOf (types.submodule (cacheType config.hostname));
          default = { };
          description = "The caches, by name: one per client, one per layer repository, and the nodes' own.";
        };
        nodeCache = mkOption {
          type = types.nullOr types.str;
          default = if config.caches ? cluster then "cluster" else null;
          defaultText = lib.literalExpression ''"cluster" if there is a cache of that name, else null'';
          description = "The cache the nodes push their systems to and read from. Null: the nodes do neither.";
        };
        readRedirectTtl = mkOption {
          type = types.strMatching "[0-9]+[smh]";
          default = "1h";
          description = "How long the presigned URL a NAR read is redirected to stays good: anyone holding one can fetch that one object until then, without the path.";
        };
        s3 = mkOption {
          type = types.submodule {
            options = {
              endpoint = mkOption { type = types.str; };
              useSSL = mkOption { type = types.bool; };
              publicUrl = mkOption { type = types.str; };
              region = mkOption { type = types.str; };
            };
          };
          internal = true;
          default = s3Defaults;
          description = "Where the buckets are: topology.objectStorage, unless a test has another.";
        };
        oidcIssuer = mkOption {
          type = types.submodule {
            options = {
              issuer = mkOption { type = types.str; };
              jwksUrl = mkOption {
                type = types.nullOr types.str;
                default = null;
              };
              allowInsecure = mkOption {
                type = types.bool;
                default = false;
              };
            };
          };
          internal = true;
          default.issuer = githubIssuer;
          description = "Who signs the push tokens: GitHub Actions, unless a test has its own.";
        };
      };
    }
  );

  cacheNames = lib.attrNames g.caches;

  # ── the container ───────────────────────────────────────────────────────────
  guestModule =
    ga:
    let
      names = lib.sort lib.lessThan (lib.attrNames ga.caches);
      port = c: firstPort + lib.lists.findFirstIndex (x: x == c) 0 names;
      # Its user, group, database and role. Linux allows a user name 31 characters, so a
      # longer one is cut and ends in a hash of the whole, which keeps two caches apart.
      user =
        c:
        let
          full = "niks3-${c}";
        in
        if lib.stringLength full <= 31 then
          full
        else
          "${lib.substring 0 22 full}-${lib.substring 0 8 (builtins.hashString "sha256" full)}";

      oidcConfig =
        c: cc:
        pkgs.writeText "niks3-${c}-oidc.json" (
          builtins.toJSON (
            {
              providers.github = {
                inherit (ga.oidcIssuer) issuer;
                inherit (cc.push) audience;
                rules = [
                  (
                    {
                      bound_claims = {
                        ref = cc.push.refs;
                        event_name = cc.push.events;
                      }
                      // (
                        if cc.push.ownerId != null then
                          { repository_owner_id = [ (toString cc.push.ownerId) ]; }
                        else
                          { repository = cc.push.repositories; }
                      )
                      // cc.push.extraClaims;
                      scopes = [ "write" ];
                    }
                    // lib.optionalAttrs (cc.push.pins != [ ]) { inherit (cc.push) pins; }
                  )
                ];
              }
              // lib.optionalAttrs (ga.oidcIssuer.jwksUrl != null) { jwks_url = ga.oidcIssuer.jwksUrl; };
            }
            // lib.optionalAttrs ga.oidcIssuer.allowInsecure { allow_insecure = true; }
          )
        );

      serverArgs =
        c: cc:
        [
          "--db"
          "postgres://${user c}@/${user c}?host=/run/postgresql"
          "--http-addr"
          "127.0.0.1:${toString (port c)}"
          "--s3-endpoint"
          ga.s3.endpoint
          "--s3-bucket"
          cc.bucket
          "--s3-use-ssl=${lib.boolToString ga.s3.useSSL}"
          "--s3-public-url"
          ga.s3.publicUrl
          "--s3-access-key-path"
          "%d/s3-access-key"
          "--s3-secret-key-path"
          "%d/s3-secret-key"
          "--api-token-path"
          "%d/admin-token"
          "--sign-key-path"
          "%d/signing-key"
          "--cache-priority"
          (toString cc.priority)
          "--enable-read-proxy"
          "--read-redirect-ttl"
          ga.readRedirectTtl
        ]
        ++ lib.optionals (ga.s3.region != "") [
          "--s3-region"
          ga.s3.region
        ]
        ++ lib.optionals cc.push.enable [
          "--oidc-config"
          "${oidcConfig c cc}"
        ];

      # What works inside the container (systemd-nspawn): no device or kernel
      # namespacing of its own.
      hardening = {
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
        ];
        SystemCallArchitectures = "native";
      };

      credentials = c: [
        "s3-access-key:${inGuest c "s3-access-key"}"
        "s3-secret-key:${inGuest c "s3-secret-key"}"
        "admin-token:${inGuest c "admin"}"
        "signing-key:${inGuest c "signing"}"
      ];

      # Each cache's locations, from its path, for nginx to include. Written at start,
      # 0640 root:nginx, never in the store. A cache whose path is not there yet is left
      # out with a word in the journal, and the others are served.
      gatewayConfig = pkgs.writeShellScript "niks3-gateway-config" ''
        set -euo pipefail
        export PATH=${lib.makeBinPath [ pkgs.coreutils ]}
        install -d -m 0750 -o root -g nginx ${gatewayDir}
        tmp=$(mktemp -p ${gatewayDir})
        serve() { # path port
          cat >> "$tmp" <<EOF
        location = /$1/ { return 404; }
        location /$1/api/ {
          client_max_body_size 64m;
          proxy_pass http://127.0.0.1:$2/api/;
        }
        location /$1/ {
          limit_except GET HEAD { deny all; }
          proxy_pass http://127.0.0.1:$2/;
        }
        EOF
        }
        ${lib.concatMapStrings (c: ''
          ${lib.optionalString ga.caches.${c}.public "serve ${c} ${toString (port c)}"}
          if p=$(tr -d '\r\n' < ${inGuest c "path"} 2>/dev/null) && [[ "$p" =~ ^[0-9a-f]{32}$ ]]; then
            serve "$p" ${toString (port c)}
          else
            echo "niks3-gateway: no path for cache ${c} (${secretName c "path"}): not served under one" >&2
          fi
        '') names}
        chown root:nginx "$tmp"
        chmod 0640 "$tmp"
        mv "$tmp" ${gatewayDir}/caches.conf
      '';
    in
    {
      users.users = lib.listToAttrs (
        map (c: {
          name = user c;
          value = {
            isSystemUser = true;
            group = user c;
          };
        }) names
      );
      users.groups = lib.listToAttrs (
        map (c: {
          name = user c;
          value = { };
        }) names
      );

      # A database and a role per cache, each the cache's own user's, by peer auth.
      services.postgresql = {
        enable = true;
        ensureDatabases = map user names;
        ensureUsers = map (c: {
          name = user c;
          ensureDBOwnership = true;
        }) names;
      };

      systemd.services =
        lib.listToAttrs (
          lib.concatMap (
            c:
            let
              cc = ga.caches.${c};
            in
            [
              {
                name = "niks3-${c}";
                value = {
                  description = "niks3 binary cache ${c}";
                  wantedBy = [ "multi-user.target" ];
                  after = [
                    "network-online.target"
                    "postgresql.target"
                  ];
                  wants = [ "network-online.target" ];
                  requires = [ "postgresql.service" ];
                  # Its secrets are generated before the cache is served: until then, not
                  # a failure, nothing.
                  unitConfig.ConditionPathExists = map (w: inGuest c w) [
                    "signing"
                    "admin"
                    "s3-access-key"
                    "s3-secret-key"
                  ];
                  serviceConfig = hardening // {
                    ExecStart = "${lib.getExe' pkgs.niks3 "niks3-server"} ${lib.escapeShellArgs (serverArgs c cc)}";
                    User = user c;
                    Group = user c;
                    LoadCredential = credentials c;
                    Restart = "always";
                    RestartSec = 10;
                  };
                };
              }
              {
                name = "niks3-${c}-gc";
                value = {
                  description = "niks3 garbage collection, cache ${c}";
                  after = [ "niks3-${c}.service" ];
                  requires = [ "niks3-${c}.service" ];
                  serviceConfig = hardening // {
                    Type = "oneshot";
                    ExecStart = "${lib.getExe' pkgs.niks3 "niks3"} gc --server-url http://127.0.0.1:${toString (port c)} --auth-token-path %d/admin-token --older-than ${
                      toString (cc.retentionDays * 24)
                    }h";
                    User = user c;
                    Group = user c;
                    LoadCredential = [ "admin-token:${inGuest c "admin"}" ];
                  };
                };
              }
            ]
          ) names
        )
        // {
          niks3-gateway-config = {
            description = "The caches' paths, for nginx";
            before = [ "nginx.service" ];
            requiredBy = [ "nginx.service" ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = gatewayConfig;
            };
          };
        };

      systemd.timers = lib.listToAttrs (
        map (c: {
          name = "niks3-${c}-gc";
          value = {
            wantedBy = [ "timers.target" ];
            timerConfig = {
              OnCalendar = "daily";
              RandomizedDelaySec = "1h";
              Persistent = true;
            };
          };
        }) names
      );

      services.nginx = {
        enable = true;
        recommendedProxySettings = true;
        virtualHosts =
          lib.optionalAttrs (ga.hostname != null) {
            ${ga.hostname} = {
              listen = [ { addr = "unix:${socket}"; } ];
              default = true;
              locations."/".return = "404";
              # For alerting's probe of the tunnel: nginx answers, nothing else is told.
              locations."= /healthz".return = "200 ok";
              # Every URL here holds a path that is a credential: no access log.
              extraConfig = ''
                access_log off;
                include ${gatewayDir}/*.conf;
              '';
            };
          }
          // lib.optionalAttrs (ga.nodeCache != null) {
            # The nodes', on the container's fixed address, which only its node reaches.
            "niks3-mesh" = {
              listen = [
                {
                  addr = "0.0.0.0";
                  port = guestPort;
                }
              ];
              extraConfig = "access_log off;";
              locations."/api/" = {
                proxyPass = "http://127.0.0.1:${toString (port ga.nodeCache)}";
                extraConfig = "client_max_body_size 64m;";
              };
              locations."/" = {
                proxyPass = "http://127.0.0.1:${toString (port ga.nodeCache)}";
                extraConfig = ''
                  limit_except GET HEAD {
                    deny all;
                  }
                '';
              };
            };
          };
      };

      # br-app only, as the database kind does: not the bridged WAN interface.
      networking.firewall.interfaces.eth0.allowedTCPPorts = lib.optional (ga.nodeCache != null) guestPort;
    };

  # ── every node ──────────────────────────────────────────────────────────────
  local = "http://127.0.0.1:${toString net.cachePort}";
  textDir = "/var/lib/prometheus-node-exporter-text";
  pushMetric = "${textDir}/cache_push.prom";
  upMetric = "${textDir}/cache_up.prom";
  guestIp = n: net.appHostIp n app.network.hostOctet;

  haproxyConfig = ''
    global
      # Capped at warning: "no server available" is HAProxy's alert, and here it is
      # the ordinary state of a cluster whose cache is between two nodes.
      log stdout format short daemon notice warning
      maxconn 512

    defaults
      mode http
      log global
      option dontlognull
      timeout connect 5s
      timeout client 30m
      timeout server 30m
      timeout http-request 30s

    # Where Nix on this node asks. With the cache on no node, refuse the connection:
    # an HTTP error would be retried, a refusal turns the substituter off for a while.
    frontend cache_local
      bind 127.0.0.1:${toString net.cachePort}
      tcp-request connection reject if { nbsrv(cache_nodes) eq 0 }
      default_backend cache_nodes

    backend cache_nodes
      option httpchk
      http-check send meth GET uri /nix-cache-info ver HTTP/1.1 hdr Host cluster-cache
      http-check expect status 200
      default-server check inter 5s fall 2 rise 1
    ${lib.concatStringsSep "\n" (
      lib.mapAttrsToList (
        n: o: "  server ${n} ${net.meshIp topology o}:${toString net.cacheMeshPort}"
      ) topology.nodes
    )}

    # What this node passes on for the others, and for itself: the cache's address
    # here, where it is when it is one of this node's containers.
    frontend cache_mesh
      bind ${net.meshIp topology node}:${toString net.cacheMeshPort}
      default_backend cache_container

    backend cache_container
      server here ${guestIp node}:${toString guestPort}
  '';

  adminToken = gens.${secretName nodeCacheName "admin"}.files.token.path;
  signingPub = gens.${secretName nodeCacheName "signing"}.files."public";

  push = pkgs.writeShellApplication {
    name = "cluster-cache-push";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.findutils
      config.nix.package
      pkgs.niks3
    ];
    # With no argument, the system this node runs. Exits 0 whatever happens: who
    # calls it (a deploy, the CI agent) has nothing to wait for and nothing to undo.
    text = ''
      paths=("$@")
      [ "''${#paths[@]}" -gt 0 ] || paths=(/run/current-system)
      mkdir -p ${textDir}
      if [ ! -e ${pushMetric} ]; then
        printf 'cluster_cache_push_last_success_timestamp_seconds 0\n' > ${pushMetric}
      fi
      [ -r ${adminToken} ] || { echo "cluster-cache-push: no token: nothing pushed" >&2; exit 0; }
      work=$(mktemp -d)
      trap 'rm -rf "$work"' EXIT

      # The closure, less what agenix-rekey encrypted to a node: a store path that is
      # an age file, or a directory with one anywhere below it. niks3 pushes whole
      # closures, so what refers to one (the system, its /etc) is not pushed either;
      # what those refer to is pushed, each with its own closure. The node that needs
      # the rest has it from its own evaluation, and nobody else fetches it.
      secretLike() {
        local f
        if [ -f "$1" ]; then
          case "$1" in *.age) ;; *) return 1 ;; esac
          case "$(head -c 34 "$1" | tr -d '\0')" in
            age-encryption.org/* | "-----BEGIN AGE ENCRYPTED FILE-----") return 0 ;;
            *) return 1 ;;
          esac
        else
          while IFS= read -r -d "" f; do
            secretLike "$f" && return 0
          done < <(find "$1" -mindepth 1 -type f -name '*.age' -print0 2>/dev/null)
          return 1
        fi
      }
      nix-store --query --requisites "''${paths[@]}" | sort -u > "$work/closure" \
        || { echo "cluster-cache-push: no closure for ''${paths[*]}: nothing pushed" >&2; exit 0; }
      : > "$work/secret"
      while IFS= read -r p; do
        if secretLike "$p"; then
          echo "cluster-cache-push: not pushing $p: encrypted secrets" >&2
          printf '%s\n' "$p" >> "$work/secret"
        fi
      done < "$work/closure"
      if [ -s "$work/secret" ]; then
        # Whatever holds a secret, in this closure.
        xargs -r nix-store --query --referrers-closure < "$work/secret" | sort -u \
          | comm -12 - "$work/closure" > "$work/held"
        # The rest is what those refer to, and what was asked for, that holds none.
        { xargs -r nix-store --query --references < "$work/held"; printf '%s\n' "''${paths[@]}"; } \
          | xargs -r realpath -e | sort -u | comm -12 - "$work/closure" | comm -23 - "$work/held" > "$work/push"
      else
        printf '%s\n' "''${paths[@]}" | xargs -r realpath -e | sort -u > "$work/push"
      fi
      if [ ! -s "$work/push" ]; then
        echo "cluster-cache-push: nothing to push" >&2
        exit 0
      fi
      mapfile -t roots < "$work/push"
      if timeout 3h niks3 push --server-url ${local} --auth-token-path ${adminToken} "''${roots[@]}"; then
        printf 'cluster_cache_push_last_success_timestamp_seconds %s\n' "$(date +%s)" > ${pushMetric}.tmp
        mv ${pushMetric}.tmp ${pushMetric}
      else
        echo "cluster-cache-push: the push failed; the cache is an optimisation, so nothing else did" >&2
      fi
      exit 0
    '';
  };

  probe = pkgs.writeShellScript "cluster-cache-probe" ''
    export PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.curl
      ]
    }
    up=0
    curl -fsS --max-time 5 -o /dev/null ${local}/nix-cache-info && up=1
    mkdir -p ${textDir}
    printf 'cluster_cache_up %s\n' "$up" > ${upMetric}.tmp
    mv ${upMetric}.tmp ${upMetric}
  '';

  # A cache's secrets. Every node holds them, as it holds every app's: the app may
  # start on any of them.
  generatorsFor = c: cc: {
    # The signing key: the secret half for the server, the public half in the
    # repository, where a project's flake and the nodes' nix.conf trust it.
    ${secretName c "signing"} = {
      share = true;
      files.secret = { };
      files."public".secret = false;
      runtimeInputs = [ pkgs.nix ];
      script = ''
        nix --extra-experimental-features nix-command key generate-secret \
          --key-name ${lib.escapeShellArg cc.keyName} > "$out/secret"
        nix --extra-experimental-features nix-command key convert-secret-to-public \
          < "$out/secret" > "$out/public"
      '';
    };
    # niks3's static token: admin, GC and pins included. The container's GC uses it,
    # and the nodes the node cache's. It never leaves the cluster.
    ${secretName c "admin"} = {
      share = true;
      files.token = { };
      runtimeInputs = [ pkgs.openssl ];
      script = ''
        openssl rand -hex 32 | tr -d '\n' > "$out/token"
      '';
    };
    # The path the cache is served under: 128 random bits, the read credential. It is
    # also in every flake that uses the cache. Rotating it changes the URL. A `public`
    # cache has one as well, for the flakes that named it before it was public.
    ${secretName c "path"} = {
      share = true;
      files.path = { };
      runtimeInputs = [ pkgs.openssl ];
      script = ''
        openssl rand -hex 16 | tr -d '\n' > "$out/path"
      '';
    };
    # The bucket's own key pair, which `avc cloud apply` writes (lib/cloud.nix), or
    # the operator types where OpenTofu is not used.
    ${secretName c "s3"} = {
      share = true;
      prompts."access-key" = {
        description = "Binary cache ${c}: its bucket's S3 access key";
        persist = true;
      };
      prompts."secret-key" = {
        description = "Binary cache ${c}: its bucket's S3 secret key";
        type = "hidden";
        persist = true;
      };
    };
  };

  identityClaims = [
    "repository"
    "repository_owner_id"
  ];
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        let
          ga = config.niks3;
          exposed = ga.hostname != null && config.tunnel.id != "";
        in
        {
          # The removed Attic kind: a site that still declares one is told what replaced it.
          options.attic = mkOption {
            type = types.unspecified;
            default = null;
            visible = false;
            description = "Removed: the Attic kind. See `niks3`.";
          };

          options.niks3 = mkOption {
            type = types.nullOr niks3Type;
            default = null;
            description = "The site's binary caches, one niks3 server each, at one hostname (modules/kinds/niks3.nix).";
          };

          config = lib.mkIf (config.niks3 != null) {
            tier = lib.mkDefault "monolith";
            resources = {
              cpu = lib.mkDefault 1000;
              memoryMB = lib.mkDefault 1024;
            };
            # The fixed address the nodes reach the node cache at, on whichever node.
            network.hostOctet = lib.mkIf (ga.nodeCache != null) (lib.mkDefault 9);
            # The databases. The NARs are in the buckets.
            localState."/var/lib/postgresql" = "/state/clients/${name}/postgresql";
            secrets = lib.mkMerge (
              lib.mapAttrsToList (c: _: {
                ${secretName c "signing"} = {
                  generator = secretName c "signing";
                  file = "secret";
                };
                ${secretName c "admin"} = {
                  generator = secretName c "admin";
                  file = "token";
                };
                ${secretName c "path"} = {
                  generator = secretName c "path";
                  file = "path";
                };
                ${secretName c "s3-access-key"} = {
                  generator = secretName c "s3";
                  file = "access-key";
                };
                ${secretName c "s3-secret-key"} = {
                  generator = secretName c "s3";
                  file = "secret-key";
                };
              }) ga.caches
            );
            # Conditions on the leaves, not on `tunnel` (see kinds/odoo.nix).
            tunnel = {
              ingress = lib.mkIf exposed { ${ga.hostname} = "unix:${socket}"; };
              socketGroups = lib.mkIf exposed [ "nginx" ];
              probePath = lib.mkDefault "/healthz";
            };
            backup = {
              # The buckets are the caches, and a cache is refilled by pushing. The
              # databases are dumped, each, like any app's.
              engine = "postgresql";
            };
            module = guestModule ga;
          };
        }
      )
    );
  };

  # What the nodes use: the node cache's key, and what pushes to it.
  options.cluster.cache = {
    publicKey = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "The key the nodes' cache signs with, as Nix trusts it. Null with no node cache, or until its signing var exists: the nodes then do not ask the cache at all.";
    };
    pushCommand = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "What pushes store paths to the nodes' cache from this node, for whatever else builds (modules/ci-agent.nix). Null with no node cache.";
    };
  };

  config = lib.mkMerge [
    {
      assertions = lib.mapAttrsToList (n: a: {
        assertion = (a.attic or null) == null;
        message = "clusterApps.${n}: the `attic` kind was removed. Serve the nodes' cache from a `niks3` app instead (docs, \"Project caches\"): `niks3.caches.cluster = { };`, then `avc cloud apply` and `avc secrets provision`. Its old secrets (cache-token, cache-push, cache-signing, cache-s3) and its bucket can go once nothing needs them.";
      }) hostApps;
    }
    (lib.mkIf enabled (
      lib.mkMerge [
        {
          assertions = [
            {
              assertion = lib.length (lib.attrNames apps) == 1;
              message = "clusterApps: ${lib.concatStringsSep ", " (lib.attrNames apps)} are all `niks3`; a site has one, which serves every cache at one hostname.";
            }
            {
              assertion = g.caches != { };
              message = "clusterApps.${appName}: niks3.caches is empty.";
            }
            {
              assertion = g.nodeCache == null || g.caches ? ${g.nodeCache};
              message = "clusterApps.${appName}: niks3.nodeCache `${toString g.nodeCache}` is not one of niks3.caches.";
            }
            {
              assertion =
                let
                  buckets = lib.mapAttrsToList (_: cc: cc.bucket) g.caches;
                in
                lib.length buckets == lib.length (lib.unique buckets);
              message = "clusterApps.${appName}: two niks3 caches name the same bucket; each one's GC would delete what the other holds.";
            }
            {
              assertion = g.nodeCache == null || !(g.caches.${g.nodeCache}.public or false);
              message = "clusterApps.${appName}: niks3.caches.${toString g.nodeCache} is the nodes' cache, which holds their systems: it cannot be `public`.";
            }
            {
              assertion = lib.all (c: builtins.match "[a-z0-9][a-z0-9-]*" c != null) (
                lib.attrNames (lib.filterAttrs (_: cc: cc.public) g.caches)
              );
              message = "clusterApps.${appName}: a public niks3 cache's name is its URL: lower case letters, digits and hyphens.";
            }
            {
              assertion = lib.length cacheNames <= 200;
              message = "clusterApps.${appName}: more than 200 niks3 caches in one app.";
            }
          ]
          ++ lib.concatLists (
            lib.mapAttrsToList (
              c: cc:
              let
                p = cc.push;
                where = "clusterApps.${appName}: niks3.caches.${c}.push";
                wild = v: v == "*" || v == "**" || v == "*/*";
              in
              [
                {
                  assertion = !(p.repositories != [ ] && p.ownerId != null);
                  message = "${where}: `repositories` and `ownerId` both; give one.";
                }
                {
                  assertion = !(lib.any wild (p.refs ++ lib.concatLists (lib.attrValues p.extraClaims)));
                  message = "${where}: a claim matches anything (`*`). Name the refs, and the values, a push may come from.";
                }
                {
                  assertion =
                    !(lib.any (k: lib.elem k identityClaims) (lib.attrNames p.extraClaims))
                    && !(p.extraClaims ? ref)
                    && !(p.extraClaims ? event_name);
                  message = "${where}.extraClaims: binds a claim the rule already binds (repository, repository_owner_id, ref, event_name).";
                }
                {
                  assertion = lib.all (s: s != "" && !(lib.hasPrefix "/" s)) p.refs;
                  message = "${where}.refs: give full refs, like refs/heads/main.";
                }
              ]
            ) g.caches
          );

          warnings =
            lib.optional (g.hostname != null && app.tunnel.id == "")
              "clusterApps.${appName}: niks3.hostname ${g.hostname} is set but the app has no tunnel.id: the caches are not reachable from outside until `avc cloud apply` makes the tunnel.";

          cluster.secrets.generators = lib.mkMerge (lib.mapAttrsToList generatorsFor g.caches);
        }

        (lib.mkIf (nodeCacheName != null) {
          cluster.mesh.extraPorts = [ net.cacheMeshPort ];
          cluster.cache = {
            publicKey = lib.mkDefault (
              if signingPub.exists then lib.removeSuffix "\n" signingPub.value else null
            );
            pushCommand = lib.getExe push;
          };

          environment.systemPackages = [
            push
            pkgs.niks3
          ];

          # Asked first only for what it has: `fallback` builds what a substituter promised
          # and then failed to deliver, and a short connect timeout keeps a cache that is
          # away from costing more than a moment.
          nix.settings = lib.mkIf (config.cluster.cache.publicKey != null) {
            extra-substituters = [ local ];
            extra-trusted-public-keys = [ config.cluster.cache.publicKey ];
            fallback = true;
            connect-timeout = lib.mkDefault 5;
          };

          services.haproxy = {
            enable = true;
            config = haproxyConfig;
          };
          systemd.services.haproxy = net.meshBoundUnit;

          systemd.services.cluster-cache-push = {
            description = "Push this node's system closure to the nodes' binary cache";
            after = [
              "haproxy.service"
              "nix-daemon.socket"
            ];
            serviceConfig = {
              Type = "oneshot";
              ExecStart = lib.getExe push;
              Nice = 10;
              IOSchedulingClass = "idle";
            };
          };
          # A switch moves the system profile; a boot into a generation does not, so the
          # timer covers that, and whatever a failed push left out.
          systemd.paths.cluster-cache-push = {
            wantedBy = [ "paths.target" ];
            pathConfig.PathChanged = "/nix/var/nix/profiles/system";
          };
          systemd.timers.cluster-cache-push = {
            wantedBy = [ "timers.target" ];
            timerConfig = {
              OnBootSec = "15min";
              OnUnitActiveSec = "1d";
              RandomizedDelaySec = "30min";
            };
          };

          systemd.services.cluster-cache-probe = {
            description = "Whether this node reaches the nodes' binary cache";
            after = [ "haproxy.service" ];
            serviceConfig = {
              Type = "oneshot";
              ExecStart = probe;
            };
          };
          systemd.timers.cluster-cache-probe = {
            wantedBy = [ "timers.target" ];
            timerConfig = {
              OnBootSec = "2min";
              OnUnitActiveSec = "1min";
            };
          };
        })
      ]
    ))
  ];
}
