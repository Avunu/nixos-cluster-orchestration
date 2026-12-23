# modules/kinds/samba-dc.nix — clusterApps.<name>.sambaDc: the directory, a Samba Active
# Directory domain controller, with authentik in front of it for web sign-in.
#
#   sambaDc = { realm; netbiosName; hostName; privateIp4; upnSuffix; server; pkinit; authentik; };
#
# With the generic tunnel.id and resources beside it, as any app. The app is one
# container, on whichever node Nomad picks, with its state following it
# (modules/app-state.nix). Both halves come from Avunu/samba-nix, as NixOS
# modules: the DC is `services.samba-dc.server`, and authentik is nix-community's
# `services.authentik` wired to it by `nixosModules.authentik`. Nothing runs from an
# image, so a deploy is an upgrade like any other app's, and the container needs no
# capability beyond nspawn's own.
#
# ── what clients reach, and how ─────────────────────────────────────────────
# Kerberos (88) and LDAPS (636), not over the internet: nothing reaches a container
# inbound (docs/architecture.md, "Ingress"). The DC's address is a private one,
# privateIp4 from topology.privateServices, on a dummy interface inside the
# container, and Samba binds to it alone. Cloudflare routes it to the app's tunnel
# (WARP private network, lib/cloud.nix):
#   cloudflared tunnel route ip add <privateIp4>/32 <tunnel id>
# cloudflared then connects to it from inside the container, over lo, so the
# container's firewall opens nothing. WARP clients resolve the DC's name
# (<hostName>.<realm in lower case>) to privateIp4 through a Gateway DNS override.
#
# LDAPS is served with a certificate from the cluster's own CA for this app
# (<app>-tls, made once by its generator: the CA for 20 years, the DC's certificate
# for 10). Clients trust ca.pem, which is public:
#   agenix view secrets/shared/<app>-tls/ca.pem.age
#
# ── authentik ───────────────────────────────────────────────────────────────
# authentik.enable adds authentik to the same container, at authentik.hostname on the
# app's tunnel (not behind Cloudflare Access: apps call it back). It syncs the DC's
# declared users and groups over LDAPS, signs users in with Kerberos (SPNEGO, with a
# ticket from the DC: a WARP client), a passkey, or a password for its own accounts,
# and is the OpenID Connect provider for every app that names this one in
# `oidc.idp`: the client id is that app's name, its secret <app>-oidc-<client>/secret.
# Groups come in the profile scope. Its own administrator is `akadmin`, password in
#   agenix view secrets/shared/<app>-authentik/admin-password.age
#
# ── users ───────────────────────────────────────────────────────────────────
# `server` is the rest of services.samba-dc.server, merged in as it is: users,
# groups, passwordPolicy, joinRight, logLevel. The DC's own reconciler makes the
# directory match it on every start. Without pkinit, a declared user gets no
# password from it: set one with
#   nixos-container run <app> -- samba-tool user setpassword <login>
# upnSuffix (an email domain) makes each user's sign-in name <login>@<upnSuffix>, in
# the directory, on a card and in authentik, while the realm stays the realm.
#
# ── smart cards ─────────────────────────────────────────────────────────────
# pkinit.enable signs every declared user in with a YubiKey, and with nothing else:
# no user has a password. pkinit.cards names each user's card by its serial number,
# and every declared user needs one. The app has a CA of its own for the cards
# (<app>-pkinit-ca, RSA-4096, 20 years; its key never leaves the operators' secrets)
# and a KDC certificate from it (<app>-pkinit-kdc, 10 years). A card's certificate,
# <app>-card-<login>, is public, and is made by
#   avc idp enrol <app> <login>
# on the operator's machine with the card plugged in: the key is generated on the
# card, in slot 9a, RSA-4096, and the CA signs it only after Yubico's attestation
# proves that (modules/kinds/samba-dc/pki.py). A lost card is the same command
# with the new card's serial in pkinit.cards: the old certificate no longer maps to
# the user the moment the new one deploys. Until a new card is there,
# server.users.<login>.disabled = true shuts the user out.
# Machines trust ca.pem, which is public, as the KDC's anchor and the cards' CA:
#   secrets/shared/<app>-pkinit-ca/ca.pem
#
# ── first start ─────────────────────────────────────────────────────────────
# Provisioning takes under a minute, authentik's first migrations a few more.
# The Administrator password is <app>/admin-password; it is read at provision only,
# so a password changed in the directory afterwards is not reflected there.
#   nixos-container run <app> -- journalctl -fu samba-dc -u samba-dc-provision
{
  config,
  lib,
  pkgs,
  topology,
  clusterLib,
  inputs,
  ...
}:
let
  inherit (lib) mkOption types;
  net = clusterLib.net;

  hostApps = config.clusterApps;

  # Every DC, seen as the flat instance the functions below take: its sambaDc
  # namespace plus the generic fields they need, and authentik's OpenID Connect
  # clients: every app that signs in through it (clusterApps.<app>.oidc.idp = <this
  # app>), whose client id is that app's name.
  instances = lib.mapAttrs instanceOf (lib.filterAttrs (_: a: a.sambaDc != null) hostApps);
  instanceOf =
    name: a:
    a.sambaDc
    // {
      tunnelId = a.tunnel.id;
      fqdn = "${a.sambaDc.hostName}.${lib.toLower a.sambaDc.realm}";
      oidcClients = lib.mapAttrs (_: c: c.oidc) (
        lib.filterAttrs (_: c: c.oidc != null && c.oidc.idp == name) hostApps
      );
      # The name each card's certificate carries, as samba-nix requires it.
      upnOf =
        login: "${login}@${if a.sambaDc.upnSuffix != null then a.sambaDc.upnSuffix else a.sambaDc.realm}";
    };

  # The smart-card PKI (modules/kinds/samba-dc/pki.py), as the generators run it on the
  # operator's machine.
  pkiPython = pkgs.python3.withPackages (ps: [ ps.cryptography ]);
  # By its full path: under -I, Python ignores PATH, so started as `python3` it cannot
  # find its own environment and runs as the bare interpreter, without cryptography.
  pki = "${pkiPython}/bin/python3 -I ${./samba-dc/pki.py}";
  caGen = name: "${name}-pkinit-ca";
  kdcGen = name: "${name}-pkinit-kdc";
  cardGen = name: login: "${name}-card-${login}";
  # Inside the container, outside the Nix store as samba-nix requires; rewritten on
  # every start (pkinitInstall).
  pkiDir = "/run/samba-dc-pkinit";
  # A public file of a generator (the certificates), or null before it is made.
  publicFile =
    gen: file:
    let
      f = config.cluster.secrets.generators.${gen}.files.${file};
    in
    # Copied on its own, so the container depends on that one file and not on the
    # whole of the site's source.
    if f.exists then
      builtins.path {
        path = f.source;
        name = "${gen}-${file}";
      }
    else
      null;

  # clusterApps.<app>.oidc: this app signs its users in through <idp>'s authentik.
  # Its client secret is <idp>-oidc-<app>/secret, for the app to mount; authentik
  # reads the same file.
  oidcType = types.submodule {
    options = {
      idp = mkOption {
        type = types.str;
        description = "The sambaDc app (with authentik.enable) that signs this app's users in.";
      };
      name = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "The application's name in authentik. null = the app's name.";
      };
      redirectUris = mkOption {
        type = types.listOf types.str;
        description = "The redirect URIs the app may use, compared exactly.";
      };
      allowGroups = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "staff" ];
        description = ''
          The directory groups (the IdP's sambaDc.server.groups) whose members may use
          the app: authentik refuses anyone else, before the app hears of them. Empty =
          every user authentik signs in.
        '';
      };
    };
  };

  stateDir = "/var/lib/samba";
  # samba-tool's offline backups, beside the state rather than in it: each tars the
  # state directory.
  backupDir = "/var/lib/samba-dc-backup";
  authentikPort = 9000;
  metricsDir = "/var/lib/prometheus-node-exporter-text";
  secretsDir = "/run/secrets";

  instanceType = types.submodule {
    options = {
      realm = mkOption {
        type = types.strMatching "[A-Z0-9-]+(\\.[A-Z0-9-]+)+";
        example = "AD.EXAMPLE.COM";
        description = "The Kerberos realm, in upper case; its lower case is the domain's DNS name. Fixed at provision.";
      };
      netbiosName = mkOption {
        type = types.strMatching "[A-Z0-9-]{1,15}";
        example = "EXAMPLE";
        description = "The NetBIOS domain name. Fixed at provision.";
      };
      hostName = mkOption {
        type = types.strMatching "[a-z0-9-]{1,15}";
        default = "dc1";
        description = "The DC's host name: its DNS name is <hostName>.<realm in lower case>. Fixed at provision.";
      };
      privateIp4 = mkOption {
        type = types.str;
        example = "10.21.0.10";
        description = ''
          The DC's address, from topology.privateServices: on a dummy interface
          inside the container, routed to WARP clients through the app's tunnel.
        '';
      };
      upnSuffix = mkOption {
        type = types.nullOr (
          types.strMatching "[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"
        );
        default = null;
        example = "example.com";
        description = ''
          The users' sign-in domain, usually the one their email addresses are at: each
          user is <login>@<upnSuffix> in the directory, on their card and in authentik,
          and the realm stays the realm. null: <login>@<realm>.
        '';
      };
      pkinit = {
        enable = lib.mkEnableOption "smart-card sign-in: every declared user signs in with a YubiKey (PKINIT), and no user has a password";
        cards = mkOption {
          type = types.attrsOf types.ints.positive;
          default = { };
          example = {
            alice = 12345678;
          };
          description = ''
            Each declared user's YubiKey, by its serial number (`ykman list --serials`).
            Every declared user needs one. A card's certificate is made by
            `avc idp enrol <app> <login>`, and only for a key that card attests it
            generated, in slot 9a.
          '';
        };
        cardDays = mkOption {
          type = types.ints.between 1 3650;
          default = 1825;
          description = "How long a card's certificate is valid. Renew with `avc idp enrol <app> <login> --renew`, which keeps the card's key.";
        };
      };
      server = mkOption {
        type = types.attrsOf types.anything;
        default = { };
        example = lib.literalExpression ''
          {
            groups.staff = { gidNumber = 10100; members = [ "alice" ]; };
            users.alice = { mail = "alice@example.com"; uidNumber = 10001; gidNumber = 10100; };
            joinRight.groups = [ "staff" ];
          }
        '';
        description = ''
          More of services.samba-dc.server (Avunu/samba-nix's docs/options.md),
          merged into the container's: users, groups, passwordPolicy, joinRight,
          logLevel. The domain, address, TLS, PKINIT and secrets are this kind's.
        '';
      };
      authentik = {
        enable = lib.mkEnableOption "authentik in the same container: web sign-in over the directory, and the OpenID Connect provider for apps";
        hostname = mkOption {
          type = types.str;
          example = "auth.example.com";
          description = "Where authentik is served, on the app's tunnel. Browsers ask the DC for a ticket to HTTP/<hostname>.";
        };
      };
    };
  };

  # ── the container's side ───────────────────────────────────────────────────
  # The DC's certificate files, from the app's secrets, where Samba reads them.
  # Before every start: the provisioning leaves private/ alone, and a new
  # certificate arrives with a container restart.
  tlsInstall = pkgs.writeShellScript "samba-dc-tls-install" ''
    set -eu
    d=${stateDir}/private/tls
    ${pkgs.coreutils}/bin/install -d -m 0700 ${stateDir}/private
    ${pkgs.coreutils}/bin/install -d -m 0755 "$d"
    ${pkgs.coreutils}/bin/install -m 0644 ${secretsDir}/samba-dc-tls-ca "$d/ca.pem"
    ${pkgs.coreutils}/bin/install -m 0644 ${secretsDir}/samba-dc-tls-cert "$d/cert.pem"
    ${pkgs.coreutils}/bin/install -m 0600 ${secretsDir}/samba-dc-tls-key "$d/key.pem"
  '';

  # The PKINIT files, from the app's mounts, where the DC reads them: the key 0600 as
  # samba-nix requires. Before every start, as the TLS files are.
  pkinitInstall =
    inst:
    pkgs.writeShellScript "samba-dc-pkinit-install" ''
      set -eu
      d=${pkiDir}
      ${pkgs.coreutils}/bin/install -d -m 0755 "$d" "$d/users"
      ${pkgs.coreutils}/bin/install -m 0644 ${secretsDir}/samba-dc-pkinit-ca "$d/ca.pem"
      ${pkgs.coreutils}/bin/install -m 0644 ${secretsDir}/samba-dc-pkinit-kdc-cert "$d/kdc-cert.pem"
      ${pkgs.coreutils}/bin/install -m 0600 ${secretsDir}/samba-dc-pkinit-kdc-key "$d/kdc-key.pem"
      ${lib.concatMapStrings (login: ''
        ${pkgs.coreutils}/bin/install -m 0644 ${secretsDir}/samba-dc-card-${login} "$d/users/${login}.pem"
      '') (lib.attrNames inst.pkinit.cards)}
    '';

  prefixLen = net.cidrPrefix topology.privateServices;

  guestModule = name: inst: {
    imports = [
      inputs.samba-nix.nixosModules.server
    ]
    ++ lib.optionals inst.authentik.enable [
      inputs.samba-nix.nixosModules.authentik
      inputs.authentik-nix.nixosModules.default
    ];

    # The DC's address: a dummy link, so it exists whatever eth0 does and can never
    # be reached from the segments the container's real links are on.
    systemd.network.netdevs."30-dc0".netdevConfig = {
      Name = "dc0";
      Kind = "dummy";
    };
    systemd.network.networks."30-dc0" = {
      matchConfig.Name = "dc0";
      # The pool's prefix, as an address of its own network would be refused.
      address = [ "${inst.privateIp4}/${toString prefixLen}" ];
      linkConfig.RequiredForOnline = "no";
    };
    networking.hosts.${inst.privateIp4} = [ inst.fqdn ];

    services.samba-dc.server = lib.mkMerge [
      inst.server
      {
        enable = true;
        domain = {
          inherit (inst) realm netbiosName;
        }
        // lib.optionalAttrs (inst.upnSuffix != null) { inherit (inst) upnSuffix; };
        inherit (inst) hostName;
        hostIp = inst.privateIp4;
        adminPasswordFile = "${secretsDir}/samba-dc-admin-password";
        inherit stateDir;
        authentik = lib.mkIf inst.authentik.enable {
          enable = true;
          hostName = inst.authentik.hostname;
          bindPasswordFile = "${secretsDir}/samba-dc-authentik-bind-password";
        };
      }
      (lib.mkIf inst.pkinit.enable {
        pkinit = {
          enable = true;
          caFile = "${pkiDir}/ca.pem";
          kdcCertificate = "${pkiDir}/kdc-cert.pem";
          kdcKey = "${pkiDir}/kdc-key.pem";
        };
        users = lib.mapAttrs (login: _: {
          certificateFile = "${pkiDir}/users/${login}.pem";
        }) inst.pkinit.cards;
      })
    ];

    systemd.services.samba-dc-pkinit-install = lib.mkIf inst.pkinit.enable {
      description = "Install the DC's PKINIT files from the app's mounts";
      before = [ "samba-dc.service" ];
      requiredBy = [ "samba-dc.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = pkinitInstall inst;
      };
    };

    systemd.services.samba-dc-tls-install = {
      description = "Install the DC's certificate from the app's secrets";
      after = [ "samba-dc-provision.service" ];
      before = [ "samba-dc.service" ];
      requiredBy = [ "samba-dc.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = tlsInstall;
      };
    };
    # The last start's LDAP sockets, which the persistent state directory keeps. samba-nix's
    # configure step takes one that exists for a DC that serves: it "connects" to the dead
    # socket before Samba replaces it, and fails on its first search, and the reconciler
    # with it. So every start but the domain's first left the directory as it was.
    systemd.services.samba-dc.serviceConfig.ExecStartPre = lib.mkBefore [
      "${pkgs.coreutils}/bin/rm -f ${stateDir}/private/ldapi ${stateDir}/private/ldap_priv/ldapi"
    ];
    # The backups' directory, outside the state they tar.
    systemd.tmpfiles.rules = [ "d ${backupDir} 0700 root root -" ];
    # The health check's probe of authentik (lib/alert-rules.nix SambaDC*).
    environment.systemPackages = lib.optional inst.authentik.enable pkgs.curl;
  };

  # authentik on the same host, reading the DC over LDAPS by its name, which the
  # certificate carries, and checking it against the app's CA.
  authentikModule = name: inst: {
    services.authentik = {
      enable = true;
      # AUTHENTIK_SECRET_KEY, and akadmin's password and an API token for its first
      # start (<app>-authentik/env).
      environmentFile = "${secretsDir}/authentik-env";
      settings = {
        disable_startup_analytics = true;
        disable_update_check = true;
        error_reporting.enabled = false;
        # Loopback only: cloudflared is the one client. Lists, as authentik reads them.
        listen = {
          http = [ "127.0.0.1:${toString authentikPort}" ];
          https = [ "127.0.0.1:9443" ];
          metrics = [ "127.0.0.1:9300" ];
        };
      };
    };
    # A user of its own, not authentik-nix's DynamicUser: systemd keeps a dynamic user's
    # state under /var/lib/private and moves /var/lib/authentik there, which is a mount
    # here (localState) and cannot be moved ("Device or resource busy"). systemd gives the
    # directory to this user at the start, whatever its uid was on the node before.
    users.users.authentik = {
      isSystemUser = true;
      group = "authentik";
      description = "authentik";
    };
    users.groups.authentik = { };
    systemd.services = lib.genAttrs [ "authentik" "authentik-migrate" "authentik-worker" ] (_: {
      serviceConfig = {
        DynamicUser = lib.mkForce false;
        # What DynamicUser implies, kept.
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = "read-only";
        ProtectSystem = "strict";
        RemoveIPC = true;
        RestrictSUIDSGID = true;
      };
    });
    services.samba-dc.authentik = {
      ldap = {
        caFile = "${secretsDir}/samba-dc-tls-ca";
        uri = "ldaps://${inst.fqdn}";
      };
      oidcApplications = lib.mapAttrs (id: c: {
        inherit (c) name redirectUris allowGroups;
        secretFile = "${secretsDir}/authentik-oidc-${id}";
      }) inst.oidcClients;
    };
  };

  # ── the host's side ────────────────────────────────────────────────────────
  # samba-tool's offline backup reads the databases under their own locks, with
  # the DC running. Only the newest is kept: each is complete, and restic keeps
  # history.
  preCommand = ''
    /run/current-system/sw/bin/samba-tool domain backup offline --targetdir=${backupDir}
    ls -1t ${backupDir}/samba-backup-*.tar.bz2 | tail -n +2 | xargs -r rm -f
  '';

  appFor = name: inst: {
    tier = "monolith";
    resources = {
      cpu = lib.mkDefault 2000;
      memoryMB = lib.mkDefault (if inst.authentik.enable then 4096 else 1024);
    };
    localState = {
      ${stateDir} = "/state/clients/${name}/samba";
      ${backupDir} = "/state/clients/${name}/samba-backup";
    }
    // lib.optionalAttrs inst.authentik.enable {
      "/var/lib/postgresql" = "/state/clients/${name}/postgresql";
      "/var/lib/authentik" = "/state/clients/${name}/authentik";
    };
    secrets = {
      samba-dc-admin-password = {
        generator = name;
        file = "admin-password";
      };
      samba-dc-tls-ca = {
        generator = "${name}-tls";
        file = "ca.pem";
      };
      samba-dc-tls-cert = {
        generator = "${name}-tls";
        file = "cert.pem";
      };
      samba-dc-tls-key = {
        generator = "${name}-tls";
        file = "key.pem";
      };
    }
    // lib.optionalAttrs inst.authentik.enable (
      {
        authentik-env = {
          generator = "${name}-authentik";
          file = "env";
        };
        samba-dc-authentik-bind-password = {
          generator = "${name}-authentik";
          file = "bind-password";
        };
      }
      // lib.mapAttrs' (
        id: _:
        lib.nameValuePair "authentik-oidc-${id}" {
          generator = "${name}-oidc-${id}";
          file = "secret";
        }
      ) inst.oidcClients
    )
    // lib.optionalAttrs inst.pkinit.enable {
      samba-dc-pkinit-kdc-key = {
        generator = kdcGen name;
        file = "kdc-key.pem";
      };
    };
    # The certificates are public files, committed in the clear: each is mounted where
    # a secret would be, from the site's source. One not made yet is not mounted, and
    # the assertion below names the command that makes it.
    extraBindMounts = lib.mkIf inst.pkinit.enable (
      lib.filterAttrs (_: m: m != null) (
        lib.mapAttrs'
          (guest: f: {
            name = "${secretsDir}/${guest}";
            value =
              let
                src = publicFile f.gen f.file;
              in
              if src == null then
                null
              else
                {
                  hostPath = "${src}";
                  isReadOnly = true;
                };
          })
          (
            {
              samba-dc-pkinit-ca = {
                gen = caGen name;
                file = "ca.pem";
              };
              samba-dc-pkinit-kdc-cert = {
                gen = kdcGen name;
                file = "kdc-cert.pem";
              };
            }
            // lib.mapAttrs' (
              login: _:
              lib.nameValuePair "samba-dc-card-${login}" {
                gen = cardGen name login;
                file = "cert.pem";
              }
            ) inst.pkinit.cards
          )
      )
    );
    # The condition is on the leaf, not on `tunnel`: on the whole option it would
    # need tunnel.id to decide tunnel.id.
    tunnel.ingress = lib.mkIf (inst.tunnelId != "" && inst.authentik.enable) {
      ${inst.authentik.hostname} = "http://127.0.0.1:${toString authentikPort}";
    };
    backup = {
      # authentik's database is dumped; the DC's state is read from a snapshot,
      # with samba-tool's own backup in it.
      engine = if inst.authentik.enable then "postgresql" else "none";
      localSnapshot = true;
      appUnits = [
        "samba-dc.service"
      ]
      ++ lib.optionals inst.authentik.enable [
        "authentik.service"
        "authentik-worker.service"
      ];
      inherit preCommand;
      verifyCommand = ''
        d="$ROOT${stateDir}"
        test -s "$d/private/sam.ldb"
        test -s "$d/samba-dc-identity.json"
        b=$(ls -1t "$ROOT${backupDir}"/samba-backup-*.tar.bz2 | head -1)
        ${pkgs.gnutar}/bin/tar -t --use-compress-program=${pkgs.bzip2}/bin/bzip2 -f "$b" | grep 'sam\.ldb$' > /dev/null  # grep -q would cut tar off: pipefail
      '';
    };
    module = {
      imports = [
        (guestModule name inst)
      ]
      ++ lib.optional inst.authentik.enable (authentikModule name inst);
    };
  };

  # Every node has the health check, and each acts on the DCs whose container runs
  # there. A node that does not run one still reports it, as not up:
  # lib/alert-rules.nix takes the best any node says of an app.
  withAuthentik = lib.filterAttrs (_: i: i.authentik.enable) instances;

  # Reports through metrics only (lib/alert-rules.nix SambaDC*): a failing unit as
  # well would page twice for one outage.
  healthScript = pkgs.writeShellScript "cluster-samba-dc-health" ''
    set -uo pipefail
    export PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.gnugrep
        pkgs.systemd
      ]
    }:/run/current-system/sw/bin
    declare -A AUTHENTIK=(${
      lib.concatStringsSep " " (
        lib.mapAttrsToList (n: i: "[${n}]=${if i.authentik.enable then "1" else "0"}") instances
      )
    })
    for APP in "$@"; do
      up=0 ak=0
      # A unit of the guest's systemd: see in_guest_unit in backup-core.nix.
      g() {
        local c=$1; shift
        # systemd resolves a unit's command on its own fixed search path, not
        # on the PATH given to the unit: 203/EXEC for a bare name.
        [[ "$c" == /* ]] || c=/run/current-system/sw/bin/$c
        systemd-run -M "$APP" --pipe --wait --quiet --collect -p RuntimeMaxSec=120 \
          -E PATH=/run/wrappers/bin:/run/current-system/sw/bin -- "$c" "$@"
      }
      here=0; systemctl is-active --quiet "container@$APP" && here=1
      if [ "$here" = 1 ]; then
        # The DC answers: its KDC and LDAP server are among its running tasks.
        procs=$(g samba-tool processes 2>/dev/null || true)
        grep -q kdc_server <<<"$procs" && grep -q ldap_server <<<"$procs" && up=1
        if [ "''${AUTHENTIK[$APP]}" = 1 ]; then
          g curl -sf -o /dev/null --max-time 20 http://127.0.0.1:${toString authentikPort}/-/health/ready/ && ak=1
        fi
      fi
      [ "$up" = 1 ] || [ "$here" = 0 ] || echo "$APP: the DC is not answering" >&2
      mkdir -p ${metricsDir}
      f=${metricsDir}/cluster_samba_dc_$APP.prom
      {
        echo "cluster_samba_dc_up{app=\"$APP\"} $up"
        [ "''${AUTHENTIK[$APP]}" = 1 ] && echo "cluster_samba_dc_authentik_up{app=\"$APP\"} $ak"
        echo "cluster_samba_dc_health_last_run_timestamp_seconds{app=\"$APP\"} $(date +%s)"
      } > "$f.tmp" && mv "$f.tmp" "$f"
      [ "$here" = 0 ] || echo "$APP: up=$up authentik_up=$ak"
    done
  '';
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        {
          options.sambaDc = mkOption {
            type = types.nullOr instanceType;
            default = null;
            description = "A Samba AD domain controller, optionally with authentik (modules/kinds/samba-dc.nix).";
          };
          options.oidc = mkOption {
            type = types.nullOr oidcType;
            default = null;
            description = "Sign this app's users in through a sambaDc app's authentik (OpenID Connect).";
          };
          config = lib.mkIf (config.sambaDc != null) (appFor name (instanceOf name config));
        }
      )
    );
  };

  config = {
    assertions =
      lib.concatLists (
        lib.mapAttrsToList (
          name: inst:
          [
            {
              assertion = net.cidrContains topology.privateServices inst.privateIp4;
              message = "clusterApps.${name}.sambaDc: privateIp4 ${inst.privateIp4} is outside topology.privateServices (${topology.privateServices}).";
            }
            {
              assertion =
                lib.length (lib.filter (i: i.privateIp4 == inst.privateIp4) (lib.attrValues instances)) == 1;
              message = "clusterApps.${name}.sambaDc: privateIp4 ${inst.privateIp4} is used twice.";
            }
            {
              assertion = inst.authentik.enable -> inst.tunnelId != "";
              message = "clusterApps.${name}.sambaDc.authentik: needs tunnel.id -- it is served on the app's tunnel.";
            }
            {
              assertion = !(inst.server ? pkinit);
              message = "clusterApps.${name}.sambaDc.server.pkinit: PKINIT is this kind's: use sambaDc.pkinit.";
            }
            {
              assertion = !(inst.server ? domain);
              message = "clusterApps.${name}.sambaDc.server.domain: the domain is this kind's: realm, netbiosName and upnSuffix.";
            }
            {
              assertion =
                inst.pkinit.enable -> lib.attrNames inst.pkinit.cards == lib.attrNames (inst.server.users or { });
              message = "clusterApps.${name}.sambaDc.pkinit.cards: every declared user needs a card, and every card a declared user. Users without a card: ${
                toString (lib.attrNames (removeAttrs (inst.server.users or { }) (lib.attrNames inst.pkinit.cards)))
              }; cards without a user: ${
                toString (lib.attrNames (removeAttrs inst.pkinit.cards (lib.attrNames (inst.server.users or { }))))
              }.";
            }
            {
              assertion = inst.pkinit.cards != { } -> inst.pkinit.enable;
              message = "clusterApps.${name}.sambaDc.pkinit.cards: set pkinit.enable, or the cards are not used.";
            }
          ]
          ++ lib.optionals inst.pkinit.enable (
            lib.mapAttrsToList (login: _: {
              assertion = publicFile (cardGen name login) "cert.pem" != null;
              message = "clusterApps.${name}.sambaDc.pkinit.cards.${login}: the card has no certificate yet (secrets/shared/${cardGen name login}/cert.pem): with it plugged in, `avc idp enrol ${name} ${login}`.";
            }) inst.pkinit.cards
            ++ [
              {
                assertion =
                  publicFile (caGen name) "ca.pem" != null && publicFile (kdcGen name) "kdc-cert.pem" != null;
                message = "clusterApps.${name}.sambaDc.pkinit: the card CA and the KDC's certificate are not made yet: `avc secrets provision`.";
              }
            ]
          )
        ) instances
      )
      ++ lib.mapAttrsToList (n: a: {
        assertion = hostApps ? ${a.oidc.idp} && withAuthentik ? ${a.oidc.idp};
        message = "clusterApps.${n}.oidc.idp: ${a.oidc.idp} must be a sambaDc app with authentik.enable.";
      }) (lib.filterAttrs (_: a: a.oidc != null) hostApps)
      ++ lib.optional (instances != { }) {
        # The pool is routed to WARP clients; it must not shadow a network the
        # cluster itself uses.
        assertion = lib.all (s: !(net.cidrsOverlap topology.privateServices s)) (
          lib.mapAttrsToList (_: v: v.subnet) topology.vlans
          ++ lib.mapAttrsToList (_: n: n.appSubnet) topology.nodes
        );
        message = "topology.privateServices (${topology.privateServices}) overlaps a VLAN or an app subnet.";
      };

    cluster.secrets.generators = lib.mkMerge (
      lib.mapAttrsToList (
        name: inst:
        {
          # The Administrator password, read at provision once. Generated so it
          # exists before the first start, kept so a rebuilt node provisions with
          # the same one.
          ${name} = {
            share = true;
            files.admin-password = { };
            runtimeInputs = [
              pkgs.coreutils
              pkgs.openssl
            ];
            script = ''
              openssl rand -base64 30 | tr -d '\n=/+' > "$out/admin-password"
            '';
          };
          # The app's own CA and the DC's certificate. The CA's key stays in the
          # store of secrets, for a new certificate under the same CA; the
          # container gets ca.pem, cert.pem and key.pem.
          "${name}-tls" = {
            share = true;
            files = lib.genAttrs [
              "ca-key.pem"
              "ca.pem"
              "cert.pem"
              "key.pem"
            ] (_: { });
            # The certificate names the DC and its address: made again when either changes.
            validation = {
              inherit (inst) fqdn privateIp4 realm;
            };
            runtimeInputs = [
              pkgs.coreutils
              pkgs.openssl
            ];
            script = ''
              set -eu
              t=$(mktemp -d)
              trap 'rm -rf "$t"' EXIT
              openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 7300 \
                -subj ${lib.escapeShellArg "/O=${inst.realm}/CN=${inst.realm} CA"} \
                -addext basicConstraints=critical,CA:TRUE \
                -addext keyUsage=critical,keyCertSign,cRLSign \
                -keyout "$out/ca-key.pem" -out "$out/ca.pem" 2>/dev/null
              openssl req -newkey rsa:3072 -nodes -sha256 \
                -subj ${lib.escapeShellArg "/CN=${inst.fqdn}"} \
                -keyout "$out/key.pem" -out "$t/req.pem" 2>/dev/null
              printf '%s\n' \
                'basicConstraints=critical,CA:FALSE' \
                'keyUsage=critical,digitalSignature,keyEncipherment' \
                'extendedKeyUsage=serverAuth' \
                ${lib.escapeShellArg "subjectAltName=DNS:${inst.fqdn},IP:${inst.privateIp4}"} > "$t/ext"
              openssl x509 -req -sha256 -days 3650 -in "$t/req.pem" \
                -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -CAcreateserial -CAserial "$t/serial" \
                -extfile "$t/ext" -out "$out/cert.pem" 2>/dev/null
              cat "$out/ca.pem" >> "$out/cert.pem"
            '';
          };
        }
        // lib.optionalAttrs inst.pkinit.enable (
          {
            # The card CA. Its key is the operators' alone: no node is given it, and a
            # card is signed on the operator's machine. Made again only with the realm,
            # which is fixed: a new CA would need every card enrolled again.
            ${caGen name} = {
              share = true;
              files = {
                "ca-key.pem".deploy = false;
                "ca.pem".secret = false;
              };
              validation = {
                inherit (inst) realm;
              };
              runtimeInputs = [ pkiPython ];
              script = ''
                ${pki} ca --out "$out" --realm ${lib.escapeShellArg inst.realm} --days 7300
              '';
            };
            # The KDC's certificate, which names the realm and the DC.
            ${kdcGen name} = {
              share = true;
              dependencies = [ (caGen name) ];
              files = {
                "kdc-key.pem" = { };
                "kdc-cert.pem".secret = false;
              };
              validation = {
                inherit (inst) realm fqdn;
              };
              runtimeInputs = [ pkiPython ];
              script = ''
                ${pki} kdc --out "$out" \
                  --ca-cert "$in/${caGen name}/ca.pem" --ca-key "$in/${caGen name}/ca-key.pem" \
                  --realm ${lib.escapeShellArg inst.realm} --fqdn ${lib.escapeShellArg inst.fqdn} --days 3650
              '';
            };
          }
          // lib.mapAttrs' (
            login: serial:
            # One card's certificate, from its signing request and attestation, which
            # `avc idp enrol` reads off the card. Made again for another card, another
            # name or another lifetime.
            lib.nameValuePair (cardGen name login) {
              share = true;
              dependencies = [ (caGen name) ];
              prompts = {
                request = {
                  type = "multiline";
                  description = "the signing request from YubiKey ${toString serial}, slot 9a (`avc idp enrol ${name} ${login}` reads it off the card)";
                };
                attestation = {
                  type = "multiline";
                  description = "the slot 9a attestation and the f9 certificate of YubiKey ${toString serial} (`avc idp enrol ${name} ${login}` reads them off the card)";
                };
              };
              files."cert.pem".secret = false;
              validation = {
                inherit serial;
                upn = inst.upnOf login;
                days = inst.pkinit.cardDays;
              };
              runtimeInputs = [
                pkiPython
                pkgs.openssl
              ];
              script = ''
                ${pki} card --out "$out" \
                  --ca-cert "$in/${caGen name}/ca.pem" --ca-key "$in/${caGen name}/ca-key.pem" \
                  --request "$prompts/request" --attestation "$prompts/attestation" \
                  --serial ${toString serial} --login ${lib.escapeShellArg login} \
                  --upn ${lib.escapeShellArg (inst.upnOf login)} --days ${toString inst.pkinit.cardDays} \
                  --roots ${./samba-dc/yubico-piv-roots.pem} --intermediates ${./samba-dc/yubico-piv-intermediates.pem}
              '';
            }
          ) inst.pkinit.cards
        )
        // lib.optionalAttrs inst.authentik.enable (
          {
            # authentik's secret key, akadmin's first password and an API token, as
            # the environment file it reads, and the bind password its LDAP source
            # uses (the DC creates that account with it).
            "${name}-authentik" = {
              share = true;
              files = lib.genAttrs [
                "admin-password"
                "api-token"
                "bind-password"
                "env"
              ] (_: { });
              runtimeInputs = [
                pkgs.coreutils
                pkgs.openssl
              ];
              script = ''
                rnd() { openssl rand -base64 "$1" | tr -d '\n=/+'; }
                rnd 30 > "$out/admin-password"
                rnd 48 > "$out/api-token"
                rnd 48 > "$out/bind-password"
                {
                  printf 'AUTHENTIK_SECRET_KEY=%s\n' "$(rnd 60)"
                  printf 'AUTHENTIK_BOOTSTRAP_PASSWORD=%s\n' "$(cat "$out/admin-password")"
                  printf 'AUTHENTIK_BOOTSTRAP_TOKEN=%s\n' "$(cat "$out/api-token")"
                } > "$out/env"
              '';
            };
          }
          // lib.mapAttrs' (
            id: _:
            # `secret` goes to both: the app that is the client (its own
            # clusterApps.<app>.secrets), and authentik.
            lib.nameValuePair "${name}-oidc-${id}" {
              share = true;
              files.secret = { };
              runtimeInputs = [
                pkgs.coreutils
                pkgs.openssl
              ];
              script = ''
                openssl rand -base64 64 | tr -d '\n=/+' > "$out/secret"
              '';
            }
          ) inst.oidcClients
        )
      ) instances
    );

    # Health runs where the DC does, which it finds out when it runs.
    systemd.services = lib.optionalAttrs (instances != { }) {
      cluster-samba-dc-health = {
        description = "Samba DC and authentik health for ${lib.concatStringsSep " " (lib.attrNames instances)}";
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${healthScript} ${lib.concatStringsSep " " (lib.attrNames instances)}";
        };
      };
    };
    systemd.timers = lib.optionalAttrs (instances != { }) {
      cluster-samba-dc-health = {
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnBootSec = "5min";
          OnUnitActiveSec = "15min";
        };
      };
    };
  };
}
