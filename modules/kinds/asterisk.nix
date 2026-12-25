# modules/kinds/asterisk.nix — clusterApps.<name>.asterisk: the organisation's telephone system, on
# Asterisk, for the directory's users.
#
#   asterisk = { hostname; trunk; ringGroups; record; … };
#   oidc.idp = "<the sambaDc app whose users have the telephones>";
#   network.publicIPv4 = "…"; network.hostOctet = …;
#
# ── who has a telephone ─────────────────────────────────────────────────────
# Each user of that directory who declares an extension:
#
#   sambaDc.server.users.alice = { …; ipPhone = "101"; telephoneNumber = "+15555550101"; };
#
# `ipPhone` is what colleagues dial, and has a voicemail box; `telephoneNumber`, if there is
# one, is a number of the trunk's that rings this user, and the caller ID of their calls. A
# user who is `disabled`, or loses the extension, loses the telephone with the same deploy.
#
# ── how a telephone signs in ────────────────────────────────────────────────
# SIP signs in with a password, and the directory's users have none (they have cards). So each
# gets one made for them (<name>-sip-<login>/secret), which is only good for this. The user
# reads it, with the other settings, at https://<hostname>/ after signing in with authentik,
# and types it into any softphone. SIP is over TLS (5061) and the sound is SRTP, always. (A trunk
# on "udp" or "tcp" opens 5060 as well, to anyone: prefer "tls".)
#
# ── the trunk ───────────────────────────────────────────────────────────────
# A SIP trunk of any provider: Twilio Elastic SIP Trunking, Telnyx and most others. `trunk`
# says where calls go out and which addresses they come in from. Emergency calls go out by the
# trunk too: the provider needs each number's street address registered, which is done there.
#
# ── what the ERP reads ──────────────────────────────────────────────────────
# https://<hostname>/api/, read-only, with `Authorization: Bearer <name>/api-token`:
#   /api/voicemail/<extension>/{INBOX,Old}/   msgNNNN.wav and msgNNNN.txt (who, when, how long)
#   /api/recordings/<yyyy>/<mm>/<dd>/         <call id>.wav, when `record` is on
#   /api/calls/calls.csv                      a line per call, with its id
# Directories are listed in JSON.
#
# One container, on whichever node Nomad picks, its state (voicemail, recordings, the call log,
# where each telephone is) in the app's dataset. A move, or a deploy that changes the app (a new
# extension is one), ends the calls in progress; telephones register again by themselves.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  hostApps = config.clusterApps;

  e164 = types.strMatching "\\+[1-9][0-9]{6,14}";
  extension = types.strMatching "[0-9]{2,10}";

  asteriskType = types.submodule {
    options = {
      hostname = mkOption {
        type = types.str;
        example = "pbx.example.com";
        description = "The server's name, on the app's public address: what a softphone takes as its domain, and where a user reads their settings.";
      };
      countryCode = mkOption {
        type = types.strMatching "[1-9][0-9]{0,2}";
        default = "1";
        description = "The country whose numbers can be dialled without the country code.";
      };
      international = mkOption {
        type = types.bool;
        default = false;
        description = "Whether numbers of other countries can be dialled. Off by default: calls abroad are what a stolen SIP password is used for. Country code 1 is also the Caribbean's, so set the trunk's own limits at the provider as well.";
      };
      emergencyNumbers = mkOption {
        type = types.listOf (types.strMatching "[0-9]{2,5}");
        default = [ "911" ];
        description = "Sent to the trunk as dialled, whatever else is allowed. No extension may be one of them.";
      };
      maxOutboundCalls = mkOption {
        type = types.ints.positive;
        default = 10;
        description = "How many calls may be on their way out through the trunk at once, emergencies aside.";
      };
      ringSeconds = mkOption {
        type = types.ints.between 5 120;
        default = 25;
        description = "How long a telephone rings before voicemail answers.";
      };
      record = mkOption {
        type = types.enum [
          "none"
          "external"
          "all"
        ];
        default = "none";
        description = ''
          Which calls are recorded: none, those over the trunk, or all. The people on a call may
          have to be told, by law, and nothing here tells them.
        '';
      };
      ringGroups = mkOption {
        type = types.attrsOf (
          types.submodule {
            options = {
              members = mkOption {
                type = types.nonEmptyListOf types.str;
                description = "The logins whose telephones ring together.";
              };
              number = mkOption {
                type = types.nullOr e164;
                default = null;
                description = "A number of the trunk's that rings the group, such as the main one.";
              };
              voicemail = mkOption {
                type = types.nullOr extension;
                default = null;
                description = "The extension whose voicemail answers when nobody does. null: the call ends.";
              };
            };
          }
        );
        default = { };
        example = {
          "100" = {
            members = [
              "alice"
              "bob"
            ];
            number = "+15555550100";
            voicemail = "101";
          };
        };
        description = "Extensions that ring several users at once.";
      };
      trunk = mkOption {
        type = types.nullOr (
          types.submodule {
            options = {
              host = mkOption {
                type = types.str;
                example = "example.pstn.twilio.com";
                description = "Where calls go out: the provider's SIP host (Twilio's termination URI, `sip.telnyx.com`).";
              };
              port = mkOption {
                type = types.port;
                default = 5061;
              };
              transport = mkOption {
                type = types.enum [
                  "tls"
                  "tcp"
                  "udp"
                ];
                default = "tls";
              };
              srtp = mkOption {
                type = types.bool;
                default = true;
                description = "Whether the sound is encrypted. It has to be on at the provider too (Twilio: Secure Trunking).";
              };
              username = mkOption {
                type = types.nullOr types.str;
                default = null;
                description = "The trunk's SIP user. Its password is asked for (`<name>-trunk/password`). null: the provider knows the server by its address.";
              };
              register = mkOption {
                type = types.bool;
                default = false;
                description = "Whether the server registers with the provider, for one that sends calls to where the trunk is registered. Needs `username`.";
              };
              inboundAddresses = mkOption {
                type = types.nonEmptyListOf types.str;
                example = [ "203.0.113.16/30" ];
                description = "The addresses calls come in from, as the provider publishes them. A call from any other is refused.";
              };
              callerId = mkOption {
                type = e164;
                description = "The number a call shows when the user has none of their own.";
              };
            };
          }
        );
        default = null;
        description = "The connection to the telephone network. null: calls between extensions only.";
      };
      rtpPorts = {
        from = mkOption {
          type = types.port;
          default = 16384;
        };
        to = mkOption {
          type = types.port;
          default = 16583;
          description = "The UDP ports the sound comes in on. A call takes two for each side.";
        };
      };
      dialplan = mkOption {
        type = types.lines;
        default = "";
        example = ''
          exten => 199,1,Answer()
           same => n,Echo()
        '';
        description = "More of what a telephone can dial: lines of extensions.conf, in a context the internal one includes.";
      };
      acmeEmail = mkOption {
        type = types.str;
        example = "postmaster@example.com";
        description = "Let's Encrypt's contact, for the server's certificate.";
      };
      package = mkOption {
        type = types.package;
        default = pkgs.asterisk_22;
        defaultText = lib.literalExpression "pkgs.asterisk_22";
        description = "Asterisk, a long-term support release.";
      };
    };
  };

  # The directory's users with an extension, as the guest takes them.
  usersOf =
    a:
    let
      dc = hostApps.${a.oidc.idp}.sambaDc;
    in
    lib.mapAttrs
      (login: u: {
        extension = u.ipPhone;
        number = u.telephoneNumber or null;
        displayName = u.displayName or login;
        # What authentik calls the user (its preferred_username): the UPN with a suffix.
        signIn = if dc.upnSuffix != null then "${login}@${dc.upnSuffix}" else login;
        secretFile = "/run/secrets/sip-${login}";
      })
      (
        lib.filterAttrs (_: u: (u.ipPhone or null) != null && !(u.disabled or false)) dc.server.users or { }
      );

  sipGen = name: login: "${name}-sip-${login}";
  apps = lib.filterAttrs (_: a: a.asterisk != null) hostApps;
  hasIdp =
    a:
    a.oidc != null
    && hostApps ? ${a.oidc.idp}
    && hostApps.${a.oidc.idp}.sambaDc != null
    && hostApps.${a.oidc.idp}.sambaDc.authentik.enable;
  signedIn = lib.filterAttrs (_: hasIdp) apps;
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        let
          o = config.asterisk;
          pv = config.preview;
          users = usersOf config;
          state = d: "${pv.stateRoot}/clients/${pv.base}/${d}";
        in
        {
          options.asterisk = mkOption {
            type = types.nullOr asteriskType;
            default = null;
            description = "A telephone system for the directory's users (modules/kinds/asterisk.nix).";
          };

          config = lib.mkIf (config.asterisk != null) {
            tier = lib.mkDefault "monolith";
            resources = {
              cpu = lib.mkDefault 1000;
              memoryMB = lib.mkDefault 1024;
            };
            oidc = {
              name = lib.mkDefault "Telephone";
              redirectUris = [ "https://${o.hostname}/oauth2/callback" ];
            };
            network = {
              publicHostnames = [ o.hostname ];
              ingressPorts = [
                5061
                # Let's Encrypt's challenge, the users' settings and the API.
                80
                443
              ]
              ++ lib.optional (o.trunk != null && o.trunk.transport == "tcp") 5060;
              ingressUDPPorts = lib.optional (o.trunk != null && o.trunk.transport == "udp") 5060;
              ingressUDPPortRanges = [ { inherit (o.rtpPorts) from to; } ];
            };
            dns = [
              {
                name = o.hostname;
                type = "CAA";
                data = {
                  flags = 0;
                  tag = "issue";
                  value = "letsencrypt.org";
                };
              }
            ];
            localState = {
              "/var/lib/asterisk" = state "asterisk";
              "/var/spool/asterisk" = state "spool";
              "/var/log/asterisk" = state "calls";
              "/var/lib/acme" = state "acme";
            };
            secrets = {
              api-token = {
                generator = name;
                file = "api-token";
              };
              cookie-secret = {
                generator = name;
                file = "cookie-secret";
              };
              oidc-client-secret = {
                generator = "${config.oidc.idp}-oidc-${name}";
                file = "secret";
              };
            }
            // lib.optionalAttrs (o.trunk != null && o.trunk.username != null) {
              trunk-password = {
                generator = "${name}-trunk";
                file = "password";
              };
            }
            // lib.mapAttrs' (
              login: _:
              lib.nameValuePair "sip-${login}" {
                generator = sipGen name login;
                file = "secret";
              }
            ) users;
            backup.localSnapshot = lib.mkDefault true;
            module = {
              imports = [ ./asterisk-guest.nix ];
              services.cluster-asterisk = {
                enable = true;
                inherit (o)
                  hostname
                  countryCode
                  international
                  emergencyNumbers
                  maxOutboundCalls
                  ringSeconds
                  record
                  ringGroups
                  trunk
                  rtpPorts
                  dialplan
                  acmeEmail
                  package
                  ;
                inherit users;
                publicIPv4 = config.network.publicIPv4;
                trunkPasswordFile =
                  if o.trunk != null && o.trunk.username != null then "/run/secrets/trunk-password" else null;
                apiTokenFile = "/run/secrets/api-token";
                oidc = {
                  issuer = "https://${hostApps.${config.oidc.idp}.sambaDc.authentik.hostname}/application/o/${name}/";
                  clientId = name;
                  clientSecretFile = "/run/secrets/oidc-client-secret";
                  cookieSecretFile = "/run/secrets/cookie-secret";
                };
              };
            };
          };
        }
      )
    );
  };

  config = {
    cluster.secrets.generators =
      lib.mapAttrs (_: _: {
        share = true;
        files = {
          api-token = { };
          cookie-secret = { };
        };
        runtimeInputs = [
          pkgs.coreutils
          pkgs.openssl
        ];
        # oauth2-proxy takes a cookie secret of 16, 24 or 32 bytes.
        script = ''
          openssl rand -hex 32 | tr -d '\n' > "$out/api-token"
          openssl rand -hex 16 | tr -d '\n' > "$out/cookie-secret"
        '';
      }) apps
      // lib.concatMapAttrs (
        name: a:
        lib.mapAttrs' (
          login: _:
          lib.nameValuePair (sipGen name login) {
            share = true;
            files.secret = { };
            runtimeInputs = [
              pkgs.coreutils
              pkgs.openssl
            ];
            # Letters and digits: typed into a telephone, and written to a configuration file.
            script = ''
              openssl rand -base64 48 | tr -dc 'a-km-zA-HJ-NP-Z2-9' | head -c 24 > "$out/secret"
            '';
          }
        ) (usersOf a)
      ) signedIn
      // lib.mapAttrs' (
        name: a:
        lib.nameValuePair "${name}-trunk" {
          share = true;
          prompts.password = {
            description = "${name}: the SIP trunk's password for ${a.asterisk.trunk.username} at ${a.asterisk.trunk.host}";
            type = "hidden";
            persist = true;
          };
        }
      ) (lib.filterAttrs (_: a: a.asterisk.trunk != null && a.asterisk.trunk.username != null) apps);

    assertions = lib.concatLists (
      lib.mapAttrsToList (
        n: a:
        let
          o = a.asterisk;
          users = usersOf a;
          extensions = lib.mapAttrsToList (_: u: u.extension) users ++ lib.attrNames o.ringGroups;
          numbers =
            lib.filter (x: x != null) (lib.mapAttrsToList (_: u: u.number) users)
            ++ lib.filter (x: x != null) (lib.mapAttrsToList (_: g: g.number) o.ringGroups);
          twice = xs: lib.attrNames (lib.filterAttrs (_: v: lib.length v > 1) (lib.groupBy (x: x) xs));
          reserved = [
            "global"
            "phone"
            "phone-aor"
            "phones-tls"
            "trunk"
            "trunk-transport"
          ];
          strangers = lib.unique (
            lib.filter (m: !(users ? ${m})) (lib.concatMap (g: g.members) (lib.attrValues o.ringGroups))
          );
        in
        [
          {
            assertion = hasIdp a;
            message = "clusterApps.${n}: an asterisk app's telephones are the users of oidc.idp, which must name a sambaDc app with authentik.enable.";
          }
          {
            assertion = a.network.publicIPv4 != null && a.network.publicIPv6 == null;
            message = "clusterApps.${n}: an asterisk app needs network.publicIPv4 (and network.hostOctet), where telephones and the trunk reach it, and takes no publicIPv6.";
          }
          {
            assertion = a.preview.slots == 0;
            message = "clusterApps.${n}: the asterisk kind has no previews (preview.slots must be 0): a slot would answer the organisation's calls.";
          }
          {
            assertion = o.trunk == null || !o.trunk.register || o.trunk.username != null;
            message = "clusterApps.${n}: asterisk.trunk.register needs asterisk.trunk.username.";
          }
        ]
        ++ lib.optionals (hasIdp a) [
          {
            assertion = twice extensions == [ ];
            message = "clusterApps.${n}: extension ${lib.concatStringsSep ", " (twice extensions)} is given twice, among the users' ipPhone and asterisk.ringGroups.";
          }
          {
            assertion = twice numbers == [ ];
            message = "clusterApps.${n}: the number ${lib.concatStringsSep ", " (twice numbers)} is given twice, among the users' telephoneNumber and asterisk.ringGroups.";
          }
          {
            assertion = lib.intersectLists extensions o.emergencyNumbers == [ ];
            message = "clusterApps.${n}: an extension is one of asterisk.emergencyNumbers, which must reach the emergency services.";
          }
          {
            assertion = !(lib.any (l: users ? ${l}) reserved);
            message = "clusterApps.${n}: a user with an extension can't have the login ${lib.concatStringsSep " or " reserved}: Asterisk's configuration has sections of those names.";
          }
          {
            assertion = strangers == [ ];
            message = "clusterApps.${n}: asterisk.ringGroups names ${lib.concatStringsSep ", " strangers}, who has no extension (ipPhone) in ${a.oidc.idp}.";
          }
        ]
      ) apps
    );
  };
}
