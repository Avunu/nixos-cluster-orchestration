# modules/kinds/asterisk-guest.nix — inside an asterisk app's container (modules/kinds/asterisk.nix).
#
# nixpkgs' services.asterisk with a configuration made from the directory's users. What is in
# the Nix store holds no secret: the passwords are in files it includes, written at start from
# the app's secrets by asterisk-secrets.service, together with the page each user reads theirs on.
#
#   asterisk      SIP over TLS on 5061 for telephones, SRTP only, and the trunk
#   nginx         443: the users' settings (behind oauth2-proxy) and the API; 80: ACME
#   oauth2-proxy  sign-in with authentik
{
  config,
  lib,
  options,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  cfg = config.services.cluster-asterisk;
  t = cfg.trunk;

  runDir = "/run/asterisk-secrets";
  certDir = config.security.acme.certs.${cfg.hostname}.directory;
  spool = "/var/spool/asterisk";
  recordings = "${spool}/monitor";
  users = lib.mapAttrsToList (login: u: u // { inherit login; }) cfg.users;
  joined = lib.concatMapStringsSep "\n";

  # A display name in a configuration file: what would end the string, or the line, left out.
  clean =
    lib.replaceStrings
      [
        "\""
        "\\"
        ";"
        "\n"
        "<"
        ">"
        ","
        "["
        "]"
      ]
      [
        ""
        ""
        ""
        " "
        ""
        ""
        ""
        ""
        ""
      ];
  html = lib.escapeXML;

  # ── SIP ────────────────────────────────────────────────────────────────────
  # The container is behind the public address, which the host translates: Asterisk has to
  # give that one to the other side. No local_net: everyone who calls is outside.
  behindNat = ''
    external_media_address=${cfg.publicIPv4}
    external_signaling_address=${cfg.publicIPv4}
  '';
  pjsip = ''
    [global]
    type=global
    user_agent=PBX
    ; An unknown caller is answered as a wrong password is, so users can't be guessed.
    endpoint_identifier_order=ip,username

    [phones-tls]
    type=transport
    protocol=tls
    bind=0.0.0.0:5061
    cert_file=${certDir}/fullchain.pem
    priv_key_file=${certDir}/key.pem
    method=tlsv1_2
    ; A renewed certificate is taken with a reload.
    allow_reload=yes
    ${behindNat}
    [phone](!)
    type=endpoint
    context=internal
    transport=phones-tls
    disallow=all
    allow=opus,g722,ulaw,alaw
    media_encryption=sdes
    media_encryption_optimistic=no
    direct_media=no
    rtp_symmetric=yes
    force_rport=yes
    rewrite_contact=yes
    rtp_timeout=300
    rtp_timeout_hold=3600
    allow_transfer=yes
    trust_id_inbound=no
    send_pai=yes

    [phone-aor](!)
    type=aor
    ; A desk telephone, a computer and a mobile, all ringing together.
    max_contacts=5
    remove_existing=yes
    remove_unavailable=yes
    qualify_frequency=60
    maximum_expiration=3600

    ${joined (u: ''
      [${u.login}](phone)
      aors=${u.login}
      auth=${u.login}
      callerid="${clean u.displayName}" <${u.extension}>
      mailboxes=${u.extension}@default
      set_var=OUTBOUND_ID=${if u.number != null then u.number else (if t != null then t.callerId else "")}
      [${u.login}](phone-aor)
    '') users}
    ${lib.optionalString (t != null) trunkConf}
    #include ${runDir}/pjsip-secrets.conf
  '';

  trunkUri = "sip:${t.host}:${toString t.port}${
    lib.optionalString (t.transport != "udp") "\\;transport=${t.transport}"
  }";
  trunkConf = ''
    [trunk-transport]
    type=transport
    protocol=${t.transport}
    bind=0.0.0.0:${if t.transport == "tls" then "5071" else "5060"}
    ${
      lib.optionalString (t.transport == "tls") ''
        method=tlsv1_2
        verify_server=yes
        ca_list_file=${config.security.pki.caBundle}
        cert_file=${certDir}/fullchain.pem
        priv_key_file=${certDir}/key.pem
        ; Calls from the provider come to the telephones' port, the one that is open.
        external_signaling_port=5061
      ''
    }${behindNat}
    [trunk]
    type=endpoint
    context=from-trunk
    transport=trunk-transport
    aors=trunk
    ${lib.optionalString (t.username != null) "outbound_auth=trunk"}
    disallow=all
    allow=ulaw,alaw,g722
    ${lib.optionalString t.srtp "media_encryption=sdes"}
    direct_media=no
    rtp_symmetric=yes
    rtp_timeout=300
    rtp_timeout_hold=3600
    send_pai=yes
    from_domain=${cfg.hostname}
    allow_transfer=no

    [trunk]
    type=aor
    contact=${trunkUri}
    qualify_frequency=60

    [trunk]
    type=identify
    endpoint=trunk
    ${joined (a: "match=${a}") t.inboundAddresses}
    ${lib.optionalString t.register ''
      [trunk]
      type=registration
      transport=trunk-transport
      outbound_auth=trunk
      server_uri=${trunkUri}
      client_uri=sip:${t.username}@${t.host}
      contact_user=${t.username}
      retry_interval=60
    ''}
  '';

  # ── The dialplan ───────────────────────────────────────────────────────────
  record = kinds: lib.optionalString (lib.elem cfg.record kinds) " same => n,Gosub(record,s,1)";
  ring = u: "\${PJSIP_DIAL_CONTACTS(${u.login})}";
  # A call to a user, from a colleague or from outside: every telephone they have on, then
  # voicemail. A user with none on goes straight there.
  callUser = u: ''
    exten => ${u.extension},1,NoOp(${u.login})
     same => n,Set(PHONES=${ring u})
     same => n,GotoIf($["''${PHONES}" = ""]?away)
     same => n,Dial(''${PHONES},${toString cfg.ringSeconds},t)
     same => n,GotoIf($["''${DIALSTATUS}" = "BUSY"]?busy)
     same => n(away),VoiceMail(${u.extension}@default,u)
     same => n,Hangup()
     same => n(busy),VoiceMail(${u.extension}@default,b)
     same => n,Hangup()
  '';
  # Dial takes the members' telephones joined with &; one with none on leaves no gap.
  callGroup = ext: g: ''
    exten => ${ext},1,Set(PHONES=)
    ${joined (
      m:
      " same => n,Set(PHONES=\${PHONES}\${IF($[\"${ring { login = m; }}\" = \"\"]?:&${ring { login = m; }})})"
    ) g.members}
     same => n,GotoIf($["''${PHONES}" = ""]?away)
     same => n,Dial(''${PHONES:1},${toString cfg.ringSeconds},t)
     same => n(away),${
       if g.voicemail != null then "VoiceMail(${g.voicemail}@default,u)" else "Congestion(5)"
     }
     same => n,Hangup()
  '';
  did = number: ext: "exten => ${number},1,Goto(extensions,${ext},1)";
  # What a national number looks like, dialled without the country code.
  national =
    if cfg.countryCode == "1" then
      ''
        exten => _NXXNXXXXXX,1,Goto(outbound,+1''${EXTEN},1)
        exten => _1NXXNXXXXXX,1,Goto(outbound,+''${EXTEN},1)
      ''
    else
      ''
        exten => _0Z.,1,Goto(outbound,+${cfg.countryCode}''${EXTEN:1},1)
      '';
  extensionsConf = ''
    [general]
    static=yes
    writeprotect=yes
    clearglobalvars=yes

    ; What a signed-in telephone can dial.
    [internal]
    include => own-voicemail
    ${
      lib.optionalString (cfg.record == "all") ''
        exten => _X.,1,Gosub(record,s,1)
         same => n,Goto(dialled,''${EXTEN},1)
        exten => _+X.,1,Gosub(record,s,1)
         same => n,Goto(dialled,''${EXTEN},1)
      ''
    }${lib.optionalString (cfg.record != "all") "include => dialled"}

    [dialled]
    include => extensions
    include => internal-extra
    ${lib.optionalString (t != null) "include => to-trunk"}

    [internal-extra]
    ${cfg.dialplan}

    ; *97: one's own voicemail. The telephone has signed in as its user, so no PIN is asked.
    [own-voicemail]
    exten => *97,1,Answer()
     same => n,VoiceMailMain(''${CALLERID(num)}@default,s)
     same => n,Hangup()

    [extensions]
    ${joined callUser users}
    ${lib.concatStringsSep "\n" (lib.mapAttrsToList callGroup cfg.ringGroups)}

    ; Recorded as <year>/<month>/<day>/<call id>.wav, the id the call log has.
    [record]
    exten => s,1,Set(CDR(recording)=''${STRFTIME(''${EPOCH},,%Y/%m/%d)}/''${CHANNEL(linkedid)}.wav)
     same => n,MixMonitor(${recordings}/''${CDR(recording)})
     same => n,Return()
  ''
  + lib.optionalString (t != null) ''

    [to-trunk]
    ${joined (n: "exten => ${n},1,Goto(emergency,${n},1)") cfg.emergencyNumbers}
    exten => _+${cfg.countryCode}X.,1,Goto(outbound,''${EXTEN},1)
    ${lib.optionalString cfg.international ''
      exten => _+X.,1,Goto(outbound,''${EXTEN},1)
      ${lib.optionalString (cfg.countryCode == "1") "exten => _011Z.,1,Goto(outbound,+\${EXTEN:3},1)"}
      ${lib.optionalString (cfg.countryCode != "1") "exten => _00Z.,1,Goto(outbound,+\${EXTEN:2},1)"}
    ''}
    ${national}

    [emergency]
    exten => _X.,1,Set(CALLERID(all)=''${OUTBOUND_ID})
     same => n,Dial(PJSIP/''${EXTEN}@trunk)
     same => n,Hangup()

    [outbound]
    exten => _+X.,1,Set(GROUP()=trunk)
     same => n,GotoIf($[''${GROUP_COUNT(trunk)} > ${toString cfg.maxOutboundCalls}]?full)
    ${record [ "external" ]}
     same => n,Set(CALLERID(all)=''${OUTBOUND_ID})
     same => n,Dial(PJSIP/''${EXTEN}@trunk,,T)
     same => n,Hangup()
     same => n(full),Congestion(5)
     same => n,Hangup()

    ; From the trunk. Providers write the number called with a plus or without, and some
    ; without the country code: all of them as E.164.
    [from-trunk]
    exten => _[+0-9].,1,Set(CALLED=''${FILTER(0-9,''${EXTEN})})
    ${lib.optionalString (
      cfg.countryCode == "1"
    ) " same => n,Set(CALLED=\${IF($[\${LEN(\${CALLED})} = 10]?1\${CALLED}:\${CALLED})})"}
     same => n,GotoIf($[''${DIALPLAN_EXISTS(numbers,+''${CALLED},1)}]?known)
     same => n,Hangup(1)
     same => n(known),NoOp()
    ${record [
      "external"
      "all"
    ]}
     same => n,Goto(numbers,+''${CALLED},1)

    [numbers]
    ${joined (u: did u.number u.extension) (lib.filter (u: u.number != null) users)}
    ${lib.concatStringsSep "\n" (
      lib.mapAttrsToList (ext: g: did g.number ext) (
        lib.filterAttrs (_: g: g.number != null) cfg.ringGroups
      )
    )}
  '';

  # A line per call, with a header in its own file's name order: docs/reference/kinds.md.
  callColumns = [
    "CDR(linkedid)"
    "CDR(start)"
    "CDR(answer)"
    "CDR(end)"
    "CDR(src)"
    "CDR(dst)"
    "CDR(clid)"
    "CDR(channel)"
    "CDR(dstchannel)"
    "CDR(disposition)"
    "CDR(duration)"
    "CDR(billsec)"
    "CDR(recording)"
  ];

  # Only what this configuration uses: the rest is attack surface, and complains at each
  # start that it has no configuration.
  loadedModules = [
    # SIP over TLS
    "res_sorcery_astdb"
    "res_sorcery_config"
    "res_sorcery_memory"
    "res_pjproject"
    "res_pjsip"
    "res_pjsip_session"
    "res_pjsip_pubsub"
    "res_pjsip_acl"
    "res_pjsip_authenticator_digest"
    "res_pjsip_caller_id"
    "res_pjsip_dialog_info_body_generator"
    "res_pjsip_diversion"
    "res_pjsip_dtmf_info"
    "res_pjsip_endpoint_identifier_ip"
    "res_pjsip_endpoint_identifier_user"
    "res_pjsip_outbound_publish" # res_pjsip_exten_state is linked against it
    "res_pjsip_exten_state"
    "res_pjsip_header_funcs"
    "res_pjsip_logger"
    "res_pjsip_mwi"
    "res_pjsip_mwi_body_generator"
    "res_pjsip_nat"
    "res_pjsip_outbound_authenticator_digest"
    "res_pjsip_outbound_registration"
    "res_pjsip_path"
    "res_pjsip_pidf_body_generator"
    "res_pjsip_refer"
    "res_pjsip_registrar"
    "res_pjsip_rfc3326"
    "res_pjsip_sdp_rtp"
    "chan_pjsip"
    # Sound
    "res_crypto"
    "res_rtp_asterisk"
    "res_srtp"
    "res_timing_timerfd"
    "bridge_builtin_features"
    "bridge_builtin_interval_features"
    "bridge_holding"
    "bridge_native_rtp"
    "bridge_simple"
    "bridge_softmix"
    "codec_alaw"
    "codec_a_mu"
    "codec_g722"
    "codec_gsm"
    "codec_opus_open_source"
    "codec_resample"
    "codec_ulaw"
    "format_gsm"
    "format_pcm"
    "format_sln"
    "format_wav"
    "res_format_attr_opus"
    "res_musiconhold"
    # The dialplan
    "pbx_config"
    "app_dial"
    "app_echo"
    "app_exec"
    "app_mixmonitor"
    "app_playback"
    "app_read"
    "app_stack"
    "app_verbose"
    "app_voicemail"
    "app_while"
    "func_callerid"
    "func_cdr"
    "func_channel"
    "func_cut"
    "func_db"
    "func_dialplan"
    "func_global"
    "func_groupcount"
    "func_logic"
    "func_math"
    "func_pjsip_aor"
    "func_pjsip_contact"
    "func_pjsip_endpoint"
    "func_strings"
    "func_timeout"
    "func_vmcount"
    # The call log
    "res_cdrel_custom"
    "cdr_custom"
  ];

  phonePage =
    u:
    pkgs.writeText "phone-${u.login}.html" ''
      <!doctype html>
      <html lang="en">
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width">
      <title>Your telephone</title>
      <style>body{font:16px/1.5 system-ui;margin:2rem auto;max-width:36rem;padding:0 1rem}dt{color:#666}dd{margin:0 0 .8rem;font-family:ui-monospace,monospace;word-break:break-all}</style>
      <h1>${html u.displayName}, extension ${u.extension}</h1>
      <p>Enter these in any SIP softphone. The password is only for telephones: keep it to yourself.</p>
      <dl>
      <dt>Domain (server)<dd>${html cfg.hostname}
      <dt>Port<dd>5061
      <dt>Transport<dd>TLS
      <dt>Media encryption<dd>SRTP (SDES), required
      <dt>Username<dd>${html u.login}
      <dt>Password<dd>@SECRET@
      ${lib.optionalString (u.number != null) "<dt>Your number<dd>${html u.number}"}
      </dl>
      <p>Dial *97 for your voicemail.</p>
      </html>
    '';

  writeSecrets = pkgs.writeShellScript "asterisk-secrets" ''
    set -euo pipefail
    umask 077
    install -d -m 0711 ${runDir}
    install -d -m 0750 -g nginx ${runDir}/phones
    auth() { printf '[%s]\ntype=auth\nauth_type=digest\nusername=%s\npassword=%s\n\n' "$1" "$2" "$3"; }
    # A password is a line of a configuration file: one that would be more than that is refused.
    secret() {
      local v; v=$(cat "$1")
      case "$v" in "" | *[[:space:]\;\\]*) echo "$1 is empty, or has a space, ; or \\ in it" >&2; return 1 ;; esac
      printf %s "$v"
    }
    {
      ${joined (u: ''
        s=$(secret ${lib.escapeShellArg u.secretFile})
        auth ${u.login} ${u.login} "$s"
        page=$(< ${phonePage u})
        printf '%s\n' "''${page//@SECRET@/$s}" > ${runDir}/phones/${u.login}.html
      '') users}
      ${lib.optionalString (t != null && t.username != null) ''
        s=$(secret ${lib.escapeShellArg cfg.trunkPasswordFile})
        auth trunk ${lib.escapeShellArg t.username} "$s"
      ''}
    } > ${runDir}/pjsip-secrets.conf
    chown asterisk:asterisk ${runDir}/pjsip-secrets.conf
    # nginx reads as root what it includes, before it drops to its own user.
    printf 'map $http_authorization $api_allowed {\n  default 0;\n  "Bearer %s" 1;\n}\n' "$(secret ${lib.escapeShellArg cfg.apiTokenFile})" > ${runDir}/api-token.conf
    chown nginx:nginx ${runDir}/api-token.conf
    chgrp nginx ${runDir}/phones/*.html
    chmod 0440 ${runDir}/phones/*.html
  '';

  api = path: {
    alias = path;
    extraConfig = ''
      auth_request off;
      # Not 401, which is sent on to authentik.
      if ($api_allowed = 0) { return 403; }
      autoindex on;
      autoindex_format json;
      limit_except GET { deny all; }
    '';
  };
in
{
  options.services.cluster-asterisk = {
    enable = lib.mkEnableOption "Asterisk for the directory's users";
    package = mkOption { type = types.package; };
    hostname = mkOption { type = types.str; };
    publicIPv4 = mkOption {
      type = types.str;
      description = "The address the other side reaches this server at.";
    };
    users = mkOption {
      type = types.attrsOf types.attrs;
      default = { };
      description = "login -> { extension; number; displayName; signIn; secretFile; }.";
    };
    countryCode = mkOption { type = types.str; };
    international = mkOption { type = types.bool; };
    emergencyNumbers = mkOption { type = types.listOf types.str; };
    maxOutboundCalls = mkOption { type = types.ints.positive; };
    ringSeconds = mkOption { type = types.ints.positive; };
    record = mkOption { type = types.str; };
    ringGroups = mkOption { type = types.attrsOf types.attrs; };
    trunk = mkOption { type = types.nullOr types.attrs; };
    trunkPasswordFile = mkOption {
      type = types.nullOr types.path;
      default = null;
    };
    rtpPorts = mkOption { type = types.attrsOf types.port; };
    dialplan = mkOption { type = types.lines; };
    acmeEmail = mkOption { type = types.str; };
    apiTokenFile = mkOption { type = types.path; };
    oidc = {
      issuer = mkOption { type = types.str; };
      clientId = mkOption { type = types.str; };
      clientSecretFile = mkOption { type = types.path; };
      cookieSecretFile = mkOption { type = types.path; };
    };
  };

  config = lib.mkIf cfg.enable {
    services.asterisk = {
      enable = true;
      inherit (cfg) package;
      # Only what is written here: the samples configure channels nobody uses.
      useTheseDefaultConfFiles = [ ];
      confFiles = {
        # The module's own, but for the data (prompts, documentation), which is the
        # package's: /var/lib/asterisk is the app's state, and starts out empty.
        "asterisk.conf" = ''
          [directories]
          astetcdir => /etc/asterisk
          astmoddir => ${cfg.package}/lib/asterisk/modules
          astvarlibdir => /var/lib/asterisk
          astdbdir => /var/lib/asterisk
          astkeydir => /var/lib/asterisk
          astdatadir => ${cfg.package}/var/lib/asterisk
          astagidir => ${cfg.package}/var/lib/asterisk/agi-bin
          astspooldir => ${spool}
          astrundir => /run/asterisk
          astlogdir => /var/log/asterisk
          astsbindir => ${cfg.package}/sbin
        '';
        "modules.conf" = ''
          [modules]
          autoload=no
          ${joined (m: "load => ${m}.so") loadedModules}
        '';
        "logger.conf" = ''
          [general]
          [logfiles]
          syslog.local0 => notice,warning,error
        '';
        "rtp.conf" = ''
          [general]
          rtpstart=${toString cfg.rtpPorts.from}
          rtpend=${toString cfg.rtpPorts.to}
          strictrtp=yes
        '';
        "pjsip.conf" = pjsip;
        "extensions.conf" = extensionsConf;
        "voicemail.conf" = ''
          [general]
          format=wav
          attach=no
          maxsecs=300
          minsecs=2
          maxmsg=200
          skipms=3000
          review=yes
          [default]
          ; The PIN is asked for nowhere (*97 is by the telephone's own sign-in), and the
          ; hyphen keeps it from being changed.
          ${joined (u: "${u.extension} => -${u.extension},${clean u.displayName}") users}
        '';
        "cdr.conf" = ''
          [general]
          enable=yes
          unanswered=yes
        '';
        "cdr_custom.conf" = ''
          [mappings]
          calls.csv => ${lib.concatMapStringsSep "," (c: "\${CSV_QUOTE(\${${c}})}") callColumns}
        '';
        "cel.conf" = "";
        "features.conf" = "";
        "acl.conf" = "";
        "pjproject.conf" = "";
        "udptl.conf" = "";
        "musiconhold.conf" = ''
          [default]
          mode=files
          directory=${cfg.package}/var/lib/asterisk/moh
        '';
      };
    };

    systemd.services.asterisk = {
      after = [
        "network-online.target"
        "asterisk-secrets.service"
        "acme-${cfg.hostname}.service"
      ];
      wants = [
        "network-online.target"
        "acme-${cfg.hostname}.service"
      ];
      requires = [ "asterisk-secrets.service" ];
      serviceConfig = {
        RuntimeDirectory = "asterisk";
        Restart = "on-failure";
        NoNewPrivileges = true;
        ProtectSystem = "full";
        ProtectHome = true;
        PrivateTmp = true;
      };
    };

    systemd.services.asterisk-secrets = {
      description = "Write the telephones' passwords where Asterisk and nginx read them";
      before = [ "nginx.service" ];
      requiredBy = [ "nginx.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = writeSecrets;
      };
    };

    # The mounts are the host's, made as root. nginx reads what the API serves.
    users.users.nginx.extraGroups = [ "asterisk" ];
    systemd.tmpfiles.rules = map (d: "d ${d} 0750 asterisk asterisk -") [
      "/var/lib/asterisk"
      "/var/lib/asterisk/keys"
      spool
      recordings
      "${spool}/voicemail"
      "${spool}/voicemail/default"
      "${spool}/tmp"
      "/var/log/asterisk"
      "/var/log/asterisk/cdr-custom"
    ];

    security.acme = {
      acceptTerms = true;
      defaults.email = cfg.acmeEmail;
      certs.${cfg.hostname} = {
        group = "asterisk-certificate";
        # The configuration again, calls left alone.
        reloadServices = [ "asterisk.service" ];
      };
    };
    users.groups.asterisk-certificate.members = [
      "asterisk"
      "nginx"
    ];

    services.oauth2-proxy = {
      enable = true;
      provider = "oidc";
      clientID = cfg.oidc.clientId;
      clientSecretFile = cfg.oidc.clientSecretFile;
      cookie = {
        secretFile = cfg.oidc.cookieSecretFile;
        expire = "8h0m0s";
      };
      oidcIssuerUrl = cfg.oidc.issuer;
      redirectURL = "https://${cfg.hostname}/oauth2/callback";
      # authentik says who may use the application; whose page it is, the name says.
      email.domains = [ "*" ];
      setXauthrequest = true;
      reverseProxy = true;
      trustedProxyIP = [ "127.0.0.1" ];
      extraConfig = {
        code-challenge-method = "S256";
        skip-provider-button = true;
      };
      nginx = {
        domain = cfg.hostname;
        virtualHosts.${cfg.hostname} = { };
      };
    };
    # It asks the issuer for its keys as it starts, which may be up later than this.
    systemd.services.oauth2-proxy.serviceConfig = {
      Restart = lib.mkForce "always";
      RestartSec = lib.mkForce 5;
    };
    systemd.services.oauth2-proxy.unitConfig.StartLimitIntervalSec = 0;

    services.nginx = {
      enable = true;
      recommendedProxySettings = true;
      recommendedTlsSettings = true;
      # oauth2-proxy's module sets two proxy_set_header in "/", which drops the inherited
      # ones there. "/" is files (below), never a proxy, so there is nothing to drop.
      checkConfig.skips = options.services.nginx.checkConfig.skips.default ++ [
        "proxy_set_header_redefinition"
      ];
      appendHttpConfig = ''
        include ${runDir}/api-token.conf;
        # authentik's name for a user -> their page.
        map $asterisk_sign_in $asterisk_login {
          default "";
          ${joined (u: "\"${u.signIn}\" ${u.login};") users}
        }
      '';
      virtualHosts.${cfg.hostname} = {
        default = true;
        enableACME = true;
        forceSSL = true;
        locations = {
          "/" = {
            root = "${runDir}/phones";
            extraConfig = ''
              auth_request_set $asterisk_sign_in $upstream_http_x_auth_request_preferred_username;
              add_header Cache-Control "no-store" always;
              default_type text/html;
              try_files /$asterisk_login.html =403;
            '';
          };
          "/api/voicemail/" = api "${spool}/voicemail/default/";
          "/api/recordings/" = api "${recordings}/";
          "/api/calls/" = api "/var/log/asterisk/cdr-custom/";
        };
      };
    };
  };
}
