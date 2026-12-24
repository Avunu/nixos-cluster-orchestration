# lib/dns.nix — DNS records the site declares, as OpenTofu makes them (lib/cloud.nix).
#
# A record comes from one of four places: a hostname on an app's tunnel (a proxied
# CNAME), an app's public address (network.publicHostnames, A and AAAA), what an app or
# its kind adds (`dns`, such as a mail server's MX and DKIM key), and the site's own
# (topology.cloud.cloudflare.records).
#
# ── A record that is there already ────────────────────────────────────────────
# A zone is usually older than the cluster, and a record in it may be what a live
# service, elsewhere, is found by. So every plan reads the zones' records and sorts what
# is at the names this site wants:
#
#   ours        its comment starts with "<site>: ", which every record made here has.
#   identical   made by hand and saying just what we would: imported.
#   foreign     anything else. Then nothing is made for the app: none of its records,
#               since half of them (an MX here, its SPF still naming the old server) is
#               worse than none. OpenTofu warns (`check.dns_in_use`), naming each.
#
# An app staged beside the server it will replace therefore changes nothing in DNS until
# someone says so: `cloud.cloudflare.adopt = [ "example.com MX" ]` takes that one record
# over (imported, then changed in place), or the old record is deleted by hand. Where
# there are several foreign ones, as five MX of a mail provider, the extra ones are
# deleted by hand: OpenTofu destroys nothing it did not make.
#
# A record already ours is never held back by a foreign one that turns up later, so
# nothing live is removed for that. `independent` records (a DKIM key under a selector
# of our own) are made whatever the app's others wait for.
{ lib }:
let
  inherit (lib) mkOption types;
in
rec {
  recordType = types.submodule {
    options = {
      name = mkOption {
        type = types.str;
        example = "_dmarc.example.com";
        description = "The record's full name, with no trailing dot.";
      };
      type = mkOption {
        type = types.enum [
          "A"
          "AAAA"
          "CNAME"
          "TXT"
          "MX"
          "SRV"
          "CAA"
          "NS"
        ];
      };
      content = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "v=spf1 -all";
        description = "Its value, for every type but SRV and CAA. A TXT value is given plain: it is quoted, and split at 255 characters, when the record is made.";
      };
      data = mkOption {
        type = types.nullOr (types.attrsOf (types.either types.int types.str));
        default = null;
        example = {
          priority = 0;
          weight = 1;
          port = 993;
          target = "mail.example.com";
        };
        description = "The value of an SRV (`priority`, `weight`, `port`, `target`) or CAA (`flags`, `tag`, `value`) record.";
      };
      priority = mkOption {
        type = types.nullOr types.ints.unsigned;
        default = null;
        description = "An MX record's preference.";
      };
      ttl = mkOption {
        type = types.ints.positive;
        default = 1;
        description = "In seconds; 1 leaves it to Cloudflare.";
      };
      proxied = mkOption {
        type = types.bool;
        default = false;
        description = "Whether Cloudflare's proxy answers for the name (A, AAAA and CNAME only).";
      };
      independent = mkOption {
        type = types.bool;
        default = false;
        description = "Made even while the app's other records wait for a name that is in use (lib/dns.nix).";
      };
    };
  };

  # The defaults of recordType, for a record that has not been through it (the topology's).
  full =
    r:
    {
      content = null;
      data = null;
      priority = null;
      ttl = 1;
      proxied = false;
      independent = false;
    }
    // r;

  # A TXT value as the provider's API takes it: quoted strings of at most 255 characters.
  quoteTxt =
    s:
    let
      n = lib.stringLength s;
      chunks = lib.genList (i: builtins.substring (i * 255) 255 s) ((n + 254) / 255);
    in
    if n == 0 then ''""'' else lib.concatMapStringsSep " " (c: ''"${c}"'') chunks;

  # A TXT record is one of several at its name, told apart by what it starts with.
  txtTag =
    s:
    let
      known = lib.filter (t: lib.hasPrefix t s) [
        "v=spf1"
        "v=DMARC1"
        "v=DKIM1"
        "v=STSv1"
        "v=TLSRPTv1"
      ];
    in
    if known == [ ] then s else lib.head known;

  hash = s: builtins.substring 0 8 (builtins.hashString "sha256" s);
  value = r: if r.data != null then builtins.toJSON r.data else toString r.content;

  # Which of a name's records a record replaces: one address or alias per name, one TXT
  # per tag. Of the others there may be several, each its own.
  isAddress =
    t:
    lib.elem t [
      "A"
      "AAAA"
      "CNAME"
    ];
  single = r: isAddress r.type || (r.type == "TXT" && txtTag r.content != r.content);
  # A record in the way of ours: any address or alias for an address, and otherwise one
  # of the same type (and tag). A CAA beside ours only adds to it.
  slotTypes =
    r:
    if isAddress r.type then
      [
        "A"
        "AAAA"
        "CNAME"
      ]
    else
      [ r.type ];

  slug =
    s:
    lib.replaceStrings
      [
        "."
        "-"
        "/"
        ":"
        "*"
        "@"
        "="
      ]
      [
        "_"
        "_"
        "_"
        "_"
        "star"
        "_"
        "_"
      ]
      s;
  # The resource's name. A tunnel's CNAME keeps the one it had before there were others.
  keyOf =
    r:
    r.key or (
      slug (lib.toLower "${r.name}_${r.type}")
      + (
        if r.type == "TXT" then
          "_"
          + (
            if single r then slug (lib.toLower (lib.removePrefix "v=" (txtTag r.content))) else hash r.content
          )
        else
          lib.optionalString (!(single r)) "_${hash (value r)}"
      )
    );

  # A string OpenTofu must not read as a template.
  literal = lib.replaceStrings [ "\${" "%{" ] [ "$\${" "%%{" ];

  # What a mail domain needs in DNS for a server that sends and receives by itself.
  mailRecords =
    {
      domain,
      hostname,
      spf,
      dkim, # [ { selector; publicKey; } ], the key base64 with no PEM lines
      dmarc,
      mtaStsId, # null: no policy
      services, # SRV: [ { service; port; } ]
    }:
    [
      {
        name = domain;
        type = "MX";
        content = hostname;
        priority = 10;
      }
      {
        name = domain;
        type = "TXT";
        content = spf;
      }
      {
        name = "_dmarc.${domain}";
        type = "TXT";
        content = dmarc;
      }
      {
        name = "_smtp._tls.${domain}";
        type = "TXT";
        content = "v=TLSRPTv1; rua=mailto:postmaster@${domain}";
      }
    ]
    ++ lib.optional (mtaStsId != null) {
      name = "_mta-sts.${domain}";
      type = "TXT";
      content = "v=STSv1; id=${mtaStsId}";
    }
    ++ map (k: {
      name = "${k.selector}._domainkey.${domain}";
      type = "TXT";
      content = "v=DKIM1; k=rsa; h=sha256; p=${k.publicKey}";
      independent = true;
    }) dkim
    ++ map (s: {
      name = "_${s.service}._tcp.${domain}";
      type = "SRV";
      data = {
        priority = 0;
        weight = 1;
        inherit (s) port;
        target = hostname;
      };
    }) services;

  # The OpenTofu configuration for `records`: [ { app; name; type; …; zone; } ], `app` the
  # one whose records are made together, or null for one on its own.
  #   zoneIds   zone name -> its id, or an expression for it
  #   owner     the site's name, which the comments carry
  #   adopt     [ "example.com MX" ]
  #   known     a record's content for comparison, where `content` is an expression
  render =
    {
      records,
      zoneIds,
      owner,
      adopt,
    }:
    let
      wants = map (r: r // { key = keyOf r; }) records;
      dupes = lib.attrNames (lib.filterAttrs (_: rs: lib.length rs > 1) (lib.groupBy (r: r.key) wants));
      zones = lib.unique (map (r: r.zone) wants);
      norm = r: lib.toLower r.name;
      # As the API gives it back, for comparing: no quotes, and a host name in lower case.
      plain =
        r:
        if r ? known then
          r.known
        else if r.type == "TXT" then
          r.content
        else if r.content == null then
          null
        else
          lib.toLower r.content;
      expr = s: "\${${s}}";
      want = r: {
        zone = r.zone;
        name = norm r;
        inherit (r) type;
        slot = slotTypes r;
        tag = if r.type == "TXT" then literal (txtTag r.content) else "";
        content = if plain r == null then "" else literal (plain r);
        single = single r;
        # The records this site wants at the name: none of them is in another's way.
        siblings = map (s: "${s.type} ${literal (toString (plain s))}") (
          lib.filter (s: norm s == norm r && plain s != null) wants
        );
        adopt = lib.elem "${norm r} ${r.type}" (
          map (
            a:
            lib.concatStringsSep " " (
              let
                p = lib.splitString " " a;
              in
              [ (lib.toLower (lib.head p)) ] ++ map lib.toUpper (lib.tail p)
            )
          ) adopt
        );
        app = if r.independent || r.app == null then "" else r.app;
        additive = r.type == "CAA";
      };
    in
    if dupes != [ ] then
      throw "avc cloud: more than one app wants the DNS record ${
        lib.concatMapStringsSep "; " (
          k:
          lib.concatMapStringsSep " and " (r: "${r.name} ${r.type} (${toString r.app})") (
            lib.filter (r: r.key == k) wants
          )
        ) dupes
      }. A record has one owner."
    else
      lib.optionalAttrs (wants != [ ]) {
        data.cloudflare_dns_records = lib.listToAttrs (
          map (
            z:
            lib.nameValuePair (slug z) {
              zone_id = zoneIds.${z};
              max_items = 100000;
            }
          ) zones
        );
        locals = {
          dns_want = lib.listToAttrs (map (r: lib.nameValuePair r.key (want r)) wants);
          dns_live = lib.listToAttrs (
            map (
              z:
              lib.nameValuePair z (expr ''
                [for r in data.cloudflare_dns_records.${slug z}.result : {
                                  id = r.id,
                                  type = r.type,
                                  name = lower(r.name),
                                  ours = r.comment == null ? false : startswith(r.comment, "${owner}: "),
                                  content = r.content == null ? "" : r.type == "TXT" ? replace(replace(r.content, "\" \"", ""), "\"", "") : trimsuffix(lower(r.content), ".")
                                }]'')
            ) zones
          );
          dns_slot = expr ''
            { for k, w in local.dns_want : k => [
                        for r in local.dns_live[w.zone] : r
                        if r.name == w.name && contains(w.slot, r.type) && startswith(r.content, w.tag)
                      ] }'';
          # Made here before: by its comment, and by its value where a name may have several.
          dns_ours = expr ''
            { for k, w in local.dns_want : k => [
                        for r in local.dns_slot[k] : r.id
                        if r.ours && r.type == w.type && (w.single || r.content == w.content)
                      ] }'';
          dns_same = expr ''
            { for k, w in local.dns_want : k => [
                        for r in local.dns_slot[k] : r.id
                        if !r.ours && r.type == w.type && w.content != "" && r.content == w.content
                      ] }'';
          dns_foreign = expr ''
            { for k, w in local.dns_want : k => [
                        for r in local.dns_slot[k] : r
                        if !r.ours && !w.additive && !contains(w.siblings, "''${r.type} ''${r.content}")
                      ] }'';
          dns_adopted = expr ''
            { for k, w in local.dns_want : k => [
                        for r in local.dns_foreign[k] : r.id
                        if w.adopt && length(local.dns_foreign[k]) == 1 && r.type == w.type
                      ] }'';
          dns_held = expr ''
            [ for k, w in local.dns_want : k
                        if length(local.dns_ours[k]) == 0 && length(local.dns_foreign[k]) > length(local.dns_adopted[k])
                      ]'';
          dns_held_apps = expr "distinct(compact([ for k in local.dns_held : local.dns_want[k].app ]))";
          dns_made = expr ''
            { for k, w in local.dns_want : k =>
                        length(local.dns_ours[k]) > 0 || (!contains(local.dns_held, k) && !contains(local.dns_held_apps, w.app))
                      }'';
          dns_import = expr ''
            { for k, w in local.dns_want : k => [
                        for id in slice(concat(local.dns_ours[k], local.dns_same[k], local.dns_adopted[k], [""]), 0, 1) : id
                        if id != "" && local.dns_made[k]
                      ] }'';
        };
        resource.cloudflare_dns_record = lib.listToAttrs (
          map (
            r:
            lib.nameValuePair r.key (
              {
                count = expr "local.dns_made[\"${r.key}\"] ? 1 : 0";
                zone_id = zoneIds.${r.zone};
                inherit (r)
                  name
                  type
                  ttl
                  proxied
                  ;
                comment = "${owner}: ${if r.app == null then "the site's own" else r.app}";
              }
              // (
                if r.data != null then
                  { data = lib.mapAttrs (_: v: if builtins.isString v then literal v else v) r.data; }
                else
                  {
                    content =
                      if r ? known then
                        r.content
                      else
                        literal (if r.type == "TXT" then quoteTxt r.content else r.content);
                  }
              )
              // lib.optionalAttrs (r.priority != null) { inherit (r) priority; }
            )
          ) wants
        );
        imports = map (r: {
          for_each = expr "toset(local.dns_import[\"${r.key}\"])";
          to = "cloudflare_dns_record.${r.key}[0]";
          id = "${zoneIds.${r.zone}}/\${each.value}";
        }) wants;
        check.dns_in_use."assert" = {
          condition = expr "length(local.dns_held) == 0";
          error_message = "In use by a record that was not made here, so nothing was made for the app that wants it: \${join(\", \", [for k in local.dns_held : \"\${local.dns_want[k].name} \${local.dns_want[k].type}\${local.dns_want[k].app == \"\" ? \"\" : \" (\${local.dns_want[k].app})\"}\"])}. When the site is to take the name over, delete the record, or list it in topology.cloud.cloudflare.adopt.";
        };
      };
}
