# modules/workers.nix — clusterApps.<name>.mail and .signIn: the app's use of the shared email
# relay and sign-in service (topology.cloud.workers, lib/workers.nix).
#
#   mail.from = "shop@example.com";
#   signIn.displayName = "The Shop";
#
# `mail.from` makes a secret of the app's own, `<name>-email-relay`. The container gets it at
# /run/secrets/email-relay, as an env file, and `avc workers deploy` gives the same value to the
# relay, with a row that lets the app send from that domain and no other. Without the line there
# is no row, and the relay refuses the app whatever it still holds.
#
# Where a client's own Cloudflare account has the Workers, `mail.account` and `signIn.account`
# name it (topology.cloud.workers.accounts).
#
# The wordpress kind configures the site for both. Odoo and Frappe keep their relay and sign-in
# settings in their own database, so there the row and the secret are made and the app's side is
# entered once by hand.
{
  config,
  lib,
  pkgs,
  topology,
  clusterLib,
  ...
}:
let
  inherit (lib) mkOption types;
  wk = clusterLib.workers;
  own = lib.filterAttrs (_: a: a.preview.of == null) config.clusterApps;
  mailApps = lib.filterAttrs (_: a: a.mail.from != null) own;
  signInApps = lib.filterAttrs (_: a: a.signIn != null) own;
  accounts = wk.accountsOf topology;
  others = removeAttrs accounts [ "default" ];
  using = account: lib.filterAttrs (_: a: a.account == account);
  mailIn = account: using account (lib.mapAttrs (_: a: a.mail) mailApps);
  signInIn = account: using account (lib.mapAttrs (_: a: a.signIn) signInApps);
  where =
    account:
    "topology.cloud.workers${lib.optionalString (account != "default") ".accounts.${account}"}";
  # Two rows with one name fail the Worker's deploy; say so here, where the apps are named.
  twice = names: lib.attrNames (lib.filterAttrs (_: l: lib.length l > 1) (lib.groupBy (n: n) names));
in
{
  options.clusterApps = mkOption {
    type = types.attrsOf (
      types.submodule (
        { name, config, ... }:
        let
          # A WordPress site's live name and the one a conversion is verified at; its others
          # redirect.
          w = config.wordpress or null;
          callbacks = lib.optionals (w != null) (
            map (h: "https://${h}/?jwt_auth_callback=1") (
              [ w.domain ] ++ lib.optional (w.stagingDomain != null) w.stagingDomain
            )
          );
        in
        {
          options.mail = {
            from = mkOption {
              type = types.nullOr (types.strMatching "[^@ ]+@[^@ ]+");
              default = null;
              example = "shop@example.com";
              description = ''
                The address the app sends from, through the email relay. Its domain must be in
                the Cloudflare account the relay runs in (`account`).
              '';
            };
            account = mkOption {
              type = types.str;
              default = "default";
              example = "client";
              description = ''
                Whose relay: a name in `topology.cloud.workers.accounts`, or `default` for
                the one of `topology.cloud.workers` itself.
              '';
            };
            replyTo = mkOption {
              type = types.nullOr types.str;
              default = null;
              description = "Who gets the replies, where a message names nobody. WordPress only.";
            };
            slug = mkOption {
              type = types.strMatching "[a-z0-9][a-z0-9-]{0,62}";
              default = name;
              defaultText = lib.literalExpression "the app's name";
              description = "The app's name at the relay.";
            };
            platform = mkOption {
              type = types.enum [
                "odoo"
                "frappe"
                "lmtp"
                "wordpress"
              ];
              description = "What the app is, to the relay. Set by the kind.";
            };
            sendDomains = mkOption {
              type = types.listOf types.str;
              default = lib.optional (config.mail.from != null) (wk.domainOf config.mail.from);
              defaultText = lib.literalExpression "the domain of `from`";
              description = "The domains the relay lets the app send from.";
            };
          };

          options.signIn = mkOption {
            default = null;
            description = "The app as a client of the sign-in service, without a client secret (PKCE).";
            type = types.nullOr (
              types.submodule {
                options = {
                  account = mkOption {
                    type = types.str;
                    default = "default";
                    example = "client";
                    description = ''
                      Whose sign-in service: a name in `topology.cloud.workers.accounts`, or `default` for
                      the one of `topology.cloud.workers` itself.
                    '';
                  };
                  clientId = mkOption {
                    type = types.str;
                    default = name;
                    defaultText = lib.literalExpression "the app's name";
                    description = "Its id there. People's links to their accounts are kept under it: do not change it.";
                  };
                  displayName = mkOption {
                    type = types.str;
                    example = "The Shop";
                    description = "The name on the sign-in page and in its messages.";
                  };
                  redirectUris = mkOption {
                    type = types.listOf (types.strMatching "https://.+");
                    default = callbacks;
                    defaultText = lib.literalExpression "a WordPress site's domain and stagingDomain";
                    description = "Where a sign-in may return to, exactly. Required where the app is no WordPress site.";
                  };
                  replyToEmail = mkOption {
                    type = types.nullOr types.str;
                    default = null;
                    description = "Who gets the replies to the sign-in messages.";
                  };
                };
              }
            );
          };

          config = lib.mkMerge [
            (lib.mkIf ((config.odoo or null) != null) { mail.platform = lib.mkDefault "odoo"; })
            (lib.mkIf ((config.frappe or null) != null) { mail.platform = lib.mkDefault "frappe"; })
            # Not on a preview slot: a copy of production must not mail its customers.
            (lib.mkIf (config.mail.from != null && config.preview.of == null) {
              secrets.email-relay = {
                generator = wk.mailGenerator name;
                file = "env";
              };
            })
          ];
        }
      )
    );
  };

  config = {
    cluster.secrets.generators =
      # The operator's token for each other account; the first one's is modules/vars.nix's.
      lib.mapAttrs' (
        account: w:
        lib.nameValuePair (wk.tokenGenerator account) {
          share = true;
          prompts.provision-token = {
            description = "cloudflare: an API token of the account ${account} (${w.accountId}), for `avc workers` (Account: Workers Scripts, Email Sending, and D1 and R2 Storage where its Workers use them -- write. Zone: Zone read, Workers Routes write)";
            type = "hidden";
            persist = true;
          };
          files.provision-token.deploy = false;
        }
      ) others
      // lib.mapAttrs' (
        n: _:
        lib.nameValuePair (wk.mailGenerator n) {
          share = true;
          # The Worker's half is read by avc on the operator's machine, never by a node.
          files.secret.deploy = false;
          files.env = { };
          runtimeInputs = [
            pkgs.coreutils
            pkgs.openssl
          ];
          script = ''
            openssl rand -hex 32 | tr -d '\n' > "$out/secret"
            printf "CLOUDFLARE_EMAIL_RELAY_SECRET='%s'\n" "$(cat "$out/secret")" > "$out/env"
          '';
        }
      ) mailApps;

    assertions = [
      {
        assertion =
          lib.all (a: !(a ? accounts)) (lib.attrValues others)
          && !(topology.cloud.workers.accounts or { } ? default);
        message = "topology.cloud.workers.accounts: `default` is the name of topology.cloud.workers itself, and an account holds no others.";
      }
    ]
    ++ map (id: {
      assertion = false;
      message = "topology.cloud.workers: two accounts have the id ${id}. Give the Workers of one account in one place, or each deploy would undo the other's.";
    }) (twice (map (a: a.accountId) (lib.attrValues accounts)))
    ++ lib.mapAttrsToList (n: a: {
      assertion = wk.emailRelayOf topology a.mail.account != null;
      message = "clusterApps.${n}: mail.from is set, and ${where a.mail.account}.emailRelay is not: there is no relay to send through.";
    }) mailApps
    ++ lib.mapAttrsToList (n: a: {
      assertion = wk.signInOf topology a.signIn.account != null;
      message = "clusterApps.${n}: signIn is set, and ${where a.signIn.account}.signIn is not: there is no service to sign in with.";
    }) signInApps
    ++ lib.mapAttrsToList (n: a: {
      assertion = a.signIn.redirectUris != [ ];
      message = "clusterApps.${n}: signIn.redirectUris is empty, so no sign-in could return to the app.";
    }) signInApps
    ++ lib.concatLists (
      lib.mapAttrsToList (
        account: w:
        map
          (s: {
            assertion = false;
            message = "The email relay would have two rows named ${s}: give one app another mail.slug, or take it out of ${where account}.emailRelay.tenants.";
          })
          (
            twice (
              map (t: t.slug) (w.emailRelay.tenants or [ ]) ++ lib.mapAttrsToList (_: m: m.slug) (mailIn account)
            )
          )
        ++
          map
            (s: {
              assertion = false;
              message = "The sign-in service would have two clients named ${s}: give one app another signIn.clientId, or take it out of ${where account}.signIn.tenants.";
            })
            (
              twice (
                map (t: t.clientId) (w.signIn.tenants or [ ])
                ++ lib.mapAttrsToList (_: c: c.clientId) (signInIn account)
              )
            )
        ++ map (t: {
          assertion = (w.emailRelay.bucket or "") != null;
          message = "${where account}.emailRelay: ${t.slug} receives mail (`domains`), which the relay stores first, and `bucket` is null.";
        }) (lib.filter (t: (t.domains or [ ]) != [ ]) (w.emailRelay.tenants or [ ]))
      ) accounts
    );
  };
}
