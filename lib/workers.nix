# lib/workers.nix — the two shared Cloudflare Workers the apps use, as avc deploys them:
# the email relay (Avunu/email-relay-worker) and the sign-in service (Avunu/jwt-auth-worker).
#
#   topology.cloud.workers = {
#     accountId = "…";
#     emailRelay = { hostname = "email-relay.example.com"; };
#     signIn = { hostname = "auth.example.com"; from = "login@example.com"; turnstileSiteKey = "…"; };
#     # A client's own Cloudflare account, with Workers of its own there.
#     accounts.client = { accountId = "…"; emailRelay = { hostname = "email-relay.client.example"; }; };
#   };
#
# An app uses one by saying so (modules/workers.nix): `mail.from`, `signIn`. Its row in the
# Worker's list, and for mail the secret the two share, follow from that, on both sides.
# A row for something that is no app here goes in `tenants`, as the Worker's own README has it;
# a relay secret for such a row is set by hand, and avc leaves it as it is.
{ lib }:
rec {
  # The accounts by name: the topology's own is `default`, and the rest are named there.
  accountsOf =
    topology:
    let
      w = topology.cloud.workers or { };
    in
    lib.optionalAttrs (w ? accountId) { default = removeAttrs w [ "accounts" ]; } // w.accounts or { };

  emailRelayOf = topology: account: (accountsOf topology).${account}.emailRelay or null;
  signInOf = topology: account: (accountsOf topology).${account}.signIn or null;

  # The generator of the token avc uses in an account.
  tokenGenerator = account: if account == "default" then "cloudflare" else "cloudflare-${account}";

  # The secret of an app's row, on the app's side and on the Worker's.
  mailGenerator = app: "${app}-email-relay";

  relayUrl =
    topology: mail: "https://${(emailRelayOf topology mail.account).hostname}/send/${mail.slug}";
  issuer = topology: account: "https://${(signInOf topology account).hostname}";

  # As the relay's own secretNameFor.
  tenantSecret = slug: "TENANT_${lib.toUpper (lib.replaceStrings [ "-" ] [ "_" ] slug)}";

  domainOf = address: lib.last (lib.splitString "@" address);

  # What avc reads (the flake's `cloud.workers`): per account, its token's secret and its Workers.
  deployments =
    { topology, apps }:
    lib.filterAttrs (_: a: a.workers != { }) (
      lib.mapAttrs (account: w: {
        inherit (w) accountId;
        token = "${tokenGenerator account}/provision-token";
        workers = workersOf { inherit topology apps account; };
      }) (accountsOf topology)
    );

  # Per Worker of one account: its wrangler configuration, its list, and which of its secrets
  # come from where.
  workersOf =
    {
      topology,
      apps,
      account,
    }:
    let
      w = (accountsOf topology).${account};
      relay = emailRelayOf topology account;
      auth = signInOf topology account;
      mailApps = lib.filterAttrs (_: a: (a.mail.from or null) != null && a.mail.account == account) apps;
      signInApps = lib.filterAttrs (_: a: (a.signIn or null) != null && a.signIn.account == account) apps;
      # null: a relay that only sends stores nothing, and needs no R2 in its account.
      bucket = relay.bucket or "email-relay-inbox";
      shared = hostname: {
        account_id = w.accountId;
        observability = {
          enabled = true;
          head_sampling_rate = 1;
        };
        routes = [
          {
            pattern = hostname;
            custom_domain = true;
          }
        ];
        send_email = [ { name = "EMAIL"; } ];
      };
      byKey = key: lib.sort (a: b: a.${key} < b.${key});
    in
    lib.optionalAttrs (relay != null) {
      emailRelay = {
        source = "email-relay";
        config = shared relay.hostname // {
          name = relay.name or "email-relay";
          compatibility_date = "2026-08-22";
          # Kept on: a tenant set up by hand may send to the workers.dev address.
          workers_dev = true;
          r2_buckets = lib.optional (bucket != null) {
            binding = "INBOX";
            bucket_name = bucket;
          };
          durable_objects.bindings = [
            {
              name = "INBOX_QUEUE";
              class_name = "InboxQueue";
            }
          ];
          # The package's own; never edited.
          migrations = [
            {
              tag = "v1";
              new_sqlite_classes = [ "InboxQueue" ];
            }
          ];
        };
        tenants = byKey "slug" (
          relay.tenants or [ ]
          ++ lib.mapAttrsToList (_: a: {
            inherit (a.mail) slug platform sendDomains;
          }) mailApps
        );
        key = "slug";
        # What tells this Worker from any other in the account, whatever its name there.
        classes = [ "InboxQueue" ];
        # Worker secret -> the secret of this site that holds its value.
        secrets = lib.mapAttrs' (
          app: a: lib.nameValuePair (tenantSecret a.mail.slug) "${mailGenerator app}/secret"
        ) mailApps;
        held = { };
        sendDomains = lib.unique (lib.concatMap (a: a.mail.sendDomains) (lib.attrValues mailApps));
      };
    }
    // lib.optionalAttrs (auth != null) {
      signIn = {
        source = "jwt-auth";
        config = shared auth.hostname // {
          name = auth.name or "sign-in";
          compatibility_date = "2026-07-10";
          compatibility_flags = [ "nodejs_compat" ];
          workers_dev = false;
          d1_databases = [
            {
              binding = "DB";
              database_name = auth.database or (auth.name or "sign-in");
              # avc adds the id and the package's migrations.
            }
          ];
          durable_objects.bindings = [
            {
              name = "LOGIN_GUARD";
              class_name = "LoginGuard";
            }
          ];
          migrations =
            auth.migrations or [
              {
                tag = "v1";
                new_sqlite_classes = [ "LoginGuard" ];
              }
            ];
          # The namespaces are the account's: another Worker there with the same numbers
          # would share their counts.
          ratelimits = [
            {
              name = "RL_EMAIL";
              namespace_id = auth.rateLimits.email or "1001";
              simple = {
                limit = 5;
                period = 60;
              };
            }
            {
              name = "RL_IP";
              namespace_id = auth.rateLimits.ip or "1002";
              simple = {
                limit = 30;
                period = 60;
              };
            }
          ];
          vars = {
            ISSUER = issuer topology account;
            FROM_EMAIL = auth.from;
            TURNSTILE_SITE_KEY = auth.turnstileSiteKey;
            SESSION_IDLE_DAYS = toString (auth.sessionIdleDays or 14);
            SESSION_ABSOLUTE_DAYS = toString (auth.sessionAbsoluteDays or 90);
          };
        };
        tenants = byKey "clientId" (
          auth.tenants or [ ]
          ++ lib.mapAttrsToList (
            _: a:
            {
              inherit (a.signIn) clientId displayName redirectUris;
            }
            // lib.optionalAttrs (a.signIn.replyToEmail != null) { inherit (a.signIn) replyToEmail; }
          ) signInApps
        );
        key = "clientId";
        classes = [
          "LoginGuard"
          "LoginFlow"
        ];
        secrets = { };
        # Secrets avc never changes, only sets on a Worker that has none.
        # AUTH_SECRET encrypts the signing keys in the database: another one signs everyone out
        # and leaves those keys unreadable.
        held = {
          AUTH_SECRET = "random";
          TURNSTILE_SECRET_KEY = "ask";
        };
        sendDomains = [ (domainOf auth.from) ];
      };
    };
}
