# demo-mail — the stalwart kind, with one account in the plan.
{ ... }:
{
  stalwart = {
    hostname = "mail.example.com";
    domains = [
      "example.com"
      "example.net"
    ];
    plan = [
      {
        "@type" = "upsert";
        object = "Account";
        matchOn = [
          "name"
          "domainId"
        ];
        value.alice = {
          "@type" = "User";
          name = "alice";
          domainId = "#domain0";
        };
      }
    ];
  };
  tunnel.id = "00000000-0000-4000-8000-000000000005";
}
