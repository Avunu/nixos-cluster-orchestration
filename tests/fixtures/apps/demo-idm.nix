# demo-idm — the sambaDc kind: a Samba AD DC, with authentik in front of it.
{ ... }:
{
  sambaDc = {
    realm = "AD.EXAMPLE.COM";
    netbiosName = "EXAMPLE";
    privateIp4 = "10.21.0.10";
    upnSuffix = "example.com";
    pkinit = {
      enable = true;
      cards.alice = 12345678;
    };
    server = {
      groups = {
        grafana-admins = {
          gidNumber = 10100;
          members = [ "alice" ];
        };
        staff = {
          gidNumber = 10101;
          members = [ "alice" ];
        };
      };
      users.alice = {
        mail = "alice@example.com";
        uidNumber = 10001;
        gidNumber = 10100;
      };
    };
    authentik = {
      enable = true;
      hostname = "auth.example.com";
    };
  };
  tunnel.id = "00000000-0000-4000-8000-000000000003";
}
