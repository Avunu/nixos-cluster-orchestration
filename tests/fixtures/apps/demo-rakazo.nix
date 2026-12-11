# demo-rakazo — the rakazo kind, over a stand-in server, with bot computers on Incus.
{ pkgs, ... }:
{
  rakazo = {
    package = import ../stubs/rakazo.nix { inherit pkgs; };
    hostname = "rakazo.example.com";
    computers = {
      provider = "incus";
      max = 2;
    };
  };
  tunnel.id = "00000000-0000-4000-8000-000000000004";
}
