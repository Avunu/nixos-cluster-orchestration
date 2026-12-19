# demo-autocraft — the autocraft kind, over a stand-in server.
{ pkgs, ... }:
{
  autocraft = {
    package = import ../stubs/autocraft.nix { inherit pkgs; };
    hostname = "autocraft.example.com";
    homeOwner = "example-org";
    operators = [ "alice" ];
    trackedRepos = [
      "example-org/one"
      "example-org/two"
    ];
    repoSwitches."example-org/two" = {
      review = true;
      merge = true;
    };
    repoStatus = {
      hostname = "status.example.com";
      categories."example-org/one" = "library";
    };
  };
  tunnel.id = "00000000-0000-4000-8000-000000000007";
}
