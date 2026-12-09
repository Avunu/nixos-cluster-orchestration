# DRAFT for Avunu/bench_gcl (which has no flake.nix today: it is a classic bench with
# apps/ checkouts). Modeled on Avunu/bench_avunu. Needs, before it builds:
#  - apps/* as git submodules (see gitmodules.txt next to this file), pinned to a branch
#    that matches the Frappe major version production runs [CONFIRM: v15, v16 or develop];
#  - `bench-update --node-hashes` for the yarn hashes; `nix flake lock`.
{
  description = "gcl: Frappe bench (frappe-nix)";

  inputs = {
    self.submodules = true;
    frappe-nix.url = "github:Avunu/frappe-nix/release";
    nixpkgs.follows = "frappe-nix/nixpkgs";
  };

  outputs =
    { self, frappe-nix, ... }@inputs:
    frappe-nix.lib.mkFlake { inherit inputs; } (
      { ... }:
      {
        imports = [ frappe-nix.flakeModules.default ];
        systems = [ "x86_64-linux" "aarch64-darwin" ];
        perSystem =
          { pkgs, ... }:
          {
            frappe-nix = {
              enable = true;
              name = "gcl";
              defaultSite = "gapchurchleague.com";
              workspaceRoot = ./.;
              python = pkgs.python314;
              nodejs = pkgs.nodejs_24;
              # The old bench's app named `esign` was renamed upstream to esign_webforms
              # in bench_avunu; if the site still has `esign` installed, rename it in place:
              # renamedApps.esign = "esign_webforms";   # [CONFIRM which the GCL site has]
            };
          };
      }
    );
}
