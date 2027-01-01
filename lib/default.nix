# lib/default.nix — cluster helper library. `import ./lib { inherit lib; }`.
{ lib }:
let
  net = import ./net.nix { inherit lib; };
  githubRepos = import ./github-repos.nix { inherit lib; };
in
net
// {
  net = net;
  dns = import ./dns.nix { inherit lib; };
  juicefs = import ./juicefs.nix { inherit lib; };
  backupTarget = import ./backup-target.nix { inherit lib; };
  mkAppContainer = import ./mk-app-container.nix { inherit lib; };
  nomad = import ./nomad.nix;
  ssh = import ./ssh.nix;
  nomadPki = import ./nomad-pki.nix { inherit lib; };
  inherit githubRepos;
  appSources = import ./app-sources.nix { inherit lib githubRepos; };
  wordpress = import ./wordpress.nix { inherit lib; };
  workers = import ./workers.nix { inherit lib; };
  devData = import ./dev-data.nix { inherit lib; };
  projectInputs = import ./project-inputs.nix { inherit lib; };
}
