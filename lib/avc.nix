# lib/avc.nix — the operations tool (tools/avc): one guided entrypoint for
# sites, apps, secrets and deploys.
#
#   nix run .#avc            # status overview + menu
#   nix run .#avc -- --help  # every menu entry is also a subcommand
{
  pkgs,
  lib ? pkgs.lib,
  # Optional provisioning tool that `avc site ...` delegates to
  # (tools/avc/avc/flows/sites.py). Not part of this library; without it those
  # commands say so and everything else works.
  siteProvisioner ? null,
  # agenix-rekey's `agenix` (this flake's packages.agenix): `agenix rekey` after every
  # change to a secret. Without it avc runs the site's own, `nix run .#agenix`.
  agenixRekey ? null,
  # nixos-common's `lib.sealedAge` (lib/age.nix).
  sealedAge,
}:
let
  python = pkgs.python3;
  # The operators' keys are YubiKeys (modules/secrets.nix): age finds a plugin on PATH,
  # so it comes with the binary. Go age, as `agenix rekey` runs it, with
  # age-plugin-yubikey 0.6.0 (lib/age.nix). A node's key is an `age1pq1` one, which
  # needs no plugin.
  ages = import ./age.nix { inherit pkgs sealedAge; };
  age = ages.operator;
  cloudTofu = pkgs.opentofu.withPlugins (ps: [
    ps.ovh_ovh
    ps.aminueza_minio
    ps.cloudflare_cloudflare
    ps.hashicorp_random
  ]);
in
python.pkgs.buildPythonApplication {
  pname = "avc";
  version = "0.1.0";
  pyproject = true;
  src = ../tools/avc;

  build-system = [ python.pkgs.setuptools ];
  dependencies = with python.pkgs; [
    questionary
    rich
    # `avc ci installations` signs in as the site's GitHub App, with its private key,
    # on the operator's machine (tools/avc/avc/flows/ci.py).
    cryptography
  ];

  # git: the ship pipeline's tests run against a real clone and a protected remote
  # (tools/avc/tests/test_ship.py).
  # age, bubblewrap: the generator runner's tests run it for real, with a plain age key
  # (tools/avc/tests/test_runner.py).
  nativeCheckInputs = [
    python.pkgs.pytestCheckHook
    pkgs.git
    pkgs.age
    pkgs.bubblewrap
    pkgs.openssh
  ];

  # A site with real ciphertext and what agenix-rekey made of it: the runner's names for
  # a node's rekeyed files are held to those (tools/avc/tests/test_runner.py).
  env.AVC_AGENIX_FIXTURE = "${../tests/fixtures/agenix}";
  # One site and the repositories it uses: avc's reading of them is held to the same
  # answer as the cluster-ci Worker's (tools/avc/tests/test_ci.py).
  env.AVC_SITE_REPOS_FIXTURE = "${../workers/cluster-ci/test/site-repos.json}";

  # One element per wrapper argument: under __structuredAttrs (the default for
  # Python apps) a "--prefix X : y" string stays a single arg and makeWrapper
  # rejects it.
  makeWrapperArgs = [
    # Only its own modules. A dev shell puts its avc on PYTHONPATH, which Python reads
    # before the site directories the wrapper adds, so `nix run` of another avc from
    # inside one would otherwise run the dev shell's code.
    "--unset"
    "PYTHONPATH"
    # What `avc boot stage` copies into the installer a node is booted into, and `avc
    # boot identity` to a running node, to make the node's age identity on its TPM there
    # (tools/avc/avc/flows/boot.py): a node's own age and `cluster-age-identity`
    # (lib/age.nix).
    "--set-default"
    "AVC_NODE_AGE"
    "${ages.node { }}"
    "--prefix"
    "PATH"
    ":"
    (lib.makeBinPath (
      lib.optional (siteProvisioner != null) siteProvisioner
      ++ lib.optional (agenixRekey != null) agenixRekey
      # gh: avc opens a pull request for every change and never pushes the deploy
      # branch (tools/avc/avc/core/pr.py). It uses the operator's own `gh auth login`.
      ++ (with pkgs; [
        git
        gh
        openssh
        nix
        # A generator runs in a sandbox with no network (tools/avc/avc/core/secretstore.py).
        bubblewrap
        # `avc deploy break-glass`: build here, switch the node over SSH.
        nixos-rebuild
      ])
      ++ [ age ]
      # Which operator YubiKeys are plugged in (`--list-all`), asked once per run so that
      # only the one plugged in decrypts (tools/avc/avc/core/yubikey.py). The same plugin
      # age runs, ahead of an older one the operator has installed.
      ++ [ ages.age-plugin-yubikey ]
      # `avc idp enrol` (tools/avc/avc/flows/idp.py): a key made on a user's YubiKey,
      # its attestation and signing request read off it, and its certificate put on it.
      ++ [ pkgs.yubikey-manager ]
      # `avc cloud` (tools/avc/avc/flows/cloud.py): OpenTofu with the providers the
      # generated configuration names (lib/cloud.nix), from the store, so `tofu init`
      # downloads nothing.
      ++ [ cloudTofu ]
    ))
  ];

  meta = {
    description = "Guided day-to-day operations for a nixos-cluster-orchestration cluster";
    mainProgram = "avc";
  };
}
