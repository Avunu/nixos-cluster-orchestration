# The githubRunner kind (modules/kinds/github-runner.nix) on the fixture node1, as an app
# added to the fixture's; and its guest in a VM, in a container that has the node's Nix
# daemon as every container has. GitHub's program is a stand-in, which registers with
# nobody and then runs one job, the script below, so that the job has exactly what the
# unit gives a real one. What GitHub does with a registration is not tested here.
#
# Run: nix build .#checks.<system>.github-runner
{
  pkgs,
  lib,
  nodeSystem,
  nixModule,
}:
let
  extended = modules: (nodeSystem.extendModules { inherit modules; }).config;
  base.clusterApps.demo-ci.githubRunner = {
    repository = "example-org/cluster";
    runners = 2;
    builds.memoryMB = 9000;
  };
  one = extended [
    { clusterApps.demo-ci.githubRunner.repository = "example-org/cluster"; }
    { clusterApps.demo-ci.nomad.count = 2; }
  ];
  c = extended [ base ];
  app = c.clusterApps.demo-ci;
  guest = c.containers.demo-ci.config;
  unit = guest.systemd.services.github-runner-demo-ci-1;
  refusals =
    cfg:
    lib.filter (m: lib.hasPrefix "clusterApps.demo-ci: " m && !(lib.hasInfix "no generated value" m)) (
      map (a: a.message) (lib.filter (a: !a.assertion) cfg.assertions)
    );
  refuses =
    more: needle:
    lib.any (lib.hasInfix needle) (
      refusals (extended [
        base
        { clusterApps.demo-ci = more; }
      ])
    );
  slice = c.systemd.slices.nixbuilds.sliceConfig;

  checks = [
    {
      name = "two runners for the one repository, each job on a fresh registration";
      ok =
        let
          r = guest.services.github-runners.demo-ci;
        in
        r.url == "https://github.com/example-org/cluster"
        && r.count == 2
        && r.name == "demo-ci-node1"
        && r.ephemeral
        && r.extraLabels == [ "cluster" ]
        && guest.systemd.services ? github-runner-demo-ci-2;
    }
    {
      name = "each runner is a dynamic user of its own, and a deploy leaves its job alone";
      ok = unit.serviceConfig.DynamicUser && !unit.restartIfChanged;
    }
    {
      name = "one runner by default, with room for one evaluation, and on two nodes at most one each";
      ok =
        let
          units = one.containers.demo-ci.config.systemd.services;
          group = lib.head one.system.build.nomadJobSpecs.demo-ci.Job.TaskGroups;
        in
        units ? github-runner-demo-ci
        && !(units ? github-runner-demo-ci-2)
        && !units.github-runner-demo-ci.restartIfChanged
        && one.clusterApps.demo-ci.resources.memoryMB == 24576
        && one.systemd.services."container@demo-ci".serviceConfig.MemoryMax == "24576M"
        # Nomad sets less aside, so that the runner keeps no app from a node.
        && (lib.head group.Tasks).Resources.MemoryMB == 4096
        && group.Count == 2
        && lib.any (x: x.Operand or null == "distinct_hosts") (group.Constraints);
    }
    {
      name = "a node short of memory kills a job or a build before an app";
      ok =
        unit.serviceConfig.OOMScoreAdjust == 900
        && c.systemd.services.nix-daemon.serviceConfig.OOMScoreAdjust == 900;
    }
    {
      name = "the token is asked for, and is the app's only secret";
      ok =
        lib.attrNames app.secrets == [ "github-token" ]
        && c.cluster.secrets.generators.demo-ci-token.prompts.github-token.type == "hidden";
    }
    {
      name = "no way in, and nothing to keep";
      ok = app.tunnel.ingress == { } && app.localState == { } && !app.backup.enable;
    }
    {
      name = "the daemon's builds are bounded, in a slice of their own";
      ok =
        slice.MemoryMax == "9000M"
        && slice.CPUWeight == 20
        && c.systemd.services.nix-daemon.serviceConfig.Slice == "nixbuilds.slice";
    }
    {
      name = "a node of a site without runners keeps its daemon as it was";
      ok =
        !(nodeSystem.config.systemd.slices ? nixbuilds)
        && !(nodeSystem.config.systemd.services.nix-daemon.serviceConfig ? Slice);
    }
    {
      name = "a user namespace and a preview are refused, and nothing else is";
      ok =
        refuses { userNamespace.enable = true; } "does not go with userNamespace.enable"
        && refuses { preview.slots = 1; } "has no previews"
        && refusals c == [ ];
    }
  ];
  failed = map (x: x.name) (lib.filter (x: !x.ok) checks);

  busybox = pkgs.pkgsStatic.busybox;
  drv = pkgs.writeText "job.nix" ''
    { name, script, features ? [ ] }:
    derivation {
      inherit name;
      system = "${pkgs.stdenv.hostPlatform.system}";
      requiredSystemFeatures = features;
      builder = builtins.storePath "${busybox}" + "/bin/sh";
      args = [ "-c" ("PATH=${busybox}/bin; " + script) ];
    }
  '';

  # A job. It writes what it found to $CACHE_DIRECTORY, which outlives it.
  job = pkgs.writeShellScript "job" ''
    out=$CACHE_DIRECTORY/result
    b() { nix build --impure --no-link --print-out-paths --file ${drv} "$@"; }
    say() { echo "$1=$2" >> $out.new; }
    : > $out.new
    say user "$(id -un)"
    say trusted "$(nix store info --json 2>/dev/null | jq -c .trusted)"
    say features "$(nix config show system-features | tr ' ' '\n' | grep -c -x -e kvm -e nixos-test)"
    say built "$(cat "$(b --argstr name plain --argstr script 'echo from-the-daemon > $out')")"
    say kvm "$(cat "$(b --argstr name kvm --arg features '["kvm"]' --argstr script 'echo yes > $out')")"
    # The sandbox stays on whatever a job asks: the node's files are not in it.
    say sandbox "$(cat "$(b --option sandbox false --argstr name sb --argstr script '[ -e /etc/node-file ] && echo off > $out || echo on > $out')")"
    for f in /run/secrets/github-token /var/lib/github-runner/*/.current-token /var/lib/private/github-runner/*/.current-token; do
      cat "$f" 2>/dev/null && say token "read $f"
    done
    say store "$(touch /nix/store/x 2>/dev/null && echo writable || echo read-only)"
    say sudo "$(grep -h NoNewPrivs /proc/self/status | cut -f2)"
    say leftover "$(ls -A "$HOME" | grep -c left-behind)"
    touch "$HOME/left-behind"
    # More memory than the slice has: the build dies, the daemon does not.
    b --argstr name hog --argstr script 'dd if=/dev/zero of=/dev/null bs=900M count=1 && echo > $out' >/dev/null 2>&1 && say hog built || say hog killed
    say after "$(cat "$(b --argstr name after --argstr script 'echo daemon-alive > $out')")"
    mv $out.new $out
    echo run >> $CACHE_DIRECTORY/runs
  '';

  # `override`: nixpkgs' module picks the package's Node versions with it.
  runner = lib.makeOverridable (
    {
      nodeRuntimes ? null,
    }:
    pkgs.writeShellScriptBin "Runner.Listener" ''
      case $1 in
        configure)
          echo "$@" | grep -q -- "--ephemeral" || exit 1
          echo "$@" | grep -q -- "--pat not-a-real-token" || exit 1
          ;;
        run) ${job} ;;
      esac
    ''
  ) { };
in
if failed != [ ] then
  throw "github-runner: ${lib.concatStringsSep "; " failed}"
else
  pkgs.testers.runNixOSTest {
    name = "github-runner";
    nodes.node = {
      # The daemon a node has (modules/cluster-common.nix).
      imports = [ nixModule ];
      nixosCommon.nix = c.nixosCommon.nix;
      virtualisation = {
        memorySize = 3072;
        cores = 4;
        writableStore = true;
        additionalPaths = [
          busybox
          drv
        ];
      };
      # The test VMs panic on an OOM kill, which here is what is tested.
      boot.kernel.sysctl."vm.panic_on_oom" = lib.mkForce 0;
      environment.etc.node-file.text = "the node's";
      nix.settings = {
        experimental-features = [
          "nix-command"
          "flakes"
        ];
        system-features = [
          "kvm"
          "nixos-test"
        ];
        inherit (c.nix.settings) use-cgroups;
        substituters = lib.mkForce [ ];
      };
      systemd.slices.nixbuilds.sliceConfig = slice // {
        MemoryMax = "400M";
        MemorySwapMax = 0;
      };
      systemd.services.nix-daemon.serviceConfig.Slice = c.systemd.services.nix-daemon.serviceConfig.Slice;
      systemd.tmpfiles.settings.token."/run/token/github-token".f = {
        mode = "0400";
        argument = "not-a-real-token";
      };
      containers.demo-ci = {
        autoStart = true;
        privateNetwork = true;
        bindMounts."/run/secrets".hostPath = "/run/token";
        config = {
          imports = [ app.module ];
          services.github-runners.demo-ci.package = runner;
          system.stateVersion = lib.trivial.release;
        };
      };
    };
    testScript = ''
      node.wait_for_unit("container@demo-ci.service")
      cache = "/var/lib/nixos-containers/demo-ci/var/cache/private/github-runner-nix"
      for i in ("1", "2"):
          unit = f"github-runner-demo-ci-{i}"
          try:
              # The second run: what the first left behind is gone, and the cache is not.
              node.wait_until_succeeds(f"test $(cat {cache}/{unit}/runs 2>/dev/null | wc -l) -ge 2", timeout=45)
          except Exception:
              print(node.execute(f"nixos-container run demo-ci -- journalctl -u {unit} --no-pager | tail -60; ls -laR {cache}; cat {cache}/{unit}/result*")[1])
              raise
          got = dict(l.split("=", 1) for l in node.succeed(f"cat {cache}/{unit}/result").splitlines())
          print(got)
          assert got == {
              "user": unit,
              "trusted": got["trusted"],
              "features": "2",
              "built": "from-the-daemon",
              "kvm": "yes",
              "sandbox": "on",
              "store": "read-only",
              "sudo": "1",
              "leftover": "0",
              "hog": "killed",
              "after": "daemon-alive",
          }, got
          assert got["trusted"] in ("false", "0", "null"), got
      node.succeed("systemctl show nix-daemon -p ExecStart | grep determinate-nixd")
      node.succeed("systemctl show nix-daemon -p Slice | grep nixbuilds.slice")
    '';
  }
