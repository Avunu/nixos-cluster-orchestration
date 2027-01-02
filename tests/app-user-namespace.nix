# VM test: an app's container in a user namespace of its own, with a ZFS dataset it manages
# (userNamespace.enable, scratchDataset; lib/mk-app-container.nix, modules/container-delegate.py).
#
# What a node generates for the fixture's demo-rakazo, taken from its evaluated
# configuration: nspawn's flags, the bind mounts, the devices, and the container-delegate unit
# whole. The guest is a small one, with the tools to push at the walls; the real server and
# Incus, in a container set up the same way, are rakazo-nix's incus-userns test.
#
# What it proves:
#   - an app that has run without a namespace goes into one and comes out again with its
#     files as they were: the same owners on disk and in the container, in its root file
#     system, its localState and its secrets;
#   - root in the container is an unprivileged id on the node, the Nix daemon is out of its
#     reach, and so is everything of the host's that its root could reach without one;
#   - it manages its dataset and what it makes there, within the quota and the counts it was
#     given, and no other: not a mounted one, not a replica nobody has mounted, not the pool;
#   - a nested namespace mounts proc and sysfs, and has a cgroup it may limit things in;
#   - links the container's root leaves in its root file system do not lead the node's start
#     script, which runs as the node's root, out of it;
#   - the node never mounts what the container made, whatever mountpoint it gave it;
#   - `avc app exec` runs a command in either kind of container as it was typed;
#   - a guest's reboot is delegated to anew, and a stop leaves nothing delegated or mounted.
#
# Run: nix build .#checks.x86_64-linux.app-user-namespace -L   (needs KVM)
{
  pkgs,
  lib,
  nodeSystem,
}:
let
  app = "demo-rakazo";
  of =
    enable:
    (nodeSystem.extendModules {
      modules = [
        {
          clusterApps.${app} = {
            userNamespace.enable = lib.mkForce enable;
            scratchDataset.quota = "256M";
          };
        }
      ];
    }).config;

  # The mounts under test: a secret, the state, the devices.
  guestSecret = "/run/secrets/env";
  guestState = "/var/lib/rakazo";

  # systemd stops the unit just as the container's end makes it run `zfs unzone`. Slow, so that
  # the stop always finds it running, and must leave it to finish.
  slowUnzone = pkgs.writeShellScriptBin "zfs" ''
    if [ "$1" = unzone ]; then sleep 2; fi
    exec ${pkgs.zfs}/bin/zfs "$@"
  '';

  host =
    enable:
    let
      c = of enable;
      ct = c.containers.${app};
      unit = c.systemd.services."container-delegate@${app}";
    in
    {
      containers.${app} = {
        autoStart = false;
        privateNetwork = true;
        inherit (ct) privateUsers allowedDevices additionalCapabilities;
        # The node's bridges are not here.
        extraFlags = lib.filter (f: !(lib.hasPrefix "--network" f)) ct.extraFlags;
        bindMounts = lib.mapAttrs (_: m: { inherit (m) hostPath mountPoint isReadOnly; }) (
          lib.filterAttrs (n: _: n == guestSecret || n == guestState || lib.hasPrefix "/dev/" n) ct.bindMounts
        );
        config = {
          system.stateVersion = "26.11";
          users.users.svc = {
            isSystemUser = true;
            group = "svc";
            uid = 990;
          };
          users.groups.svc.gid = 990;
          environment.systemPackages = [
            c.boot.zfs.package
            pkgs.util-linux
          ];
        };
      };
      systemd.services = lib.mkIf enable {
        "container@${app}" = {
          wants = [ "container-delegate@${app}.service" ];
          after = [ "container-delegate@${app}.service" ];
          # Of the node's own steps before the start, the one that is about the namespace.
          serviceConfig.ExecStartPre =
            lib.filter (lib.hasInfix "container-plain-root")
              c.systemd.services."container@${app}".serviceConfig.ExecStartPre;
        };
        "container-delegate@${app}" = {
          inherit (unit) partOf restartIfChanged;
          path = [ slowUnzone ] ++ unit.path;
          serviceConfig = {
            inherit (unit.serviceConfig)
              Type
              ExecStartPre
              ExecStart
              Restart
              RestartSec
              KillMode
              TimeoutStopSec
              ;
          };
        };
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "app-user-namespace";

  nodes.node = {
    # The overlay a test VM's store is cannot be id-mapped. A node's (ZFS), and this image, can.
    virtualisation = {
      useNixStoreImage = true;
      writableStore = false;
      emptyDiskImages = [ 4096 ];
      memorySize = 3072;
      cores = 2;
    };
    boot.supportedFilesystems = [ "zfs" ];
    boot.enableContainers = true;
    # It writes to the store, and a unit that has failed fails every switch.
    systemd.services.register-nix-paths.enable = false;
    boot.kernelModules = [ "fuse" ];
    networking.hostId = "01234567";
    systemd.tmpfiles.rules = [
      "d /nix/var/nix/db 0755 root root -"
      "d /nix/var/nix/daemon-socket 0755 root root -"
    ];
    # The same app on the same node, before and after.
    specialisation.plain.configuration = host false;
    specialisation.isolated.configuration = host true;
  };

  testScript = ''
    import runpy
    import shlex

    # What `avc app exec` sends to the node.
    GUEST = runpy.run_path("${../tools/avc/avc/core/guest.py}")

    APP = "${app}"
    MINE = "rpool/state/scratch/${app}"
    STATE = "/state/clients/${app}/rakazo"
    ROOT = "/var/lib/nixos-containers/${app}"
    SECRET = "${(of true).containers.${app}.bindMounts.${guestSecret}.hostPath}"

    def inside(cmd):
        return f"nixos-container run {APP} -- bash -c {shlex.quote(cmd)} </dev/null"

    def sh(cmd):
        return node.succeed(inside(cmd))

    def refused(cmd):
        code, out = node.execute(inside(cmd) + " 2>&1", timeout=60)
        print(f"==> {cmd}  ->  {code} {out.strip()[-160:]}")
        assert code != 0, (cmd, out)

    def execs():
        def run(*argv, tty=False, stdin="</dev/null"):
            line = GUEST["exec_command"](APP, list(argv), tty)
            if tty:
                line = f"script -qec {shlex.quote(line)} /dev/null"
            return node.execute(f"{line} {stdin}", timeout=60)

        # every argument as it was typed, whatever a shell or systemd would make of it
        words = ["a b", "$HOME", "$" + "{HOME}", "%n", "it's", "", "*", "--", "-x"]
        assert run("printf", "%s\n", *words) == (0, "".join(w + "\n" for w in words))
        assert run("sh", "-c", 'echo "$(hostname) $(id -un) $HOME $PWD"')[1].split() == [
            sh("hostname").strip(), "root", "/root", "/root",
        ]
        assert run("sh", "-c", "exit 7")[0] == 7
        assert run("no-such-command", stdin="2>/dev/null </dev/null")[0] == 127
        node.succeed("printf 'one\ntwo\n' > /tmp/in")
        assert run("wc", "-l", stdin="</tmp/in")[1].strip() == "2"
        assert run("sh", "-c", "echo out; echo err >&2", stdin="2>/dev/null")[1] == "out\n"
        # no command is a shell, with the login environment and nothing of its own in the output
        node.succeed("echo 'echo $HOME; command -v zfs > /dev/null && exit 3' > /tmp/in")
        shell = run(stdin="2>&1 </tmp/in")
        assert shell == (3, "/root\n"), shell
        code, out = run("sh", "-c", "test -t 0 && test -t 1 && echo terminal; exit 4", tty=True)
        assert code == 4 and "terminal" in out, (code, out)
        # it leaves no unit, and no argument in the journal
        run("echo", "a-secret-argument")
        assert "a-secret-argument" not in node.succeed(f"journalctl -M {APP} --no-pager")
        assert "a-secret-argument" not in node.succeed("journalctl -u container@* --no-pager")
        assert "run-" not in sh("systemctl list-units --all --plain --no-legend --type=service | grep '^run-' || true")

    def become(which):
        node.succeed(f"/run/booted-system/specialisation/{which}/bin/switch-to-configuration test")
        node.succeed(f"systemctl start container@{APP}.service", timeout=300)

    def owners(path):
        return node.succeed(f"stat -c %u:%g {path}").strip()

    node.wait_for_unit("multi-user.target")
    node.succeed(
        "zpool create -O mountpoint=none rpool /dev/vdc",
        "zfs create -o mountpoint=legacy rpool/state && mkdir -p /state && mount -t zfs rpool/state /state",
        # other apps' state: running here, and a replica of one that runs elsewhere
        "zfs create -o mountpoint=none rpool/state/apps",
        "zfs create -o mountpoint=/state/clients/other rpool/state/apps/other && echo secret > /state/clients/other/f",
        "zfs create -o canmount=noauto -o mountpoint=/state/clients/replica rpool/state/apps/replica"
        " && zfs mount rpool/state/apps/replica && echo secret > /state/clients/replica/f"
        " && zfs unmount rpool/state/apps/replica && zfs snapshot rpool/state/apps/replica@repl-1",
        f"mkdir -p {STATE}",
        # as agenix leaves a secret
        f"mkdir -p /run/secrets.d && mount -t tmpfs -o noswap,nodev,nosuid,mode=0751 none /run/secrets.d"
        f" && ln -s /run/secrets.d /run/secrets && umask 377 && mkdir -p $(dirname {SECRET}) && echo hunter2 > {SECRET}",
        f"chmod 755 $(dirname {SECRET})",
    )

    with subtest("the app runs without a namespace, and writes"):
        become("plain")
        assert sh("cat /proc/1/uid_map").split() == ["0", "0", "4294967295"]
        execs()
        sh(
            "install -d -o svc -g svc -m 700 ${guestState}/data && echo one > ${guestState}/data/f"
            " && chown svc:svc ${guestState}/data/f && echo root > ${guestState}/r && chmod 600 ${guestState}/r"
            " && install -d -o svc -g svc /var/lib/own && echo x > /var/lib/own/f"
        )
        node.succeed(f"systemctl stop container@{APP}.service")
        assert owners(f"{STATE}/data/f") == "990:990" and owners(f"{STATE}/r") == "0:0"

    def files_are_whole():
        assert sh("stat -c %U:%G ${guestState}/data/f ${guestState}/r /var/lib/own /etc").split() == [
            "svc:svc", "root:root", "svc:svc", "root:root",
        ]
        assert sh("cat ${guestState}/r ${guestSecret}").split() == ["root", "hunter2"]
        assert owners(f"{STATE}/data/f") == "990:990" and owners(f"{ROOT}/var/lib/own") == "990:990"

    with subtest("it goes into one with its files as they were"):
        become("isolated")
        first, base, count = sh("cat /proc/1/uid_map").split()
        assert first == "0" and int(base) >= 536870912 and count == "1048576", (first, base, count)
        pid = node.succeed(f"machinectl show {APP} -p Leader --value").strip()
        assert node.succeed(f"stat -c %u /proc/{pid}").strip() == base
        files_are_whole()
        execs()
        # and what it writes there is owned on disk as before
        sh("su -s /bin/sh svc -c 'echo two > ${guestState}/data/g' && touch ${guestState}/new")
        assert owners(f"{STATE}/data/g") == "990:990" and owners(f"{STATE}/new") == "0:0"
        assert int(sh("grep CapBnd /proc/1/status").split()[1], 16) >> 39 & 1 == 0, "CAP_BPF"

    with subtest("a nested namespace has a proc, a sysfs, and cgroups it can limit"):
        nested = "unshare --user --map-root-user --mount --net --pid --fork sh -c 'mount -t proc proc /proc && mount -t sysfs sysfs /sys'"
        node.wait_until_succeeds(inside(nested), timeout=60)
        sh('for f in $(cat /sys/kernel/cgroup/delegate); do [ ! -e /sys/fs/cgroup/$f ] || [ -w /sys/fs/cgroup/$f ]; done')

    with subtest("it manages its own dataset"):
        assert MINE in sh("zfs list -H -o name").split()
        sh(
            f"zfs create -o mountpoint=legacy {MINE}/a && mkdir -p /mnt/a && mount -i -t zfs {MINE}/a /mnt/a"
            f" && echo hi > /mnt/a/f && zfs snapshot {MINE}/a@s && zfs clone -o mountpoint=legacy {MINE}/a@s {MINE}/b"
            f" && zfs set quota=16M {MINE}/b"
        )
        refused("head -c 600M /dev/urandom > /mnt/a/big")
        used = int(node.succeed(f"zfs get -Hp -o value used {MINE}"))
        assert used < 300 << 20, used
        sh("rm -f /mnt/a/big")

    before = node.succeed("zfs get -r -H -o name,property,value quota,zoned,readonly,mountpoint,filesystem_limit rpool/state | grep -v /scratch/; zfs list -H -o name -t snapshot -r rpool/state/apps; zpool get -H -o value health,comment rpool")

    with subtest("and nothing else"):
        assert not [n for n in sh("zfs list -H -o name -t all").split() if "/apps" in n]
        for cmd in [
            "mkdir -p /mnt/x && mount -i -t zfs rpool/state/apps/replica /mnt/x",
            "mount -i -t zfs rpool/state/apps/replica@repl-1 /mnt/x",
            "mount -i -t zfs rpool/state/apps/other /mnt/x",
            "mount -i -t zfs rpool/state /mnt/x",
            "zfs destroy -r rpool/state/apps/replica",
            "zfs snapshot rpool/state/apps/other@x",
            "set -o pipefail; zfs send rpool/state/apps/replica@repl-1 | cat > /dev/null",
            f"zfs clone rpool/state/apps/replica@repl-1 {MINE}/stolen",
            f"zfs rename {MINE}/a rpool/state/apps/a",
            "zfs create rpool/state/apps/evil",
            f"zfs set quota=none {MINE}",
            f"zfs set filesystem_limit=none {MINE}",
            f"zfs set snapshot_limit=none {MINE}",
            f"zfs set zoned=off {MINE}/b",
            "zpool export -f rpool",
            "zpool scrub rpool",
            "zpool set comment=x rpool",
            "ls /state",
            "NIX_REMOTE=daemon nix-store --add /etc/hostname",
            "echo x > /proc/sys/kernel/core_pattern",
            "mkdir -p /mnt/p && mount -t proc proc /mnt/p && echo x > /mnt/p/sys/kernel/core_pattern",
            "mknod /tmp/d b 254 0",
            "head -c 1 /dev/vda",
            "ls /run/nesting",
            "mount -o remount,rw,bind /nix/store",
        ]:
            refused(cmd)
        after = node.succeed("zfs get -r -H -o name,property,value quota,zoned,readonly,mountpoint,filesystem_limit rpool/state | grep -v /scratch/; zfs list -H -o name -t snapshot -r rpool/state/apps; zpool get -H -o value health,comment rpool")
        assert before == after, (before, after)

    with subtest("the counts hold too"):
        assert node.succeed(f"zfs get -Hp -o value filesystem_limit,snapshot_limit {MINE}").split() == ["10000", "10000"]
        node.succeed(f"zfs set filesystem_limit=5 {MINE}")
        refused(f"for i in 1 2 3 4 5 6; do zfs create {MINE}/n$i || exit 1; done")
        sh(f"for i in 1 2 3 4 5 6; do zfs destroy {MINE}/n$i 2>/dev/null; done; true")

    with subtest("the node mounts nothing the container made"):
        sh(f"zfs create -o mountpoint=/etc/evil -o canmount=on {MINE}/evil || zfs set mountpoint=/etc/evil {MINE}/evil")
        node.succeed("zfs mount -a")
        node.fail("test -e /etc/evil")
        assert MINE not in node.succeed("cat /proc/self/mounts")

    with subtest("links in its root file system do not aim the node's start script at the node"):
        mode = node.succeed("stat -c %a / /etc /var/lib")
        sh(
            "rm -rf /root /var/lib/private && ln -s / /root && ln -s /var/lib /var/lib/private"
            " && (umount /etc/machine-id 2>/dev/null; rm -f /etc/machine-id && ln -s /etc/made-by-a-container /etc/machine-id; true)"
        )
        node.succeed(f"systemctl stop container@{APP}.service", timeout=120)
        node.succeed(f"systemctl start container@{APP}.service", timeout=300)
        assert node.succeed("stat -c %a / /etc /var/lib") == mode
        node.fail("test -e /etc/made-by-a-container")
        node.succeed(f"journalctl -u container@{APP} | grep -q '/root in the container is a symbolic link to /'")
        node.succeed(f"test -d {ROOT}/root && ! test -L {ROOT}/root")
        node.wait_until_succeeds(inside(f"zfs list {MINE}/b"), timeout=60)

    with subtest("a guest's reboot is delegated to anew"):
        node.execute(inside("systemctl reboot"))
        node.wait_until_succeeds(
            f"test $(journalctl -u container-delegate@{APP} | grep -c 'set up for') = 3", timeout=180
        )
        node.wait_until_succeeds(inside(f"zfs list {MINE}/b"), timeout=120)

    with subtest("stopped, it leaves nothing delegated, mounted or running"):
        node.succeed(f"systemctl stop container@{APP}.service", timeout=120)
        node.fail(f"systemctl is-active container-delegate@{APP}.service")
        node.fail(f"journalctl -u container-delegate@{APP} | grep -i 'unzone'")
        # the node's root can do with it as it likes again
        node.succeed(f"zfs destroy -r {MINE}")

    with subtest("and out of the namespace again, as they were"):
        become("plain")
        assert sh("cat /proc/1/uid_map").split() == ["0", "0", "4294967295"]
        files_are_whole()
        assert sh("stat -c %U ${guestState}/data/g ${guestState}/new").split() == ["svc", "root"]
  '';
}
