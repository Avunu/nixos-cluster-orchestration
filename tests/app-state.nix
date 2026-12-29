# VM test: an app's local state follows the app, for real, on three nodes with ZFS.
#
# Runs the REAL modules/app-state.nix (and so modules/app-state.py) with a stand-in for
# the app: `container@demo` is an ordinary unit that appends to a file in its state, so
# what the module adds to it (acquire before, release after) is what is under test, and
# starting the unit on a node is what Nomad placing the app there comes to. The pool is
# on a disk of its own and legacy-mounted at /state, as rpool/state is. The replication timer is
# off until the end, so each step says which node snapshots and which pulls.
#
# What it proves:
#   - a first start, with every node answering and none holding state, makes the dataset;
#   - the others receive it, unmounted and read-only, and then only what changed;
#   - a start on another node while the first is up stops the app there, takes its last
#     write, and loses nothing: a move;
#   - the node it moved from, with metadata written after the release (access times, as
#     an unmount or a reboot leaves), is not an orphan and receives incrementally; with
#     a file changed after the release, it is one;
#   - with the holder dead, a start elsewhere waits out the fence, then takes the newest
#     copy ANY reachable node has, not merely its own;
#   - the dead node, back, has its copy set aside whole (the write only it had is in the
#     orphan) and receives the app's new history; nothing deletes the orphan unasked;
#   - a replica that a clone hangs off (a preview) keeps receiving;
#   - a replica keeps its history when the node running the app destroys its own, and is
#     set aside instead of emptied when asked to give all of it up;
#   - the state backup is taken by one node, a replica, and a restore of it replaces the
#     app's state on every node; while restic runs, the app starts neither on the node
#     restoring nor on another, and a restore that fails leaves the state as it was;
#   - a peer's status answer costs a few processes however many apps there are, and a
#     peer that was only late to answer is asked again, not waited out as if it had died;
#   - many requests at once are answered from one or two status answers, never from one
#     begun before the request; and a peer that is up but slower than the whole fence
#     still hands over the writes only it has;
#   - a directory from before datasets is adopted where it is, and refused elsewhere;
#   - a new app is not started empty while a node that might hold it is silent;
#   - an app's stateQuota is a wall where it runs, and not in the way of a replica;
#   - `cluster-state held` names the app on the node that runs it, and on no other; and on
#     the node that released it, until another node has its release snapshot: the node
#     Nomad placed it on, however late, or, with it placed nowhere, any;
#   - the timer does all of it by itself.
#
# Run: nix build .#checks.x86_64-linux.app-state -L   (needs KVM)
{ pkgs, lib }:
let
  clusterLib = import ../lib { inherit lib; };

  # The test network's own addresses stand in for the mesh: <subnet>.<index>.
  topology = {
    # The frequent backup (modules/state-backup-core.nix), to a directory on the node
    # that turns out to be the one to do it; its timers never fire by themselves.
    backup = {
      target = {
        type = "local";
        path = "/srv/nightly";
      };
      state = {
        target = {
          type = "local";
          path = "/srv/state-backups";
        };
        schedule = "2099-01-01";
      };
      maintenance = "2099-01-01";
      uploadLimitKiB = 0;
    };
    mesh.subnet = "192.168.1.0/24";
    nodes = {
      a.index = 1;
      b.index = 2;
      c.index = 3;
    };
  };

  stubClusterApps =
    { lib, ... }:
    {
      options.clusterApps = lib.mkOption {
        default = { };
        type = lib.types.attrsOf (
          lib.types.submodule {
            options = {
              localState = lib.mkOption {
                type = lib.types.attrsOf lib.types.str;
                default = { };
              };
              stateQuota = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
              };
              nomad.killTimeoutSeconds = lib.mkOption {
                type = lib.types.int;
                default = 5;
              };
            };
          }
        );
      };
    };

  app = name: {
    description = "stand-in for the ${name} container";
    # As nixos-containers sets it on container@: the state's zfs calls must not need it.
    serviceConfig.DevicePolicy = "closed";
    serviceConfig.ExecStart = pkgs.writeShellScript "app-${name}" ''
      mkdir -p /state/clients/${name}/data
      while true; do
        ${pkgs.coreutils}/bin/date +%s.%N >> /state/clients/${name}/data/log
        ${pkgs.coreutils}/bin/sleep 0.2
      done
    '';
  };

  # Apps that never start: what a status answer costs must not grow with them.
  idle = lib.genAttrs (map (n: "idle${toString n}") (lib.range 1 40)) (name: {
    localState."/var/lib/${name}" = "/state/clients/${name}/data";
  });

  node = name: {
    imports = [
      stubClusterApps
      ../modules/app-state.nix
      ../modules/state-backup-core.nix
    ];
    cluster.stateBackup.credentialFiles = {
      password = "${pkgs.writeText "restic-password" "correct horse battery staple"}";
      id = "${pkgs.writeText "unused-id" "none"}";
      secret = "${pkgs.writeText "unused-secret" "none"}";
    };
    _module.args = {
      inherit topology clusterLib;
      nodeName = name;
    };
    virtualisation.memorySize = 1536;
    # The pool's disk: one that is still there after the VM is killed.
    virtualisation.emptyDiskImages = [ 2048 ];
    boot.supportedFilesystems = [ "zfs" ];
    networking.hostId = "8425e34${toString topology.nodes.${name}.index}";
    networking.firewall.allowedTCPPorts = [ clusterLib.net.statePort ];
    # `container@demo` is this test's own unit, not a template instance.
    boot.enableContainers = false;

    clusterApps = idle // {
      demo.localState."/var/lib/demo" = "/state/clients/demo/data";
      demo.stateQuota = "400M";
      old.localState."/var/lib/old" = "/state/clients/old/data";
      fresh.localState."/var/lib/fresh" = "/state/clients/fresh/data";
    };
    systemd.services = lib.mapAttrs' (n: _: lib.nameValuePair "container@${n}" (app n)) idle // {
      "container@demo" = app "demo";
      "container@old" = app "old";
      "container@fresh" = app "fresh";

      # A release that takes a while, as a large last snapshot would: a restore started as
      # soon as the stop returns must wait for it rather than be refused.
      "cluster-state-hold@demo".serviceConfig.ExecStop = lib.mkForce [
        "${pkgs.coreutils}/bin/sleep 10"
        "/run/current-system/sw/bin/cluster-state release demo"
      ];
    };
    systemd.timers.cluster-state-replicate.wantedBy = lib.mkForce [ ];
    environment.systemPackages = [ pkgs.jq ];
  };
in
pkgs.testers.runNixOSTest {
  name = "cluster-app-state";

  nodes.a = node "a";
  nodes.b = node "b";
  nodes.c = node "c";

  testScript = ''
    import time

    DS = "tank/state/apps/demo"
    nodes = {"a": a, "b": b, "c": c}

    def pool(m, create):
        if create:
            m.succeed("zpool create tank /dev/vdb && zfs create -o mountpoint=legacy tank/state")
        else:
            m.succeed("zpool import tank")
        m.succeed("mkdir -p /state && mount -t zfs tank/state /state && mkdir -p /state/clients")

    def replicate(*ms):
        for m in ms:
            m.succeed("systemctl start cluster-state-replicate.service")

    def head(m, ds=DS):
        return m.succeed(f"zfs list -H -t snapshot -d 1 -o guid -s createtxg {ds} | tail -1").strip()

    def prop(m, key, flags="", ds=DS):
        return m.succeed(f"zfs get -H {flags} -o value {key} {ds}").strip()

    def touch_metadata(m, change="true"):
        """A released copy mounted read-write elsewhere and read (access times), then
        put back as release left it; `change` runs while it is mounted."""
        m.succeed(
            f"zfs set readonly=off {DS} && zfs mount {DS}"
            f" && cat /state/clients/demo/data/* > /dev/null && {change}"
            f" && zfs unmount {DS} && zfs set readonly=on {DS} && sync"
        )

    def write(m, name):
        # `zpool sync`, not `sync`: that commits to the intent log only, and `written`,
        # which decides whether replicate snapshots, counts what a transaction group has
        # put on disk, up to five seconds later.
        m.succeed(f"echo {name} > /state/clients/demo/data/{name} && zpool sync tank")

    start_all()
    for m in nodes.values():
        m.wait_for_unit("multi-user.target")
        m.wait_for_unit("cluster-state.socket")
        pool(m, create=True)

    with subtest("a first start, with every node asked and none holding it, makes the dataset"):
        a.succeed("systemctl start container@demo.service")
        a.wait_until_succeeds("test -s /state/clients/demo/data/log")
        assert a.succeed("findmnt -n -o SOURCE /state/clients/demo").strip() == DS
        assert prop(a, "cluster:holder") == "a"
        assert prop(a, "readonly") == "off"
        # What `avc boot reboot` waits on before it reboots a node: here, a holds it.
        assert a.succeed("cluster-state held").strip() == "demo"
        assert b.succeed("cluster-state held").strip() == ""

    with subtest("the others receive it: unmounted, read-only, the same snapshot"):
        write(a, "first")
        replicate(a, b, c)
        for m in (b, c):
            assert head(m) == head(a), m.name
            assert prop(m, "mounted") == "no" and prop(m, "readonly") == "on", m.name
            assert prop(m, "cluster:holder") == "-", m.name
            m.fail("test -e /state/clients/demo/data")
        # Then only what changed: the second pull is an incremental stream.
        write(a, "second")
        replicate(a, b)
        assert head(b) == head(a)
        assert int(b.succeed(f"zfs list -H -t snapshot -d 1 -o name {DS} | wc -l")) >= 2
        metrics = a.succeed("cat /var/lib/prometheus-node-exporter-text/cluster_state.prom")
        assert 'cluster_state_holder{app="demo"} 1' in metrics, metrics
        assert 'cluster_state_replica_lag_seconds{app="demo"} 0' in b.succeed("cat /var/lib/prometheus-node-exporter-text/cluster_state.prom")

    with subtest("a clone hanging off a replica's snapshot (a preview) does not stop the next one arriving"):
        snap = c.succeed(f"zfs list -H -t snapshot -d 1 -o name -s createtxg {DS} | grep @repl- | tail -1").strip()
        c.succeed(f"zfs create -o mountpoint=none tank/preview && zfs clone -o mountpoint=/pv -o readonly=off {snap} tank/preview/demo-pv1")
        c.succeed("grep -qx first /pv/data/first && echo mine > /pv/data/preview")
        write(a, "third")
        replicate(a, c)
        assert head(c) == head(a)

    with subtest("a move: started on b while a is up, it is stopped on a and nothing is lost"):
        write(a, "unsnapshotted")
        b.succeed("systemctl start container@demo.service")
        a.succeed("test \"$(systemctl is-active container@demo.service)\" = inactive")
        assert prop(a, "cluster:holder") == "released" and prop(a, "readonly") == "on"
        assert prop(a, "mounted") == "no"
        b.succeed("grep -qx unsnapshotted /state/clients/demo/data/unsnapshotted")
        b.fail("journalctl -u cluster-state-hold@demo.service | grep -q 'not from a clean stop'")
        assert prop(b, "cluster:holder") == "b"
        # The log a wrote until it was stopped is the log b goes on with.
        b.succeed("test \"$(wc -l < /state/clients/demo/data/log)\" -gt 5")
        assert b.succeed("cluster-state where demo").strip() == ""
        assert a.succeed("cluster-state where demo").strip() == "b"
        # Stopped and released: a has nothing a reboot could take down with it.
        assert a.succeed("cluster-state held").strip() == ""
        assert b.succeed("cluster-state held").strip() == "demo"
        # What a reboot after the drain, or anything reading the copy, leaves behind:
        # access times, written after the release snapshot. No file changed.
        released = a.succeed(f"zfs list -H -t snapshot -d 1 -o name -s createtxg {DS} | tail -1").strip()
        touch_metadata(a)
        assert int(prop(a, "written", "-p")) > 0
        a.succeed(f"zfs mount {DS} && zfs diff -H {released} {DS} > /tmp/diff 2>&1; zfs unmount {DS}")
        assert a.succeed("cat /tmp/diff").strip() == "", a.succeed("cat /tmp/diff")
        # a is a replica now, from the snapshot it handed over, and not by a whole stream.
        write(b, "on-b")
        replicate(b, a, c)
        assert head(a) == head(b) == head(c)
        assert prop(a, "cluster:holder") == "-"
        assert a.succeed("cluster-state orphans").strip() == ""
        a.succeed(f"zfs list -H -t snapshot -o name {released}")
        a.fail("journalctl -u cluster-state-replicate.service | grep -q 'set aside'")

    with subtest("a peer's answer costs a few processes, however many apps there are"):
        # Every app of a drained node asks at once: at a process or more per app for each
        # answer, a peer that is up answers too late, and is waited out as if it had died.
        def forks(m):
            return int(m.succeed("awk '/^processes/ {print $2}' /proc/stat"))

        for m in nodes.values():
            m.succeed("zfs list -H -o name tank/state/apps >/dev/null")
        before = forks(a)
        for _ in range(5):
            a.succeed("echo '{\"do\": \"status\"}' | cluster-state serve | jq -e '.apps | length > 40' >/dev/null")
        each = (forks(a) - before) / 5
        print(f"{each} processes per answer")
        assert each < 40, f"{each} processes for one answer, with 43 apps"

    with subtest("many asking at once share an answer, and none gets one from before it asked"):
        ask = "echo '{\"do\": \"status\"}' | cluster-state serve"
        # One worked out while the app runs, which must not be told to those who ask next.
        b.succeed(f"{ask} | jq -e '.apps.demo.running' >/dev/null")
        # All of them waiting, as behind an answer under way on a busy node.
        b.succeed("systemd-run --unit=busy flock /run/cluster-state/status.lock ${pkgs.coreutils}/bin/sleep 600")
        b.wait_until_succeeds("! flock -n /run/cluster-state/status.lock true", timeout=15)
        b.succeed(
            "mkdir /tmp/burst && for i in $(seq 30); do systemd-run --quiet --unit=burst$i "
            "/bin/sh -c \"echo '{\\\"do\\\": \\\"status\\\"}' | /run/current-system/sw/bin/cluster-state serve "
            "> /tmp/burst/$i.part && ${pkgs.coreutils}/bin/mv /tmp/burst/$i.part /tmp/burst/$i\"; done"
        )
        b.wait_until_succeeds("test $(pgrep -fc 'app-state.py serve') -ge 30", timeout=60)
        time.sleep(2)  # the last of them past reading its request
        b.succeed("systemctl stop container@demo.service cluster-state-hold@demo.service")
        ended = head(b)
        before = forks(b)
        b.succeed("systemctl stop busy.service")
        b.wait_until_succeeds("test $(ls /tmp/burst | grep -vc part) = 30", timeout=30)
        spent = forks(b) - before
        print(f"{spent} processes for 30 answers")
        assert spent < 150, f"{spent} processes for 30 answers at once"
        b.succeed("test $(cat /tmp/burst/* | jq -c '.apps.demo.running' | grep -c false) = 30")
        b.succeed(f"test $(cat /tmp/burst/* | jq -r '.apps.demo.snaps[-1][1]' | grep -cx {ended}) = 30")
        b.succeed("rm -r /tmp/burst; systemctl start container@demo.service")

    with subtest("a peer that is up, and slower to answer than the fence is long, still hands over its last writes"):
        write(b, "only-on-slow-b")
        b.succeed("systemctl stop container@demo.service cluster-state-hold@demo.service")
        # Each request is taken at once, and answered when /run/slow is gone.
        b.succeed(
            "mkdir -p /run/systemd/system/cluster-state@.service.d && touch /run/slow"
            " && printf '[Service]\\nTimeoutStartSec=infinity\\nExecStartPre=/bin/sh -c \"while test -e /run/slow; do ${pkgs.coreutils}/bin/sleep 1; done\"\\n'"
            " > /run/systemd/system/cluster-state@.service.d/slow.conf && systemctl daemon-reload"
        )
        a.succeed("systemctl start --no-block container@demo.service")
        a.wait_until_succeeds("journalctl -u cluster-state-hold@demo.service | grep -q 'b not answering; waiting'", timeout=30)
        fence = int(a.succeed("journalctl -u cluster-state-hold@demo.service | grep -oP 'b not answering; waiting up to \\K[0-9]+' | tail -1"))
        # Past the fence, and its last question still open.
        time.sleep(fence + 40)
        assert a.succeed("systemctl show -P ActiveState container@demo.service").strip() == "inactive", "started without asking b to the end"
        b.succeed("rm /run/slow")
        a.wait_until_succeeds("systemctl is-active --quiet container@demo.service", timeout=90)
        a.succeed("grep -qx only-on-slow-b /state/clients/demo/data/only-on-slow-b")
        b.succeed("rm -r /run/systemd/system/cluster-state@.service.d && systemctl daemon-reload")
        # And back to b, where the next part has it.
        b.succeed("systemctl start container@demo.service")
        replicate(b, a, c)

    with subtest("a peer that was only late to answer is not waited out"):
        b.succeed("systemctl stop container@demo.service")
        c.succeed("systemctl stop cluster-state.socket")
        a.succeed("systemctl start --no-block container@demo.service")
        a.wait_until_succeeds("journalctl -u cluster-state-hold@demo.service | grep -q 'c not answering; waiting'", timeout=30)
        # Meanwhile b, which answered, is not asked again and again with c.
        def asked(m):
            return int(m.succeed("systemctl show -P NAccepted cluster-state.socket"))

        before = asked(b)
        time.sleep(11)
        assert asked(b) == before, f"b was asked {asked(b) - before} more times while only c was silent"
        began = time.time()
        c.succeed("systemctl start cluster-state.socket")
        a.wait_until_succeeds("systemctl is-active --quiet container@demo.service", timeout=50)
        print(f"started {time.time() - began:.0f}s after c answered again")
        assert prop(a, "cluster:holder") == "a"

    with subtest("a late peer that then starts the app itself does not run it beside this node"):
        # c said "not running", and a started on that. c's own start stops a's first.
        write(a, "on-a-after-c-was-late")
        c.succeed("systemctl start container@demo.service")
        a.succeed("test \"$(systemctl is-active container@demo.service)\" = inactive")
        assert prop(a, "cluster:holder") == "released"
        c.succeed("grep -qx on-a-after-c-was-late /state/clients/demo/data/on-a-after-c-was-late")

        # And with both starts under way at once, whichever wins (or neither, which Nomad
        # tries again), the two never run together.
        c.succeed("systemctl stop container@demo.service cluster-state-hold@demo.service")
        for m in (a, c):
            m.succeed("systemctl reset-failed; systemctl start --no-block container@demo.service")
        until = time.time() + 30
        while time.time() < until:
            up = [m.name for m in (a, c) if m.execute("systemctl is-active --quiet container@demo.service")[0] == 0]
            assert len(up) < 2, "the app runs on a and c at once"
            time.sleep(0.5)
        print(f"both started at once: {up or 'neither'} runs it")
        # Back to b, where the next part has it, with a and c its replicas.
        b.succeed("systemctl start container@demo.service")
        write(b, "back-on-b")
        replicate(b, a, c)
        assert head(a) == head(b) == head(c)

    with subtest("stateQuota is in force where the app runs, and never on a replica"):
        assert prop(b, "quota") == "400M"
        assert prop(a, "quota") == "none" and prop(c, "quota") == "none", (prop(a, "quota"), prop(c, "quota"))
        b.fail("head -c 500M /dev/urandom > /state/clients/demo/data/toomuch")
        b.succeed("rm -f /state/clients/demo/data/toomuch; sync")

    with subtest("a released app is held where it stopped until another node has its release snapshot"):
        # What `avc boot reboot` waits on after a drain. A release only marks the copy:
        # until the node the app is placed on next has pulled it, the last snapshot is on
        # this node alone, and rebooting it then loses the writes since the replicas'.
        # The hold too, so that the stop returns once the release is done.
        b.succeed("systemctl stop container@demo.service cluster-state-hold@demo.service")
        assert prop(b, "cluster:holder") == "released"
        # Not placed yet, and no replica has the release: b is the only copy.
        assert b.succeed("cluster-state held").strip() == "demo"
        status = b.succeed("cluster-state status")
        assert "released, only copy" in status, status
        # Placed late, on c: its acquire takes the release from b, and b holds nothing.
        c.succeed("systemctl start container@demo.service")
        c.fail("journalctl -u cluster-state-hold@demo.service | grep -q 'not from a clean stop'")
        assert b.succeed("cluster-state held").strip() == ""
        assert c.succeed("cluster-state held").strip() == "demo"
        # Stopped, and placed nowhere: any node with the release will do, here a
        # replica's timer pulling it.
        c.succeed("systemctl stop container@demo.service cluster-state-hold@demo.service")
        assert prop(c, "cluster:holder") == "released"
        assert c.succeed("cluster-state held").strip() == "demo"
        replicate(a)
        assert head(a) == head(c)
        assert c.succeed("cluster-state held").strip() == ""
        # Back to b, as the rest of the test has it.
        b.succeed("systemctl start container@demo.service")
        assert c.succeed("cluster-state held").strip() == ""

    with subtest("the node it moved from, with a file changed after the release, has its copy set aside"):
        # To c and back: c is the node it moved from, and b runs it, as the rest of the
        # test has it. (Not b set aside: a copy set aside is received again as the
        # newest snapshot alone, and the replicas, finding their history gone once that
        # node runs the app, would be set aside in turn.)
        c.succeed("systemctl start container@demo.service")
        b.succeed("systemctl start container@demo.service")
        assert prop(c, "cluster:holder") == "released"
        write(b, "back-on-b")
        replicate(b)
        touch_metadata(c, change="echo after-release > /state/clients/demo/data/after-release")
        replicate(c, a)
        assert head(a) == head(b) == head(c)
        assert prop(c, "cluster:holder") == "-"
        orphans = c.succeed("cluster-state orphans").strip().splitlines()
        assert len(orphans) == 1 and orphans[0].startswith("tank/state/orphans/demo-"), orphans
        orphan = orphans[0].split()[0]
        c.succeed(f"zfs set mountpoint=/orphan {orphan} && zfs mount {orphan} && grep -qx after-release /orphan/data/after-release")
        # Kept: the preview's clone hangs off one of its snapshots.
        c.succeed(f"zfs unmount {orphan}")
        assert a.succeed("cluster-state orphans").strip() == ""

    with subtest("the state backup is one replica's job, and the node running the app is not asked to read"):
        # b runs it; a and c are replicas, and a's name sorts first.
        replicate(c)
        assert b.succeed("cluster-state backup-source demo").strip() == ""
        assert c.succeed("cluster-state backup-source demo").strip() == ""
        assert a.succeed("cluster-state backup-source demo").strip().startswith(DS + "@repl-")
        for m in (a, b, c):
            m.succeed("cluster-state-backup demo")
        a.succeed("test -d /srv/state-backups/state/demo/snapshots")
        for m in (b, c):
            m.fail("test -e /srv/state-backups")
        assert "cluster_state_backup_last_success_timestamp_seconds" in a.succeed("cat /var/lib/prometheus-node-exporter-text/cluster_backup_demo_state.prom")
        a.succeed("cluster-state-backup-list demo | grep -q state")
        a.fail("zfs list tank/state-backup/demo")  # the clone it read from is gone
        # And the replica it was read from still receives.
        write(b, "after-state-backup")
        replicate(b, a)
        assert head(a) == head(b)

    with subtest("a replica keeps its history when the node running the app destroys its own"):
        before = int(a.succeed(f"zfs list -H -t snapshot -d 1 -o name {DS} | grep -c @repl-"))
        assert before >= 3, before
        # b, as a node taken over would: every snapshot but the newest, gone.
        b.succeed(f"zfs list -H -t snapshot -d 1 -o name -s createtxg {DS} | head -n -1 | xargs -n1 zfs destroy")
        write(b, "after-the-purge")
        replicate(b, a)
        assert head(a) == head(b)
        after = int(a.succeed(f"zfs list -H -t snapshot -d 1 -o name {DS} | grep -c @repl-"))
        assert after > before, f"a had {before} replication snapshots and has {after}"
        assert a.succeed("cluster-state orphans").strip() == ""

    with subtest("the holder dies: a start elsewhere waits out the fence, then takes the newest copy any node has"):
        write(b, "c-has-it")
        replicate(b, c)  # c is ahead of a now
        write(b, "only-on-b")  # in no snapshot: what a death loses
        b.crash()
        began = time.time()
        a.succeed("systemctl start container@demo.service")
        waited = time.time() - began
        # 60 s after a cut-off node's last heartbeat it stops its apps, in up to 5 s here.
        assert waited > 60, f"started after {waited:.0f}s, without waiting for b to have stopped"
        a.succeed("journalctl -u cluster-state-hold@demo.service | grep -q 'b not answering; waiting'")
        a.succeed("journalctl -u cluster-state-hold@demo.service | grep -q 'taking its state from c'")
        # And says that this start is not a handover, for whoever archives the database.
        a.succeed("journalctl -u cluster-state-hold@demo.service | grep -q 'not from a clean stop'")
        a.succeed("grep -qx c-has-it /state/clients/demo/data/c-has-it")
        a.fail("test -e /state/clients/demo/data/only-on-b")

    with subtest("the dead node, back: its copy is set aside whole, and it receives the new history"):
        write(a, "after-failover")
        replicate(a)
        b.start()
        b.wait_for_unit("multi-user.target")
        pool(b, create=False)
        assert prop(b, "cluster:holder") == "b" and prop(b, "mounted") == "no"
        replicate(b)
        assert head(b) == head(a) and prop(b, "cluster:holder") == "-"
        orphans = b.succeed("cluster-state orphans").strip().splitlines()
        assert len(orphans) == 1 and orphans[0].startswith("tank/state/orphans/demo-"), orphans
        orphan = orphans[0].split()[0]
        b.succeed(f"zfs set mountpoint=/orphan {orphan} && zfs mount {orphan} && grep -qx only-on-b /orphan/data/only-on-b")
        b.succeed(f"zfs unmount {orphan}")
        assert "cluster_state_orphans 1" in b.succeed("cat /var/lib/prometheus-node-exporter-text/cluster_state.prom")
        # Nothing deletes it unasked.
        b.succeed(f"cluster-state drop-orphan {orphan} | grep -q 'add --yes'")
        b.succeed(f"zfs list {orphan}")
        b.succeed(f"cluster-state drop-orphan {orphan} --yes")
        b.fail(f"zfs list {orphan}")
        # And b can take the app back, with everything a wrote.
        b.succeed("systemctl start container@demo.service")
        b.succeed("grep -qx after-failover /state/clients/demo/data/after-failover")
        a.succeed("test \"$(systemctl is-active container@demo.service)\" = inactive")

    with subtest("a directory from before datasets is adopted where it is, and refused elsewhere"):
        c.succeed("mkdir -p /state/clients/old/data && echo legacy > /state/clients/old/data/row")
        a.fail("systemctl start container@old.service")
        a.succeed("journalctl -u cluster-state-hold@old.service | grep -q \"is a directory on c\"")
        a.fail("zfs list tank/state/apps/old")
        c.succeed("systemctl start container@old.service")
        assert c.succeed("findmnt -n -o SOURCE /state/clients/old").strip() == "tank/state/apps/old"
        c.succeed("grep -qx legacy /state/clients/old/data/row")
        c.succeed("grep -qx legacy /state/clients/.old.before-datasets/data/row")
        # From then on it moves like any other.
        a.succeed("systemctl start container@old.service")
        a.succeed("grep -qx legacy /state/clients/old/data/row")

    with subtest("a new app is not started empty while a node that might hold it is silent"):
        c.crash()
        a.fail("systemctl start container@fresh.service")
        a.succeed("journalctl -u cluster-state-hold@fresh.service | grep -q 'c cannot be asked for one'")
        a.fail("zfs list tank/state/apps/fresh")
        # Said by a person, it is.
        a.succeed("cluster-state init fresh && systemctl start container@fresh.service")
        a.wait_until_succeeds("test -s /state/clients/fresh/data/log")
        c.start()
        c.wait_for_unit("multi-user.target")
        pool(c, create=False)

    with subtest("the timer does all of it by itself"):
        since = int(b.succeed("date +%s"))
        write(b, "by-the-timer")
        for m in nodes.values():
            m.succeed("systemctl start cluster-state-replicate.timer")
        # A snapshot b made after the write, on the nodes that only receive.
        for m in (a, c):
            m.wait_until_succeeds(
                f"test \"$(zfs list -Hp -t snapshot -d 1 -o creation -s createtxg {DS} | tail -1)\" -gt {since}", timeout=300
            )
        print(a.succeed("cluster-state status"))

    with subtest("a restore of the state backup replaces the app's state, on every node"):
        # b runs it. What the backup holds stays; what was written after it goes.
        write(b, "in-the-backup")
        since = int(b.succeed("date +%s"))
        a.wait_until_succeeds(
            f"test \"$(zfs list -Hp -t snapshot -d 1 -o creation -s createtxg {DS} | tail -1)\" -gt {since}", timeout=300
        )
        a.succeed("cluster-state-backup demo")
        write(b, "after-the-backup")
        out = a.fail("cluster-state-restore demo --yes 2>&1")
        assert "running on b" in out, out
        # And by the restore itself, for a start on b after that check: refused, not
        # stopped there, and a's dataset left unmarked.
        out = a.fail("cluster-state restore demo -- true 2>&1")
        assert "running on b; stop it first" in out, out
        b.succeed("systemctl is-active --quiet container@demo.service")
        assert prop(a, "cluster:restoring") == "-", prop(a, "cluster:restoring")
        b.succeed("systemctl stop container@demo.service")
        out = a.succeed("cluster-state-restore demo 2>&1")
        assert "nothing done" in out, out

        # While restic runs, nothing starts the app on the files it is replacing: not a
        # start on the node restoring, not one on a peer. Caught with restic stopped
        # half way, and then killed: a restore that fails is undone.
        def restore_in_background():
            a.succeed("rm -f /tmp/restore.rc /tmp/restore.log")
            # A unit of its own, so that nothing ties it to the shell that started it.
            a.succeed(
                "systemd-run --collect --unit=test-restore-$(date +%s%N) --setenv=PATH=$PATH sh -c"
                " 'cluster-state-restore demo --yes > /tmp/restore.log 2>&1; echo $? > /tmp/restore.rc'"
            )
            # The restic that writes into the dataset (the one with --delete), stopped as
            # soon as it exists. By its process name (restic, or its wrapped binary): the
            # python running it has --delete in its command line too.
            return a.succeed(
                "timeout 120 sh -c 'while :; do for p in $(pgrep restic); do"
                " tr \\\\0 \\\\n < /proc/$p/cmdline | grep -qx -- --delete && kill -STOP $p && echo $p && exit 0;"
                " done; done'"
            ).strip()

        def restore_finished():
            try:
                a.wait_until_succeeds("test -s /tmp/restore.rc", timeout=120)
            except Exception:
                print(a.execute("cat /tmp/restore.log; ps -eo pid,stat,comm,args | grep -E 'restic|cluster-state|python' ; zfs get all tank/state/apps/demo | grep cluster")[1])
                raise

        pid = restore_in_background()
        a.fail("systemctl start container@demo.service")
        # Said by acquire, in the container's unit or the one that holds its state.
        said = "journalctl -u container@demo.service -u cluster-state-hold@demo.service | grep -q"
        a.succeed(f"{said} 'is being restored'")
        c.fail("systemctl start container@demo.service")
        c.succeed(f"{said} 'being restored on a'")
        assert prop(a, "cluster:restoring") == "a", prop(a, "cluster:restoring")
        status = c.succeed("cluster-state status")
        assert "restoring (a)" in status, status
        a.succeed(f"kill -KILL {pid}")
        restore_finished()
        assert a.succeed("cat /tmp/restore.rc").strip() != "0", a.succeed("cat /tmp/restore.log")
        assert prop(a, "cluster:restoring") == "-" and prop(a, "cluster:holder") == "released"
        a.succeed("grep -q 'state is back to' /tmp/restore.log")
        # What was there before, whole: the write after the backup is still the newest.
        a.succeed("systemctl start container@demo.service")
        a.succeed("grep -qx after-the-backup /state/clients/demo/data/after-the-backup")
        a.succeed("systemctl stop container@demo.service")

        pid = restore_in_background()
        a.succeed(f"kill -CONT {pid}")
        restore_finished()
        assert a.succeed("cat /tmp/restore.rc").strip() == "0", a.succeed("cat /tmp/restore.log")
        assert prop(a, "cluster:restoring") == "-"
        c.succeed("systemctl start container@demo.service")
        c.succeed("grep -qx in-the-backup /state/clients/demo/data/in-the-backup")
        c.fail("test -e /state/clients/demo/data/after-the-backup")
        # What was there before the restore is one snapshot back, on the node that restored.
        a.succeed(f"zfs list -H -t snapshot -d 1 -o name {DS} | grep -q @pre-restore-state-")
        out = a.succeed("cluster-state status")
        assert "running" in out and "replica" in out, out
  '';
}
