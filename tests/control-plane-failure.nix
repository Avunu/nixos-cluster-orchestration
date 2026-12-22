# VM test: what the control plane does when its own pieces fail, on two real nodes:
# node1 (the one Nomad server and the one etcd member, so the JuiceFS metadata
# database's primary can only be there)
# and node2, an installed worker. Their real machine modules, as tests/cluster.nix
# boots them, over the fixture topology with node2 provisioned.
#
# Not attacks: behaviour, recorded. Most of it is about the control mesh
# (modules/mesh-control-core.nix), whose failure modes are quiet ones:
#
#   gossip-key-on-servers-only   the server has the gossip key, the worker has none,
#                                and the worker's agent is a client by certificate
#   wg-key-rotation-restarts-networkd
#                                the networkd unit carries the key's ciphertext hash,
#                                so a switch with a new key restarts it; and that is
#                                needed: `networkctl reload` does not apply a new
#                                private key, a restart does
#   one-sided-key-change-recovers
#                                node2's key rotated, node1 not yet switched: the mesh
#                                between them is down; once node1 lists the new key it
#                                comes back, with nothing done on node2
#   wg-psk-change-one-sided-recovers
#                                the pair's preshared key: one file on both ends, its
#                                ciphertext's hash in the networkd unit; a new one on
#                                node2 is applied by a restart and not by a reload,
#                                the pair goes down both ways once the old session
#                                ends, and comes back once node1 has it too
#   mesh-down-jfs-recovers       the mesh cut between the nodes for 80s: a write on
#                                node2 does not go through (its connection to the
#                                primary is cut after about ten seconds: an I/O error,
#                                or a hang that is killed), the mount survives, and
#                                writes work again within 35s of the mesh returning
#   nomad-cert-expired-outage-and-recovery
#                                every agent certificate expired: every node `down`
#                                within about 90s; a good certificate again, and up to
#                                5 minutes to see whether allocations are re-placed.
#                                That last part answers an open question, so it is
#                                recorded, not asserted
#   management-absent-from-workers
#                                node2, a client-only worker: no management token in
#                                what it was given or in /var/lib/nomad, and no raft
#   worker-only-runs-an-app      an app's own job, placed on node2, which is no Nomad
#                                server and so registers no jobs: its task is the
#                                runner from node2's own system, and the container
#                                starts (lib/nomad.nix appRunner)
#   guest-reboot-restarts-in-place
#                                that app's guest reboots: systemd starts the container
#                                again, and its Nomad task neither exits nor restarts
#   container-failure-is-nomads  its container killed: systemd leaves it failed, and
#                                Nomad restarts the task, which starts it again
#   runner-reports-refusal       the runner, refused a unit this node does not declare,
#                                exits 1 with its report
#   runner-cancelled-start-exits-3
#                                on node1, the runner run by hand: a start queued behind
#                                solo's stand-in acquire, cancelled, is exit 3
#   runner-dependency-failed-exits-1
#                                and one whose acquire failed is exit 1, naming it
#   fence-stops-starting-orphan  on node1, where it has no allocation, solo started and
#                                held in its boot: the fence stops it while activating
#   fence-stops-orphan-hold      and the state a failed one leaves held
#   fence-clears-failed-orphan   and a failed one is reset while solo runs on node2
#   fence-keeps-failed-unplaced  but left failed once solo runs nowhere
#   control-vlan-late-nomad-waits
#                                node2 boots with its vRack trunk's link off for a
#                                minute: Nomad can't bind, waits instead of hitting the
#                                start limit, and is back with nothing done by hand
#                                once the link returns (mutant
#                                `nomad-start-limit-default`)
#   missing-wg-key-boots         node1 boots with no mesh key: no interface, the boot
#                                completes, the mesh services wait, and Nomad is not
#                                started (the secrets gate); with the key back and
#                                what a switch does on top (networkd restarted,
#                                default.target started) node2's JuiceFS client works
#                                again: Patroni waits for its etcd, and the metadata
#                                database is back with nothing else done by hand
#
# Every job is held off the fixture's own apps (node pool `ci-hold`), as in
# tests/cluster-single.nix; the test places its own, and one app of its own
# (`soloApp`), whose registered job it moves into that pool.
#
# Run: nix build .#checks.x86_64-linux.control-plane-failure -L   (needs KVM; ~7 GB RAM)
{
  pkgs,
  lib,
  mkSite,
  topology,
  harnessFor,
  mutant ? "",
  extraModule ? { },
}:
let
  testTopology = lib.recursiveUpdate topology {
    nodes.node2.provisioned = true;
  };
  site = mkSite testTopology;
  harness = harnessFor testTopology;
  net = import ../lib/net.nix { inherit lib; };
  clusterLib = import ../lib { inherit lib; };
  nomadPki = import ../lib/nomad-pki.nix { inherit lib; };
  wg = harness.wg;
  pki = harness.pki;
  machines = site.nixosConfigurations;
  cfg1 = machines.node1.config;
  cfg2 = machines.node2.config;

  keyPath = n: machines.${n}.config.cluster.secrets.generators.wg-ctrl.files.private.path;
  tlsPath = n: f: machines.${n}.config.cluster.secrets.generators.nomad-tls.files.${f}.path;

  # What a switch would do to node1's netdev once node2's rotated key is committed:
  # the real module's rendering of it, for node1, with that one key changed. The test
  # also checks that it differs from node1's running file in that key alone.
  oneSidedNetdev =
    (lib.nixosSystem {
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        ../modules/mesh-control-core.nix
        {
          _module.args = {
            topology = testTopology;
            node = testTopology.nodes.node1;
            nodeName = "node1";
            inherit clusterLib;
          };
          cluster.mesh = {
            inherit (cfg1.cluster.mesh) privateKeyFile presharedKeyFiles;
            publicKeys = cfg1.cluster.mesh.publicKeys // {
              node2 = wg.rotated.public;
            };
          };
          # As on the node (modules/overlay-network.nix): the units are rendered only then.
          systemd.network.enable = true;
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "/dev/null";
            fsType = "ext4";
          };
          system.stateVersion = "25.11";
        }
      ];
    }).config.environment.etc."systemd/network/30-${net.meshIf}.netdev".source;

  # The restart trigger: node2's unit carries the hash of its key's ciphertext, and a
  # different ciphertext (a rotation) gives a different one, so the switch that brings
  # it restarts networkd.
  triggersWith =
    cipher:
    (machines.node2.extendModules {
      modules = [ { cluster.mesh.keyCiphertext = lib.mkForce cipher; } ];
    }).config.systemd.services.systemd-networkd.restartTriggers;
  trigger = {
    hash = builtins.hashFile "sha256" cfg2.cluster.mesh.keyCiphertext;
    ours = cfg2.systemd.services.systemd-networkd.restartTriggers;
    # Any other file stands in for the new ciphertext: what matters is its hash. A
    # source file, because hashing a build output here would be import-from-derivation.
    rotated = triggersWith ./lib/fixture-wg.nix;
  };

  # The pair's preshared key: where each end reads it, and its ciphertext's hash in the
  # networkd unit's triggers, as the private key's is. Every fixture placeholder has the
  # same content, so the key's hash is also the private key's, and "the hash is in the
  # list" would hold without it. So: node2's module hands the core this ciphertext, and
  # another ciphertext in its place (a rotation) changes the list.
  pskGen = cfg2.cluster.secrets.generators.${net.meshPskGenerator "node1" "node2"}.files.psk;
  pskTriggersWith =
    cipher:
    (machines.node2.extendModules {
      modules = [
        {
          cluster.mesh.presharedKeyCiphertexts = lib.mkForce (
            map (c: if c == pskGen.source then cipher else c) cfg2.cluster.mesh.presharedKeyCiphertexts
          );
        }
      ];
    }).config.systemd.services.systemd-networkd.restartTriggers;
  pskTrigger =
    assert pskGen.exists;
    {
      handed = lib.elem pskGen.source cfg2.cluster.mesh.presharedKeyCiphertexts;
      ours = cfg2.systemd.services.systemd-networkd.restartTriggers;
      # As for the private key: any other source file stands in for the new ciphertext.
      rotated = pskTriggersWith ./lib/fixture-wg.nix;
    };

  # Every node's agent certificate, expired: issued by the fixture CA 2000 days in the
  # past, for one day. Same names as the real ones, so the only fault is the date.
  expired =
    pkgs.runCommand "expired-agent-certs"
      {
        nativeBuildInputs = [
          pkgs.openssl
          pkgs.coreutils
        ];
      }
      ''
        set -euo pipefail
        ${nomadPki.functions}
        pki_ca_crt=${pki}/ca.crt
        pki_ca_key=${pki}/ca.key
        pki_days=1
        ${lib.concatStrings (
          lib.mapAttrsToList (
            name: nd:
            let
              isServer = net.hasTag "nomad-server" nd;
            in
            ''
              mkdir -p $out/${name}
              pki_out=$out/${name}
              # libfaketime for this one call: the certificate's dates, 2000 days back.
              export FAKETIME=-2000d LD_PRELOAD=${pkgs.libfaketime}/lib/libfaketime.so.1
              issue agent ${nomadPki.agentName isServer} ${
                lib.escapeShellArg (
                  nomadPki.agentSans {
                    inherit isServer;
                    inherit (nd) controlIp;
                  }
                )
              }
              unset FAKETIME LD_PRELOAD
              # Expired, by the clock the nodes use.
              ! openssl x509 -checkend 0 -noout -in $out/${name}/agent.crt
            ''
          ) (lib.filterAttrs (n: _: n == "node1" || n == "node2") testTopology.nodes)
        )}
      '';

  # An app of the test's own, on both nodes like every app: no state, no JuiceFS, no
  # tunnel, so its start is the container's own, after a stand-in for a unit that holds
  # a stateful app's state (cluster-state-hold@), wired as such a unit has to be: the
  # container requires it and starts after it, and it is PartOf the container, so the
  # container's stop is its stop. Not BindsTo: when nspawn exits for a guest's reboot
  # and systemd still has the guest's leftover processes to kill (KillMode=mixed), a
  # unit bound to the container stops it, and its restart with it, whatever its
  # RestartMode [RAN, systemd 262]. A failed container leaves the state held, which
  # the fence releases once Nomad has no allocation here. It acquires nothing: it
  # succeeds at once, unless
  # /run/ci-hold-solo says to hang ("sleep") or fail ("fail"), which the runner and
  # fence subtests use for a start queued behind an acquire, and one whose acquire
  # failed.
  soloApp = {
    systemd.services."container@solo" = {
      requires = [ "cluster-state-hold@solo.service" ];
      after = [ "cluster-state-hold@solo.service" ];
    };
    systemd.services."cluster-state-hold@solo" = {
      partOf = [ "container@solo.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        case "$(cat /run/ci-hold-solo 2>/dev/null || true)" in
          sleep) sleep 600 ;;
          fail) exit 1 ;;
        esac
      '';
    };
    clusterApps.solo = {
      resources = {
        cpu = 100;
        memoryMB = 128;
      };
      module = {
        systemd.services.solo = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          # The fence subtests hold the guest's boot here, and with it the container's
          # start (nspawn waits for the guest to say it is ready).
          script = ''
            if [ -e /var/lib/ci-slow-start ]; then
              touch /var/lib/ci-slow-started
              sleep "$(cat /var/lib/ci-slow-start)"
            fi
          '';
        };
      };
    };
  };

  # node1 can be booted with its mesh key removed, by a marker file on its disk: the
  # fixture writer puts every secret back at each activation.
  noKeyModule =
    { lib, ... }:
    {
      system.activationScripts.ci-no-wg-key = lib.stringAfter [ "fixtureSecrets" ] ''
        if [ -e /var/lib/ci-no-wg-key ]; then rm -f ${keyPath "node1"}; fi
      '';
    };
in
pkgs.testers.runNixOSTest {
  name = "control-plane-failure";

  node.pkgs = lib.mkForce null;
  node.specialArgs = removeAttrs machines.node1._module.specialArgs [ "modulesPath" ];

  nodes = {
    wan = harness.wanNode;
    node1 = {
      imports = [
        site.machineModules.node1
        (harness.nodeModule { memoryMB = 3584; })
        noKeyModule
        soloApp
        extraModule
      ];
      services.nomad.settings.client.node_pool = "ci-hold";
    };
    node2 = {
      imports = [
        site.machineModules.node2
        (harness.nodeModule { memoryMB = 2048; })
        soloApp
        extraModule
      ];
      services.nomad.settings.client.node_pool = "ci-hold";
    };
  };

  testScript = ''
    import time

    ${harness.pythonHelpers}

    MUTANT = "${mutant}"
    ${builtins.readFile ./lib/control.py}

    CTRL = {"node1": "${testTopology.nodes.node1.controlIp}", "node2": "${testTopology.nodes.node2.controlIp}"}
    NODE1 = CTRL["node1"]
    M1 = MESH["node1"]
    M2 = MESH["node2"]
    WG = "${pkgs.wireguard-tools}/bin/wg"
    PUB = {"node1": "${wg.node1.public}", "node2": "${wg.node2.public}", "rotated": "${wg.rotated.public}"}
    KEY_PATH = {"node1": "${keyPath "node1"}", "node2": "${keyPath "node2"}"}
    KEY = {"node1": "${wg.node1.private}", "node2": "${wg.node2.private}", "rotated": "${wg.rotated.private}"}
    NETDEV = "/etc/systemd/network/30-${net.meshIf}.netdev"
    ONE_SIDED_NETDEV = "${oneSidedNetdev}"
    TRIGGER = json.loads(r"""${builtins.toJSON trigger}""")
    PSK_PATH = {"node1": "${cfg1.cluster.mesh.presharedKeyFiles.node2}", "node2": "${cfg2.cluster.mesh.presharedKeyFiles.node1}"}
    PSK_TRIGGER = json.loads(r"""${builtins.toJSON pskTrigger}""")
    EXPIRED = "${expired}"
    PKI = "${pki}"
    TLS = {n: {"crt": p, "key": k} for n, p, k in [
        ("node1", "${tlsPath "node1" "agent.crt"}", "${tlsPath "node1" "agent.key"}"),
        ("node2", "${tlsPath "node2" "agent.crt"}", "${tlsPath "node2" "agent.key"}"),
    ]}
    GOSSIP = "${cfg1.cluster.secrets.generators.nomad-gossip.files."gossip.hcl".path}"
    NODES = [node1, node2]
    VRACK2 = "${testTopology.nodes.node2.vrackInterface}"
    CTRL_VLAN = ${toString testTopology.vlans.control.id}

    def journal_mark(n):
        # Where the journal ends now, as a cursor for `--after-cursor` (as in tests/cluster.nix).
        out = n.succeed("journalctl -q -n 1 --show-cursor --no-pager | tail -n 1").strip()
        assert out.startswith("-- cursor: "), f"{n.name}: no journal cursor: {out!r}"
        return out[len("-- cursor: "):]

    def mesh_up(a, b, timeout=90):
        a.wait_until_succeeds(f"ping -c1 -W2 {MESH[b.name]}", timeout=timeout)
        b.wait_until_succeeds(f"ping -c1 -W2 {MESH[a.name]}", timeout=timeout)

    def mesh_pings(a, b):
        return a.execute(f"ping -c2 -W2 {MESH[b.name]}")[0] == 0

    # Only that file is synced: a bare `sync` waits for everything the VM has to write, and on
    # a runner with a busy disk that alone took more than the 10 seconds.
    def jfs_write(n, name, seconds=10):
        return n.execute(f"timeout {seconds} sh -c 'echo {name} > /mnt/jfs/{name} && sync /mnt/jfs/{name}'")[0] == 0

    # Whether writes work again, asked until they do. The first one after the mesh was down can
    # fail though it is back: it is handed the I/O error of the connection the cut killed, and
    # the client then makes a new one.
    def jfs_recovers(n, name, within):
        start = time.monotonic()
        while time.monotonic() - start < within:
            if jfs_write(n, name):
                return True
            time.sleep(1)
        return False

    def set_key(n, which):
        n.succeed(f"printf %s '{KEY[which]}' > {KEY_PATH[n.name]}.new"
                  f" && chown systemd-network {KEY_PATH[n.name]}.new && chmod 0400 {KEY_PATH[n.name]}.new"
                  f" && mv {KEY_PATH[n.name]}.new {KEY_PATH[n.name]}")

    def pub_of(n):
        return n.succeed(f"{WG} show {MESH_IF} public-key").strip()

    # Nomad's API from the outside, during a certificate outage: the server's own
    # certificate is expired then, so this observer does not verify it (-k). It still
    # presents the CLI certificate, which is valid.
    def nomad_k(path):
        return json.loads(node1.succeed(
            f"curl -fsS -k --cert \"$NOMAD_CLIENT_CERT\" --key \"$NOMAD_CLIENT_KEY\""
            f" -H 'X-Nomad-Token: {NOMAD_TOKEN}' https://{NODE1}:4646{path}"
        ))

    def node_status():
        return {x["Name"]: x["Status"] for x in nomad_k("/v1/nodes")}

    # `systemctl reload nomad` returns once the HUP is sent. When the certificate files
    # changed, Nomad then closes its HTTPS listener and opens a new one ("agent:
    # reloading HTTP server with new TLS configuration"), and a request in between is
    # refused (curl exit 7). So after such a reload, wait, bounded, until node1's
    # listeners on 4646 are new sockets (none of the inodes from before the reload) and
    # answer TLS with the CLI certificate. Any HTTP status counts as answering here: the
    # statuses are node_status()'s business. A listener that never comes back, or a
    # reload that never reopens it, fails the wait loudly; neither is taken as the outage.
    def http_listeners():
        import re
        return set(re.findall(r"ino:(\d+)", node1.succeed("ss -Htlne 'sport = :4646'")))

    def await_http_reload(old, timeout_seconds=60):
        assert old, "node1 had no listener on 4646 before the reload"
        def back(_):
            now = http_listeners()
            if not now or now & old:
                return False
            return node1.execute(
                f"curl -sS -k -o /dev/null --cert \"$NOMAD_CLIENT_CERT\" --key \"$NOMAD_CLIENT_KEY\""
                f" https://{NODE1}:4646/v1/agent/health"
            )[0] == 0
        retry(back, timeout_seconds=timeout_seconds)

    def main():
        wan.start()
        wan.wait_for_unit("s3.service")
        for n in NODES:
            n.start()

        with subtest("both nodes up: Nomad, the mesh, JuiceFS through the metadata database's primary, on node1"):
            node1.wait_for_unit("nomad-bootstrap.service", timeout=600)
            for n in NODES:
                n.wait_for_unit(f"{MESH_IF}-ready.service")
                # Not wait_for_unit: it gives up on the unit's first failure, which on a slow
                # machine is only its first look (60 s). jfs-nomad-meta's timer has it look again.
                n.wait_until_succeeds("systemctl is-active --quiet jfs-health.service", timeout=600)
            mesh_up(node1, node2)
            def both_ready(_):
                st = node_status()
                return st.get("node1") == "ready" and st.get("node2") == "ready"
            retry(both_ready, timeout_seconds=300)
            # Right after both boots, when the disks have the most to do: whether, not how fast.
            assert jfs_recovers(node2, "ci-baseline", 120), "node2 cannot write to /mnt/jfs"

        with subtest("gossip-key-on-servers-only: the server holds the key, the worker holds none"):
            server_has = node1.execute(f"grep -q 'encrypt' {GOSSIP}")[0] == 0
            worker_has = node2.execute("ls /run/secrets/shared/nomad-gossip 2>/dev/null; test -e /run/secrets/shared/nomad-gossip")[0] == 0
            found = node2.succeed("grep -rl 'encrypt *=' /run/secrets /etc/nomad* 2>/dev/null || true").split()
            # And the worker's agent is a client by its certificate: it can't be a server.
            cn = node2.succeed(f"${pkgs.openssl}/bin/openssl x509 -noout -subject -in {TLS['node2']['crt']}").strip()
            members = [m["Name"] for m in nomad_api(node1, NODE1, "/v1/agent/members")["Members"]]
            detail = (f"node1 has the key={server_has}; node2 has nomad-gossip={worker_has}, files with a key={found},"
                      f" its agent certificate {cn}; servers in serf {members}")
            print(f"gossip-key-on-servers-only: {detail}")
            control("gossip-key-on-servers-only",
                    server_has and not worker_has and found == [] and "client.global.nomad" in cn
                    and members == ["node1.global"],
                    detail)

        with subtest("management-absent-from-workers: a client-only worker holds no management token anywhere"):
            # node2 is no voter, so unlike checks.cluster's voters it has no raft state:
            # its whole Nomad data directory is searched too, with what was deployed.
            n = node2
            present = n.execute("test -e /run/secrets/shared/nomad-acl")[0] == 0
            readers = units_reading(n, "nomad-acl/token")
            held = sorted(n.succeed(f"ls {TOKENS}").split())
            no_raft = n.execute("test -e /var/lib/nomad/server/raft/raft.db")[0] != 0
            found = n.succeed(
                f"grep -rhoaE '{UUID_RE}' /run/secrets /run/nomad-tokens /etc/secret-vars /var/lib/nomad 2>/dev/null | sort -u || true"
            ).split()
            kinds: dict = {}
            for t in found:
                code, body = as_token(n, CTRL[n.name], t, "/v1/acl/token/self")
                kinds[t[:8]] = json.loads(body)["Type"] if code == 200 else code
            detail = (f"nomad-acl deployed={present} readers={readers} tokens={held} no raft.db={no_raft};"
                      f" {len(found)} UUIDs tried: {kinds}")
            print(f"management-absent-from-workers: {detail}")
            control("management-absent-from-workers",
                    not present and readers == [] and no_raft
                    and held and "registrar" not in held
                    and "client" in kinds.values() and "management" not in kinds.values(),
                    detail)

        with subtest("worker-only-runs-an-app: node2, no Nomad server, runs an app's task with the runner it has itself"):
            # node1 registered app-solo for the default pool, where neither client is: the
            # same job, in this test's pool and held to node2.
            spec = nomad_api(node1, NODE1, f"/v1/job/app-solo?namespace={NS}")
            spec["NodePool"] = "ci-hold"
            group = spec["TaskGroups"][0]
            group["Constraints"] = (group.get("Constraints") or []) + [
                {"LTarget": "''${node.unique.name}", "Operand": "=", "RTarget": "node2"}]
            code, body = as_token(node1, NODE1, NOMAD_TOKEN, "/v1/jobs", "POST", json.dumps({"Job": spec}))
            assert code == 200, body
            def solo_allocs():
                return [a for a in nomad_api(node1, NODE1, f"/v1/job/app-solo/allocations?namespace={NS}")
                        if a["ClientStatus"] == "running"]
            started = True
            try:
                retry(lambda _: [a["NodeName"] for a in solo_allocs()] == ["node2"], timeout_seconds=180)
                node2.wait_until_succeeds("systemctl is-active --quiet container@solo.service", timeout=300)
            except Exception as e:
                started = False
                print(f"worker-only-runs-an-app: not running: {e}")
            [task] = group["Tasks"]
            no_bootstrap = node2.execute("systemctl cat nomad-bootstrap.service")[0] != 0
            runner_uids = sorted(set(node2.succeed(
                "ps -eo uid=,args= | awk '$0 ~ /cluster-app-run/ && $NF == \"solo\" {print $1}'").split()))
            events = [(e["Type"], e.get("DisplayMessage", "")) for a in nomad_api(node1, NODE1, f"/v1/job/app-solo/allocations?namespace={NS}")
                      for e in (a.get("TaskStates") or {}).get("activate", {}).get("Events", [])][-6:]
            detail = (f"task {task['Config']}; node2 registers no jobs={no_bootstrap}; running on node2 with the container up={started};"
                      f" runners' uids {runner_uids}; task events {events}")
            print(f"worker-only-runs-an-app: {detail}")
            control("worker-only-runs-an-app",
                    task["Config"] == {"command": "${clusterLib.nomad.appRunner}", "args": ["solo"]}
                    and no_bootstrap and started and runner_uids == ["${toString clusterLib.nomad.appsUid}"],
                    detail)

        with subtest("guest-reboot-restarts-in-place: a guest that reboots is back, and Nomad saw nothing"):
            # nspawn exits 133 for a guest's reboot, and systemd starts the unit again by
            # itself (RestartForceExitStatus). The runner rides that out: activating is
            # alive. A runner that counted only `active` exited 1, and every reboot was a
            # task failure, and the third in 30 minutes a reschedule.
            # And solo's stand-in hold, part of the container, stays up through it
            # (RestartMode=direct): without that, the restart passes through a stop of
            # the container, and the hold is released and acquired again.
            def solo_unit():
                return dict(l.split("=", 1) for l in node2.succeed(
                    "systemctl show -p ActiveState -p InvocationID -p NRestarts container@solo.service").splitlines())
            def solo_task():
                # (allocation, task restarts); (None, -1) while it has no running allocation.
                running = solo_allocs()
                if len(running) != 1:
                    return None, -1
                return running[0]["ID"], running[0]["TaskStates"]["activate"]["Restarts"]
            before, task_before = solo_unit(), solo_task()
            hold_inv = "systemctl show -p InvocationID --value cluster-state-hold@solo.service"
            hold_before = node2.succeed(hold_inv).strip()
            runner_before = node2.succeed("pgrep -o -u ${toString clusterLib.nomad.appsUid} -f cluster-app-run").split()
            node2.execute("timeout 30 nixos-container run solo -- systemctl reboot")
            back = True
            try:
                node2.wait_until_succeeds(
                    "systemctl is-active --quiet container@solo.service"
                    f" && test \"$(systemctl show -p InvocationID --value container@solo.service)\" != {before['InvocationID']}",
                    timeout=300)
            except Exception:
                back = False
            time.sleep(5)
            after, task_after = solo_unit(), solo_task()
            runner_after = node2.succeed("pgrep -o -u ${toString clusterLib.nomad.appsUid} -f cluster-app-run || true").split()
            hold_after = node2.succeed(hold_inv).strip()
            detail = (f"unit {before} -> {after}, back={back}; allocation and task restarts {task_before} -> {task_after};"
                      f" runner {runner_before} -> {runner_after}; hold invocation {hold_before} -> {hold_after}")
            print(f"guest-reboot-restarts-in-place: {detail}")
            control("guest-reboot-restarts-in-place",
                    back and int(after["NRestarts"]) == int(before["NRestarts"]) + 1
                    and task_after == task_before and runner_after == runner_before
                    and hold_before != "" and hold_after == hold_before,
                    detail)

        with subtest("container-failure-is-nomads: a container that dies is not restarted by systemd, but by Nomad"):
            # Restart=no on container@ (lib/mk-app-container.nix): the runner exits 1,
            # and Nomad's restart policy decides. systemd's own Restart=on-failure would
            # bring it back with the runner staying through it, so Nomad would never
            # know, and on a node Nomad had moved on from, it came back unasked.
            before, task_before = solo_unit(), solo_task()
            # The guest's init killed: the container dies, and nspawn exits with a failure.
            # Not nspawn itself: killed, it leaves its unix-export mount behind, and the
            # next start refuses on it once ("Mount point ... exists already").
            node2.succeed("kill -KILL $(machinectl show solo -p Leader --value)")
            back = True
            try:
                node2.wait_until_succeeds(
                    "systemctl is-active --quiet container@solo.service"
                    f" && test \"$(systemctl show -p InvocationID --value container@solo.service)\" != {before['InvocationID']}",
                    timeout=300)
                retry(lambda _: solo_task()[1] > task_before[1], timeout_seconds=60)
            except Exception:
                back = False
            after, task_after = solo_unit(), solo_task()
            [alloc] = [a for a in nomad_api(node1, NODE1, f"/v1/job/app-solo/allocations?namespace={NS}") if a["ClientStatus"] == "running"]
            events = [(e["Type"], e.get("ExitCode")) for e in alloc["TaskStates"]["activate"]["Events"]][-5:]
            detail = (f"unit {before} -> {after}, back={back}; allocation and task restarts {task_before} -> {task_after};"
                      f" task events {events}")
            print(f"container-failure-is-nomads: {detail}")
            control("container-failure-is-nomads",
                    # A start by hand (the runner's) counts from 0; one systemd made would be 1.
                    back and after["NRestarts"] == "0"
                    and task_after[0] == task_before[0] and task_after[1] > task_before[1]
                    and ("Terminated", 1) in events,
                    detail)

        # On node1, where Nomad has no allocation of solo (it runs on node2): the timer
        # stopped, so that only the runs below act, and nothing left held or failed.
        SOLO_ROOT = "/var/lib/nixos-containers/solo/var/lib"
        def solo_starting():
            node1.succeed(f"mkdir -p {SOLO_ROOT} && rm -f {SOLO_ROOT}/ci-slow-started && echo 600 > {SOLO_ROOT}/ci-slow-start"
                          " && systemctl start --no-block container@solo.service")
            node1.wait_until_succeeds(f"test -e {SOLO_ROOT}/ci-slow-started", timeout=300)
            return node1.succeed("systemctl show -p ActiveState --value container@solo.service").strip()
        def fence_once():
            mark = journal_mark(node1)
            node1.succeed("systemctl start nomad-fence.service")
            return node1.succeed(f"journalctl -u nomad-fence.service --after-cursor='{mark}' --no-pager -o cat")
        def solo1(unit="container"):
            return dict(l.split("=", 1) for l in node1.succeed(
                f"systemctl show -p ActiveState -p Result -p Job {unit}@solo.service").splitlines())
        def solo1_clean():
            node1.succeed(f"rm -f /run/ci-hold-solo {SOLO_ROOT}/ci-slow-start {SOLO_ROOT}/ci-slow-started"
                          " && systemctl stop container@solo.service cluster-state-hold@solo.service"
                          " && systemctl reset-failed container@solo.service cluster-state-hold@solo.service ci-runner.service || true")
        def run_by_hand():
            # The runner as its task runs it: nomad-apps, through polkit. Its status and
            # what it said, once it has ended.
            node1.succeed("systemd-run --unit=ci-runner -p User=${clusterLib.nomad.appsUser} -p RemainAfterExit=yes"
                          " ${clusterLib.nomad.appRunner} solo")
        def runner_ended():
            node1.wait_until_succeeds("test \"$(systemctl show -p SubState --value ci-runner.service)\" = exited"
                                      " || systemctl is-failed --quiet ci-runner.service", timeout=120)
            code = int(node1.succeed("systemctl show -p ExecMainStatus --value ci-runner.service").strip())
            said = node1.succeed("journalctl -u ci-runner.service --no-pager -o cat")
            return code, said
        node1.succeed("systemctl stop nomad-fence.timer")

        with subtest("runner-reports-refusal: a start systemd refuses ends like any other, with the runner's report"):
            # polkit refuses the start of a unit this node does not declare, as on a node
            # still on a generation without the app. The runner used to die there by
            # errexit, with systemctl's status and nothing of its own.
            rc, out = node1.execute("runuser -u ${clusterLib.nomad.appsUser} -- ${clusterLib.nomad.appRunner} undeclared 2>&1")
            print(f"runner-reports-refusal: exit {rc}: {out!r}")
            control("runner-reports-refusal",
                    rc == 1 and "cluster-app-run: systemd would not start container@undeclared.service" in out
                    and "cluster-app-run: container@undeclared.service: ActiveState=" in out,
                    f"exit {rc}: {out!r}")

        with subtest("runner-cancelled-start-exits-3: a start cancelled while queued behind its acquire is a stop, not a failure"):
            # An end the runner never saw running, with nothing it needs failed: the start
            # job cancelled (`systemctl cancel`, which stops nothing else), as a start that
            # came and went between two polls also looks. The runner used to call any end
            # it had not seen running "never started", exit 1.
            node1.succeed("echo sleep > /run/ci-hold-solo")
            run_by_hand()
            node1.wait_until_succeeds("systemctl show -p ActiveState --value cluster-state-hold@solo.service | grep -qx activating", timeout=60)
            queued = solo1()
            node1.succeed(f"systemctl cancel {queued['Job']}")
            code, said = runner_ended()
            detail = f"queued {queued}; runner exit {code}: {said.strip()[-400:]!r}"
            print(f"runner-cancelled-start-exits-3: {detail}")
            solo1_clean()
            control("runner-cancelled-start-exits-3",
                    queued["ActiveState"] == "inactive" and queued["Job"] != ""
                    and code == 3 and "before it was seen running" in said,
                    detail)

        with subtest("runner-dependency-failed-exits-1: a start whose acquire failed is a failure, and says which"):
            node1.succeed("echo fail > /run/ci-hold-solo")
            run_by_hand()
            code, said = runner_ended()
            detail = f"runner exit {code}: {said.strip()[-400:]!r}"
            print(f"runner-dependency-failed-exits-1: {detail}")
            solo1_clean()
            control("runner-dependency-failed-exits-1",
                    code == 1 and "never started: cluster-state-hold@solo.service failed" in said,
                    detail)

        with subtest("fence-stops-starting-orphan: a container still starting, with no allocation, is stopped"):
            # A start a SIGKILLed runner left behind, or systemd's restart after a guest
            # reboot with no runner left: the fence used to look only at `active`, so a
            # start of up to startTimeout ran unfenced.
            state = solo_starting()
            said = fence_once()
            after = solo1()
            detail = f"before the fence {state}; after {after}; the fence said {said.strip()[-300:]!r}"
            print(f"fence-stops-starting-orphan: {detail}")
            solo1_clean()
            control("fence-stops-starting-orphan",
                    state == "activating" and after["ActiveState"] in ("inactive", "failed") and after["Job"] == ""
                    and "fencing orphan container@solo (activating" in said,
                    detail)

        def solo_failed():
            solo_starting()
            # The guest's init, not nspawn: killed, nspawn leaves its unix-export mount
            # behind and the next start refuses on it once (container-failure-is-nomads).
            node1.succeed("kill -KILL $(machinectl show solo -p Leader --value)")
            node1.wait_until_succeeds("systemctl is-failed --quiet container@solo.service", timeout=60)
            return solo1(), solo1("cluster-state-hold")

        with subtest("fence-stops-orphan-hold: the state a failed container leaves held, with no allocation, is released"):
            # A container's failure is no stop, so the unit holding its state stays up
            # (PartOf); and where that unit is bound to the container instead, an acquire
            # outlives a cancelled start. Either way the state is held for no allocation.
            before = solo_failed()
            said = fence_once()
            after = (solo1(), solo1("cluster-state-hold"))
            detail = f"before the fence {before}; after {after}; the fence said {said.strip()[-300:]!r}"
            print(f"fence-stops-orphan-hold: {detail}")
            solo1_clean()
            control("fence-stops-orphan-hold",
                    before[0]["ActiveState"] == "failed" and before[1]["ActiveState"] == "active"
                    and after[1]["ActiveState"] in ("inactive", "failed") and after[1]["Job"] == ""
                    and "state hold active" in said,
                    detail)

        with subtest("fence-clears-failed-orphan: a failed container Nomad runs elsewhere is cleared, not left to page"):
            solo_failed()
            node1.succeed("systemctl stop cluster-state-hold@solo.service")
            before = solo1()
            said = fence_once()
            after = solo1()
            running = [a["NodeName"] for a in solo_allocs()]
            detail = f"solo runs on {running}; before the fence {before}; after {after}; the fence said {said.strip()[-300:]!r}"
            print(f"fence-clears-failed-orphan: {detail}")
            solo1_clean()
            control("fence-clears-failed-orphan",
                    running == ["node2"] and before["ActiveState"] == "failed" and after["ActiveState"] == "inactive"
                    and "clearing failed container@solo" in said and "fencing orphan" not in said,
                    detail)

        with subtest("solo stopped: the rest of this test places its own jobs"):
            code, body = as_token(node1, NODE1, NOMAD_TOKEN, f"/v1/job/app-solo?namespace={NS}&purge=true", "DELETE")
            assert code == 200, body
            node2.wait_until_fails("systemctl is-active --quiet container@solo.service", timeout=180)

        with subtest("fence-keeps-failed-unplaced: a failed container of an app Nomad runs nowhere stays failed"):
            # Cleared, AppUnitFailed could never fire for it, and for an app with no
            # public hostname, failing on every node, nothing else would say it is down.
            before = solo_failed()[0]
            said = fence_once()
            after = solo1()
            detail = f"before the fence {before}; after {after}; the fence said {said.strip()[-300:]!r}"
            print(f"fence-keeps-failed-unplaced: {detail}")
            solo1_clean()
            node1.succeed("systemctl start nomad-fence.timer")
            control("fence-keeps-failed-unplaced",
                    before["ActiveState"] == "failed" and after["ActiveState"] == "failed"
                    and "clearing failed" not in said,
                    detail)

        with subtest("wg-key-rotation-restarts-networkd: a new private key needs a restart, and the switch gives it one"):
            # An upstream unit: NixOS's settings, the triggers among them, are in its
            # drop-in, which names a store file holding them. The hash is in there.
            unit = node2.succeed(
                "u=/etc/systemd/system/systemd-networkd.service; cat $u $u.d/*.conf;"
                " for f in $(cat $u $u.d/*.conf | sed -n 's/^X-Restart-Triggers=//p'); do cat \"$f\"; done"
            )
            in_unit = TRIGGER["hash"] in unit
            differs = TRIGGER["ours"] != TRIGGER["rotated"] and TRIGGER["hash"] in TRIGGER["ours"]
            before = pub_of(node2)
            set_key(node2, "rotated")
            node2.succeed("networkctl reload")
            time.sleep(3)
            after_reload = pub_of(node2)
            node2.succeed("systemctl restart systemd-networkd")
            node2.wait_until_succeeds(f"{WG} show {MESH_IF} public-key | grep -qxF '{PUB['rotated']}'", timeout=60)
            after_restart = pub_of(node2)
            # Back to the key node1 lists.
            set_key(node2, "node2")
            node2.succeed("systemctl restart systemd-networkd")
            node2.wait_until_succeeds(f"{WG} show {MESH_IF} public-key | grep -qxF '{PUB['node2']}'", timeout=60)
            mesh_up(node1, node2)
            detail = (f"unit carries the ciphertext hash={in_unit}; a different ciphertext changes the triggers={differs};"
                      f" public key: before {before}, after reload {after_reload}, after restart {after_restart}")
            print(f"wg-key-rotation-restarts-networkd: {detail}")
            control("wg-key-rotation-restarts-networkd",
                    in_unit and differs and before == PUB["node2"] and after_reload == PUB["node2"]
                    and after_restart == PUB["rotated"],
                    detail)

        with subtest("one-sided-key-change-recovers: node2 rotated first, node1 catches up"):
            set_key(node2, "rotated")
            node2.succeed("systemctl restart systemd-networkd")
            node2.wait_until_succeeds(f"{WG} show {MESH_IF} public-key | grep -qxF '{PUB['rotated']}'", timeout=60)
            # node1 still lists node2's old key: nothing gets through, either way.
            time.sleep(10)
            down = not mesh_pings(node2, node1) and not mesh_pings(node1, node2)
            # node1 "switches": its netdev as the module renders it with node2's new key,
            # and what switch-to-configuration does for a changed netdev, a restart.
            diff = node1.execute(f"diff {NETDEV} {ONE_SIDED_NETDEV}")[1]
            changed = [l for l in diff.splitlines() if l.startswith(("<", ">"))]
            only_the_key = changed == [f"< PublicKey={PUB['node2']}", f"> PublicKey={PUB['rotated']}"]
            node2_invocation = node2.succeed("systemctl show -p InvocationID --value systemd-networkd").strip()
            node1.succeed(f"ln -sfn {ONE_SIDED_NETDEV} {NETDEV} && systemctl restart systemd-networkd")
            start = time.monotonic()
            back = False
            while time.monotonic() - start < 90:
                if mesh_pings(node2, node1) and mesh_pings(node1, node2):
                    back = True
                    break
                time.sleep(2)
            took = round(time.monotonic() - start)
            wrote = back and jfs_recovers(node2, "ci-one-sided", 60)
            untouched = node2.succeed("systemctl show -p InvocationID --value systemd-networkd").strip() == node2_invocation
            # Put both back as they were.
            node1.succeed(f"ln -sfn $(readlink -f /etc/static/systemd/network/30-{MESH_IF}.netdev) {NETDEV}"
                          " && systemctl restart systemd-networkd")
            set_key(node2, "node2")
            node2.succeed("systemctl restart systemd-networkd")
            mesh_up(node1, node2)
            detail = (f"down while one-sided={down}; the new netdev differs only in node2's key={only_the_key} {changed};"
                      f" mesh back {back} after {took}s; node2 wrote to /mnt/jfs={wrote}; node2's networkd not touched={untouched}")
            print(f"one-sided-key-change-recovers: {detail}")
            control("one-sided-key-change-recovers", down and only_the_key and back and wrote and untouched, detail)

        with subtest("wg-psk-change-one-sided-recovers: the pair's preshared key changed on node2 first, then on node1"):
            def psk_of(n, peer):
                for line in n.succeed(f"{WG} show {MESH_IF} preshared-keys").splitlines():
                    pub, psk = line.split()
                    if pub == PUB[peer]:
                        return psk
                return None
            def set_psk(n, value):
                p = PSK_PATH[n.name]
                n.succeed(f"printf '%s\\n' '{value}' > {p}.new"
                          f" && chown systemd-network {p}.new && chmod 0400 {p}.new && mv {p}.new {p}")
            old = node1.succeed(f"cat {PSK_PATH['node1']}").strip()
            same_both_ends = old == node2.succeed(f"cat {PSK_PATH['node2']}").strip()
            shown_before = (psk_of(node1, "node2"), psk_of(node2, "node1"))
            in_unit = PSK_TRIGGER["handed"] and PSK_TRIGGER["ours"] != PSK_TRIGGER["rotated"]
            new = node2.succeed(f"{WG} genpsk").strip()
            set_psk(node2, new)
            node2.succeed("networkctl reload")
            time.sleep(3)
            after_reload = psk_of(node2, "node1")
            node2.succeed("systemctl restart systemd-networkd")
            node2.wait_until_succeeds(f"{WG} show {MESH_IF} preshared-keys | grep -qF '{new}'", timeout=60)
            # Down both ways. Seconds, in this test; at most, the session made with the old
            # key lives until WireGuard drops it, three minutes.
            start = time.monotonic()
            down = False
            while time.monotonic() - start < 240:
                if not mesh_pings(node2, node1) and not mesh_pings(node1, node2):
                    down = True
                    break
                time.sleep(5)
            went_down = round(time.monotonic() - start)
            set_psk(node1, new)
            node1.succeed("systemctl restart systemd-networkd")
            start = time.monotonic()
            back = False
            while time.monotonic() - start < 90:
                if mesh_pings(node2, node1) and mesh_pings(node1, node2):
                    back = True
                    break
                time.sleep(2)
            took = round(time.monotonic() - start)
            # Put both back as they were.
            for n in NODES:
                set_psk(n, old)
                n.succeed("systemctl restart systemd-networkd")
            mesh_up(node1, node2)
            detail = (f"same file both ends={same_both_ends}; shown {shown_before}; unit carries its ciphertext hash={in_unit};"
                      f" after reload {after_reload}; down {down} after {went_down}s; back {back} after {took}s")
            print(f"wg-psk-change-one-sided-recovers: {detail}")
            control("wg-psk-change-one-sided-recovers",
                    same_both_ends and shown_before == (old, old) and in_unit and after_reload == old
                    and down and back,
                    detail)

        with subtest("mesh-down-jfs-recovers: a write hangs while the mesh is down, and the mount comes back"):
            assert jfs_recovers(node2, "ci-before-cut", 60), "node2 cannot write to /mnt/jfs before the cut"
            node2.succeed(
                "nft -f - <<'EOF'\n"
                "table inet ci-meshdown {\n"
                f"  chain o {{ type filter hook output priority -10; ip daddr {NODE1} udp dport 51820 drop; }}\n"
                f"  chain i {{ type filter hook input priority -10; ip saddr {NODE1} udp sport 51820 drop; }}\n"
                "}\n"
                "EOF"
            )
            node2.succeed(
                "systemd-run --unit=ci-hung-write --setenv=PATH=/run/current-system/sw/bin sh -c"
                " 'timeout 80 dd if=/dev/urandom of=/mnt/jfs/ci-hung bs=1M count=4 conv=fsync status=none;"
                " echo $? > /tmp/hung-rc'"
            )
            node2.wait_until_succeeds("test -s /tmp/hung-rc", timeout=120)
            rc = node2.succeed("cat /tmp/hung-rc").strip()
            mounted = node2.execute("mountpoint -q /mnt/jfs")[0] == 0
            alive = node2.execute("systemctl is-active --quiet juicefs-mount.service")[0] == 0
            node2.succeed("nft delete table inet ci-meshdown")
            start = time.monotonic()
            recovered = None
            while time.monotonic() - start < 120:
                if jfs_write(node2, "ci-after-cut", 5):
                    recovered = round(time.monotonic() - start, 1)
                    break
                time.sleep(1)
            seen = node1.execute("grep -qx ci-after-cut /mnt/jfs/ci-after-cut")[0] == 0
            detail = (f"write during the cut: rc={rc} (1 = I/O error, 124 = hung and killed at 80s); mount survived={mounted},"
                      f" juicefs-mount active={alive}; writes again after {recovered}s; node1 reads it={seen}")
            print(f"mesh-down-jfs-recovers: {detail}")
            # 6s on an idle machine, 11s and 15.1 to 15.2 on busy ones. What is waited for is the
            # next retry of a connection attempt made during the cut, and TCP makes those 1, 3,
            # 7, 15 and 31 seconds after the first. A bound of 15 failed on 15.1; this one is
            # past the retry after that, with room to spare.
            control("mesh-down-jfs-recovers",
                    rc in ("1", "124") and mounted and alive and recovered is not None and recovered <= 35 and seen,
                    detail)

        with subtest("nomad-cert-expired-outage-and-recovery: every agent certificate expires at once"):
            job = json.dumps({"Job": {
                "ID": "ci-sleep", "Name": "ci-sleep", "Namespace": NS, "Type": "service",
                "Datacenters": ["${testTopology.datacenter}"], "NodePool": "ci-hold",
                "TaskGroups": [{"Name": "g", "Count": 2,
                                "Constraints": [{"Operand": "distinct_hosts", "RTarget": "true"}],
                                "Tasks": [{"Name": "t", "Driver": "raw_exec", "User": "${clusterLib.nomad.appsUser}",
                                           "Config": {"command": "/run/current-system/sw/bin/sleep", "args": ["1000000"]}}]}],
            }})
            code, body = as_token(node1, NODE1, NOMAD_TOKEN, "/v1/jobs", "POST", job)
            assert code == 200, body
            def placed(_):
                al = [a for a in nomad_api(node1, NODE1, f"/v1/job/ci-sleep/allocations?namespace={NS}") if a["ClientStatus"] == "running"]
                return len(al) == 2
            retry(placed, timeout_seconds=180)
            before = sorted((a["ID"], a["NodeName"]) for a in nomad_api(node1, NODE1, f"/v1/job/ci-sleep/allocations?namespace={NS}")
                            if a["ClientStatus"] == "running")
            listening = http_listeners()
            for n in NODES:
                n.succeed(f"install -m 0400 -o root {EXPIRED}/{n.name}/agent.crt {TLS[n.name]['crt']}"
                          f" && install -m 0400 -o root {EXPIRED}/{n.name}/agent.key {TLS[n.name]['key']}"
                          " && systemctl reload nomad")
            start = time.monotonic()
            await_http_reload(listening)
            down_after = None
            seen: list = []
            while time.monotonic() - start < 240:
                st = node_status()
                seen.append((round(time.monotonic() - start), st))
                if all(v == "down" for v in st.values()):
                    down_after = round(time.monotonic() - start)
                    break
                time.sleep(5)
            handshake_errors = node2.execute("journalctl -u nomad --no-pager --since=-5min | grep -ciE 'x509|certificate has expired|tls' || true")[1].strip()
            # A good certificate again: the fixture's own.
            listening = http_listeners()
            for n in NODES:
                n.succeed(f"install -m 0400 -o root {PKI}/{n.name}/agent.crt {TLS[n.name]['crt']}"
                          f" && install -m 0400 -o root {PKI}/{n.name}/agent.key {TLS[n.name]['key']}"
                          " && systemctl reload nomad")
            start = time.monotonic()
            await_http_reload(listening)
            ready_after = None
            allocs_seen: list = []
            while time.monotonic() - start < 300:
                try:
                    st = node_status()
                except Exception:
                    st = {}
                if ready_after is None and st and all(v == "ready" for v in st.values()):
                    ready_after = round(time.monotonic() - start)
                try:
                    al = nomad_api(node1, NODE1, f"/v1/job/ci-sleep/allocations?namespace={NS}")
                    allocs_seen = sorted((a["ID"][:8], a["NodeName"], a["ClientStatus"]) for a in al)
                except Exception:
                    pass
                time.sleep(10)
            running = [a for a in allocs_seen if a[2] == "running"]
            replaced = sorted(a[0] for a in running) != sorted(i[:8] for i, _ in before)
            finding = (f"FINDING: after the good certificate, {len(running)} of 2 allocations running;"
                       f" {'new allocations (re-placed)' if replaced else 'the original allocations'};"
                       f" all allocations seen: {allocs_seen}; originally {before}")
            print(f"nomad-cert-expired-outage-and-recovery: {finding}")
            detail = (f"all nodes down after {down_after}s (statuses seen: {seen[-3:]}); TLS errors logged on node2: {handshake_errors};"
                      f" ready again after {ready_after}s; {finding}")
            print(f"nomad-cert-expired-outage-and-recovery: {detail}")
            as_token(node1, NODE1, NOMAD_TOKEN, f"/v1/job/ci-sleep?namespace={NS}&purge=true", "DELETE")
            control("nomad-cert-expired-outage", down_after is not None and down_after <= 180, detail)
            control("nomad-cert-expired-recovery", ready_after is not None, detail)

        with subtest("missing-wg-key-boots: node1 boots without its mesh key, and recovers once it is back"):
            node1.succeed("touch /var/lib/ci-no-wg-key")
            node1.shutdown()
            node1.start()
            node1.wait_for_unit("multi-user.target", timeout=600)
            key_absent = node1.execute(f"test -e {KEY_PATH['node1']}")[0] != 0
            no_if = node1.execute(f"ip link show {MESH_IF}")[0] != 0
            node1.wait_until_succeeds(f"systemctl show -p ActiveState --value {MESH_IF}-ready | grep -qx active", timeout=120)
            ready_said = node1.execute(f"journalctl -b -u {MESH_IF}-ready --no-pager | grep -q 'no mesh address after 30s'")[0] == 0
            # Patroni is up and waiting for its etcd, which binds the mesh address.
            pg_up = node1.execute("systemctl is-active --quiet patroni.service")[0] == 0
            pg_pid = node1.succeed("systemctl show -p MainPID --value patroni.service").strip()
            stuck = not jfs_write(node2, "ci-while-keyless", 10)
            # A boot short of a secret takes no work: the gate failed, and Nomad with it
            # (modules/secrets.nix).
            gate = node1.succeed("systemctl show -p ActiveState --value cluster-secrets.service").strip()
            nomad_held = node1.succeed("systemctl show -p ActiveState --value nomad.service").strip()
            # The repair: the key back where the secrets put it, and what a switch that
            # decrypts it again does: the restart for a new ciphertext
            # (wg-key-rotation-restarts-networkd), and default.target started, which runs
            # the gate again and then Nomad. Nothing else.
            node1.succeed("rm -f /var/lib/ci-no-wg-key")
            set_key(node1, "node1")
            node1.succeed("systemctl restart systemd-networkd")
            node1.succeed("systemctl start --no-block default.target")
            node1.wait_until_succeeds(f"ip -4 -o addr show dev {MESH_IF} | grep -qF ' {M1}/'", timeout=60)
            start = time.monotonic()
            recovered = None
            while time.monotonic() - start < 300:
                if jfs_write(node2, "ci-after-key", 10):
                    recovered = round(time.monotonic() - start)
                    break
                time.sleep(3)
            same_pg = node1.succeed("systemctl show -p MainPID --value patroni.service").strip() == pg_pid
            # The mesh-bound units on node1 came up by themselves too.
            units = ["etcd", "prometheus-node-exporter", "loki", "vector", "prometheus", "juicefs-mount", "nomad"]
            def all_active(_):
                return all(node1.execute(f"systemctl is-active --quiet {u}.service")[0] == 0 for u in units)
            retry(all_active, timeout_seconds=300)
            states = {u: node1.succeed(f"systemctl show -p ActiveState --value {u}.service").strip() for u in units}
            detail = (f"booted without the key: key absent={key_absent}, no {MESH_IF}={no_if}, {MESH_IF}-ready exited and said so={ready_said};"
                      f" patroni up={pg_up}; node2 could not write meanwhile={stuck}; cluster-secrets {gate}, nomad {nomad_held};"
                      f" after the repair node2 wrote after {recovered}s, patroni not restarted={same_pg}; node1's mesh units {states}")
            print(f"missing-wg-key-boots: {detail}")
            control("missing-wg-key-boots", key_absent and no_if and ready_said and pg_up and stuck
                    and gate == "failed" and nomad_held == "inactive", detail)
            control("missing-wg-key-boots-recovers", recovered is not None and same_pg, detail)

        with subtest("control-vlan-late-nomad-waits: node2 boots with its vRack trunk without carrier, and Nomad waits"):
            # Nomad binds the control VLAN address alone, which networkd configures only
            # once the trunk has carrier, and that can be seconds after network-online
            # (br-wan). The nixpkgs unit gave up after 3 starts in 10 s, leaving Nomad
            # failed until someone restarted it. Here the trunk has no carrier for over a
            # minute from power-on (QEMU's set_link), longer than control-vlan-ready waits,
            # so it is the unit's restart policy that carries Nomad through. Mutant
            # `nomad-start-limit-default` (flake.nix) puts the nixpkgs unit back.
            mac = node2.succeed(f"cat /sys/class/net/{VRACK2}/address").strip()
            info = node2.send_monitor_command("info network")
            devs = [l.split(":")[0].strip(" \\") for l in info.splitlines() if f"macaddr={mac}" in l]
            assert len(devs) == 1, f"no single QEMU NIC with {mac}: {info}"
            node2.shutdown()
            node2.start()
            node2.send_monitor_command(f"set_link {devs[0]} off")
            node2.wait_for_unit("multi-user.target", timeout=600)
            no_addr = node2.execute(f"ip -4 -o addr show dev {VRACK2}.{CTRL_VLAN} | grep -qF ' {CTRL['node2']}/'")[0] != 0
            # Past control-vlan-ready's 30 s, and past many of Nomad's starts.
            time.sleep(60)
            during = node2.succeed("systemctl show -p ActiveState -p SubState -p Result -p NRestarts nomad.service").split()
            st = dict(x.split("=", 1) for x in during)
            ready_said = node2.execute("journalctl -b -u control-vlan-ready --no-pager | grep -q 'after 30s'")[0] == 0
            bind_failed = node2.execute("journalctl -b -u nomad --no-pager | grep -q 'cannot assign requested address'")[0] == 0
            node2.send_monitor_command(f"set_link {devs[0]} on")
            t0 = time.monotonic()
            back = None
            while time.monotonic() - t0 < 240:
                if (node2.execute("systemctl is-active --quiet nomad.service")[0] == 0
                        and node_status().get("node2") == "ready"):
                    back = round(time.monotonic() - t0)
                    break
                time.sleep(3)
            # The rest of node2 had the same outage: no mesh (its endpoints are control
            # addresses), so no JuiceFS (jfs-health fails at 60 s) and no logins (the
            # fence fails loudly on no token). Both come back by themselves, jfs-health
            # through jfs-nomad-meta's retries and the fence at its next timer run; the
            # final "no failed units" holds them to that. Recorded here: how long.
            settled = None
            t1 = time.monotonic()
            while time.monotonic() - t1 < 300:
                if node2.succeed("systemctl list-units --failed --plain --no-legend | wc -l").strip() == "0":
                    settled = round(time.monotonic() - t0)
                    break
                time.sleep(5)
            left = node2.succeed("systemctl list-units --failed --plain --no-legend | awk '{print $1}'").split()
            # Whether the old unit's 3 starts in 10 s, 2 s apart, are reached depends on how
            # fast Nomad dies on the bind: under about 1.3 s an attempt, the 4th start comes
            # inside 10 s and is refused. In this VM an attempt takes seconds, so the old
            # unit survives here too [RAN, the mutant's first build: 12 restarts, never
            # failed]; on a fast host the agent exits "at once" [RAN, the review]. So what
            # makes the outcome independent of that speed is asserted as well: no start
            # limit, and the wait for the address.
            unit = dict(x.split("=", 1) for x in node2.succeed(
                "systemctl show -p StartLimitIntervalUSec -p RestartUSec -p After nomad.service").splitlines() if "=" in x)
            detail = (f"control address absent at boot={no_addr}; control-vlan-ready gave up and said so={ready_said};"
                      f" Nomad failed to bind={bind_failed}; Nomad 60s later {st}; after the link returned, active and"
                      f" ready in Nomad after {back}s (nothing restarted by hand); no failed unit on node2 after"
                      f" {settled}s (still failed: {left}); unit StartLimitIntervalUSec={unit.get('StartLimitIntervalUSec')}"
                      f" RestartUSec={unit.get('RestartUSec')} after control-vlan-ready="
                      f"{'control-vlan-ready.service' in unit.get("After", "")}")
            print(f"control-vlan-late-nomad-waits: {detail}")
            control("control-vlan-late-nomad-waits",
                    no_addr and ready_said and bind_failed
                    and st.get("ActiveState") != "failed" and st.get("Result") != "start-limit-hit"
                    and int(st.get("NRestarts", "0")) >= 1 and back is not None
                    and unit.get("StartLimitIntervalUSec") == "0"
                    and "control-vlan-ready.service" in unit.get("After", ""),
                    detail)

        with subtest("no failed units"):
            for n in NODES:
                # The write probe failed while node1 had no mesh: a passing run supersedes it.
                # It needs the JuiceFS mount itself now (it used to pass on the bare directory
                # an unmounted /mnt/jfs is), and node2's comes back on its own some time after
                # the trunk does: wait for that, then the probe must pass on it.
                print(f"{n.name} before the probe: " + n.execute(
                    "findmnt -n -o FSTYPE,SOURCE -M /mnt/jfs; systemctl is-active juicefs-mount.service jfs-health.service")[1].replace("\n", " "))
                n.wait_until_succeeds("mountpoint -q /mnt/jfs && systemctl is-active --quiet jfs-health.service", timeout=300)
                n.succeed("systemctl start jfs-probe.service")
                no_failed_units(n)

    run_main(main)
  '';
}
