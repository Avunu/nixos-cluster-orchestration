# VM test: a three-node cluster forms, shares storage, and runs containers
# under Nomad.
#
# The same site as the fixture cluster (`mkSite`, tests/fixtures) over its
# topology with ONE change: node2 and node3 are provisioned voters, which is
# exactly the commit a topology needs when their machines land. node1 keeps
# every singleton. Every node boots its real machine module plus
# tests/lib/cluster-harness.nix, so this is the first time anything has run
# what a quorum needs:
#
#   - etcd forms one 3-member cluster from etcdInitialCluster
#   - three Nomad servers find each other (server_join) and elect one leader;
#     all three clients join and advertise jfs_ready once /mnt/jfs is up
#   - every node mounts the ONE JuiceFS volume, whose metadata database has a member
#     on each; the primary killed, a replica takes over and the mounts carry on
#     over the WireGuard control mesh: a write on one node is read on another
#   - the mesh: every node has a handshake with both others, each link with its
#     pair's preshared key, the same at both ends and different for every pair
#     (`mesh-psk-on-every-peer`), and etcd, Loki, Prometheus and the exporters are
#     reached at mesh addresses
#   - Nomad starts containers (cluster-app-run, the raw_exec runner) on the
#     nodes it chose, gated on jfs_ready, with host-decrypted secrets and
#     JuiceFS bind-mounted in; containers on different nodes reach each other
#     over the app-VLAN routes, on the one port the probe declares (network.peerAccess:
#     container to container is default-deny, modules/overlay-network.nix)
#   - an app held to node2 by a Nomad constraint lands there only, and a container started behind
#     Nomad's back elsewhere is fenced (modules/nomad-bootstrap.nix), by the fence's
#     own scoped token; a healthy fence stops nothing that Nomad placed
#   - with no leader (Nomad stopped on two of three voters), the fence on the third
#     gets a 5xx and stops nothing (`fence-failsafe-on-5xx`; mutant
#     `fence-5xx-reads-empty`)
#   - no voter is the one that registers jobs: each holds the management token and the
#     `registrar` login, applies a generation once, and registers again what the
#     cluster lost (`any-server-registers`), but never a job an operator stopped
#     (`registrar-keeps-stopped`). Their raft.db holds working management
#     tokens as well, design D6, asserted so that a change shows. A client-only
#     worker holds none: control-plane-failure.
#   - node1's Prometheus scrapes, and its Loki receives the logs of, all three
#   - every container's task runs as nomad-apps, which starts and stops it through
#     polkit (lib/mk-app-container.nix): `nomad job restart` stops each cleanly and
#     starts it again, a job stopped while its container is still starting ends that
#     start (`stop-during-start`), and Vector still ships container journals through
#     the 0750 directories a task can't read (`vector-still-ships`)
#   - a secret given a new value on one node restarts the container that mounts it
#     there, once the switch's lock is released, in place behind its runner, and no
#     other container on any node; a container still starting is looked at once it has
#     started; a secret the node lacks restarts nothing; one on an older closure
#     than its node has is restarted if it started during the switch, and otherwise
#     only named in the log, or not even that if it is marked degraded (`secrets-follow`,
#     modules/app-container.nix)
#   - what the platform runs beside an app: one JuiceFS process per mount, no Nomad
#     logmon per task, printed with each one's proportional set size
#     (`one-process-per-mount-no-logmon`); an app's client killed, its container goes
#     with it and Nomad starts both again (`app-mount-dies`)
#
# The fixture app catalogue is replaced by two probe apps (see probeApps): the
# probes actually run, and the catalogue's containers are built — and that config
# booted — by tests/cluster-single.nix.
#
# Run: nix build .#checks.x86_64-linux.cluster -L   (needs KVM; ~9 GB RAM)
{
  pkgs,
  lib,
  mkSite,
  topology,
  # tests/lib/cluster-harness.nix, as a function of the topology: the voters below
  # need server certificates, which follow the tag.
  harnessFor,
  # tests/lib/control.py: a mutant removes one control (extraModule) and names the
  # assertion that must then fail (mutant).
  mutant ? "",
  extraModule ? { },
}:
let
  voter = {
    provisioned = true;
    tags = [
      "worker"
      "nomad-server"
      "etcd"
    ];
  };
  testTopology = lib.recursiveUpdate topology {
    nodes.node2 = voter;
    nodes.node3 = voter;
  };
  site = mkSite testTopology;
  harness = harnessFor testTopology;
  names = [
    "node1"
    "node2"
    "node3"
  ];
  nodes = lib.genAttrs names (n: testTopology.nodes.${n});

  # One module, every node: the cluster's apps for this test.
  probeApps =
    { lib, ... }:
    {
      # The probe's own secret (tests/fixtures/secrets/shared/ci-app-secret holds its
      # placeholder): nothing else reads it, so `secrets-follow` can change it.
      cluster.secrets.generators.ci-app-secret = {
        share = true;
        files.token = { };
      };

      clusterApps = lib.mkForce {
        # On every node (count 3, distinct hosts), on the shared volume. Each
        # replica records its own address there and serves the directory.
        probe = {
          nomad = {
            count = 3;
            distinctHosts = true;
          };
          # Its replicas serve each other on 8080, across nodes. Without this the
          # cross-node subtest below is refused (container default-deny).
          network.peerAccess = [
            {
              app = "probe";
              port = 8080;
            }
          ];
          juicefsPaths."/srv/shared" = "probe";
          # A secret of its own, which `secrets-follow` changes on one node.
          secrets.token = {
            generator = "ci-app-secret";
            file = "token";
          };
          resources = {
            cpu = 200;
            memoryMB = 256;
          };
          module =
            { pkgs, ... }:
            {
              networking.firewall.allowedTCPPorts = [ 8080 ];
              # The test reaches one replica from another with it.
              environment.systemPackages = [ pkgs.curl ];
              systemd.services.probe = {
                wantedBy = [ "multi-user.target" ];
                path = [
                  pkgs.iproute2
                  pkgs.gawk
                  pkgs.python3
                ];
                script = ''
                  until ip4=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1) && [ -n "$ip4" ]; do
                    sleep 1
                  done
                  echo "$ip4" > /srv/shared/"$ip4"
                  exec python3 -m http.server 8080 --bind 0.0.0.0 --directory /srv/shared
                '';
              };
            };
        };

        # Pinned to node2, with local state and a host-decrypted secret. Its journal
        # is kept under /state/clients and declared (logging.journalDirs), as an image's
        # own journal would be, so `vector-still-ships` covers both places a
        # container journal can live behind a directory a task can't read.
        pinned = {
          # Nomad's own way to say where; nothing in the library names a node.
          nomad.constraints = [
            {
              LTarget = "\${node.unique.name}";
              Operand = "=";
              RTarget = "node2";
            }
          ];
          tier = "monolith";
          localState."/var/lib/pinned" = "/state/clients/pinned";
          localState."/var/log/journal" = "/state/clients/pinned-journal";
          logging.journalDirs = [ "/state/clients/pinned-journal" ];
          # Any generated vars file will do: what is under test is the bind
          # mount of the host's /run/secrets path into the guest.
          secrets.token = {
            generator = "juicefs-pg";
            file = "password";
          };
          resources = {
            cpu = 100;
            memoryMB = 128;
          };
          module = {
            systemd.services.pinned = {
              wantedBy = [ "multi-user.target" ];
              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
              };
              # `stop-during-start` holds the guest's boot here, and with it the
              # container's start (nspawn waits for the guest to say it is ready).
              script = ''
                if [ -e /var/lib/ci-slow-start ]; then
                  touch /var/lib/ci-slow-started
                  sleep "$(cat /var/lib/ci-slow-start)"
                fi
                date > /var/lib/pinned/started
              '';
            };
          };
        };
      };
    };

  ctrlIps = lib.mapAttrs (_: n: n.controlIp) nodes;
  inherit (import ../lib/nomad.nix) appsUser appsUid appRunner;
in
pkgs.testers.runNixOSTest {
  name = "cluster";

  node.pkgs = lib.mkForce null;
  node.specialArgs = removeAttrs site.nixosConfigurations.node1._module.specialArgs [
    "modulesPath"
  ];

  nodes = {
    wan = harness.wanNode;
  }
  // lib.genAttrs names (name: {
    imports = [
      site.machineModules.${name}
      (harness.nodeModule { memoryMB = if name == "node1" then 3072 else 2048; })
      probeApps
      extraModule
    ];
  });

  testScript = ''
    ${harness.pythonHelpers}

    CTRL = ${builtins.toJSON ctrlIps}
    NODES = [node1, node2, node3]
    NODE1 = CTRL["node1"]
    M1 = MESH["node1"]
    # Each node's preshared-key file for each peer, and each node's mesh public key.
    PSK_FILES = ${
      builtins.toJSON (
        lib.genAttrs names (n: site.nixosConfigurations.${n}.config.cluster.mesh.presharedKeyFiles)
      )
    }
    WG_PUB = ${builtins.toJSON (lib.genAttrs names (n: harness.wg.${n}.public))}

    MUTANT = "${mutant}"
    import re
    import time
    nodes_by_name = {"node1": node1, "node2": node2, "node3": node3}

    def fence_ts(n):
        out = n.execute("awk '/^cluster_fence_last_success_timestamp_seconds/ {print $2}'"
                        " /var/lib/prometheus-node-exporter-text/nomad_fence.prom")[1].strip()
        return int(float(out or 0))

    def journal_mark(n):
        # Where the journal ends now, as a cursor for `--after-cursor`. Not `date +%s`
        # with `--since=@`: that has one-second resolution and takes in whatever was
        # logged earlier in the same second, such as the previous subtest's fencing.
        out = n.succeed("journalctl -q -n 1 --show-cursor --no-pager | tail -n 1").strip()
        assert out.startswith("-- cursor: "), f"{n.name}: no journal cursor: {out!r}"
        return out[len("-- cursor: "):]
    ${builtins.readFile ./lib/control.py}

    def main():

        wan.start()
        wan.wait_for_unit("s3.service")
        wan.wait_for_open_port(443)
        for n in NODES:
            n.start()

        with subtest("every node boots"):
            for n in NODES:
                n.wait_for_unit("multi-user.target")

        with subtest("the mesh: every node has a handshake with both others"):
            wg = "${pkgs.wireguard-tools}/bin/wg"
            for n in NODES:
                n.wait_for_unit(f"{MESH_IF}-ready.service")
            def handshakes(_):
                ok = True
                for n in NODES:
                    for other in NODES:
                        if other is not n:
                            n.execute(f"ping -c1 -W2 {MESH[other.name]}")
                    times = [int(l.split()[1]) for l in n.succeed(f"{wg} show {MESH_IF} latest-handshakes").splitlines()]
                    ok = ok and len(times) == 2 and all(t > 0 for t in times)
                return ok
            retry(handshakes, timeout_seconds=120)

        with subtest("mesh-psk-on-every-peer: each link carries its pair's preshared key, the same at both ends"):
            psks = {}
            for n in NODES:
                for line in n.succeed(f"{wg} show {MESH_IF} preshared-keys").splitlines():
                    pub, psk = line.split()
                    psks[(n.name, pub)] = psk
            problems = []
            for n in NODES:
                for other in NODES:
                    if other is n:
                        continue
                    got = psks.get((n.name, WG_PUB[other.name]))
                    want = n.succeed(f"cat {PSK_FILES[n.name][other.name]}").strip()
                    back = psks.get((other.name, WG_PUB[n.name]))
                    if got in (None, "(none)") or got != want or got != back:
                        problems.append(f"{n.name}->{other.name}: {got!r}, file {want!r}, other end {back!r}")
            # Three nodes, three pairs, three different keys.
            distinct = len({psks[(n.name, WG_PUB[o.name])] for n in NODES for o in NODES if o is not n})
            detail = f"problems={problems} distinct keys={distinct}"
            print(f"mesh-psk-on-every-peer: {detail}")
            control("mesh-psk-on-every-peer", problems == [] and distinct == 3, detail)

        with subtest("etcd: one cluster of three, on the mesh"):
            for n in NODES:
                n.wait_for_unit("etcd.service")
            node1.wait_until_succeeds(
                "etcdctl --endpoints=" + ",".join(f"http://{ip}:2379" for ip in MESH.values())
                + " endpoint health",
                timeout=180,
            )
            members = node1.succeed(f"etcdctl --endpoints=http://{M1}:2379 member list -w json")
            assert len(json.loads(members)["members"]) == 3, members

        with subtest("Nomad: three servers, one leader, three ready clients"):
            for n in NODES:
                n.wait_for_unit("nomad.service")
            node1.wait_until_succeeds(f"curl -fsS {TLSCURL} {nomad_url(NODE1, '/v1/status/leader')} | grep -q :", timeout=300)
            node1.wait_for_unit("nomad-bootstrap.service")
            node1.wait_until_succeeds(
                f"test $(curl -fsS {TLSCURL} {nomad_url(NODE1, '/v1/status/peers')} | jq length) = 3", timeout=120
            )
            # Three servers in raft means each one's certificate passed the others'
            # verify_server_hostname, and they gossip with one key.
            for n in NODES:
                n.succeed("${pkgs.openssl}/bin/openssl x509 -noout -subject -in /run/secrets/per-machine/" + n.name + "/nomad-tls/agent.crt | grep -q 'CN *= *server.global.nomad'")
            members = nomad_api(node1, NODE1, "/v1/agent/members")["Members"]
            assert len([m for m in members if m["Status"] == "alive"]) == 3, members
            def all_ready(_):
                ns = [nomad_api(node1, NODE1, f"/v1/node/{x['ID']}") for x in nomad_api(node1, NODE1, "/v1/nodes")]
                ok = [x for x in ns if x["Status"] == "ready" and x["Meta"].get("jfs_ready") == "true"]
                return len(ok) == 3
            retry(all_ready, timeout_seconds=300)

        with subtest("JuiceFS: one volume, mounted everywhere"):
            for n in NODES:
                # Not wait_for_unit: it gives up on the unit's first failure, which on a slow
                # machine is only its first look (60 s). jfs-nomad-meta's timer has it look again.
                n.wait_until_succeeds("systemctl is-active --quiet jfs-health.service", timeout=900)
            node2.succeed("echo from-node2 > /mnt/jfs/ci-shared")
            node3.wait_until_succeeds("grep -qx from-node2 /mnt/jfs/ci-shared", timeout=60)
            node1.succeed("grep -qx from-node2 /mnt/jfs/ci-shared")

        with subtest("Nomad runs the probe container on all three nodes"):
            def probe_running(_):
                allocs = nomad_api(node1, NODE1, f"/v1/job/app-probe/allocations?namespace={NS}")
                return len([a for a in allocs if a["ClientStatus"] == "running"]) == 3
            retry(probe_running, timeout_seconds=600)
            # Not wait_for_unit: that fails at once when the unit is inactive with no
            # job, which is where a start whose JuiceFS mount timed out (the metadata
            # database unreachable while Patroni changes leader on a loaded host) leaves
            # it until Nomad restarts the activate task and that starts it again.
            for n in NODES:
                n.wait_until_succeeds("systemctl is-active --quiet container@probe.service", timeout=420)

        def container_ip(n, app):
            return n.succeed(
                f"nixos-container run {app} -- ip -4 -o addr show eth0 | awk '{{print $4}}' | cut -d/ -f1"
            ).strip()

        with subtest("containers take DHCP from their own node's br-app"):
            ips = {}
            for n, k in [(node1, 1), (node2, 2), (node3, 3)]:
                n.wait_until_succeeds(f"nixos-container run probe -- ip -4 -o addr show eth0 | grep -q 'inet 10.20.{k}.'", timeout=120)
                ips[n.name] = container_ip(n, "probe")

        with subtest("each replica wrote to the shared volume, and every node sees all three"):
            for n in NODES:
                for ip in ips.values():
                    n.wait_until_succeeds(f"grep -qx {ip} /mnt/jfs-app/probe/probe/{ip}", timeout=120)

        with subtest("app-volume-own-bucket: probe's files are in its own volume, bucket and database"):
            mounted = {n.name: n.succeed("findmnt -n -o FSTYPE,SOURCE -M /mnt/jfs-app/probe").strip() for n in NODES}
            own = wan.execute("find /srv/s3/${topology.objectStorage.juicefsBucket}-probe/probe/chunks -type f | grep -q .")[0] == 0
            in_shared = node1.execute("test -e /mnt/jfs/probe")[0] == 0
            dbs = node1.succeed(
                "PGPASSWORD=$(cat /run/secrets/shared/juicefs-patroni/superuser) psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -Atc"
                " \"SELECT datname FROM pg_database WHERE datname LIKE 'jfs_%' OR datname = 'juicefs' ORDER BY 1\"").split()
            # Its role opens its own database and not the cluster volume's.
            crossed = node1.execute(
                "PGPASSWORD=$(cat /run/secrets/shared/probe-jfs/pg-password) psql -h 127.0.0.1 -p 5432 -U jfs_probe -d juicefs -Atc 'select 1'")[0] == 0
            unlabelled = node1.succeed("cat /var/lib/prometheus-node-exporter-text/jfs_encrypted-probe.prom").strip()
            detail = (f"mounts {mounted}; objects in the app's bucket={own}; a probe directory in the cluster volume={in_shared};"
                      f" databases {dbs}; probe's role opens the cluster volume's database={crossed}; metric {unlabelled!r}")
            print(f"app-volume-own-bucket: {detail}")
            control("app-volume-own-bucket",
                    all(m.startswith("fuse.juicefs") for m in mounted.values()) and own and not in_shared
                    and "jfs_probe" in dbs and "juicefs" in dbs and not crossed
                    and unlabelled == 'cluster_jfs_encrypted{volume="probe"} 1',
                    detail)

        with subtest("containers on different nodes reach each other over the app VLAN"):
            node1.wait_until_succeeds(
                f"nixos-container run probe -- curl -fsS --max-time 5 http://{ips['node3']}:8080/{ips['node2']}"
                f" | grep -qx {ips['node2']}",
                timeout=120,
            )

        with subtest("the app held to node2 runs there only, with its secret and local state"):
            def pinned_on_node2(_):
                # Settled, not just running: one allocation pending or running, and that
                # one running, meant to, and of the job's current version. Right after a
                # registration the old allocation can still be running while Nomad stops
                # it, and its replacement only received.
                job = nomad_api(node1, NODE1, f"/v1/job/app-pinned?namespace={NS}")
                allocs = nomad_api(node1, NODE1, f"/v1/job/app-pinned/allocations?namespace={NS}")
                live = [a for a in allocs if a["ClientStatus"] in ("pending", "running")]
                return (len(live) == 1 and live[0]["ClientStatus"] == "running" and live[0]["DesiredStatus"] == "run"
                        and live[0]["JobVersion"] == job["Version"] and live[0]["NodeName"] == "node2")
            def pinned_runs_on_node2():
                retry(pinned_on_node2, timeout_seconds=300)
                # Not wait_for_unit: an allocation is running once its runner is, which is
                # before the runner has asked for the container, and wait_for_unit gives up
                # on a unit that is inactive with no job queued.
                node2.wait_until_succeeds("systemctl is-active --quiet container@pinned.service", timeout=300)
            pinned_runs_on_node2()
            node2.wait_until_succeeds("test -s /state/clients/pinned/started", timeout=120)
            node2.succeed(
                "test \"$(nixos-container run pinned -- cat /run/secrets/token)\""
                " = \"$(cat /run/secrets/shared/juicefs-pg/password)\""
            )
            for n in (node1, node3):
                n.fail("systemctl is-active --quiet container@pinned.service")

        with subtest("fence-stops-orphan: a container started behind Nomad's back is fenced"):
            # By the fence's own scoped token, through the apps namespace. Mutant
            # `fence-no-namespace` drops the namespace from its query: the token is then
            # refused, so the fence fences nothing, and this must notice.
            # The fence can stop the container while it is still starting, on a slow host,
            # and `systemctl start` then fails: that is the fence winning the race, not a
            # failure, so the start's exit status is not checked. Only the fence's log lines
            # from this start count, so an earlier fencing cannot pass a start that failed
            # for another reason.
            since = node3.succeed("date +%s").strip()
            node3.execute("systemctl start container@pinned.service")
            stopped = False
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                if node3.execute("systemctl is-active --quiet container@pinned.service")[0] != 0:
                    stopped = True
                    break
                time.sleep(3)
            fenced = node3.execute(
                f"journalctl -u nomad-fence.service --no-pager --since @{since} | grep -q 'fencing orphan container@pinned'"
            )[0] == 0
            last = node3.execute("journalctl -u nomad-fence.service --no-pager -n 5 -o cat")[1].strip()
            print(f"fence-stops-orphan: stopped={stopped} fence-logged-it={fenced}")
            control("fence-stops-orphan", stopped and fenced,
                    f"stopped={stopped} fence-logged-it={fenced}; fence's last words: {last}")

        with subtest("fence-stops-nothing-on-empty: a healthy scoped query stops nothing Nomad placed"):
            # The hazard: a query that comes back empty for the wrong reason (a
            # management token asking `default` gets 200 []) reads as "nothing runs",
            # and every container would be an orphan. Every node runs a probe, node2
            # the pinned app too; two successful fence runs on each must stop none.
            running = {(n.name, a): n.succeed(f"systemctl show -p InvocationID --value container@{a}.service").strip()
                       for n in NODES for a in (["probe", "pinned"] if n is node2 else ["probe"])}
            jmark = {n.name: journal_mark(n) for n in NODES}
            runs: dict = {}
            for n in NODES:
                ok = 0
                for _ in range(2):
                    before = fence_ts(n)
                    time.sleep(1.1)
                    rc = n.execute("systemctl start nomad-fence.service")[0]
                    if rc == 0 and fence_ts(n) > before:
                        ok += 1
                runs[n.name] = ok
            after = {k: nodes_by_name[k[0]].succeed(f"systemctl show -p InvocationID --value container@{k[1]}.service").strip()
                     for k in running}
            fenced = {n.name: n.execute(
                f"journalctl -u nomad-fence.service --after-cursor='{jmark[n.name]}' --no-pager | grep 'fencing orphan'")[1].strip()
                for n in NODES}
            print(f"fence-stops-nothing-on-empty: successful runs={runs} containers={after} fenced={fenced}")
            control(
                "fence-stops-nothing-on-empty",
                all(v == 2 for v in runs.values()) and after == running and all(v != "" for v in after.values())
                and not any(fenced.values()),
                f"successful runs={runs} containers before={running} after={after} fenced={fenced}",
            )

        with subtest("fence-failsafe-on-5xx: no leader, a 5xx from Nomad, and the fence stops nothing"):
            # The fence's named hazard: an answer that reads as "nothing runs here" stops
            # every container. A 5xx must not be that answer. Nomad stopped on node1 and
            # node3 (servers and clients; their tasks keep running, KillMode=process):
            # node2's server has no quorum, so its agent answers /v1/allocations with a
            # 5xx while /v1/agent/self still answers locally, which is the case a careless
            # fence would get wrong. Mutant `fence-5xx-reads-empty` (flake.nix).
            apps2 = ["probe", "pinned"]
            running = {a: node2.succeed(f"systemctl show -p InvocationID --value container@{a}.service").strip() for a in apps2}
            for n in (node1, node3):
                n.succeed("systemctl stop nomad.service")
            alloc_url = nomad_url(CTRL["node2"], f"/v1/allocations?namespace={NS}")
            def allocs_code():
                return node2.succeed(
                    f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 10 {TLSCURL}"
                    f" -H \"X-Nomad-Token: $(cat {TOKENS}/fence)\" '{alloc_url}' || true"
                ).strip()
            retry(lambda _: allocs_code().startswith("5"), timeout_seconds=120)
            code = allocs_code()
            self_code = node2.succeed(
                f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 10 {TLSCURL}"
                f" -H \"X-Nomad-Token: $(cat {TOKENS}/fence)\" '{nomad_url(CTRL['node2'], '/v1/agent/self')}' || true"
            ).strip()
            ts_before = fence_ts(node2)
            jmark = journal_mark(node2)
            time.sleep(1.1)
            rc = node2.execute("systemctl start nomad-fence.service")[0]
            log = node2.succeed(f"journalctl -u nomad-fence.service --after-cursor='{jmark}' --no-pager -o cat")
            said_5xx = re.search(r"HTTP 5[0-9][0-9], Nomad not answering; fencing nothing", log) is not None
            after = {a: node2.succeed(f"systemctl show -p InvocationID --value container@{a}.service").strip() for a in apps2}
            active = {a: node2.execute(f"systemctl is-active --quiet container@{a}.service")[0] == 0 for a in apps2}
            ts_after = fence_ts(node2)
            detail = (f"/v1/allocations HTTP {code}, /v1/agent/self HTTP {self_code}; fence rc={rc}, logged the 5xx={said_5xx};"
                      f" containers before {running} after {after} active {active}; metric {ts_before} -> {ts_after};"
                      f" fence said: {log.strip()[-400:]!r}")
            print(f"fence-failsafe-on-5xx: {detail}")
            # The cluster back before the verdict, so a failure leaves the rest runnable.
            for n in (node1, node3):
                n.succeed("systemctl start nomad.service")
            node1.wait_until_succeeds(f"curl -fsS {TLSCURL} {nomad_url(NODE1, '/v1/status/leader')} | grep -q :", timeout=300)
            def statuses():
                return {x["Name"]: (x["Status"], x.get("Meta", {}).get("jfs_ready"))
                        for x in [nomad_api(node1, NODE1, f"/v1/node/{y['ID']}") for y in nomad_api(node1, NODE1, "/v1/nodes")]}
            retry(lambda _: all(st == "ready" for st, _ in statuses().values()) and len(statuses()) == 3, timeout_seconds=300)
            retry(probe_running, timeout_seconds=300)
            retry(pinned_on_node2, timeout_seconds=300)
            print(f"fence-failsafe-on-5xx: cluster back: {statuses()}")
            control(
                "fence-failsafe-on-5xx",
                code.startswith("5") and self_code == "200" and rc == 0 and said_5xx
                and after == running and all(active.values()) and ts_after == ts_before,
                detail,
            )

        with subtest("any-server-registers: every voter holds what registering jobs and applying ACLs takes, and does both by itself"):
            # No node is the one that registers: node2 and node3 hold the management
            # token (read by nomad-acl-init and the audit trail's ACL stream, nothing
            # else) and log in as `registrar`. A client-only worker holds neither
            # (checks.control-plane-failure, `management-absent-from-workers`).
            for n in (node2, node3):
                n.wait_for_unit("nomad-acl-init.service")
                n.wait_for_unit("nomad-bootstrap.service")
                present = n.execute("test -e /run/secrets/shared/nomad-acl")[0] == 0
                readers = units_reading(n, "nomad-acl/token")
                held = sorted(n.succeed(f"ls {TOKENS}").split())
                detail = f"{n.name}: nomad-acl deployed={present} readers={readers} tokens={held}"
                print(f"any-server-registers: {detail}")
                assert present and readers == ["cluster-audit-nomad-acl.service", "nomad-acl-init.service"] \
                    and held == ["avc", "fence", "node-meta", "registrar"], detail
            # Three servers applied the same ACLs at the same boot. Two that both found a
            # binding rule missing both made it; one of each is left.
            def rules_unique(_):
                # The list is stubs: each rule in full.
                rules = [nomad_api(node1, NODE1, f"/v1/acl/binding-rule/{r['ID']}")
                         for r in nomad_api(node1, NODE1, "/v1/acl/binding-rules")]
                keys = [(r["BindType"], r["BindName"], r["Selector"]) for r in rules]
                return len(keys) >= 4 and len(keys) == len(set(keys))
            retry(rules_unique, timeout_seconds=60)

            # A server registers a generation once. Started again with nothing lost (a
            # reboot), it submits nothing and applies nothing: one on an older
            # generation would otherwise put its jobs and policies back at every boot.
            mark = journal_mark(node3)
            node3.succeed("systemctl restart nomad-acl-init.service nomad-bootstrap.service")
            said = node3.succeed(f"journalctl -q -o cat --no-pager --after-cursor='{mark}' -u nomad-acl-init -u nomad-bootstrap")
            assert "already applied" in said and "registering" not in said and "policy " not in said, said

            # A job an operator stopped stays stopped (`registrar-keeps-stopped`): it is
            # dead too, but neither a restart on the same generation nor a first
            # registration of one (the stamp gone, as after a deploy) starts it again.
            code, body = as_token(node1, NODE1, NOMAD_TOKEN, f"/v1/job/app-pinned?namespace={NS}", method="DELETE")
            assert code == 200, (code, body)
            node2.wait_until_fails("systemctl is-active --quiet container@pinned.service", timeout=120)
            for first in (False, True):
                if first:
                    # As after a deploy that changed the app: the stopped job in the
                    # cluster is not the generation's jobspec (here, a Meta key the
                    # jobspec lacks), and the generation has not been applied.
                    job = nomad_api(node1, NODE1, f"/v1/job/app-pinned?namespace={NS}")
                    job["Meta"] = {**(job.get("Meta") or {}), "drift": "1"}
                    code, body = as_token(node1, NODE1, NOMAD_TOKEN, f"/v1/jobs?namespace={NS}", method="POST",
                                          data=json.dumps({"Job": job}))
                    assert code == 200, (code, body)
                    node3.succeed("rm /var/lib/nomad-bootstrap/registered")
                mark = journal_mark(node3)
                node3.succeed("systemctl restart nomad-bootstrap.service")
                said = node3.succeed(f"journalctl -q -o cat --no-pager --after-cursor='{mark}' -u nomad-bootstrap")
                job = nomad_api(node1, NODE1, f"/v1/job/app-pinned?namespace={NS}")
                running = [a for a in nomad_api(node1, NODE1, f"/v1/job/app-pinned/allocations?namespace={NS}")
                           if a["DesiredStatus"] == "run"]
                detail = (f"first={first} Stop={job['Stop']} Status={job['Status']} running={len(running)}"
                          f" Meta={job.get('Meta')}: {said}")
                print(f"registrar-keeps-stopped: {detail}")
                assert job["Stop"] is True and not running and "app-pinned is dead" not in said, detail
                if first:
                    # Every other job is registered as at any first time; this one, stopped,
                    # and with the generation's jobspec in place of the drifted one.
                    assert "app-pinned is stopped: registering its jobspec, stopped" in said \
                        and "-nomad-jobs/" in said and "drift" not in (job.get("Meta") or {}), detail
            node2.fail("systemctl is-active --quiet container@pinned.service")
            # `nomad job start` is how the operator lets it go again, and what it starts is
            # the generation's jobspec.
            # Not the `nomad` helper: it puts -address after the job name, where the CLI
            # takes it for a second argument.
            node1.succeed(f"NOMAD_TOKEN={NOMAD_TOKEN} nomad job start -detach -address=https://{NODE1}:4646"
                          f" -namespace={NS} app-pinned")
            pinned_runs_on_node2()
            job = nomad_api(node1, NODE1, f"/v1/job/app-pinned?namespace={NS}")
            assert job["Stop"] is False and "drift" not in (job.get("Meta") or {}), job.get("Meta")
            # And that stop is kept for as long as it lasts: Nomad's default would collect
            # a stopped job after 4h, and nomad-bootstrap would then register it running.
            gc = nomad_api(node1, NODE1, "/v1/agent/self")["config"]["Server"]["JobGCThreshold"]
            assert gc == "8760h", gc

            # What the cluster lost, it registers again, with node1 having no part in it.
            code, body = as_token(node1, NODE1, NOMAD_TOKEN, f"/v1/job/app-pinned?namespace={NS}&purge=true", method="DELETE")
            assert code == 200, (code, body)
            node2.wait_until_fails("systemctl is-active --quiet container@pinned.service", timeout=120)
            assert as_token(node1, NODE1, NOMAD_TOKEN, f"/v1/job/app-pinned?namespace={NS}")[0] == 404
            mark = journal_mark(node3)
            node3.succeed("systemctl restart nomad-bootstrap.service")
            said = node3.succeed(f"journalctl -q -o cat --no-pager --after-cursor='{mark}' -u nomad-bootstrap")
            assert "app-pinned is not registered: registering it" in said and "app-probe" not in said, said
            pinned_runs_on_node2()

        with subtest("voters-hold-acl-state-in-raft: the documented limit (design D6)"):
            # Every voter replicates the ACL tables, secrets included, so root on any
            # voter can read a working management token out of its raft.db. Accepted
            # (D6, section 6). Asserted rather than assumed, so that the day it stops
            # being true this test says so and the documentation can be changed.
            mgmt: dict = {}
            for n in (node2, node3):
                uuids = n.succeed(
                    f"grep -aoE '{UUID_RE}' /var/lib/nomad/server/raft/raft.db | sort -u"
                ).split()
                working = []
                for t in uuids:
                    code, body = as_token(n, CTRL[n.name], t, "/v1/acl/token/self")
                    if code == 200 and json.loads(body).get("Type") == "management":
                        working.append(t[:8])
                mgmt[n.name] = (len(uuids), working)
            print(f"voters-hold-acl-state-in-raft: (UUIDs in raft.db, working management tokens among them) {mgmt}")
            assert all(len(w) > 0 for _, w in mgmt.values()), f"expected each voter's raft.db to hold a management token: {mgmt}"

        with subtest("node1's Prometheus scrapes, and its Loki receives the logs of, every node"):
            def all_up(_):
                r = prom_query(node1, M1, 'up{job="nixos-hosts"} == 1')
                return len(r) == 3
            retry(all_up, timeout_seconds=300)
            # And every node's Nomad, over https with the scraper's certificate.
            def nomad_up(_):
                return len(prom_query(node1, M1, 'up{job="nomad"} == 1')) == 3
            retry(nomad_up, timeout_seconds=300)
            node1.wait_until_succeeds(f"curl -fsS http://{M1}:3100/ready", timeout=180)
            node3.succeed("logger -t ci-probe cluster-log-marker-node3")
            node1.wait_until_succeeds(
                f"curl -fsS -G http://{M1}:3100/loki/api/v1/query_range"
                " --data-urlencode 'query={node=\"node3\"} |= \"cluster-log-marker-node3\"'"
                " | jq -e '.data.result | length > 0'",
                timeout=180,
            )

        with subtest("containers run under nomad-apps on every node, started through polkit"):
            # The task names the account (lib/mk-app-container.nix); raw_exec refuses
            # every other one, root included. So a running container here was started
            # by nomad-apps asking systemd, which only the polkit rule allows.
            spec = nomad_api(node1, NODE1, f"/v1/job/app-probe?namespace={NS}")
            users = {t["User"] for g in spec["TaskGroups"] for t in g["Tasks"]}
            [(command, args)] = {(t["Config"]["command"], tuple(t["Config"]["args"])) for g in spec["TaskGroups"] for t in g["Tasks"]}
            runners: dict = {}
            for n in NODES:
                n.succeed("grep -qF '\"container@probe.service\"' /etc/polkit-1/rules.d/10-nixos.rules")
                n.wait_for_unit("container@probe.service")
                # The runner's own process: bash running the script, the app its last argument.
                runners[n.name] = sorted(set(n.succeed(
                    "ps -eo uid=,args= | awk '$0 ~ /cluster-app-run/ && $NF == \"probe\" {print $1}'").split()))
            print(f"tasks run as: job {users}, command {command} {args}, runners' uids {runners}")
            control("containers-start-as-nomad-apps",
                    users == {"${appsUser}"} and command == "${appRunner}" and args == ("probe",)
                    and all(v == ["${toString appsUid}"] for v in runners.values()),
                    f"job {users}, command {command} {args}; runners' uids {runners}")

        def unit_pids(n, unit):
            cg = n.succeed(f"systemctl show -p ControlGroup --value {unit}").strip()
            return n.succeed(f"cat /sys/fs/cgroup{cg}/cgroup.procs").split() if cg else []

        def pss_kib(n, pids):
            # Proportional set size: a page shared by k processes counts 1/k to each,
            # so the sums below add up to what the processes cost the node together.
            if not pids:
                return 0
            files = " ".join(f"/proc/{p}/smaps_rollup" for p in pids)
            return int(n.succeed(f"cat {files} 2>/dev/null | awk '/^Pss:/ {{s += $2}} END {{print s + 0}}'").strip())

        def app_overhead(n, app):
            # What the platform runs for one app on one node, beside the app's container:
            # its JuiceFS client and its task's Nomad processes (the executor, the
            # runner's parent, and logmon where Nomad collects the task's output).
            jfs = unit_pids(n, f"juicefs-mount-{app}.service")
            runner = n.succeed(f"pgrep -f 'bin/cluster-app-run {app}$'").split()
            executor = [n.succeed(f"ps -o ppid= -p {p}").strip() for p in runner]
            logmon = n.execute("pgrep -f 'bin/nomad logmon$'")[1].split()
            cluster_jfs = unit_pids(n, "juicefs-mount.service")
            return {
                "juicefs": (len(jfs), pss_kib(n, jfs)),
                "executor": (len(executor), pss_kib(n, executor)),
                "logmon": (len(logmon), pss_kib(n, logmon)),
                "cluster-juicefs": (len(cluster_jfs), pss_kib(n, cluster_jfs)),
            }

        with subtest("per-app-overhead: one JuiceFS process per mount, and no logmon beside a task"):
            # node1 and node3 run probe alone, so every logmon there is probe's.
            seen = {n.name: app_overhead(n, "probe") for n in (node1, node3)}
            for name, o in seen.items():
                print(f"per-app-overhead: {name}: " + ", ".join(
                    f"{k} {c} process(es) {kib / 1024:.1f} MiB PSS" for k, (c, kib) in o.items()))
            # What the JuiceFS supervisor gave its client, given by the unit now.
            client = unit_pids(node3, "juicefs-mount-probe.service")
            flags = int(node3.succeed(f"awk '{{print $9}}' /proc/{client[0]}/stat").strip()) if client else 0
            nofile = node3.succeed(f"awk '/^Max open files/ {{print $4}}' /proc/{client[0]}/limits").strip() if client else ""
            oom = node3.succeed(f"cat /proc/{client[0]}/oom_score_adj").strip() if client else ""
            detail = f"{seen}; client flags {flags:#x}, open files {nofile}, oom_score_adj {oom}"
            control("one-process-per-mount-no-logmon",
                    all(o["juicefs"][0] == 1 and o["cluster-juicefs"][0] == 1 and o["logmon"][0] == 0
                        and o["executor"][0] == 1 for o in seen.values())
                    # PF_MEMALLOC_NOIO, which PR_SET_IO_FLUSHER sets (include/linux/sched.h).
                    and flags & 0x00080000 != 0 and nofile == "100000" and oom == "-1000",
                    detail)

        with subtest("app-mount-dies: an app's JuiceFS client killed, its container goes, and Nomad brings both back"):
            # No supervisor restarts the client in place: the container is bound to the
            # mount, goes down with it, its runner exits 1, and Nomad's restart starts the
            # container, which starts the mount again.
            [pid] = unit_pids(node3, "juicefs-mount-probe.service")
            before = node3.succeed("systemctl show -p InvocationID --value container@probe.service").strip()
            node3.succeed(f"kill -KILL {pid}")
            node3.wait_until_succeeds(
                "systemctl is-active --quiet container@probe.service"
                f" && test \"$(systemctl show -p InvocationID --value container@probe.service)\" != {before}",
                timeout=300,
            )
            node3.wait_until_succeeds(f"mountpoint -q /mnt/jfs-app/probe && grep -qx {ips['node3']} /mnt/jfs-app/probe/probe/{ips['node3']}", timeout=120)
            after = unit_pids(node3, "juicefs-mount-probe.service")
            print(f"app-mount-dies: client {pid} killed; now {after}")
            assert len(after) == 1 and after != [pid], f"the client after its restart: {after}"

        with subtest("nomad job restart: every probe stops cleanly and starts again"):
            # The stop is the runner's trap (systemctl stop, as nomad-apps), the start a
            # new runner's: both through polkit. A refused stop would leave the
            # container up and its InvocationID unchanged.
            before = {n.name: n.succeed("systemctl show -p InvocationID --value container@probe.service").strip() for n in NODES}
            jmark = {n.name: journal_mark(n) for n in NODES}
            node1.succeed(f"NOMAD_TOKEN={NOMAD_TOKEN} timeout 600 nomad job restart -yes -namespace={NS}"
                          f" -address=https://{NODE1}:4646 app-probe")
            after: dict = {}
            stops: dict = {}
            mounts: dict = {}
            for n in NODES:
                n.wait_until_succeeds(
                    "systemctl is-active --quiet container@probe.service"
                    f" && test \"$(systemctl show -p InvocationID --value container@probe.service)\" != {before[n.name]}",
                    timeout=300,
                )
                after[n.name] = n.succeed("systemctl show -p InvocationID --value container@probe.service").strip()
                log = n.succeed(f"journalctl -u container@probe.service --after-cursor='{jmark[n.name]}' --no-pager -o cat")
                stops[n.name] = ("Deactivated successfully" in log, "Failed with result" in log)
                # Its mount went with it, and went cleanly: the client unmounted itself on
                # SIGTERM rather than waiting 30 s for an unmount it could not run and
                # leaving the unit failed with exit 11 (modules/storage-juicefs.nix).
                mlog = n.succeed(f"journalctl -u juicefs-mount-probe.service --after-cursor='{jmark[n.name]}' --no-pager -o cat")
                mounts[n.name] = ("Deactivated successfully" in mlog,
                                  "Failed with result" in mlog or "umount does not finish" in mlog)
            print(f"nomad job restart: before={before} after={after} (deactivated cleanly, failed)={stops} mounts={mounts}")
            control("job-restart-stops-cleanly",
                    all(after[k] != before[k] for k in before) and all(ok and not bad for ok, bad in stops.values())
                    and all(ok and not bad for ok, bad in mounts.values()),
                    f"before={before} after={after} (deactivated cleanly, failed)={stops} mounts={mounts}")

        with subtest("secrets-follow: a changed secret restarts the containers that mount it, there, and nothing else"):
            # What a deploy that changes a secret does on a node (modules/app-container.nix):
            # agenix puts a new file where the old one was, the container's bind mount keeps
            # the old one, and once the switch is over cluster-app-secrets-follow restarts
            # the container whose record no longer matches. The switch is played by hand:
            # the new file, and switch-to-configuration's lock held while the follower starts.
            SECRET = "/run/secrets/shared/ci-app-secret/token"
            FOLLOW = "cluster-app-secrets-follow.service"
            # On a fast machine these starts come more than five in ten seconds, systemd's limit;
            # reset-failed also empties that count.
            RUN_FOLLOW = f"systemctl reset-failed {FOLLOW} 2>/dev/null || true; systemctl start --wait {FOLLOW}"
            def inv(n, app):
                return n.succeed(f"systemctl show -p InvocationID --value container@{app}.service").strip()
            def guest_secret(n):
                return n.succeed("nixos-container run probe -- cat /run/secrets/token").strip()
            def probe_allocs():
                allocs = nomad_api(node1, NODE1, f"/v1/job/app-probe/allocations?namespace={NS}")
                return {a["NodeName"]: (a["ID"], a["TaskStates"]["activate"]["Restarts"])
                        for a in allocs if a["ClientStatus"] == "running"}
            for n in NODES:
                n.wait_for_unit("container@probe.service")
                # Each start recorded what it mounted.
                n.succeed("test -s /run/cluster-app-secrets/probe")
            node2.wait_for_unit("container@pinned.service")
            before = {n.name: inv(n, "probe") for n in NODES}
            pinned_before = inv(node2, "pinned")
            allocs_before = probe_allocs()
            old = guest_secret(node1)

            # A switch that changed no secret restarts nothing.
            for n in NODES:
                n.succeed(RUN_FOLLOW)
            unchanged = {n.name: inv(n, "probe") for n in NODES} == before and inv(node2, "pinned") == pinned_before
            print(f"secrets-follow: nothing changed, nothing restarted: {unchanged}")
            control("secrets-follow-unchanged-restarts-nothing", unchanged,
                    f"before={before} after={ {n.name: inv(n, 'probe') for n in NODES} }")

            # node1 is given a new value, as agenix gives one: a new file at the path.
            node1.succeed(f"printf ci-fixture-rotated > {SECRET}.new && chmod 0400 {SECRET}.new && mv -f {SECRET}.new {SECRET}")
            stale = guest_secret(node1)
            print(f"secrets-follow: the guest reads {stale!r} after the host's became 'ci-fixture-rotated'")
            assert stale == old, f"the bind mount followed the new file ({stale!r}): the premise of the follower is gone"

            # Not during the switch: the follower waits for switch-to-configuration's lock.
            node1.succeed("mkdir -p /run/nixos && systemd-run --unit=ci-switch ${pkgs.util-linux}/bin/flock /run/nixos/switch-to-configuration.lock ${pkgs.coreutils}/bin/sleep 600")
            node1.wait_until_succeeds("grep -q FLOCK /proc/locks && systemctl is-active --quiet ci-switch.service")
            node1.succeed(f"systemctl start {FOLLOW}")
            time.sleep(10)
            waited = node1.succeed(f"systemctl is-active {FOLLOW} || true").strip() == "active" and inv(node1, "probe") == before["node1"]
            print(f"secrets-follow: while the lock is held, the follower waits and the probe runs on: {waited}")
            control("secrets-follow-waits-for-the-switch", waited,
                    f"follower {node1.succeed(f'systemctl is-active {FOLLOW} || true').strip()}, probe {inv(node1, 'probe')} (was {before['node1']})")
            node1.succeed("systemctl stop ci-switch.service")
            node1.wait_until_succeeds(f"! systemctl is-active --quiet {FOLLOW}", timeout=60)
            node1.wait_until_succeeds(
                "systemctl is-active --quiet container@probe.service"
                f" && test \"$(systemctl show -p InvocationID --value container@probe.service)\" != {before['node1']}",
                timeout=300,
            )
            fresh = guest_secret(node1)
            # The other nodes' secrets did not change: the follower there restarts nothing.
            for n in (node2, node3):
                n.succeed(RUN_FOLLOW)
            others = {n.name: inv(n, "probe") for n in (node2, node3)}
            pinned_after = inv(node2, "pinned")
            allocs_after = probe_allocs()
            print(f"secrets-follow: node1's guest now reads {fresh!r}; probe elsewhere {others} (was {before});"
                  f" pinned {pinned_after} (was {pinned_before}); allocations {allocs_after} (were {allocs_before})")
            control("secrets-follow-restarts-what-changed",
                    fresh == "ci-fixture-rotated"
                    and all(others[k] == before[k] for k in others)
                    and pinned_after == pinned_before
                    # In place, behind the runner: the same allocation, and no restart Nomad counted.
                    and allocs_after == allocs_before,
                    f"guest {fresh!r}; probe {others} (was {before}); pinned {pinned_after} (was {pinned_before});"
                    f" allocations {allocs_after} (were {allocs_before})")
            node1.succeed(f"journalctl -u {FOLLOW} -o cat | grep -q 'probe: its secrets changed since its container started; restarting it'")

            # The restart recorded what it mounted afresh: the next switch restarts nothing.
            restarted = inv(node1, "probe")
            node1.succeed(RUN_FOLLOW)
            settled = inv(node1, "probe") == restarted
            print(f"secrets-follow: once restarted, the next switch leaves node1's probe alone: {settled}")
            control("secrets-follow-restart-records-afresh", settled,
                    f"probe {inv(node1, 'probe')} (was {restarted}): the restart did not write its record again")

            # A container still starting when its node switches may have mounted the old
            # value: Nomad replaces an allocation as soon as one server registers a changed
            # job, on nodes that have not switched yet. The follower looks at it again once
            # it has started. Here node2's probe is held between its record and its start,
            # and its secret changes meanwhile.
            node2.succeed("systemd-run --no-block --unit=ci-hold -p Type=oneshot -p Before=container@probe.service"
                          " ${pkgs.coreutils}/bin/sleep 600")
            node2.wait_until_succeeds("test \"$(systemctl show -p ActiveState --value ci-hold.service)\" = activating")
            node2.succeed("systemctl restart --no-block container@probe.service")
            node2.wait_until_succeeds(
                "test \"$(systemctl show -p ActiveState --value container@probe.service)\" = inactive"
                " && test -n \"$(systemctl show -p Job --value container@probe.service)\""
                " && test \"$(systemctl show -p ActiveState --value cluster-app-secrets@probe.service)\" = active",
                timeout=120,
            )
            node2.succeed(f"printf ci-fixture-rotated-2 > {SECRET}.new && chmod 0400 {SECRET}.new && mv -f {SECRET}.new {SECRET}")
            node2.succeed(f"systemctl start {FOLLOW}")
            time.sleep(10)
            held_waits = node2.succeed(f"systemctl is-active {FOLLOW} || true").strip() == "active"
            node2.succeed(f"journalctl -u {FOLLOW} -o cat | grep -q 'waiting for the containers of probe to settle'")
            node2.succeed("systemctl stop ci-hold.service; systemctl reset-failed ci-hold.service 2>/dev/null || true")
            node2.wait_until_succeeds(f"! systemctl is-active --quiet {FOLLOW}", timeout=300)
            node2.wait_until_succeeds("systemctl is-active --quiet container@probe.service", timeout=300)
            node2.succeed(f"journalctl -u {FOLLOW} -o cat | grep -q 'probe: its secrets changed since its container started; restarting it'")
            node2.wait_until_succeeds(
                "systemctl is-active --quiet container@probe.service"
                " && test -z \"$(systemctl show -p Job --value container@probe.service)\"",
                timeout=300,
            )
            late = guest_secret(node2)
            allocs_late = probe_allocs()
            print(f"secrets-follow: node2's follower waited for its starting probe ({held_waits}), which now reads {late!r};"
                  f" allocations {allocs_late} (were {allocs_before})")
            control("secrets-follow-waits-for-a-starting-container",
                    held_waits and late == "ci-fixture-rotated-2" and allocs_late == allocs_before,
                    f"follower waited {held_waits}; guest {late!r}; allocations {allocs_late} (were {allocs_before})")

            # A secret the node does not have: the container is left as it is, since it
            # could not start again without the file.
            held = node3.succeed(f"cat {SECRET}")
            node3.succeed(f"rm -f {SECRET}")
            node3.succeed(RUN_FOLLOW)
            missing_kept = inv(node3, "probe") == before["node3"]
            node3.succeed(f"printf %s {held} > {SECRET}.new && chmod 0400 {SECRET}.new && mv -f {SECRET}.new {SECRET}")
            # Back as it was, which is what the container mounts: still nothing to do.
            node3.succeed(RUN_FOLLOW)
            restored_kept = inv(node3, "probe") == before["node3"]
            print(f"secrets-follow: node3 kept its probe with the secret gone: {missing_kept}; and with it back: {restored_kept}")
            assert missing_kept and restored_kept, f"node3's probe restarted: {inv(node3, 'probe')} (was {before['node3']})"
            node3.succeed(f"journalctl -u {FOLLOW} -o cat | grep -q 'probe: a secret it mounts is not on this node'")

            # A container that comes up while its node switches runs the old closure, and the
            # switch does not reload it. Played by the guest's own link (what it says it runs
            # is not what the node's file names) and by a stand-in that holds the switch's
            # lock while the node's own activation script notes when it began.
            def play_stale():
                node3.succeed("nixos-container run probe -- ln -sfn /nix/store/ci-older-closure /run/current-system")

            def begin_switch():
                node3.succeed("mkdir -p /run/nixos && systemd-run --unit=ci-switch ${pkgs.util-linux}/bin/flock /run/nixos/switch-to-configuration.lock ${pkgs.coreutils}/bin/sleep 600")
                node3.wait_until_succeeds("! ${pkgs.util-linux}/bin/flock -n /run/nixos/switch-to-configuration.lock true", timeout=30)
                node3.succeed("$(grep -oE '/nix/store/[^ ]+-cluster-app-switch-began' /run/current-system/activate | head -n1)")
                return int(node3.succeed("cat /run/cluster-app-switch-began"))

            def end_switch():
                node3.succeed("systemctl stop ci-switch.service; systemctl reset-failed ci-switch.service 2>/dev/null || true")
                node3.succeed(RUN_FOLLOW)

            def came_up():
                return int(node3.succeed("systemctl show -p ActiveEnterTimestampMonotonic --value container@probe.service"))

            # It ran before the switch, which passed it over: named, not restarted.
            play_stale()
            older = begin_switch() > came_up()
            end_switch()
            passed_over_kept = inv(node3, "probe") == before["node3"]
            node3.succeed(f"journalctl -u {FOLLOW} -o cat | grep -q 'probe: its container still runs an older version than this node has'")
            node3.succeed("test ! -e /run/cluster-app-switch-began")

            # It comes up during the switch.
            newer_than = begin_switch()
            node3.succeed("systemctl restart container@probe.service")
            newer = came_up() > newer_than
            play_stale()
            started = inv(node3, "probe")
            MARK = "/run/cluster-app-deploy-failed/probe"
            # A failed reload leaves the same difference, and is reported, not restarted.
            node3.succeed(f"mkdir -p {MARK.rsplit('/', 1)[0]} && touch {MARK}")
            end_switch()
            degraded_kept = inv(node3, "probe") == started
            node3.succeed(f"rm {MARK}")
            # Again in a switch of its own: the follower has forgotten the last one.
            begin_switch()
            node3.succeed("systemctl restart container@probe.service")
            play_stale()
            started = inv(node3, "probe")
            end_switch()
            node3.wait_until_succeeds(
                "systemctl is-active --quiet container@probe.service"
                f" && test \"$(systemctl show -p InvocationID --value container@probe.service)\" != {started}",
                timeout=300,
            )
            current = node3.succeed(
                "test \"$(nixos-container run probe -- readlink /run/current-system | tr -d '\\r')\""
                " = \"$(sed -n 's/^SYSTEM_PATH=//p' /etc/nixos-containers/probe.conf)\" && echo yes || echo no").strip()
            node3.succeed(f"journalctl -u {FOLLOW} -o cat | grep -q 'probe: its container started during the switch, on the version before it; restarting it'")
            again = inv(node3, "probe")
            node3.succeed(RUN_FOLLOW)
            once = inv(node3, "probe") == again
            allocs_stale = probe_allocs()
            print(f"secrets-follow: node3's stale probe was left alone when it ran before the switch ({passed_over_kept}) or was degraded ({degraded_kept}),"
                  f" and restarted onto the node's closure ({current}), once ({once}), when it came up during it")
            control("secrets-follow-restarts-a-container-the-switch-missed",
                    older and newer and passed_over_kept and degraded_kept and current == "yes" and once
                    and allocs_stale == allocs_before,
                    f"began after the older start {older}, before the newer {newer}; passed over kept {passed_over_kept};"
                    f" degraded kept {degraded_kept}; current {current}; once {once}; allocations {allocs_stale} (were {allocs_before})")

        with subtest("stop-during-start: Nomad stops an app whose container is still starting, and the start ends"):
            # The runner queues the start and waits in a builtin, so its trap runs at once
            # and its stop replaces the start job. A runner blocked in `systemctl start`
            # would run the trap only once the start returned, after Nomad had SIGKILLed it
            # (kill_timeout, 90 s here): the start would go on in PID 1, for no allocation.
            # pinned: a stateful app, so the start is its state's acquire, then the boot.
            root = "/var/lib/nixos-containers/pinned/var/lib"
            stop_job = (f"NOMAD_TOKEN={NOMAD_TOKEN} nomad job stop -detach -namespace={NS}"
                        f" -address=https://{NODE1}:4646 app-pinned")
            def pinned_dead(_):
                return nomad_api(node1, NODE1, f"/v1/job/app-pinned?namespace={NS}")["Status"] == "dead"
            def register_again():
                # As an operator lets a stopped job go again. Not a nomad-bootstrap restart:
                # a job stopped with `nomad job stop` stays stopped across those (#31).
                # -address before the job name: after it, the CLI takes it for a second
                # argument.
                retry(pinned_dead, timeout_seconds=300)
                node1.succeed(f"NOMAD_TOKEN={NOMAD_TOKEN} nomad job start -detach -address=https://{NODE1}:4646"
                              f" -namespace={NS} app-pinned")
            def ended(n, app):
                st = dict(l.split("=", 1) for l in n.succeed(
                    f"systemctl show -p ActiveState -p Job container@{app}.service").splitlines())
                return st["ActiveState"] in ("inactive", "failed") and st["Job"] == ""
            node1.succeed(stop_job)
            node2.wait_until_succeeds("systemctl show -p ActiveState --value container@pinned.service | grep -qxE 'inactive|failed'", timeout=300)
            node2.succeed(f"rm -f {root}/ci-slow-started && echo 600 > {root}/ci-slow-start")
            register_again()
            node2.wait_until_succeeds(f"test -e {root}/ci-slow-started", timeout=300)
            starting = node2.succeed("systemctl show -p ActiveState -p InvocationID container@pinned.service").split()
            [alloc] = [a["ID"] for a in nomad_api(node1, NODE1, f"/v1/job/app-pinned/allocations?namespace={NS}")
                       if a["ClientStatus"] == "running"]
            runner_mark = journal_mark(node2)
            t0 = time.monotonic()
            node1.succeed(stop_job)
            took = None
            while time.monotonic() - t0 < 60:
                if ended(node2, "pinned"):
                    took = round(time.monotonic() - t0, 1)
                    break
                time.sleep(1)
            ended_as = node2.succeed("systemctl show -p ActiveState -p SubState -p Result -p Job -p MainPID container@pinned.service").split()
            # Nomad keeps no log of the task (LogConfig.Disabled): the runner says it in
            # the journal of the node it ran on, under its own identifier.
            # Its report is its last word, a moment after the container has ended.
            for _ in range(30):
                logs = node2.succeed(f"journalctl -t cluster-app-run@pinned --after-cursor='{runner_mark}' --no-pager -o cat")
                said = "asked to stop (TERM)" in logs and "journalctl -u container@pinned.service" in logs
                if said:
                    break
                time.sleep(1)
            detail = (f"while {starting}, the job stopped; the start ended after {took}s: {ended_as};"
                      f" the runner said {logs.strip()[-600:]!r}")
            print(f"stop-during-start: {detail}")
            # Back as it was, before the verdict: the boot not held, the app running on node2.
            node2.succeed(f"rm -f {root}/ci-slow-start {root}/ci-slow-started")
            if took is None:
                node2.succeed("systemctl stop container@pinned.service")
            register_again()
            pinned_runs_on_node2()
            control("stop-during-start",
                    "ActiveState=activating" in starting and took is not None and took <= 30 and said,
                    detail)

        with subtest("vector-still-ships: container journals reach Loki through the 0750 directories"):
            modes = {n.name: n.succeed("stat -c '%n %a %U:%G' /var/lib/nixos-containers /state/clients").split("\n")[:2]
                     for n in NODES}
            print(f"vector-still-ships: modes {modes}")
            for n in NODES:
                for path in ("/var/lib/nixos-containers", "/state/clients"):
                    n.succeed(f"test \"$(stat -c '%a %U:%G' {path})\" = '750 root:systemd-journal'")
            node2.wait_until_succeeds("ls /state/clients/pinned-journal/*/system.journal", timeout=120)
            # A container root (node3's probe), and a declared journal under
            # /state/clients (node2's pinned), each from inside the container.
            marks = [("probe", node3, "ci-ws7-vector-probe-node3"), ("pinned", node2, "ci-ws7-vector-pinned-node2")]
            for app, n, mark in marks:
                n.succeed(f"nixos-container run {app} -- logger -t ci-ws7 {mark}")
            for app, n, mark in marks:
                node1.wait_until_succeeds(
                    f"curl -fsS -G http://{M1}:3100/loki/api/v1/query_range"
                    f" --data-urlencode 'query={{app=\"{app}\", node=\"{n.name}\"}} |= \"{mark}\"'"
                    " | jq -e '.data.result | length > 0'",
                    timeout=180,
                )

        with subtest("jfs-meta-ha: one metadata database, a member on every node, and it outlives its primary"):
            def members():
                rc, out = node2.execute("patronictl -c /etc/patroni-jfs-meta-node2.yaml list -f json 2>/dev/null")
                if rc != 0:
                    rc, out = node3.execute("patronictl -c /etc/patroni-jfs-meta-node3.yaml list -f json 2>/dev/null")
                try:
                    return {m["Member"]: (m["Role"], m["State"]) for m in json.loads(out)}
                except Exception:
                    return {}
            def formed(_=None):
                ms = members()
                leaders = [m for m, (role, _s) in ms.items() if role == "Leader"]
                following = [m for m, (role, state) in ms.items() if role != "Leader" and state == "streaming"]
                return len(ms) == 3 and len(leaders) == 1 and len(following) == 2
            retry(formed, timeout_seconds=300)
            before = members()
            first = [m for m, (role, _s) in before.items() if role == "Leader"][0]
            # A commit waits for one of the others (quorum commit): Patroni names them so.
            quorum = sorted(role for role, _s in before.values() if role != "Leader")
            by_name = {n.name: n for n in NODES}
            victim = by_name[first]
            survivors = [n for n in NODES if n is not victim]
            # No JuiceFS client names a node: each asks its own loopback.
            local_only = all(
                n.succeed("systemctl cat juicefs-mount.service | grep ExecStart= | cut -d= -f2 | xargs cat"
                          " | grep -c '@127.0.0.1:5432/'").strip() == "1" for n in NODES)
            survivors[0].succeed("echo before-the-loss > /mnt/jfs/ci-meta-ha && sync")
            # The primary dies without a word: Patroni and PostgreSQL killed, the lock
            # left in etcd to run out. (Then stopped, so systemd doesn't bring it back
            # before anybody has had to take over.)
            victim.succeed("systemctl kill -s KILL patroni.service; systemctl stop patroni.service")
            t0 = time.monotonic()
            wrote = None
            while time.monotonic() - t0 < 180:
                if survivors[1].execute("timeout 5 sh -c 'echo after-the-loss > /mnt/jfs/ci-meta-ha2 && sync /mnt/jfs/ci-meta-ha2'")[0] == 0:
                    wrote = round(time.monotonic() - t0, 1)
                    break
                time.sleep(1)
            after = members()
            second = [m for m, (role, _s) in after.items() if role == "Leader"]
            kept = survivors[1].execute("grep -qx before-the-loss /mnt/jfs/ci-meta-ha")[0] == 0
            mounts = {n.name: n.execute("mountpoint -q /mnt/jfs && systemctl is-active --quiet juicefs-mount.service")[0] == 0
                      for n in NODES}
            # The old primary comes back as a replica of the new one, by itself.
            victim.succeed("systemctl start patroni.service")
            rejoined = True
            try:
                retry(formed, timeout_seconds=300)
            except Exception:
                rejoined = False
            again = members()
            victim.wait_until_succeeds("grep -qx after-the-loss /mnt/jfs/ci-meta-ha2", timeout=60)
            detail = (f"members {before}; every mount asks 127.0.0.1={local_only}; primary {first} killed;"
                      f" a survivor wrote again after {wrote}s; primary now {second}; the write acknowledged before the loss"
                      f" is there={kept}; mounts alive {mounts}; after {first} returned: {again}, formed={rejoined}")
            print(f"jfs-meta-ha: {detail}")
            control("jfs-meta-ha",
                    local_only and quorum == ["Quorum Standby", "Quorum Standby"]
                    and wrote is not None and wrote <= 90 and len(second) == 1 and second[0] != first
                    and kept and all(mounts.values()) and rejoined,
                    detail)

        with subtest("jfs-meta-connections: a running cluster takes a new connection limit, its primary first"):
            def limits():
                return {n.name: n.execute("runuser -u postgres -- psql -X -h /run/postgresql -p 5433 -Atc 'show max_connections'")[1].strip()
                        for n in NODES}
            def patroni(n, method, path, body="{}"):
                n.succeed("printf 'user = \"patroni:%s\"\\n' \"$(cat /run/secrets/shared/juicefs-patroni/restapi)\""
                          f" | curl -sf -m 90 -K - -X {method} -H 'Content-Type: application/json' -d '{body}' http://127.0.0.1:8008{path}")
            def leader():
                return by_name[[m for m, (role, _s) in members().items() if role == "Leader"][0]]
            def pending():
                return [n.name for n in NODES if n.execute("curl -s -m 5 http://127.0.0.1:8008/patroni | jq -e .pending_restart")[0] == 0]
            fresh = limits()
            # Back to what a cluster made before the setting has: PostgreSQL's default. A
            # lower limit goes to the primary first, or a replica refuses it.
            patroni(node1, "PATCH", "/config", '{"postgresql": {"parameters": {"max_connections": null}}}')
            retry(lambda _: len(pending()) == 3, timeout_seconds=60)
            first = leader()
            for n in [first] + [n for n in NODES if n is not first]:
                patroni(n, "POST", "/restart")
                retry(formed, timeout_seconds=120)
            retry(lambda _: set(limits().values()) == {"100"}, timeout_seconds=60)
            # What a deploy does: the unit stores the setting, and restarts nobody.
            node1.succeed("systemctl restart juicefs-pg-setup.service")
            retry(lambda _: len(pending()) == 3, timeout_seconds=60)
            deployed = limits()
            # The primary alone restarts, with both replicas still at the old limit.
            patroni(leader(), "POST", "/restart")
            followed = True
            try:
                retry(lambda _: set(limits().values()) == {"500"} and formed(), timeout_seconds=180)
            except Exception:
                followed = False
            writes = {n.name: n.execute(f"timeout 30 sh -c 'echo {n.name} > /mnt/jfs/ci-meta-limit-{n.name} && sync /mnt/jfs/ci-meta-limit-{n.name}'")[0] == 0
                      for n in NODES}
            detail = (f"limit on a new cluster {fresh}; after the deploy {deployed}; after the primary's restart {limits()},"
                      f" replicas followed={followed}; every node writes {writes}")
            print(f"jfs-meta-connections: {detail}")
            control("jfs-meta-connections",
                    set(fresh.values()) == {"500"} and set(deployed.values()) == {"100"} and followed and all(writes.values()),
                    detail)

        with subtest("jfs-meta-member-rebuilt: a member that lost its disk copies the database back"):
            ms = members()
            replica = by_name[[m for m, (role, _s) in ms.items() if role != "Leader"][0]]
            replica.succeed("systemctl stop patroni.service && rm -rf /var/lib/postgresql/* && systemctl start patroni.service")
            rebuilt = True
            try:
                retry(formed, timeout_seconds=300)
            except Exception:
                rebuilt = False
            # It joined; nobody formatted or restored anything.
            restored = {n.name: n.succeed("journalctl -u juicefs-format --no-pager | grep -c 'restoring\\|refusing' || true").strip()
                        for n in NODES}
            detail = f"{replica.name}'s data directory removed; members after: {members()}; restores or refusals in juicefs-format: {restored}"
            print(f"jfs-meta-member-rebuilt: {detail}")
            control("jfs-meta-member-rebuilt", rebuilt and all(v == "0" for v in restored.values()), detail)

        with subtest("no failed units anywhere"):
            for n in NODES:
                no_failed_units(n)

    run_main(main)
  '';
}
