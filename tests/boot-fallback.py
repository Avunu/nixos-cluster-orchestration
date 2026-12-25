# From power-on. A TPM that refuses says so in the first seconds of the initrd, twice for
# each leg, and the prompt follows: about 5 seconds of kernel time, plus the firmware's.
REFUSED_PROMPT_SECONDS = 20


SSHD_ACCEPTED = "journalctl -b -o cat --no-pager _COMM=sshd-session _COMM=sshd _UID=0 | grep -c '^Accepted ' || true"


def classical_kex_refused(address, port):
    """(refused, what the server offered, output) for a client that offers curve25519 and
    nothing post-quantum: refused at the key exchange, before any key is tried."""
    rc, out = peer.execute(
        f"ssh -n -o KexAlgorithms=curve25519-sha256,curve25519-sha256@libssh.org -o IdentityAgent=none "
        f"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 "
        f"-i /root/id -p {port} root@{address} true 2>&1",
        timeout=30,
    )
    offer = re.search(r"no matching key exchange method found\. Their offer: (\S+)", out)
    offered = [k for k in offer.group(1).split(",") if not k.startswith(("ext-info-", "kex-strict-"))] if offer else None
    return rc != 0 and offer is not None, offered, out


def pinned_hybrid_ssh(known_key):
    """(rc, output) of a command in the initrd over a connection that pins `known_key` (the
    hybrid one) alone, and asks for that host key algorithm alone, as `avc boot unlock` does."""
    peer.succeed(f"echo {shlex.quote(f'[{WAN_ADDRESS}]:{SSH_PORT} {known_key}')} > /root/initrd-hybrid.known_hosts")
    return peer.execute(
        "ssh -n -o UserKnownHostsFile=/root/initrd-hybrid.known_hosts -o GlobalKnownHostsFile=/dev/null "
        "-o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-mldsa44-ed25519 -o IdentityAgent=none "
        f"-o BatchMode=yes -o ConnectTimeout=5 -i /root/id -p {SSH_PORT} root@{WAN_ADDRESS} "
        "'test -e /etc/initrd-release && echo pinned-in-the-initrd' 2>&1",
        timeout=60,
    )


def report_initrd_ssh_logins():
    """The operator's logins to the initrd are counted, and told apart from a login after
    it. The report reads both from this boot's journal and keeps those from before stage 2's
    systemd started; so a stage-2 login, by the same key, must not move the count."""
    metrics = report_metrics()
    initrd = int(metrics.get("cluster_boot_initrd_ssh_logins", "-1"))
    before = int(target.succeed(SSHD_ACCEPTED).strip())
    target.wait_for_unit("sshd.service")
    rc, out = peer.execute(
        "ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes "
        f"-o ConnectTimeout=10 -i /root/id root@{STAGE2_ADDRESS} true 2>&1"
    )
    target.wait_until_succeeds(f"test $({SSHD_ACCEPTED}) -gt {before}", timeout=30)
    after = int(target.succeed(SSHD_ACCEPTED).strip())
    # Stage 2's sshd takes the same key exchange (modules/boot-security-core.nix's default
    # here; modules/cluster-common.nix's on a node). Refused, so no Accepted line either.
    refused, offered, refused_out = classical_kex_refused(STAGE2_ADDRESS, 22)
    control(
        "stage2-ssh-refuses-classical-kex",
        refused and offered == KEX_ALGORITHMS,
        f"offered {offered}: {refused_out.strip()[-400:]}",
    )
    again = int(rerun_report().get("cluster_boot_initrd_ssh_logins", "-1"))
    event = delivered_boot_event(this_boot())
    control(
        "report-initrd-ssh-logins",
        initrd >= 2
        and rc == 0
        and after == before + 1
        and again == initrd
        and event is not None
        and event["initrd_ssh_logins"] == initrd,
        f"initrd logins {initrd}, again after a stage-2 login {again}; Accepted lines {before} then {after} "
        f"(stage-2 ssh rc={rc} {out.strip()}); event {event}; refused {refused_requests()}",
    )


def report_passphrase():
    """A bound node whose TPM refused, typed through: the report says passphrase, the TPM
    opened no leg and refused both, and the Worker has the same. Both legs asked the TPM
    on this boot, so a report that counted the asking would call it a TPM unlock."""
    metrics = report_metrics()
    event = delivered_boot_event(this_boot())
    legs = str(len(LUKS_DEVICES))
    want = {
        "cluster_boot_unlock_passphrase": "1",
        "cluster_boot_unlock_tpm_devices": "0",
        "cluster_boot_unlock_expected_devices": legs,
        "cluster_unlock_tpm_ok": "0",
        "cluster_boot_tpm_refusals": legs,
        "cluster_boot_secure_boot_enabled": "1",
        "cluster_boot_setup_mode": "0",
    }
    wrong = {k: metrics.get(k) for k, v in want.items() if metrics.get(k) != v}
    control(
        "report-passphrase",
        not wrong
        and event is not None
        and event["unlock"] == "passphrase"
        and event["tpm_devices"] == 0
        and event["expected_devices"] == len(LUKS_DEVICES),
        f"wrong metrics {wrong}; event {event}; "
        f"refused {refused_requests()}; last email {last_email()!r}\n{metrics}",
    )


def refused_console(bound, firmware):
    """A bound, enforcing node whose firmware came to trust one more signer: PCR 7 is not
    the value the slots are sealed to, the TPM refuses both legs, and the prompt is there
    within seconds. This boot is also the one that checks everything else about a normal
    boot."""
    disks = new_case(base=bound)
    started = boot(disks, firmware=refusing_firmware(firmware))
    found = next_prompt(target, 0, 60)
    elapsed = time.monotonic() - started
    control(
        f"refused-console-prompt-within-{REFUSED_PROMPT_SECONDS}s",
        found is not None and elapsed <= REFUSED_PROMPT_SECONDS,
        f"{elapsed:.1f}s",
    )

    # The prompt is up, so the initrd's network is too, or it never will be.
    control("initrd-ssh-on-the-wan-nic", wait_initrd_ssh(), f"no ssh to {WAN_ADDRESS}")
    rc, scanned = peer.execute(f"ssh-keyscan -p {SSH_PORT} -t ed25519 {WAN_ADDRESS} 2>/dev/null")
    initrd_key = scanned.split()[-2:] if rc == 0 else []
    rc, scanned = peer.execute(f"ssh-keyscan -p {SSH_PORT} -t mldsa44-ed25519 {WAN_ADDRESS} 2>/dev/null")
    hybrid_key = scanned.split()[-2:] if rc == 0 else []
    # The initrd offers post-quantum key exchange and nothing else (lib/ssh.nix): a client
    # with curve25519 alone is refused at the handshake, and the offer it is shown is the list.
    refused, offered, out = classical_kex_refused(WAN_ADDRESS, SSH_PORT)
    control(
        "initrd-ssh-refuses-classical-kex",
        refused and offered == KEX_ALGORITHMS,
        f"offered {offered}, want {KEX_ALGORITHMS}: {out.strip()[-400:]}",
    )
    # And the hybrid host key is what an operator pins: a client that knows that key alone,
    # and asks for that algorithm alone, gets in; one that knows only the ed25519 key, and
    # asks for the hybrid algorithm, is refused, so a server offering ed25519 does not pass.
    rc_pinned, out_pinned = pinned_hybrid_ssh(" ".join(hybrid_key)) if hybrid_key else (-1, "no hybrid key scanned")
    rc_wrong, out_wrong = pinned_hybrid_ssh(" ".join(initrd_key)) if initrd_key else (-1, "no ed25519 key scanned")
    control(
        "initrd-ssh-pinned-by-its-hybrid-host-key",
        hybrid_key[:1] == ["ssh-mldsa44-ed25519"]
        and rc_pinned == 0
        and "pinned-in-the-initrd" in out_pinned
        and rc_wrong != 0
        and "pinned-in-the-initrd" not in out_wrong,
        f"hybrid {hybrid_key[:1]}: rc={rc_pinned} {out_pinned.strip()[-300:]}; ed25519 pinned: rc={rc_wrong} {out_wrong.strip()[-300:]}",
    )

    booted = type_until_stage2(target, serial())
    control("refused-console", booted, "typing on the serial console did not reach stage 2")
    status = pool_status()
    control("refused-console-both-legs", both_legs_online(status) and root_is_the_pool(), status)
    # It was the TPM refusing that brought the prompt, for each leg, and neither opened from
    # its slot. Without this the case could pass on a node that never asked the TPM.
    journal = target.succeed("journalctl -b -o cat --no-pager")
    refused = {name: leg_journal(name).count(TPM_REFUSED) for name in sorted(LUKS_DEVICES)}
    control(
        "refused-console-tpm-refused-both-legs",
        all(n >= 1 for n in refused.values()) and tpm_opened_legs() == [] and TPM_OPENED not in journal,
        f"refusals logged {refused}, legs opened by the TPM {tpm_opened_legs()}",
    )
    rc, answer = tpm_answer()
    control("refused-console-tpm-still-refuses", rc != 0, answer)
    control("passphrase-not-in-the-journal", PASSPHRASE not in journal, "the typed passphrase is in the journal")
    report_passphrase()

    rc, addresses = target.execute(f"ip -4 -o addr show {WAN_INTERFACE}")
    control("flush-leaves-no-initrd-address", rc == 0 and WAN_ADDRESS not in addresses, addresses)

    cmdline = target.succeed("cat /proc/cmdline").split()
    wanted = IOMMU_PARAMS + ["systemd.import_credentials=no", "noresume"]
    control("kernel-params", all(p in cmdline for p in wanted), " ".join(cmdline))

    # What the disko hook left on the root, and that the initrd really has the key it placed.
    mode, digest = target.succeed(f"stat -c %a {IDENTITY_PATH}; sha256sum < {IDENTITY_PATH}").split()[:2]
    control("disko-hook-placed-identity", mode == "400" and digest == IDENTITY_HASH, f"{mode} {digest}")
    mode = target.succeed(f"stat -c %a {HOST_KEY_PATH}").strip()
    placed = target.succeed(f"ssh-keygen -y -f {HOST_KEY_PATH}").split()[:2]
    control(
        "disko-hook-placed-host-key",
        mode == "400" and initrd_key[:2] == placed,
        f"{mode}, initrd {initrd_key}, placed {placed}",
    )
    mode = target.succeed(f"stat -c %a {HYBRID_KEY_PATH}").strip()
    placed = target.succeed(f"ssh-keygen -y -f {HYBRID_KEY_PATH}").split()[:2]
    control(
        "disko-hook-placed-hybrid-host-key",
        mode == "400" and hybrid_key[:2] == placed,
        f"{mode}, initrd {hybrid_key[:1]}, placed {placed[:1]}",
    )
    power_off()


def refused_ssh(bound, firmware):
    """The TPM refuses and nobody is at a console: the operator answers over initrd SSH, on
    the WAN NIC."""
    disks = new_case(base=bound)
    boot(disks, firmware=refusing_firmware(firmware))
    reachable = wait_initrd_ssh(90)
    opened = ""
    deadline = time.monotonic() + 150
    while reachable and time.monotonic() < deadline:
        answer_over_ssh(PASSPHRASE)
        rc, opened = initrd_ssh("ls /dev/mapper", timeout=20)
        if rc != 0 or ("crypt-a" in opened and "crypt-b" in opened):
            # Gone means switch-root took SSH with it, which is what both legs open leads to.
            break
    booted = reachable and wait_stage2(target, 120)
    control(
        "refused-ssh",
        booted and both_legs_online(pool_status()),
        f"initrd ssh reachable: {reachable}, last /dev/mapper: {opened!r}, stage 2: {booted}",
    )
    report_initrd_ssh_logins()
    power_off()


def main():
    peer.start()
    peer.wait_for_unit("multi-user.target")
    ssh_ready()
    provision()
    # A node as it runs: enforcing, and bound to the TPM at its PCR 7. Both cases boot it on
    # firmware that trusts one more signer, so its TPM is asked and refuses.
    sealed, sealed_firmware = sealed_checkpoint()
    bound, bound_firmware, _ = bound_checkpoint(sealed, sealed_firmware)
    refused_ssh(bound, bound_firmware)
    refused_console(bound, bound_firmware)
