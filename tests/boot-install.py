def installed():
    """What the hook and nixos-install left, read from the new root before its first boot."""
    state = installer.succeed(
        f"stat -c '%a' /mnt{IDENTITY_PATH}; sha256sum < /mnt{IDENTITY_PATH} | cut -d' ' -f1; "
        f"stat -c '%a' /mnt{HOST_KEY_PATH}; "
        f"stat -c '%a' /mnt{PKI_BUNDLE}/keys/db/db.key; "
        f"test -s /mnt{PKI_BUNDLE}/keys/db/db.pem && test -s /mnt{PKI_BUNDLE}/GUID && echo keys-made; "
        f"test -s /mnt/boot/EFI/BOOT/BOOTX64.EFI && test -s /mnt/boot/EFI/systemd/systemd-bootx64.efi && echo loader-placed; "
        "ls /mnt/boot/EFI/Linux | grep -c '^nixos-generation-1-' || true; "
        "cat /mnt/boot/loader/loader.conf"
    )
    lines = state.split("\n")
    control(
        "install-via-disko-hook",
        lines[0] == "400"
        and lines[1] == IDENTITY_HASH
        and lines[2] == "400"
        and lines[3] == "400"
        and "keys-made" in lines
        and "loader-placed" in lines
        and int(lines[lines.index("loader-placed") + 1]) >= 1
        and "editor false" in state,
        state,
    )


def sbctl_verified(esp):
    """Every PE on the ESP signed, the stub-checked kernels aside. The stub verifies a
    kernel by the hash in its signed section, and they're unsigned on purpose."""
    _, out = target.execute(f"SYSTEMD_ESP_PATH={esp} sbctl verify 2>&1")
    target.log(out)
    signed = [line for line in out.splitlines() if "is signed" in line and esp in line]
    unsigned = [
        line
        for line in out.splitlines()
        if "is not signed" in line and not re.search(r"/kernel-[^/]*\.efi", line)
    ]
    return len(signed) >= 3 and not unsigned, out


def esps_identical():
    return esp_differences(target, "/boot", "/boot-fallback")


def unattended(disks, firmware, unplugged=False):
    """A boot nobody types into: both legs opened from their TPM slots. Returns whether it
    was that, and what happened."""
    booted, took = boot_unattended(disks, firmware, unplugged=unplugged)
    status = pool_status() if booted else ""
    opened = tpm_opened_legs() if booted else []
    detail = f"stage 2: {booted} after {took:.0f}s, legs opened by the TPM: {opened}\n{status}"
    target.log(detail)
    return booted and opened == sorted(LUKS_DEVICES) and both_legs_online(status), detail


DB = "/sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
EVENT_LOG = "/sys/kernel/security/tpm0/binary_bios_measurements"


def pcr7_authorities():
    """The PCR 7 authority events of this boot, as the length of each one's data: what the
    seal tool reads. For the record."""
    return target.succeed(
        f"tpm2_eventlog {EVENT_LOG} | awk '/^  PCRIndex:/ {{p=$2}} /^  EventType:/ {{t=$2}} "
        "/^    VariableDataLength:/ && p == 7 && t == \"EV_EFI_VARIABLE_AUTHORITY\" {print $2}' | sort | uniq -c"
    ).strip()


def seal_tool(sub):
    return target.execute(f"cluster-boot-seal {sub} 2>&1")


def audit_value(text, name):
    found = re.search(rf"^{re.escape(name)} (\S+)$", text, re.M)
    return found.group(1) if found else None


def audit_all():
    target.succeed("systemctl start cluster-boot-audit.service")
    return target.succeed("cat /var/lib/prometheus-node-exporter-text/boot_audit.prom")


def report_tpm():
    """What the node says about the boot nobody typed into, and what the Worker stored of it:
    both legs opened by the TPM, under enforcing Secure Boot, nobody in the initrd."""
    metrics = report_metrics()
    bid = this_boot()
    event = delivered_boot_event(bid)
    booted = booted_closure()
    # sysfs prints the digest in capitals; the report writes it as the Worker takes it.
    digest = pcr7().lower()
    want = {
        "cluster_boot_unlock_passphrase": "0",
        "cluster_boot_unlock_tpm_devices": str(len(LUKS_DEVICES)),
        "cluster_boot_unlock_expected_devices": str(len(LUKS_DEVICES)),
        "cluster_unlock_tpm_ok": "1",
        "cluster_boot_tpm_refusals": "0",
        "cluster_boot_initrd_ssh_logins": "0",
        "cluster_boot_secure_boot_enabled": "1",
        "cluster_boot_setup_mode": "0",
        "cluster_boot_insecure_optout": "0",
        f'cluster_boot_pcr7_info{{value="{digest}"}}': "1",
    }
    wrong = {k: metrics.get(k) for k, v in want.items() if metrics.get(k) != v}
    control(
        "report-tpm",
        not wrong
        and "cluster_reboot_pending" not in metrics
        and event is not None
        and event["sender"] == "target"
        and event["node"] == "target"
        and event["unlock"] == "tpm"
        and event["tpm_devices"] == len(LUKS_DEVICES)
        and event["initrd_ssh_logins"] == 0
        and event["secure_boot"] == 1
        and event["setup_mode"] == 0
        and event["pcr7"] == digest
        and event["toplevel"] == os.path.basename(booted)[:32]
        and event["generation"] >= 2,
        f"wrong metrics {wrong}; event {event}; refused {refused_requests()}; last email {last_email()!r}\n{metrics}",
    )


def install_slot_state():
    """The legs as an install leaves them, seen from the running node: the seal tool says the
    next boot is unattended and that the slot is not sealed, and the audit exports both."""
    legs = sorted(LUKS_DEVICES.items())
    rc, out = seal_tool("check")
    text = audit_all()
    unsealed = {n: audit_value(text, f'cluster_boot_tpm_unsealed_tokens{{device="{d}"}}') for n, d in legs}
    tokens = {n: audit_value(text, f'cluster_boot_tpm_tokens{{device="{d}"}}') for n, d in legs}
    matches, _, _ = seal_audit()
    ok = (
        rc == 0
        and set(matches.values()) == {None}
        and out.count("NOT SEALED") == len(legs)
        and set(unsealed.values()) == {"1"}
        and set(tokens.values()) == {"1"}
        and set(sealed_tokens().values()) == {0}
    )
    return ok, f"rc={rc} unsealed={unsealed} tokens={tokens} sealed={sealed_tokens()} matches={matches}\n{out}"


def main():
    peer.start()
    peer.wait_for_unit("multi-user.target")
    # The machine, before anything is on it: its firmware variables and its TPM. The install
    # runs on that TPM, as a node's does from its own rescue boot, and its slots are kept.
    firmware = new_firmware()
    provision(inspect=installed, firmware=firmware, keep_install_slots=True)

    disks = new_case()

    # ── S3: Setup Mode, and nobody types ───────────────────────────────────
    # The install's TPM slot opens both legs: no passphrase, no initrd SSH, no console.
    ok, detail = unattended(disks, firmware)
    control("first-boot-unattended", ok, detail)
    target.wait_for_unit("multi-user.target")
    status = pool_status()
    secure = secure_boot_status()
    control(
        "first-boot-setup-mode",
        secure.startswith("disabled (setup)")
        and efi_flag("SetupMode") == "1"
        and efi_flag("SecureBoot") == "0"
        and both_legs_online(status),
        f"{secure} SetupMode={efi_flag('SetupMode')} {status}",
    )
    control("default-entry-is-the-generation", booted_closure() == TOPLEVEL, booted_closure())
    journal = target.succeed("journalctl -b -o cat | grep 'volume-identity:' || true")
    control("identity-ok-first-boot", "volume-identity: OK" in journal, journal)
    setup_pcr7 = pcr7()
    ok, detail = install_slot_state()
    control("install-slot-is-reported-unsealed", ok, detail)

    for esp in ("/boot", "/boot-fallback"):
        ok, out = sbctl_verified(esp)
        control(f"sbctl-verify{esp.replace('/', '-')}", ok, out)

    # ── S4: enroll ─────────────────────────────────────────────────────────
    # The node's own tool, as `avc boot enroll` runs it: option ROMs by hash, no Microsoft
    # keys. The other boot tests enroll Microsoft's as well (enroll_keys), the opt-in.
    # QEMU's NIC carries an iPXE option ROM, so this is the --tpm-eventlog path; the count
    # the tool reports is the log's (a board with none, OVH's, takes the own-keys-only one).
    roms = int(target.succeed(
        "tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements"
        " | awk '/^  PCRIndex:/ {p=$2} /^  EventType:/ && p==\"2\" && $2==\"EV_EFI_BOOT_SERVICES_DRIVER\" {n++} END {print n+0}'"
    ).strip())
    rc, out = seal_tool("enroll")
    microsoft = int(target.succeed(f"grep -ac 'Microsoft Corporation' {DB} || true").strip())
    control(
        "enroll-from-os",
        rc == 0 and efi_flag("SetupMode") == "0" and microsoft == 0
        and roms > 0 and f"This boot measured {roms} option ROM(s)" in out,
        f"rc={rc} Microsoft entries in db: {microsoft} option ROMs in the log: {roms}\n{out}",
    )
    power_off()

    # ── S5: enforcing, still on the install's slot ─────────────────────────
    # PCR 7 has changed and the slot does not care: it is bound to none. That is what gets
    # the node to the bind without anyone typing, and why the bind must follow.
    ok, detail = unattended(disks, firmware)
    control("enforcing-reaches-stage-2", ok, detail)
    target.wait_for_unit("multi-user.target")
    secure = secure_boot_status()
    enforcing_pcr7 = pcr7()
    control(
        "enforcing",
        enforcing() and enforcing_pcr7 != setup_pcr7,
        f"{secure}; PCR 7 {setup_pcr7} then {enforcing_pcr7}",
    )
    control("enforcing-both-legs", both_legs_online(pool_status()), pool_status())
    # One signed chain whichever disk the firmware starts from.
    difference = esps_identical()
    control("both-esps-identical-enforcing", difference == "", difference)

    target.log(f"PCR 7 authority events by data length (48 is a hash, more a certificate):\n{pcr7_authorities()}")

    # ── S6: bind ───────────────────────────────────────────────────────────
    # As `avc boot bind` runs it: nothing on stdin, so the recovery key never leaves the
    # repository. Each leg's own slot authorises the new one. One TPM slot on each leg
    # afterwards, sealed to PCR 7: the install's is gone. The TPM opens both here, under the
    # PCR 7 it sealed to, and the recovery key's slot is untouched.
    # On a log that names no authority (OVH's boards): db, which holds this node's cert and
    # the option ROMs' hashes and nothing else, is the proof instead.
    truncate_event_log()
    rc, out = bind(passphrase="")
    restore_event_log()
    tokens, sealed = tpm_tokens(), sealed_tokens()
    rc_tpm, answer = tpm_answer()
    control(
        "bind",
        rc == 0
        and "Checking db instead" in out
        and "Bound (proof: db)" in out
        and set(tokens.values()) == {1}
        and set(sealed.values()) == {1}
        and rc_tpm == 0
        and recovery_key_opens(),
        f"bind rc={rc} tokens={tokens} sealed={sealed}\n{out}\nTPM rc={rc_tpm}: {answer.strip()[-300:]}",
    )
    text = audit_all()
    unsealed = {d: audit_value(text, f'cluster_boot_tpm_unsealed_tokens{{device="{d}"}}') for d in LUKS_DEVICES.values()}
    control("bind-leaves-nothing-unsealed", set(unsealed.values()) == {"0"}, f"{unsealed}\n{text}")
    # Sealed against the PCR 7 this boot has, so Pcr7Changed stays quiet through the
    # install's changes of PCR 7: unsealed before, matching from the bind on.
    matches, _, text = seal_audit()
    control("audit-seal-matches-after-bind", set(matches.values()) == {"1"}, f"{matches}\n{text}")
    # ── a new generation, as a deploy installs one ─────────────────────────
    newgen = target.succeed(f"readlink -f {TOPLEVEL}/specialisation/newgen").strip()
    set_generation(newgen)
    rc, out = install_bootloader()
    on_a, on_b = on_esp("/boot", 2), on_esp("/boot-fallback", 2)
    difference = esps_identical()
    control(
        "generation-2-on-both-esps",
        rc == 0 and len(on_a) == 1 and len(on_b) == 1 and difference == "",
        f"rc={rc} {on_a} {on_b} {difference}\n{out}",
    )
    for esp in ("/boot", "/boot-fallback"):
        ok, out = sbctl_verified(esp)
        control(f"sbctl-verify-generation-2{esp.replace('/', '-')}", ok, out)
    power_off()

    # ── S7: nobody types ───────────────────────────────────────────────────
    ok, detail = unattended(disks, firmware)
    control("unattended-both-devices", ok, detail)
    base_kernel = target.succeed("uname -r").strip()
    control(
        "generation-2-is-what-booted",
        booted_closure() == newgen and target.succeed("cat /etc/test-newgen").strip() == "2",
        booted_closure(),
    )
    control("generation-2-keeps-the-same-pcr7", enforcing() and pcr7() == enforcing_pcr7, pcr7())
    target.wait_for_unit("multi-user.target")

    report_tpm()
    matches, burned, text = seal_audit()
    control(
        "audit-seal-matches-the-booted-pcr7",
        set(matches.values()) == {"1"} and burned == "0",
        f"{matches}\n{text}",
    )

    failed = target.succeed("systemctl list-units --state=failed,auto-restart --no-legend --plain")
    control("unattended-no-failed-units", failed.strip() == "", failed)
    # What modules/boot-security-core.nix adds to the audit.
    control(
        "audit-node-metrics",
        re.search(r"^cluster_iommu_groups \d+$", text, re.M) is not None
        and re.search(r"^cluster_watchdog_device [01]$", text, re.M) is not None
        and re.search(r"^cluster_core_pattern_ok [01]$", text, re.M) is not None
        and audit_value(text, "cluster_zpool_plain_vdevs") == "0"
        and audit_value(text, "cluster_volume_identity_ok") == "1",
        text,
    )
    power_off()
