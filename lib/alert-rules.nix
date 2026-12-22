# lib/alert-rules.nix — the cluster's Prometheus alert rules, as data.
#
#   import ./lib/alert-rules.nix { inherit lib; backupApps = [ "demo-odoo" … ]; }
#
# A function of the backed-up apps because one class of rule has to name each
# app: absent() cannot see an app that has never written a metric, and "never
# backed up" is exactly the failure that went unnoticed before. Everything else
# is written once, over labels.
#
# Every rule has a firing AND a resolving case in tests/alert-rules-test.nix --
# an earlier setup had rules paused for months
# because they fired on missing data and nobody could tell.
#
# Severities: critical = act now (paged-style: repeats hourly); warning = act
# this week (repeats every 12h). Watchdog is the heartbeat, never a page.
{
  lib,
  backupApps ? [ ],
  verifiedApps ? backupApps,
  # Samba DCs (modules/kinds/samba-dc.nix), whose health the node reports.
  sambaDcApps ? [ ],
  # Apps whose browser tests run on a timer (modules/app-e2e.nix):
  # [{ app; failingFor; staleAfter; }], each as its schedule allows.
  e2eApps ? [ ],
  # Apps whose local state goes to topology.backup.state (modules/state-backup-core.nix),
  # and how old the newest such backup may be: a few runs of its schedule.
  stateBackupApps ? [ ],
  stateBackupStaleHours ? 4,
  # Tests set this false: promtool compares annotations verbatim, and the
  # expressions and labels are what the tests are about.
  annotate ? true,
}:
let
  hours = h: toString (h * 3600);
  days = d: toString (d * 86400);

  # A node that opted out of boot security (topology.nodes.<n>.insecurePlaintextBoot)
  # has no ESP pair or hardware checks to speak of, and BootSecurityOptedOut
  # already says so once. Its own boot report writes cluster_boot_insecure_optout 1.
  # `unless`, not `and ... == 0`: a node whose boot report never ran must still alert.
  notOptedOut = expr: "(${expr}) unless on (instance) cluster_boot_insecure_optout == 1";

  rule =
    {
      alert,
      expr,
      for ? "0m",
      severity,
      summary,
      description ? null,
      labels ? { },
    }:
    {
      inherit alert expr for;
      labels = labels // {
        inherit severity;
      };
    }
    // lib.optionalAttrs annotate {
      annotations = {
        inherit summary;
      }
      // lib.optionalAttrs (description != null) { inherit description; };
    };
in
{
  groups = [
    {
      name = "backups";
      rules = [
        (rule {
          alert = "BackupStale";
          # Every node an app has run on has a timestamp of its own; the newest is the app's.
          expr = "time() - max by (app) (cluster_backup_last_success_timestamp_seconds) > ${hours 30}";
          for = "10m";
          severity = "critical";
          summary = "{{ $labels.app }}: no successful backup for {{ $value | humanizeDuration }}";
          description = "Check `journalctl -u cluster-backup-{{ $labels.app }}` on the node running the app (`cluster-state status`); run `cluster-backup {{ $labels.app }}` once fixed.";
        })
        (rule {
          alert = "BackupPartial";
          expr = "cluster_backup_last_status == 2";
          for = "5m";
          severity = "warning";
          summary = "{{ $labels.app }}: last backup could not read some files";
        })
        (rule {
          alert = "BackupVerifyStale";
          expr = "time() - max by (app) (cluster_backup_verify_last_success_timestamp_seconds) > ${days 8}";
          for = "10m";
          severity = "warning";
          summary = "{{ $labels.app }}: backups not proven restorable for {{ $value | humanizeDuration }}";
          description = "The weekly restore rehearsal (cluster-backup-verify-{{ $labels.app }}) has not passed.";
        })
        (rule {
          alert = "BackupCheckStale";
          expr = "time() - max by (app) (cluster_backup_check_last_success_timestamp_seconds) > ${days 8}";
          for = "10m";
          severity = "warning";
          summary = "{{ $labels.app }}: repository not pruned/checked for {{ $value | humanizeDuration }}";
        })
      ]
      # absent() needs a literal selector, hence one rule per app.
      ++ map (
        app:
        rule {
          alert = "BackupNeverRan";
          # The app label makes each per-app rule distinct (promtool lints
          # same-name, same-label rules as duplicates) and names it in the email.
          labels.app = app;
          expr = ''absent(cluster_backup_last_success_timestamp_seconds{app="${app}"})'';
          for = "30h";
          severity = "critical";
          summary = "${app}: has never been backed up successfully";
        }
      ) backupApps
      ++ map (
        app:
        rule {
          alert = "BackupNeverVerified";
          # The app label makes each per-app rule distinct (promtool lints
          # same-name, same-label rules as duplicates) and names it in the email.
          labels.app = app;
          expr = ''absent(cluster_backup_verify_last_success_timestamp_seconds{app="${app}"})'';
          for = "8d";
          severity = "warning";
          summary = "${app}: backups have never passed a restore rehearsal";
        }
      ) verifiedApps;
    }
    {
      name = "units";
      rules = [
        # One rule covers every oneshot and daemon on every node: backups and
        # rehearsals, cluster-upgrade (pull-deploy), JuiceFS, nomad-fence...
        (rule {
          alert = "UnitFailed";
          expr = ''node_systemd_unit_state{state="failed", name!~"container@.*"} == 1'';
          for = "15m";
          severity = "warning";
          summary = "{{ $labels.name }} failed on {{ $labels.instance }}";
          description = "`systemctl status {{ $labels.name }}` / `journalctl -u {{ $labels.name }}` on the node. For a nomad-* unit refused with 403: `systemctl start 'nomad-login@*'` (nomad-token-check does it every 5 min).";
        })
        # A daemon that restarts for ever never reaches "failed", so UnitFailed can't see
        # it: the audit producers (Restart=always, no start limit), a JuiceFS mount
        # retrying an unreachable metadata engine, juicefs-format retrying an outage.
        (rule {
          alert = "UnitRestartLoop";
          expr = ''increase(node_systemd_service_restart_total{name=~"cluster-audit-.+\\.service|juicefs-(mount|format)\\.service"}[15m]) >= 3'';
          for = "15m";
          severity = "warning";
          summary = "{{ $labels.name }} keeps restarting on {{ $labels.instance }}";
          description = "`journalctl -u {{ $labels.name }}` on the node: it is not failing for good, so UnitFailed stays quiet.";
        })
        # The two that mean an app is not running what was deployed.
        (rule {
          alert = "AppUnitFailed";
          expr = ''node_systemd_unit_state{state="failed", name=~"container@.*"} == 1'';
          for = "5m";
          severity = "critical";
          summary = "{{ $labels.name }} failed on {{ $labels.instance }}";
        })
        # A metric rather than a failing unit: a unit failing during a switch
        # fails the host's deploy (lib/mk-app-container.nix, reloadScript).
        (rule {
          alert = "AppDeployDegraded";
          expr = "cluster_app_deploy_degraded == 1";
          for = "5m";
          severity = "critical";
          summary = "{{ $labels.app }}: the last deploy did not apply inside the container";
          description = "`nixos-container run {{ $labels.app }} -- systemctl --failed`; the reload's own report is in `journalctl -u container@{{ $labels.app }}`, and `/run/cluster-app-deploy-failed/{{ $labels.app }}` says whether the previous version was put back and is serving. A new secret or bind mount needs `nomad job restart app-{{ $labels.app }}`.";
        })
      ];
    }
    {
      # From cluster-state replicate (modules/app-state.nix), every minute on every
      # node that has an app with local state.
      name = "state";
      rules = [
        (rule {
          alert = "StateReplicaLagging";
          expr = "cluster_state_replica_lag_seconds > 600";
          for = "10m";
          severity = "warning";
          summary = "{{ $labels.app }}: {{ $labels.instance }}'s copy of its state is {{ $value | humanizeDuration }} behind";
          description = "If the node running the app died now, this is what starting it on {{ $labels.instance }} would lose. `journalctl -u cluster-state-replicate` there; `cluster-state status` on any node.";
        })
        (rule {
          alert = "StateReplicationStale";
          expr = "time() - cluster_state_last_run_timestamp_seconds > 900";
          for = "5m";
          severity = "warning";
          summary = "{{ $labels.instance }}: app state has not been snapshotted or pulled for {{ $value | humanizeDuration }}";
          description = "`systemctl status cluster-state-replicate.timer cluster-state-replicate.service` on the node.";
        })
        (rule {
          alert = "StateReplicationFailing";
          expr = "cluster_state_failed_apps > 0";
          for = "15m";
          severity = "warning";
          summary = "{{ $labels.instance }}: replicating {{ $value }} app(s)' state fails";
          description = "`journalctl -u cluster-state-replicate` on the node names each app and why.";
        })
        (rule {
          alert = "StateBackupStale";
          # One node backs an app's state up, and which one moves with the app.
          expr = "time() - max by (app) (cluster_state_backup_last_success_timestamp_seconds) > ${hours stateBackupStaleHours}";
          for = "10m";
          severity = "warning";
          summary = "{{ $labels.app }}: its state has not reached the state backup target for {{ $value | humanizeDuration }}";
          description = "`cluster-state-backup {{ $labels.app }}` on a node holding a replica (`cluster-state status`), and `journalctl -u cluster-state-backup` there. The nodes' own copies are unaffected.";
        })
        (rule {
          alert = "StateOrphaned";
          expr = "cluster_state_orphans > 0";
          for = "5m";
          severity = "warning";
          summary = "{{ $labels.instance }}: {{ $value }} copy(ies) of app state set aside";
          description = "The node ran an app, died or was cut off, and the app was started elsewhere from an earlier snapshot. What it wrote after that snapshot is only in the orphan: `cluster-state orphans` on the node, mount it to recover anything, then `cluster-state drop-orphan`.";
        })
      ]
      ++ map (
        app:
        rule {
          alert = "StateBackupNeverRan";
          labels.app = app;
          expr = ''absent(cluster_state_backup_last_success_timestamp_seconds{app="${app}"})'';
          for = "${toString stateBackupStaleHours}h";
          severity = "warning";
          summary = "${app}: its state has never reached the state backup target";
        }
      ) stateBackupApps;
    }
    {
      name = "nomad";
      rules = [
        # The fence (modules/nomad-bootstrap.nix) writes this on every run that got its
        # answers, and only then. It stops when the fence cannot read (a refused token:
        # its unit fails too) and when Nomad is not answering (fail-safe: it exits 0 and
        # fences nothing), and the second is the one nothing else sees. A node whose
        # fence never succeeded reads 0. `for`: at boot the fence first runs at 2 min,
        # and the file still holds the time from before the reboot.
        (rule {
          alert = "NomadFenceStale";
          expr = "time() - cluster_fence_last_success_timestamp_seconds > 600";
          for = "5m";
          severity = "critical";
          summary = "the Nomad fence on {{ $labels.instance }} has not completed a run for {{ $value | humanizeDuration }}";
          description = "An orphaned container there would keep running. `journalctl -u nomad-fence -u nomad-login@fence` on the node. A refused token (403 even after the fence's own fresh login): Nomad's ACL state may have been rebuilt, so `systemctl start 'nomad-login@*'` on every node once nomad-acl-init has run on the nomad-leader node.";
        })
        # Nomad's own gauges (command/agent/tls_metrics.go in 1.11), scraped from
        # /v1/metrics. An expired agent certificate is a full outage, not a warning: every
        # node goes `down` within about 90 s (tests/control-plane-failure.nix). The fix is
        # security.nomadTlsRotation (agent certificates) or a CA rollover (all of them).
        (rule {
          alert = "NomadTlsCertExpiring";
          expr = "nomad_agent_tls_cert_expiration_seconds < ${days 30}";
          severity = "critical";
          summary = "the Nomad agent certificate on {{ $labels.instance }} expires in {{ $value | humanizeDuration }}";
          description = "Bump topology.security.nomadTlsRotation and deploy: every agent certificate is reissued. When it expires, every node drops out of the cluster.";
        })
        (rule {
          alert = "NomadTlsCaExpiring";
          expr = "nomad_agent_tls_ca_expiration_seconds < ${days 90}";
          severity = "critical";
          summary = "the Nomad CA expires in {{ $value | humanizeDuration }}";
          description = "Move to a new CA with topology.security.nomadCaRollover, in stages (the library's docs, Upgrading a running cluster). Regenerating nomad-ca instead reissues every machine's certificate at once: a hard cut.";
        })
      ];
    }
    {
      # What a node says about its own boot (modules/boot-report.nix, boot_report.prom)
      # and the boot security audit every 5 minutes (modules/boot-security-core.nix,
      # boot_audit.prom). Nothing alerts on cluster_boot_tpm_refusals alone: a leg the TPM
      # refused is a leg the TPM did not open, which BootUnlockedByPassphrase and
      # UnlockTpmFailing already say.
      name = "boot";
      rules = [
        (rule {
          alert = "NodeRebooted";
          expr = "time() - node_boot_time_seconds < 1800";
          severity = "warning";
          summary = "{{ $labels.instance }} rebooted {{ $value | humanizeDuration }} ago";
          description = "Expected after `avc boot reboot`; otherwise find out why. The boot report says how it unlocked.";
        })
        # The prompt is reached on every boot, so the unlocked-device count is the signal
        # (design D18). One day: the alert says what the last boot was, then lets go.
        (rule {
          alert = "BootUnlockedByPassphrase";
          expr = "cluster_boot_unlock_passphrase == 1 and time() - cluster_boot_report_timestamp_seconds < ${days 1}";
          severity = "critical";
          summary = "{{ $labels.instance }}: the last boot was unlocked by a typed passphrase, not by the TPM";
          description = "If none of you typed it, someone else did. If one of you did, it was needed because the TPM refused (PCR 7 changed: firmware or Secure Boot keys) or a leg has no TPM binding: `cluster-boot-seal check` on the node, and the boot's journal (`journalctl -b -u 'systemd-cryptsetup@*'`).";
        })
        # A report from before this boot, or none 15 minutes in. Opted-out nodes write the
        # timestamp too, so this covers them.
        (rule {
          alert = "BootReportMissing";
          expr = "node_boot_time_seconds - cluster_boot_report_timestamp_seconds > 900 or (time() - node_boot_time_seconds > 900 unless cluster_boot_report_timestamp_seconds)";
          for = "5m";
          severity = "critical";
          summary = "{{ $labels.instance }} has not reported on its boot";
          description = "`systemctl status cluster-boot-report` on the node. Until it reports, nothing here says how the node unlocked.";
        })
        # Fails closed: a value of -1 (the EFI variable could not be read) fires too.
        (rule {
          alert = "SecureBootOff";
          expr = "cluster_boot_secure_boot_enabled != 1 or cluster_boot_setup_mode != 0";
          severity = "critical";
          summary = "{{ $labels.instance }} booted without Secure Boot enforcing";
          description = "Firmware reset or tampered with. The TPM cannot have unlocked this boot. Check the BIOS, then the docs' 'Who can do what, once sealed' (Recovery), its firmware rows.";
        })
        # A leg sealed to a PCR 7 that is not the one this boot has: the firmware's Secure
        # Boot state changed since the bind, and the TPM will not open that leg again. From
        # the boot audit, which works the PCR 7 policy out of the leg's own TPM slot, so it
        # is per leg and true from the minute it is: a planned change (Setup Mode, enroll,
        # bind) never has a sealed slot that disagrees, and a rebind clears it (the bind
        # reruns the audit). Not on how often PCR 7 moved: that paged for a day after every
        # install. A leg whose header the audit cannot read reports 0 too: nothing shows it
        # sealed to this PCR 7.
        # Silent on a leg that is not sealed (TpmBindingMissing, TpmBindingUnsealed) and on
        # a boot whose PCR 7 emergency mode burned (cluster_boot_pcr7_burned). A seal that
        # matches and still does not open, a cleared TPM, is UnlockTpmFailing's.
        (rule {
          alert = "Pcr7Changed";
          expr = "cluster_boot_seal_pcr7_match == 0";
          severity = "critical";
          summary = "{{ $labels.device }} on {{ $labels.instance }} is sealed to a PCR 7 this boot does not have";
          description = "Keys enrolled, cleared or added in firmware, or Secure Boot turned off, since the bind. The TPM will not open this leg until the change is explained and the node rebound: `avc boot bind <node> --replace --recovery-key`, the key because this slot no longer opens. The docs' 'Who can do what, once sealed' (Recovery) has each firmware change. If the firmware did not change, `cryptsetup luksDump {{ $labels.device }}`: the audit reports a header it cannot read this way too.";
        })
        # From the boot report: the TPM opened every expected leg. The unlock that really ran
        # is the producer, not a trial of the TPM slot in stage 2 (design D24).
        (rule {
          alert = "UnlockTpmFailing";
          expr = "cluster_unlock_tpm_ok == 0";
          for = "15m";
          severity = "critical";
          summary = "{{ $labels.instance }}: the TPM did not unlock every leg on the last boot";
          description = "The next reboot needs a human too. `cluster-boot-seal check` on the node; rebind with `avc boot bind <node> [--replace]` once the cause is known.";
        })
        (rule {
          alert = "RebootPendingTooLong";
          expr = "cluster_reboot_pending == 1";
          for = "14d";
          severity = "warning";
          summary = "{{ $labels.instance }} has run a closure it has not booted for two weeks";
          description = "A boot path change is unproven until the node reboots into it. `avc boot reboot <node>`, one node at a time.";
        })
        (rule {
          alert = "PoolVdevNotEncrypted";
          expr = "cluster_zpool_plain_vdevs > 0";
          severity = "critical";
          summary = "{{ $labels.instance }}: {{ $value }} vdev(s) of rpool are not on dm-crypt";
          description = "`zpool status -P rpool` and `dmsetup table`. Data written now is on a disk in plaintext.";
        })
        (rule {
          alert = "VolumeIdentityMissing";
          expr = "cluster_volume_identity_ok == 0";
          severity = "critical";
          summary = "{{ $labels.instance }}: the volume identity secret is missing or wrong";
          description = "The next boot halts at volume-identity-check, on every generation. `cluster-boot-seal identity`; the repair is the docs' 'Identity secret damaged' (Recovery).";
        })
        # A leg with no TPM binding holds the next boot at the prompt. A rebind in progress
        # is minutes, hence the `for`.
        (rule {
          alert = "TpmBindingMissing";
          expr = "cluster_boot_tpm_tokens == 0";
          for = "15m";
          severity = "critical";
          summary = "{{ $labels.device }} on {{ $labels.instance }} has no TPM binding";
          description = "The next reboot waits for a passphrase. `avc boot bind <node> --device {{ $labels.device }}`, or, if `cryptsetup luksDump {{ $labels.device }}` fails, the header is what is wrong.";
        })
        # The install's TPM slot is bound to no PCR, so the TPM gives the disk key to
        # whatever is booted on the machine: a rescue system, another disk. It is meant to
        # last from the install to `avc boot bind`, which is hours with the Secure Boot
        # enrolment between them, hence the `for`.
        (rule {
          alert = "TpmBindingUnsealed";
          expr = "cluster_boot_tpm_unsealed_tokens > 0";
          for = "6h";
          severity = "critical";
          summary = "{{ $labels.device }} on {{ $labels.instance }} has a TPM slot that is not sealed to PCR 7";
          description = "Anything booted on this machine can ask its TPM for the disk key. Finish the install: `avc boot enroll <node>`, reboot, `avc boot bind <node>` (docs, Installing a node).";
        })
        (rule {
          alert = "CoreDumpsNotOff";
          expr = "cluster_core_pattern_ok == 0";
          for = "15m";
          severity = "warning";
          summary = "{{ $labels.instance }}: kernel.core_pattern is not the pipe to false";
          description = "A crashing process can leave its memory on disk. `sysctl kernel.core_pattern`; modules/coredumps-off.nix sets it.";
        })
        (rule {
          alert = "BootSecurityOptedOut";
          expr = "cluster_boot_insecure_optout == 1";
          severity = "critical";
          summary = "{{ $labels.instance }} runs without boot security (insecurePlaintextBoot)";
          description = "Its disks are plaintext and it has no Secure Boot, and it holds the fleet's shared keys (JuiceFS volume key, S3, restic, backup target) beside the age key that decrypts them: one pulled drive reads every client's files and backups, whatever runs on it. Install it encrypted.";
        })
        (rule {
          alert = "EspNotMounted";
          expr = notOptedOut "cluster_esp_mounted == 0";
          for = "15m";
          severity = "warning";
          summary = "{{ $labels.esp }} is not mounted on {{ $labels.instance }}";
          description = "Generations installed now miss that ESP, so the disk behind it would boot an old one. A dead disk: replace it. Otherwise `mount {{ $labels.esp }}` and reinstall the bootloader.";
        })
        (rule {
          alert = "WatchdogDeviceMissing";
          expr = notOptedOut "cluster_watchdog_device == 0";
          for = "1h";
          severity = "warning";
          summary = "{{ $labels.instance }} has no hardware watchdog";
          description = "A hung kernel will not reset itself. Check the board's watchdog driver (systemd's RuntimeWatchdogSec needs /dev/watchdog0).";
        })
        (rule {
          alert = "IommuDisabled";
          expr = notOptedOut "cluster_iommu_groups == 0";
          for = "1h";
          severity = "warning";
          summary = "{{ $labels.instance }} has no IOMMU groups";
          description = "DMA from a device is not confined. Enable VT-d / AMD-Vi in firmware.";
        })
      ];
    }
    {
      # The pull loop (lib/cluster-upgrade.nix, deploy.prom). Each tick rewrites the file,
      # so a metric missing from the last write is absent, not 0, and these resolve.
      name = "deploy";
      rules = [
        (rule {
          alert = "DeployActivationFailing";
          expr = "cluster_deploy_activation_failed == 1";
          for = "15m";
          severity = "critical";
          summary = "{{ $labels.instance }} cannot activate the deployed closure";
          description = "`journalctl -u cluster-upgrade` on the node. Three attempts per closure, then it waits for a new commit; `avc deploy retry <node>` once fixed.";
        })
        (rule {
          alert = "DeployBlockedByBootContract";
          expr = "cluster_deploy_contract_blocked == 1";
          severity = "critical";
          summary = "{{ $labels.instance }} refuses a closure that changes what an unlock depends on";
          description = "`journalctl -u cluster-upgrade` names the fields. If intended, approve the closure on the node in /run/cluster-upgrade.approve.";
        })
        (rule {
          alert = "DeployRollbackHeld";
          expr = "cluster_deploy_rollback_held == 1";
          severity = "warning";
          summary = "{{ $labels.instance }} holds back a closure on its rollback denylist";
          description = "After `avc boot rollback`, or a boot into an older generation. `avc boot unrollback <node> <closure>` once a fixed closure is deployed.";
        })
        # The staged rollout (design D22). Waiting is the design working: every node but
        # the canary holds a new boot stack until the canary has rebooted into it. A day of
        # it means nobody has, and meanwhile these nodes take no deploy at all.
        (rule {
          alert = "DeployWaitingForCanary";
          expr = "cluster_deploy_canary_wait == 1";
          for = "1d";
          severity = "warning";
          summary = "{{ $labels.instance }} has waited a day for the canary to boot a new boot stack";
          description = "A nixpkgs, kernel, Lanzaboote, agenix or library bump is held back until the canary node reboots into it and unlocks from the TPM. `avc boot reboot <canary>`, and watch it. If the canary cannot be rebooted, list the closure in /run/cluster-upgrade.skip-canary on each node instead.";
        })
        (rule {
          alert = "CanaryBootUnproven";
          expr = "cluster_deploy_canary_unproven == 1";
          for = "15m";
          severity = "warning";
          summary = "{{ $labels.instance }}, the canary, booted without a clean TPM unlock, so it vouches for nothing";
          description = "Its boot stack is not published and the other nodes keep waiting. `journalctl -u cluster-deploy-canary-publish` names the reason; fix the unlock (UnlockTpmFailing) and reboot the canary again.";
        })
      ];
    }
    {
      # Client data where it must not be (WS14's canary scan) and a JuiceFS volume
      # without its key (modules/storage-juicefs.nix).
      name = "leak";
      rules = [
        (rule {
          alert = "CanaryFound";
          expr = "cluster_canary_hits > 0";
          severity = "critical";
          summary = "the canary turned up in {{ $labels.path_class }} on {{ $labels.instance }}";
          description = "Client data reaches that place in plaintext. Find the writer before anything else is written there.";
        })
        (rule {
          alert = "CanaryScanStale";
          expr = "time() - cluster_canary_last_run_timestamp_seconds > ${days 8}";
          for = "1h";
          severity = "warning";
          summary = "the canary scan on {{ $labels.instance }} has not run for {{ $value | humanizeDuration }}";
          description = "A scan that does not run finds nothing. `systemctl status cluster-canary-scan`.";
        })
        (rule {
          alert = "JuiceFSVolumeNotEncrypted";
          expr = "cluster_jfs_encrypted == 0";
          severity = "critical";
          summary = "{{ $labels.instance }} refused a JuiceFS volume that is not encrypted";
          description = "juicefs-mount found no key in the volume's settings and did not mount it. Nothing is written in plaintext, but nothing is written at all.";
        })
      ];
    }
    {
      # A node's own secrets (modules/secrets.nix, cluster_secrets.prom). agenix carries
      # on when a file does not decrypt, so the node looks well and what reads the file
      # finds nothing.
      name = "secrets";
      rules = [
        (rule {
          alert = "SecretsMissing";
          expr = "cluster_secrets_missing > 0";
          # The check runs every minute: two in a row, so not the moment of a switch.
          for = "2m";
          severity = "critical";
          summary = "{{ $labels.instance }} is missing {{ $value }} of the secrets it was given";
          description = "They did not decrypt at activation: the files in its closure are not encrypted to the identity its TPM holds, or the TPM is not the one they were rekeyed for. `journalctl -u cluster-secrets-watch` on the node names each, and `journalctl -b | grep 'age: error'` says why. A boot that began this way did not start Nomad. `agenix rekey`, commit, and the node's next switch decrypts again; then `systemctl start default.target`.";
        })
      ];
    }
    {
      # A node's read access to the site's GitHub repositories (modules/github-access.nix,
      # cluster_github_token.prom): tokens of an hour, from the cluster-ci Worker, asked
      # for every ten minutes and before each pull. The Worker hands out nothing with
      # under half an hour left, so twenty minutes without an answer, held for five, is
      # still inside the life of the tokens the node holds: the alert comes before the
      # pull loop stops being able to read a private repository, not after. Only nodes
      # of a site with `ci.url` write the metric. 0 is a node that has had no answer
      # since it booted.
      name = "github";
      rules = [
        (rule {
          alert = "GitHubTokenStale";
          expr = "time() - cluster_github_token_last_success_timestamp_seconds > 1200";
          for = "5m";
          severity = "warning";
          summary = "{{ $labels.instance }} has had no GitHub tokens from the cluster-ci Worker for {{ $value | humanizeDuration }}";
          description = "The tokens it holds last an hour from when they were made, and then its pull loop and its previews can read public repositories only. `journalctl -u cluster-github-token` on the node says what the Worker answered: 401 is its `ci/token` missing from the Worker's AGENT_TOKENS (`avc ci tokens`), 502 is the Worker's own trouble with GitHub or its SITE_FLAKE, and no answer is the Worker or the node's way out. Docs: Previews and continuous deployment.";
        })
      ];
    }
    {
      # The off-host audit trail's sender (modules/audit-ship-core.nix, audit.prom). A
      # trail that stopped arriving looks exactly like a quiet cluster from the Worker.
      name = "audit";
      rules = [
        (rule {
          alert = "AuditDeliveryStale";
          expr = "time() - cluster_audit_spool_oldest_timestamp_seconds > ${hours 1}";
          for = "15m";
          severity = "warning";
          summary = "{{ $labels.instance }} has held audit events for {{ $value | humanizeDuration }}";
          description = "The Worker's /event is unreachable or refusing this node's token. `journalctl -u cluster-audit-send`; events wait in /var/lib/cluster-audit/spool and are not lost.";
        })
        # The producers (journal, nomad_acl, send) each rewrite a heartbeat while they
        # work. They restart for ever and never reach "failed", and the two rules above see
        # only what reached the spool: a follower that cannot read sends nothing at all.
        (rule {
          alert = "AuditProducerStale";
          expr = "time() - cluster_audit_producer_heartbeat_timestamp_seconds > 900";
          for = "5m";
          severity = "warning";
          summary = "the audit producer {{ $labels.producer }} on {{ $labels.instance }} has not worked for {{ $value | humanizeDuration }}";
          description = "SSH logins, deploys or Nomad ACL changes are not reaching the off-host trail. `journalctl -u 'cluster-audit-*'` on the node.";
        })
        (rule {
          alert = "AuditNomadStreamRefused";
          expr = "cluster_audit_nomad_stream_status != 200";
          for = "15m";
          severity = "warning";
          summary = "Nomad's ACL event stream answers {{ $value }} to the audit follower on {{ $labels.instance }}";
          description = "0 is no answer (TLS or network), 403 a management token that changed. ACL changes are not in the off-host trail until it reads 200.";
        })
        (rule {
          alert = "AuditEventRejected";
          expr = "cluster_audit_rejected_files > 0";
          severity = "warning";
          summary = "the Worker refused {{ $value }} audit event(s) from {{ $labels.instance }}";
          description = "A shape the Worker's allowlist does not take (HTTP 400, 413 or 422): node and Worker disagree. The events are in /var/lib/cluster-audit/rejected; delete them once read.";
        })
      ];
    }
    {
      name = "availability";
      rules = [
        (rule {
          alert = "NodeDown";
          expr = ''up{job="nixos-hosts"} == 0'';
          for = "3m";
          severity = "critical";
          summary = "{{ $labels.instance }} is not reporting metrics";
        })
        (rule {
          alert = "AppDown";
          expr = ''probe_success{job="apps"} == 0'';
          for = "5m";
          severity = "critical";
          summary = "{{ $labels.app }} is unreachable at {{ $labels.instance }}";
          description = "Probed from every node through Cloudflare: tunnel, nginx and app all have to work.";
        })
        (rule {
          alert = "BackupTargetDown";
          expr = ''probe_success{job="backup-target"} == 0'';
          for = "30m";
          severity = "warning";
          summary = "backup target {{ $labels.instance }} is unreachable";
        })
      ];
    }
    {
      # The nodes' binary cache (modules/kinds/niks3.nix, `nodeCache`). Warnings both: the cache is an
      # optimisation, and a cluster without it builds what it would have fetched.
      name = "cache";
      rules = [
        (rule {
          alert = "CacheDown";
          # Every node probes it through its own HAProxy; one that reaches it is enough
          # to say it is up.
          expr = "max(cluster_cache_up) == 0";
          for = "30m";
          severity = "warning";
          summary = "the binary cache answers no node";
          description = "Deploys build everything themselves meanwhile. `avc app status` for the cache app; in its container, `journalctl -u 'niks3-*' -u nginx`.";
        })
        (rule {
          alert = "CachePushStale";
          # A node pushes its system after every switch and once a day. 0 is a node
          # that has never pushed.
          expr = "time() - cluster_cache_push_last_success_timestamp_seconds > ${days 3}";
          for = "1h";
          severity = "warning";
          summary = "{{ $labels.instance }} has pushed nothing to the binary cache for {{ $value | humanizeDuration }}";
          description = "`cluster-cache-push` on the node says why (it never fails, it reports). The other nodes build what this one could have given them.";
        })
      ];
    }
    {
      # The vRack and the control mesh (modules/mesh-control-core.nix).
      name = "network";
      rules = [
        # vrack-mtu-probe pings every installed peer, on each VLAN and on the mesh, at
        # the configured MTU with don't-fragment, every 5 minutes. 0 means a small ping
        # answered and the full-size one didn't: frames above some size vanish on that
        # path (D25). Everything still looks up, and transfers hang; TCP only gets
        # through by probing down (tcp_mtu_probing). A peer that answers nothing gets
        # no sample at all, which is NodeDown's alert, not this one. `for`: two probe
        # runs, so one lost ping train does not page.
        (rule {
          alert = "VrackJumboBroken";
          expr = "cluster_vrack_mtu_ok == 0";
          for = "10m";
          severity = "critical";
          summary = "{{ $labels.instance }} to {{ $labels.peer }} on {{ $labels.vlan }}: full-size frames are lost, small ones pass";
          description = "The path is not carrying the MTU the topology sets for it. Check `ping -M do -s <mtu - 28> <peer>` both ways; if the provider does not carry jumbo frames there, set vlans.*.mtu = 1500 (the mesh follows to 1420).";
        })
      ];
    }
    {
      name = "storage";
      rules = [
        (rule {
          alert = "ZfsPoolUnhealthy";
          expr = ''node_zfs_zpool_state{state!="online"} > 0'';
          for = "1m";
          severity = "critical";
          summary = "ZFS pool {{ $labels.zpool }} is {{ $labels.state }} on {{ $labels.instance }}";
        })
        (rule {
          alert = "FilesystemFull";
          expr = ''node_filesystem_avail_bytes{fstype=~"zfs|ext4|xfs|vfat"} / node_filesystem_size_bytes < 0.05'';
          for = "5m";
          severity = "critical";
          summary = "{{ $labels.mountpoint }} on {{ $labels.instance }} is {{ $value | humanizePercentage }} free";
        })
        (rule {
          alert = "FilesystemFilling";
          expr = ''node_filesystem_avail_bytes{fstype=~"zfs|ext4|xfs|vfat"} / node_filesystem_size_bytes < 0.15'';
          for = "30m";
          severity = "warning";
          summary = "{{ $labels.mountpoint }} on {{ $labels.instance }} is {{ $value | humanizePercentage }} free";
        })
        (rule {
          alert = "DiskUnhealthy";
          expr = "smartctl_device_smart_status == 0";
          for = "5m";
          severity = "critical";
          summary = "{{ $labels.device }} on {{ $labels.instance }} fails its SMART health check";
        })
        (rule {
          alert = "JuiceFSUnwritable";
          expr = "cluster_jfs_probe_success == 0";
          for = "10m";
          severity = "critical";
          summary = "/mnt/jfs is not writable on {{ $labels.instance }}";
        })
        (rule {
          alert = "JuiceFSProbeStale";
          expr = "time() - cluster_jfs_probe_timestamp_seconds > 1800";
          for = "10m";
          severity = "warning";
          summary = "the JuiceFS probe on {{ $labels.instance }} has not run for {{ $value | humanizeDuration }}";
          description = "Usually means the mount is hung: the probe itself times out.";
        })
        (rule {
          alert = "JuiceFSMetaDumpStale";
          expr = "time() - cluster_jfs_meta_dump_newest_timestamp_seconds > ${hours 3}";
          for = "10m";
          severity = "warning";
          summary = "newest JuiceFS metadata dump is {{ $value | humanizeDuration }} old";
          description = "A cluster that lost every copy of the metadata database restores from the newest dump; older means more lost. On a volume that has never written one, the age counts from when the bucket was first seen without it.";
        })
      ];
    }
    {
      # The metadata database (modules/storage-juicefs-pg.nix): each node's Patroni,
      # scraped by every node.
      name = "jfs-meta";
      rules = [
        (rule {
          alert = "JuiceFSMetaNoPrimary";
          # `or vector(0)`: with every member unreachable there is no series to sum.
          expr = ''(sum(patroni_primary{job="patroni"}) or vector(0)) < 1'';
          # A failover takes under a minute.
          for = "3m";
          severity = "critical";
          summary = "the JuiceFS metadata database has no primary";
          description = "Every /mnt/jfs is stalled. `patronictl list` on any node; etcd without a quorum gives exactly this.";
        })
        (rule {
          alert = "JuiceFSMetaMemberDown";
          expr = ''up{job="patroni"} == 0 or patroni_postgres_running{job="patroni"} == 0'';
          for = "15m";
          severity = "warning";
          summary = "the JuiceFS metadata database's member on {{ $labels.instance }} is down";
          description = "The others carry on. With one member left, a commit waits for nobody else and that node's loss is the database's.";
        })
        (rule {
          alert = "JuiceFSMetaReplicaNotStreaming";
          expr = ''patroni_replica{job="patroni"} == 1 and on (instance) patroni_postgres_streaming{job="patroni"} == 0'';
          for = "15m";
          severity = "warning";
          summary = "the JuiceFS metadata replica on {{ $labels.instance }} is not following the primary";
          description = "It can't be promoted while it is behind. Its journal (patroni.service) says why; `patronictl reinit jfs-meta <node>` copies it afresh.";
        })
      ];
    }
    {
      # From cluster-samba-dc-health (modules/kinds/samba-dc.nix), every 15 minutes.
      name = "samba-dc";
      rules = [
        (rule {
          alert = "SambaDCDown";
          # Every node reports every DC, and all but the one running it say 0.
          expr = "max by (app) (cluster_samba_dc_up) == 0";
          # A first start provisions the domain, which takes a minute or two.
          for = "20m";
          severity = "critical";
          summary = "{{ $labels.app }}: the Samba DC is not answering (no KDC or LDAP server)";
          description = "`nixos-container run {{ $labels.app }} -- journalctl -u samba-dc -u samba-dc-provision`; Kerberos and LDAP are down for every client.";
        })
        (rule {
          alert = "AuthentikDown";
          expr = "max by (app) (cluster_samba_dc_authentik_up) == 0";
          # A first start runs authentik's migrations, which take several minutes.
          for = "20m";
          severity = "critical";
          summary = "{{ $labels.app }}: authentik is not ready";
          description = "`nixos-container run {{ $labels.app }} -- journalctl -u authentik -u authentik-worker -u authentik-migrate`; no app can sign its users in.";
        })
        (rule {
          alert = "SambaDCHealthStale";
          expr = "time() - max by (app) (cluster_samba_dc_health_last_run_timestamp_seconds) > ${hours 1}";
          for = "15m";
          severity = "warning";
          summary = "{{ $labels.app }}: the Samba DC health check has not run for {{ $value | humanizeDuration }}";
        })
      ]
      # absent() needs a literal selector, hence one rule per app.
      ++ map (
        app:
        rule {
          alert = "SambaDCHealthNeverRan";
          labels.app = app;
          expr = ''absent(cluster_samba_dc_health_last_run_timestamp_seconds{app="${app}"})'';
          for = "1h";
          severity = "warning";
          summary = "${app}: the Samba DC health check has never reported";
        }
      ) sambaDcApps;
    }
    {
      # From each app's browser tests (modules/app-e2e.nix): the node the app runs
      # on alone reports it. One rule per app, as each has its own schedule.
      name = "e2e";
      rules = lib.concatMap (e: [
        (rule {
          alert = "E2EFailing";
          labels.app = e.app;
          # 0 until the next run passes: `for` a little over one interval is two
          # failed runs in a row.
          expr = ''cluster_e2e_last_run_success{app="${e.app}"} == 0'';
          for = e.failingFor;
          severity = "critical";
          summary = "${e.app}: its production browser tests fail";
          description = "`nixos-container run ${e.app} -- journalctl -u e2e-${e.app}` says which test and why; the report and traces are in the container under /var/lib/e2e/${e.app}/runs/latest-failure (`cluster-e2e-report ${e.app}`).";
        })
        (rule {
          alert = "E2EStale";
          labels.app = e.app;
          expr = ''time() - max(cluster_e2e_last_run_timestamp_seconds{app="${e.app}"}) > ${toString e.staleAfter}'';
          for = "10m";
          severity = "warning";
          summary = "${e.app}: its browser tests have not reported for {{ $value | humanizeDuration }}";
          description = "`nixos-container run ${e.app} -- systemctl status e2e-${e.app}.timer e2e-${e.app}`; a run that cannot start reports nothing.";
        })
        (rule {
          alert = "E2ENeverRan";
          labels.app = e.app;
          expr = ''absent(cluster_e2e_last_run_timestamp_seconds{app="${e.app}"})'';
          for = "${toString (e.staleAfter / 60)}m";
          severity = "warning";
          summary = "${e.app}: its browser tests have never reported";
        })
      ]) e2eApps;
    }
    {
      # The log pipeline (modules/logging.nix -> modules/logging-server.nix).
      # The Loki ruler's own alerts (lib/log-alert-rules.nix) go quiet when
      # this breaks, so these are what notice.
      name = "logs";
      rules = [
        (rule {
          alert = "LokiDown";
          expr = ''up{job="loki"} == 0'';
          for = "5m";
          severity = "warning";
          summary = "Loki on {{ $labels.instance }} is down: its copy of the logs is falling behind";
          description = "The other nodes' Lokis have every line. This one's own node resumes from its journal cursor; the others hold 512 MiB for it each, and what is past that is a gap in this copy. `journalctl -u loki` on the node.";
        })
        (rule {
          alert = "LogShipperDown";
          expr = ''up{job="vector"} == 0'';
          for = "10m";
          severity = "warning";
          summary = "the log shipper on {{ $labels.instance }} is down";
          description = "`journalctl -u vector` on the node.";
        })
        (rule {
          alert = "LogShippingFailing";
          expr = ''sum by (instance) (rate(vector_component_errors_total{component_id=~"loki-.*"}[10m])) > 0'';
          for = "15m";
          severity = "warning";
          summary = "{{ $labels.instance }} has been failing to push logs to a Loki for 15m";
          description = "`journalctl -u vector` on the node says which; usually a Loki rejecting (limits, clock skew) or a node that is down, which NodeDown says too.";
        })
      ];
    }
    {
      name = "meta";
      rules = [
        # Always firing, by design: proof that Prometheus -> Alertmanager ->
        # bridge is alive. An off-cluster dead-man watches for it to STOP.
        (rule {
          alert = "Watchdog";
          expr = "vector(1)";
          severity = "none";
          summary = "alerting pipeline heartbeat";
        })
      ];
    }
  ];
}
