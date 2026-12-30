"""Verify sibling startup and transition transient-error recovery contracts
across heal, replication, scanner, audit, KMS, and pool cutover fencing.

Every verifier in this module checks the same systemic anti-pattern identified
in rustfs/rustfs#10949: a one-shot startup or transition storage/RPC read error
must never latch a permanent silent degradation while /health/ready stays 200 OK.
"""

try:
    from .heal_probe import require
except ImportError:
    from heal_probe import require


def verify_mrf_guarded_manifest_unknown_recovery(events, summary_samples, deferred_cas_outcomes):
    """Bug 1: Guarded management action hitting ManifestOutcomeUnknown must fail closed,
    recover under the same PID by rotating checkpointOwner, and fence delayed CAS."""
    require(
        isinstance(summary_samples, list) and len(summary_samples) >= 3,
        "guarded ManifestOutcomeUnknown check requires initial, failed-closed, and recovered samples",
    )
    initial, failed_closed, recovered = summary_samples[0], summary_samples[1], summary_samples[-1]
    require(
        type(initial.get("pid")) is int
        and initial["pid"] > 0
        and initial["pid"] == failed_closed.get("pid") == recovered.get("pid"),
        "guarded MRF recovery required a process restart instead of in-place backoff retry",
    )
    require(initial.get("checkpointReadable") is True, "baseline MRF checkpoint was not readable")
    require(
        failed_closed.get("checkpointReadable") is False,
        "guarded ManifestOutcomeUnknown did not fail closed immediately",
    )
    require(
        recovered.get("checkpointReadable") is True,
        "NOT_OBSERVED: MRF stayed permanently unreadable after guarded ManifestOutcomeUnknown",
    )
    require(
        initial.get("checkpointOwner")
        and recovered.get("checkpointOwner")
        and initial["checkpointOwner"] != recovered["checkpointOwner"],
        "guarded recovery did not rotate checkpointOwner to fence delayed manifest CAS",
    )
    require(
        isinstance(deferred_cas_outcomes, list) and len(deferred_cas_outcomes) >= 1,
        "missing delayed manifest CAS fence observations",
    )
    require(
        all(outcome != "updated" for outcome in deferred_cas_outcomes),
        "delayed manifest CAS succeeded after guarded recovery (fence broken)",
    )
    unknown_events = [
        row
        for row in events
        if row.get("target") == "rustfs::heal::mrf"
        and row.get("state") == "guarded_publication_unknown"
    ]
    require(unknown_events, "missing guarded_publication_unknown log evidence")
    return {
        "sameProcessPid": initial["pid"],
        "rotatedOwner": True,
        "fencedDeferredCasCount": len(deferred_cas_outcomes),
    }


def verify_root_heal_startup_recovery(events, task_observations, pid_samples):
    """Bug 3: Transient startup replay_root_heals error must retry in the background
    and restore durable admin root heals without restarting HealManager."""
    require(
        isinstance(pid_samples, list) and len(pid_samples) >= 2
        and type(pid_samples[0]) is int and pid_samples[0] > 0
        and len(set(pid_samples)) == 1,
        "root heal recovery required a process restart instead of background retry",
    )
    deferred = [row for row in events if row.get("state") == "root_recovery_deferred"]
    recovered = [row for row in events if row.get("state") == "root_recovery_recovered"]
    require(deferred, "missing root_recovery_deferred startup event")
    require(recovered, "NOT_OBSERVED: root heal startup recovery never retried and recovered")
    require(
        isinstance(task_observations, list)
        and any(obs.get("status") in ("pending", "running", "completed") for obs in task_observations),
        "durable root heal task was never restored into HealManager",
    )
    return {
        "sameProcessPid": pid_samples[0],
        "deferredEvents": len(deferred),
        "recoveredEvents": len(recovered),
    }


def verify_replication_startup_resync_and_force_delete(
    reconcile_events,
    resync_bucket_states,
    force_delete_events,
    remote_orphan_present,
):
    """Bugs 4A, 4B, 5: Per-bucket resync reconcile isolation + transient lock/read retry
    + durable force-delete retry."""
    require(
        isinstance(resync_bucket_states, dict) and len(resync_bucket_states) >= 2,
        "expected both healthy and transiently failing buckets in resync verification",
    )
    for bucket, state in resync_bucket_states.items():
        require(
            state.get("recovered") is True,
            f"NOT_OBSERVED: bucket {bucket!r} resync state remained unrecovered after transient error",
        )
    require(
        any(row.get("recovered") is True or row.get("result") == "ok" for row in reconcile_events),
        "startup bucket resync reconcile did not report eventual recovery",
    )
    require(
        any(row.get("replayed", 0) >= 1 for row in force_delete_events),
        "NOT_OBSERVED: durable force-delete intents were abandoned after transient startup read error",
    )
    require(
        remote_orphan_present is False,
        "remote orphan object remained after force-delete recovery",
    )
    return {
        "recoveredBuckets": len(resync_bucket_states),
        "forceDeleteReplayed": sum(row.get("replayed", 0) for row in force_delete_events),
    }


def verify_scanner_dirty_journal_and_cleanup_pending(
    journal_events,
    recovered_journal_record,
    scanner_status_samples,
    cleanup_marker_present_after_startup,
):
    """Bugs 6, 7A, 7B: Dirty usage journal must never clobber disk with replay=null on
    transient read error; enabled scanner startup must resume cleanup-pending markers."""
    require(
        any(row.get("state") == "read_failed_deferred" for row in journal_events),
        "missing deferred dirty-journal startup read failure event",
    )
    require(
        any(row.get("state") == "replay_recovered" for row in journal_events),
        "NOT_OBSERVED: dirty usage journal stayed permanently invalidated after transient read failure",
    )
    require(
        isinstance(recovered_journal_record, dict)
        and recovered_journal_record.get("replay") is not None,
        "dirty usage journal was overwritten with replay=null instead of preserving persisted buckets",
    )
    entries = recovered_journal_record["replay"].get("entries", [])
    buckets = {entry.get("bucket") for entry in entries}
    require(
        len(buckets) >= 2,
        "recovered dirty usage journal did not preserve persisted buckets merged with live mutations",
    )
    require(
        isinstance(scanner_status_samples, list) and len(scanner_status_samples) >= 1,
        "missing scanner recovery status samples",
    )
    final_status = scanner_status_samples[-1]
    require(
        final_status.get("state") != "cleanup-pending",
        "NOT_OBSERVED: enabled scanner remained permanently Blocked in cleanup-pending after restart",
    )
    require(
        cleanup_marker_present_after_startup is False,
        "cleanup-pending marker was not cleared by enabled scanner startup resume",
    )
    return {
        "preservedDirtyBuckets": sorted(b for b in buckets if isinstance(b, str)),
        "finalScannerState": final_status.get("state"),
    }


def verify_audit_kms_and_cutover_fence_recovery(
    audit_events,
    kms_events,
    cutover_probe,
):
    """Bugs 8A, 8B, 9A, 9B: Audit & KMS must recover after transient startup errors;
    pool maintenance read failure at startup must fail-closed S3 writes via cutover fence."""
    require(
        any(row.get("state") == "start_failed" for row in audit_events)
        and any(row.get("state") == "recovered" for row in audit_events),
        "NOT_OBSERVED: audit runtime did not recover after transient startup failure",
    )
    require(
        any(row.get("state") in ("load_failed", "persisted_config_failed") for row in kms_events)
        and any(row.get("state") == "persisted_config_recovered" for row in kms_events),
        "NOT_OBSERVED: persisted KMS runtime did not recover after transient startup failure",
    )
    require(
        isinstance(cutover_probe, dict),
        "missing pool cutover fence probe observations",
    )
    require(
        cutover_probe.get("fenceArmedDuringTransientReadError") is True,
        "pool maintenance transient read error left cutover_write_fence=false (split-brain risk)",
    )
    require(
        cutover_probe.get("crossGenerationWriteBlocked") is True,
        "S3 write succeeded while startup pool maintenance cutover state was unreadable",
    )
    require(
        cutover_probe.get("recoveredFenceMatchesPendingCommit") is True,
        "cutover_write_fence did not converge to persisted pending_commit state after read recovered",
    )
    return {
        "auditRecovered": True,
        "kmsRecovered": True,
        "cutoverFenceFailClosedVerified": True,
    }
