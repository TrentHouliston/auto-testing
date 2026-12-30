"""F07: distinguish retryable startup reads from an uncertain live MRF publication."""

try:
    from .heal_probe import require
except ImportError:
    from heal_probe import require


def verify_guarded_publication_halt(events, summary_samples, admission_attempts):
    """Check one node from a healthy checkpoint through a delayed manifest commit.

    The collector pairs each summary with rustfs_heal_mrf_replay_retry_total
    by result. The last probe follows storage recovery and a retry wakeup.
    """
    require(len(summary_samples) >= 3, "missing baseline, halted or late-commit sample")
    baseline = summary_samples[0]
    pid = baseline.get("pid")
    sequence = baseline.get("checkpointSequence")
    owner = baseline.get("checkpointOwner")
    require(
        type(pid) is int and pid > 0 and baseline.get("checkpointReadable") is True
        and type(sequence) is int and sequence > 0 and isinstance(owner, str) and owner,
        "guarded action requires a readable committed checkpoint",
    )
    halted = False
    for row in events:
        if row.get("target") != "rustfs::heal::mrf":
            continue
        if (
            row.get("state") == "guarded_publication_unknown" and row.get("owner") == owner
            and type(row.get("sequence")) is int and row["sequence"] > sequence
        ):
            halted = True
        if halted:
            require(
                row.get("state") not in ("retry_failed", "recovered")
                and row.get("message") not in (
                    "MRF committed replay checkpoint retry failed",
                    "MRF committed replay checkpoint recovered after startup retry",
                ),
                "startup replay restarted after an uncertain guarded publication",
            )
    require(halted, "missing guarded_publication_unknown for the checkpoint owner")
    require(
        summary_samples[-1].get("observedAfterLateCommitWakeup") is True,
        "missing checkpoint sample after late manifest commit and retry wakeup",
    )
    for sample in summary_samples:
        counts = sample.get("replayRetryTotal")
        require(
            isinstance(counts, dict)
            and all(type(counts.get(k)) is int and counts[k] >= 0 for k in ("failed", "recovered"))
            and counts == baseline["replayRetryTotal"],
            "missing or changed MRF replay retry counters",
        )
    for sample in summary_samples[1:]:
        require(
            sample.get("pid") == pid and sample.get("checkpointReadable") is False
            and sample.get("checkpointOwner") == owner and sample.get("checkpointSequence") == sequence,
            "guarded halt must preserve the process and last checkpoint without resuming replay",
        )
    require(
        len(admission_attempts) >= 2
        and admission_attempts[0].get("duringFault") is True
        and admission_attempts[-1].get("duringFault") is False
        and admission_attempts[-1].get("lateManifestCommitted") is True
        and all(a.get("accepted") is False and a.get("error") == "Persistence" for a in admission_attempts),
        "durable admission must remain blocked before and after the late manifest commit",
    )
    return {"sameProcessPid": pid, "checkpointSequence": sequence, "replayRestarted": False}


def verify_transient_startup_checkpoint_recovery(
    events,
    summary_samples,
    admission_attempts,
    prior_obligations,
    recovered_obligations,
):
    """Validate that a transient startup MRF checkpoint inspection error fails closed
    and recovers under the same process PID without losing prior obligations."""
    require(
        isinstance(summary_samples, list) and len(summary_samples) >= 2,
        "MRF startup retry verification requires pre-recovery and post-recovery summary samples",
    )
    initial, recovered = summary_samples[0], summary_samples[-1]
    require(
        type(initial.get("pid")) is int
        and initial["pid"] > 0
        and initial.get("pid") == recovered.get("pid"),
        "MRF startup checkpoint recovery required a process restart instead of live backoff retry (#10949)",
    )
    require(
        initial.get("checkpointReadable") is False,
        "transient startup MRF checkpoint fault did not fail closed at boot",
    )
    require(
        recovered.get("checkpointReadable") is True,
        "NOT_OBSERVED: MRF checkpoint remained permanently unreadable after storage recovered (#10949)",
    )

    node_events = [row for row in events if row.get("target") == "rustfs::heal::mrf"]
    require(
        not any(row.get("state") == "guarded_publication_unknown" for row in node_events),
        "a guarded publication halt is not a transient startup read failure",
    )
    initial_warnings = [
        row
        for row in node_events
        if row.get("message") == "MRF committed replay checkpoint could not be inspected"
        and isinstance(row.get("error"), str)
    ]
    require(initial_warnings, "missing initial MRF startup checkpoint inspection warning")
    require(
        not any(
            any(word in row["error"].lower() for word in ("corrupt", "integrity"))
            for row in initial_warnings
        ),
        "permanent MRF CRC/integrity corruption must never auto-recover as a transient storage error",
    )
    recovery_events = [
        row
        for row in node_events
        if row.get("message") == "MRF committed replay checkpoint recovered after startup retry"
    ]
    require(recovery_events, "NOT_OBSERVED: missing MRF startup replay retry recovery log event")

    require(
        isinstance(admission_attempts, list) and len(admission_attempts) >= 2,
        "MRF startup retry verification requires admission probes before and after recovery",
    )
    during_fault, after_recovery = admission_attempts[0], admission_attempts[-1]
    require(
        during_fault.get("duringFault") is True and during_fault.get("accepted") is False,
        "durable partial-write admission falsely succeeded while MRF checkpoint was unreadable",
    )
    require(
        after_recovery.get("duringFault") is False and after_recovery.get("accepted") is True,
        "durable partial-write admission remained disabled after MRF checkpoint storage recovered (#10949)",
    )

    prior_ids = {
        (item["bucket"], item["key"], item.get("versionId"), item.get("bucketIncarnationId"))
        for item in prior_obligations
    }
    recovered_ids = {
        (item["bucket"], item["key"], item.get("versionId"), item.get("bucketIncarnationId"))
        for item in recovered_obligations
    }
    require(
        prior_ids and prior_ids.issubset(recovered_ids),
        "prior committed or legacy MRF obligations were lost across transient startup read failure",
    )
    require(
        len(recovered_ids) > len(prior_ids),
        "post-recovery durable partial-write obligation was not persisted in recovered MRF set",
    )
    return {
        "sameProcessPid": initial["pid"],
        "recoveredWithoutRestart": True,
        "priorObligationsRetained": len(prior_ids),
        "totalObligationsAfterRecovery": len(recovered_ids),
        "retryRecoveryEvents": len(recovery_events),
    }
