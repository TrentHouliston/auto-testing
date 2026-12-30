"""Run exact candidate-native regressions and validate assertion milestones."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import time

from .client import ProbeError, integer, run_command, sha256
from .contracts import assertion_id


NATIVE_ASSERTION_TESTS = {
    "USAGE-11-A03": "data_usage::tests::persisted_bucket_usage_rejects_stale_bucket_incarnation",
    "USAGE-11-A04": "prefix_usage::tests::bucket_prefix_usage_reads_live_disk_incarnation_and_fails_closed",
    "USAGE-11-A05": "data_usage::tests::companion_projection::post_baseline_observation_only_companion_retains_certified_buckets_and_full_source_observations",
}

NATIVE_TEST_BINDINGS = {
    "USAGE-24": {
        "crate": "rustfs-scanner",
        "test": "scanner_io::tests::checkpoint_owner::local_worker_checkpoint_retry_bucket_requeues_and_converges",
        "assertions": ("USAGE-24-A01",),
    },
    "USAGE-25": {
        "crate": "rustfs-scanner",
        "test": "scanner::tests::scanner_usage_state_reset_supersedes_bootstrap_marker_below_a_persisted_backup",
        "assertions": ("USAGE-25-A02",),
    },
}


def native_test_command(binary: Path, name: str, *, list_only: bool = False) -> list[str]:
    """Build the exact libtest inventory or execution command for a candidate binary."""
    if list_only:
        return [str(binary), name, "--exact", "--list"]
    return [str(binary), name, "--exact", "--show-output", "--test-threads=1"]


def expected_native_test(case) -> str | None:
    """Return the bound libtest symbol when a usage case pins a specific candidate test."""
    binding = NATIVE_TEST_BINDINGS.get(case.design_id)
    return None if binding is None else binding["test"]


def validate_native_binding(case, name: str, assertions=()) -> None:
    """Ensure a pinned native case binds to its required candidate test symbol."""
    for identifier in assertions:
        required = NATIVE_ASSERTION_TESTS.get(identifier)
        if required is not None and name != required:
            raise ProbeError(f"{identifier} requires native test {required}, got {name}", "UNSUPPORTED")
    expected = expected_native_test(case)
    if expected is None:
        return
    short = expected.rsplit("::", 1)[-1]
    if name not in (expected, short):
        raise ProbeError(
            f"{case.design_id} requires native test {expected}, got {name}",
            "UNSUPPORTED",
        )


def quota_isolation(identifier, evidence):
    """Verify the ECStore companion_projection and native_compatibility fixtures (INV-06)."""
    if identifier == "USAGE-08-A02":
        return (evidence.get("partial") is True and integer(evidence.get("companion_buckets"))
                and evidence["companion_buckets"] > 0
                and all(integer(evidence.get(key)) and evidence[key] == 0
                        for key in ("primary_buckets", "legacy_bucket_sizes", "quota_baseline_buckets")))
    if identifier == "USAGE-18-A03":
        samples = evidence.get("admin_and_quota_byte_samples")
        return (isinstance(samples, list) and len(samples) >= 2
                and all(pair == [250, 100] and all(integer(n) for n in pair) for pair in samples)
                and integer(evidence.get("rejected_projected_writes"))
                and evidence["rejected_projected_writes"] == len(samples)
                and integer(evidence.get("quota_memory_entries")) and evidence["quota_memory_entries"] == 0
                and evidence.get("persisted_canonical_unchanged") is True)
    # The legacy fallback and both durable quota protocols must each cover
    # a low and high estimate and the absence of a primary measurement.
    fixtures = evidence.get("validated_companion_fixtures")
    if not (isinstance(fixtures, list) and all(
            isinstance(row, dict) and integer(row.get("protocol"))
            and type(row.get("primary_baseline")) is bool and integer(row.get("companion_size"))
            for row in fixtures)):
        return False
    seen = {(row["protocol"], row["primary_baseline"], row["companion_size"]) for row in fixtures}
    required = {(protocol, primary, size) for protocol in (0, 1, 2)
                for primary, size in ((True, 0), (True, 1_000_000), (False, 1_000_000))}
    return (required <= seen and integer(evidence.get("legacy_primary_bytes"))
            and evidence["legacy_primary_bytes"] == 1000 and integer(evidence.get("durable_limit_bytes"))
            and evidence["durable_limit_bytes"] == 4096
            and evidence.get("companion_only_legacy_admission") == "UsageUnavailable")


def evaluate_native_assertion(case, identifier: str, evidence: dict) -> None:
    """Evaluate case-specific oracle invariants on structured native assertion evidence."""
    if identifier in ("USAGE-08-A02", "USAGE-18-A03", "USAGE-19-A02"):
        if not quota_isolation(identifier, evidence):
            raise ProbeError(f"{identifier} does not prove quota isolation for observed usage",
                             "FAIL", cleanup_status="FAIL")
    if identifier == "USAGE-11-A03":
        # Only an explicit null proves the lookup returned None. Zero is an
        # actual quota value, and missing evidence is not a rejection.
        if not (
            evidence.get("disk_lookup_failed") is True
            and type(evidence.get("matching_bytes")) is int and evidence["matching_bytes"] > 0
            and "stale_bytes" in evidence and evidence["stale_bytes"] is None
            and "after_corruption_bytes" in evidence and evidence["after_corruption_bytes"] is None
        ):
            raise ProbeError("USAGE-11 quota usage did not fail closed on disk identity loss", "FAIL", cleanup_status="FAIL")
    if identifier == "USAGE-11-A04":
        if not (
            evidence.get("incarnation_changed") is True
            and all(type(evidence.get(key)) is int and evidence[key] > 0 for key in ("previous_bytes", "legacy_bytes"))
            and all(type(evidence.get(key)) is int and evidence[key] == 0 for key in ("sets_reporting", "objects", "bytes"))
        ):
            raise ProbeError("USAGE-11 prefix usage did not isolate the recreated bucket", "FAIL", cleanup_status="FAIL")
    if identifier == "USAGE-11-A05":
        # The fixture certifies four objects and 400 bytes before observing the
        # 5,000-byte hot bucket on two sets. Only the admin view may add it.
        expected = {"sets": 2, "incomplete_sources": 1, "complete_sources": 2,
                    "observed_bytes": 5000, "display_bytes": 5400, "quota_bytes": 400}
        if (evidence.get("incarnation_changed") is not True or evidence.get("observed") is not True
                or any(type(evidence.get(k)) is not int or evidence[k] != v for k, v in expected.items())):
            raise ProbeError("USAGE-11 missing full-source projection or quota isolation", "FAIL", cleanup_status="FAIL")
        for scenario in ("missing_set", "stale_identity", "recreated"):
            snapshot = evidence.get(scenario)
            if not (
                isinstance(snapshot, dict)
                and type(snapshot.get("objects")) is int and snapshot["objects"] == 4
                and type(snapshot.get("bytes")) is int and snapshot["bytes"] == 400
                and all(snapshot.get(k) is True for k in ("timestamp_preserved", "converged", "complete", "certified"))
                and snapshot.get("hot_visible") is False and snapshot.get("partial_visible") is False
            ):
                raise ProbeError(f"USAGE-11 changed certified baseline for {scenario}", "FAIL", cleanup_status="FAIL")
    if case.design_id == "USAGE-24" and identifier == "USAGE-24-A01":
        hard_failures = evidence.get("hard_failures")
        if (
            evidence.get("snapshot_complete") is not True
            or isinstance(hard_failures, bool)
            or hard_failures != 0
            or evidence.get("bucket_completed") is not True
        ):
            raise ProbeError(
                "USAGE-24 retry-bucket checkpoint oracle failed: expected snapshot_complete=true, hard_failures=0, and bucket_completed=true",
                "FAIL",
                cleanup_status="FAIL",
            )
    if case.design_id == "USAGE-25" and identifier == "USAGE-25-A02":
        cases = evidence.get("cases")
        valid = isinstance(cases, list) and bool(cases)
        if valid:
            for item in cases:
                if not (
                    isinstance(item, dict)
                    and item.get("reset_above_backup") is True
                    and item.get("backup_removed") is True
                    and item.get("usage_state") == "bootstrap-pending"
                    and type(item.get("backup_epoch")) is int
                    and type(item.get("leader_epoch")) is int
                    and type(item.get("next_cycle")) is int
                    and type(item.get("startup_floor_epoch")) is int
                    and item["backup_epoch"] >= 0
                    and item["leader_epoch"] > item["backup_epoch"]
                    and item["startup_floor_epoch"] == item["leader_epoch"]
                    and item["next_cycle"] > 0
                    and isinstance(item.get("reset_paths"), list)
                    and "buckets/.usage.v2.json" in item["reset_paths"]
                    and "buckets/.usage.v2.json.bkp" in item["reset_paths"]
                ):
                    valid = False
                    break
        if not valid:
            raise ProbeError(
                "USAGE-25 usage reset-recovery oracle failed: expected reset leader_epoch above the backup epoch, backup removed, bootstrap-pending usage state and cleared usage slots",
                "FAIL",
                cleanup_status="FAIL",
            )


def run_native(case, manifest, source_commit, evidence, timeout, required_ids):
    """Return native assertion records; no manifest means a capability gap."""
    if manifest is None:
        raise ProbeError("Candidate-native assertion adapter was not supplied; no deterministic hook evidence is available", "BLOCKED")
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1 or manifest.get("source_commit") != source_commit:
        raise ProbeError("Native manifest schema or candidate source identity does not match")
    cases = manifest.get("cases", {})
    if not isinstance(cases, dict):
        raise ProbeError("Native manifest cases must be an object")
    entry = cases.get(case.design_id)
    if entry is None:
        raise ProbeError("Native manifest does not provide this case's capability", "UNSUPPORTED")
    specs = entry.get("tests") if isinstance(entry, dict) else None
    if not isinstance(specs, list) or not specs:
        raise ProbeError("Native case manifest requires a nonempty tests list")
    claimed = set()
    for spec in specs:
        ids = spec.get("assertions") if isinstance(spec, dict) else None
        if not isinstance(ids, list) or not all(isinstance(item, str) for item in ids):
            raise ProbeError("Native test assertions must be a list of IDs")
        if claimed.intersection(ids):
            raise ProbeError("Each native assertion needs one complete test owner; duplicate coverage is ambiguous")
        claimed.update(ids)
    declared = set()
    records = {}
    deadline = time.monotonic() + timeout
    for index, spec in enumerate(specs):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            error = ProbeError("Native case exhausted its total execution deadline")
            error.native_records = {identifier: row for identifier, row in records.items() if identifier in required_ids}
            raise error
        try:
            current = _run_native_test(case, spec, evidence, remaining)
        except (ProbeError, OSError, ValueError) as exc:
            failure = exc if isinstance(exc, ProbeError) else ProbeError(f"Native test could not run: {exc}")
            failure.native_records = {identifier: row for identifier, row in records.items() if identifier in required_ids}
            failure.native_not_run = {identifier for pending in specs[index + 1:] for identifier in pending["assertions"]}
            if failure is exc:
                raise
            raise failure from exc
        declared.update(current)
        for identifier, row in current.items():
            records[identifier] = {**row, "native_evidence": [row["native_evidence"]]}
    if not set(required_ids) <= declared:
        error = ProbeError("Native manifest does not cover every required assertion", "UNSUPPORTED")
        error.native_records = {identifier: row for identifier, row in records.items() if identifier in required_ids}
        raise error
    return {identifier: row for identifier, row in records.items() if identifier in required_ids}


def _run_native_test(case, spec, evidence, timeout):
    started = time.monotonic()
    if not isinstance(spec, dict):
        raise ProbeError("Native test specification must be an object")
    if not isinstance(spec.get("binary"), str):
        raise ProbeError("Native executable path must be a string")
    binary = Path(spec["binary"])
    if (not binary.is_absolute() or not binary.is_file() or binary.is_symlink()
            or sha256(binary) != spec.get("binary_sha256")):
        raise ProbeError("Native executable is missing or its SHA-256 does not match")
    name = spec.get("test")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_:]+", name):
        raise ProbeError("Native manifest must name one exact libtest test")
    known = {assertion_id(case, index) for index in range(len(case.assertions))}
    declared = spec.get("assertions")
    if (not isinstance(declared, list) or not all(isinstance(item, str) for item in declared) or len(set(declared)) != len(declared)
            or not declared or not set(declared) <= known):
        raise ProbeError("Native manifest declares empty or unknown assertion IDs")
    validate_native_binding(case, name, declared)
    inventory = run_command(native_test_command(binary, name, list_only=True), min(timeout, 30))
    inventory_path = evidence.save("native-inventory", inventory)
    tests = [line[:-6] for line in inventory["stdout"].splitlines() if line.endswith(": test")]
    if inventory["timed_out"] or inventory["exit_code"]:
        raise ProbeError("Native inventory command failed or timed out")
    if tests != [name]:
        raise ProbeError("Candidate binary does not expose the exact requested native test", "UNSUPPORTED")
    remaining = timeout - (time.monotonic() - started)
    if remaining <= 0:
        raise ProbeError("Native inventory exhausted the execution deadline")
    try:
        return _execute_native_test(case, binary, name, declared, evidence, remaining, inventory_path)
    except (ProbeError, OSError, ValueError) as exc:
        failure = exc if isinstance(exc, ProbeError) else ProbeError(f"Native execution was interrupted: {exc}")
        failure.cleanup_status = "FAIL"
        if failure is exc:
            raise
        raise failure from exc


def _execute_native_test(case, binary, name, declared, evidence, remaining, inventory_path):
    """Cleanup stays unverified until both execution and its milestones settle."""
    env = os.environ.copy()
    # The distributed scanner fixtures exceed libtest's default 2 MiB thread stack.
    env.setdefault("RUST_MIN_STACK", "4194304")
    result = run_command(native_test_command(binary, name), remaining, env)
    execution_path = evidence.save("native-execution", result)
    if result["timed_out"]:
        raise ProbeError("Native regression exceeded its deadline", cleanup_status="FAIL")
    if result["exit_code"]:
        raise ProbeError("Native regression failed; inspect " + execution_path, "FAIL", cleanup_status="FAIL")
    output = result["stdout"]
    if (re.findall(r"(?m)^running .*", output) != ["running 1 test"]
            or re.findall(r"(?m)^test (?!result:).*", output) != [f"test {name} ... ok"]
            or len(re.findall(r"(?m)^test result:", output)) != 1
            or not re.search(r"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored;", output)):
        raise ProbeError("Native output does not prove one real passing test", cleanup_status="FAIL")
    records = {}
    cleanups = []
    for line in output.splitlines():
        prefix = next((prefix for prefix in ("usage_assertion: ", "usage_cleanup: ") if line.startswith(prefix)), None)
        if prefix is None:
            continue
        try:
            item = json.loads(line[len(prefix):])
        except ValueError as exc:
            raise ProbeError("Malformed native assertion milestone", cleanup_status="FAIL") from exc
        if not isinstance(item, dict) or item.get("case_id") != case.design_id:
            raise ProbeError("Native milestone belongs to a different case", cleanup_status="FAIL")
        if prefix == "usage_cleanup: ":
            cleanups.append(item)
            continue
        identifier = item.get("assertion_id")
        if identifier not in declared or identifier in records:
            raise ProbeError("Native assertion milestone is unknown or repeated", cleanup_status="FAIL")
        if item.get("status") != "PASS" or not isinstance(item.get("evidence"), dict) or not item["evidence"]:
            raise ProbeError("Native assertion lacks positive structured evidence", cleanup_status="FAIL")
        evaluate_native_assertion(case, identifier, item["evidence"])
        records[identifier] = {"status": "PASS", "evidence": [inventory_path, execution_path],
                               "native_evidence": item["evidence"]}
    if set(records) != set(declared):
        raise ProbeError("Native test passed but omitted required assertion evidence", cleanup_status="FAIL")
    if len(cleanups) != 1 or cleanups[0].get("status") != "PASS":
        raise ProbeError("Native fixture cleanup was not confirmed", cleanup_status="FAIL")
    return records
