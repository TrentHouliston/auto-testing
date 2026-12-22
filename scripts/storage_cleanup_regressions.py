#!/usr/bin/env python3
"""Run isolated storage fixtures that require the candidate's native test binary."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if __package__:
    from .validation_heal.native_regressions import exact_listing, sha, test_result
else:
    from validation_heal.native_regressions import exact_listing, sha, test_result


CASES = {
    "USAGE-04": (
        "scanner_folder::tests::erasure_probe::long_inline_rollback_directory_keeps_scanner_coverage",
    ),
    "admin.delete-residue-legacy-upgrade": (
        "disk::local::delete_recovery::tests::delete_recovery_legacy_reservation_never_authorizes_unrelated_data",
        "disk::local::delete_recovery::tests::delete_recovery_reclaims_legacy_reservation_after_commit_and_snapshot_release",
    ),
    "storage.overwrite-cleanup-restart": (
        "disk::local::test::retired_data_cleanup_keeps_receipt_until_payload_sync",
        "set_disk::ops::object::heterogeneous_pool_put_tests::old_data_cleanup_receipt_reconciles_failed_put_cleanup_idempotently",
        "set_disk::ops::object::heterogeneous_pool_put_tests::old_data_cleanup_receipt_noops_after_epoch_mismatch",
        "set_disk::ops::multipart::tests::crash_consistency::post_commit_crash_reclaims_old_data_after_restart",
        "set_disk::ops::multipart::tests::crash_consistency::post_commit_crash_preserves_uuid_child_after_restart",
    ),
    "S3C-1206": (
        "set_disk::ops::object::transition_commit_failure_tests::failed_restore_cleanup_ignores_replaced_operation_id_with_same_identity",
        "set_disk::ops::object::transition_commit_failure_tests::failed_restore_cleanup_does_not_overwrite_concurrent_unversioned_put",
        "set_disk::ops::object::transition_upload_integrity_tests::restore_cleanup_reclaims_committed_copyback_data_dir",
        "store::init::tests::failed_restore_copyback_reads_remote_bytes_after_restart",
    ),
}


def run(case, binary):
    if case == "USAGE-04" and sys.platform != "darwin":
        raise RuntimeError("The long rollback directory fixture requires macOS")
    binary = binary.resolve(strict=True)
    digest = sha(binary)
    with tempfile.TemporaryDirectory(prefix="storage-cleanup-") as tmp:
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": tmp, "TMPDIR": tmp,
            "NO_PROXY": "*", "no_proxy": "*", "RUST_MIN_STACK": "33554432",
        }
        for name in CASES[case]:
            command = [str(binary), name, "--exact"]
            inventory = subprocess.run(command + ["--list"], cwd=tmp, env=env, check=True,
                                       capture_output=True, text=True, timeout=30)
            exact_listing(inventory.stdout, name)
            result = subprocess.run(command + ["--test-threads=1"], cwd=tmp, env=env,
                                    capture_output=True, text=True, timeout=180)
            try:
                test_result(result.stdout, name, result.returncode)
            except ValueError as error:
                raise ValueError(f"{case}: {name} failed (exit {result.returncode})") from error
    if sha(binary) != digest:
        raise RuntimeError("The test binary changed during the run")
    print(json.dumps({"case": case, "binarySha256": digest, "passed": CASES[case]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, choices=CASES)
    parser.add_argument("--test-bin", type=Path, required=True)
    args = parser.parse_args()
    run(args.case, args.test_bin)
